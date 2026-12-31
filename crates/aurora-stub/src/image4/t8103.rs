// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Exact certificate profile, not a general trust store. A different leaf
//! requires a separate review of its issuer, validity, usage and RemotePolicy.
use super::{Key, verify};
use crate::error::{Error, Result, refuse};
use crate::hash::{parse_hex, sha256};
use crate::image4::{Manifest, Value, children, whole};
use std::time::{SystemTime, UNIX_EPOCH};

// T8103-TssLive-ManifestKey-RevA-DataCenter. Pin the complete certificate,
// including critical Basic Constraints (CA false), Key Usage (digital
// signature) and Image4 policy OID 1.2.840.113635.100.6.1.15.
const SIGNER: &str = "8f8abcf3eb213b4564f441d2053c75e2b60e219b2e084ec45286cc0247c9ea80";
// Common validity interval of this leaf and its Apple Secure Boot G2 issuer.
const VALID_FROM: u64 = 1_537_378_593; // 2018-09-19 17:36:33 UTC
const VALID_THROUGH: u64 = 2_049_739_990; // 2034-12-14 20:13:10 UTC

pub(crate) fn is_pinned(digest: &[u8; 32]) -> bool {
    parse_hex(SIGNER).as_ref() == Some(digest)
}

fn time_valid(t: u64) -> bool {
    (VALID_FROM..=VALID_THROUGH).contains(&t)
}

pub(super) fn verify_signer(cert: &[u8]) -> Result<()> {
    if !is_pinned(&sha256(cert)) {
        refuse!("unsupported T8103 signing certificate");
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Refused("clock predates certificate validity".into()))?;
    if !time_valid(now.as_secs()) {
        refuse!("outside the T8103 signing certificate validity interval");
    }
    // Both signature algorithm fields are fixed to sha384WithRSAEncryption
    // by the full DER pin. Verify the actual TBSCertificate, not a re-encoding.
    let parts = children(whole(cert)?.value)?;
    let [body, _, signature] = parts.as_slice() else {
        refuse!("unexpected T8103 certificate structure");
    };
    let Some([0, sig @ ..]) = (signature.raw.first() == Some(&3)).then_some(signature.value) else {
        refuse!("invalid T8103 certificate signature encoding");
    };
    verify(Key::AppleG2, body.raw, sig)
}

// The pinned leaf has nine MANP rules (six presence rules and three fixed
// integers) and four OBJP presence rules, no absence rules. Further restrict
// the expected value types and lengths to those observed for SFR. Do not
// expose per-device values or interpret their presence as proof of freshness.
pub(super) fn check_constraints(m: &Manifest) -> Result<()> {
    for (name, expected) in [("CEPO", 1), ("CHIP", 0x8103), ("SDOM", 1)] {
        if m.property(name).and_then(Value::int) != Some(expected) {
            refuse!("T8103 certificate constraint mismatch for {name}");
        }
    }
    for key in ["CPRO", "CSEC"] {
        if m.property(key).and_then(Value::bool).is_none() {
            refuse!("T8103 certificate requires boolean {key}");
        }
    }
    if m.property("BORD").and_then(Value::int).is_none()
        || m.property("ECID")
            .and_then(Value::int)
            .is_none_or(|id| id == 0)
        || m.property("BNCH").and_then(Value::bytes).map(<[u8]>::len) != Some(32)
        || m.property("snon").and_then(Value::bytes).map(<[u8]>::len) != Some(20)
    {
        refuse!("T8103 certificate requires board, device and AP/SEP bindings");
    }
    if m.objects.is_empty() {
        refuse!("T8103 manifest contains no objects");
    }
    for properties in m.objects.values() {
        if !matches!(
            properties
                .get("DGST")
                .and_then(Value::bytes)
                .map(<[u8]>::len),
            Some(32 | 48)
        ) || ["EKEY", "EPRO", "ESEC"]
            .iter()
            .any(|&k| properties.get(k).and_then(Value::bool).is_none())
        {
            refuse!("T8103 certificate object constraints not satisfied");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Value::{Bool, Bytes, Int};
    use std::collections::BTreeMap;

    #[test]
    fn issuer_pin_and_certificate_lifetime_are_bounded() {
        assert_eq!(
            crate::hash::hex(&sha256(include_bytes!("apple-secure-boot-g2.pub"))),
            "be3af52e1f25378a2e5c873c1f90a147af04b0308d947170dc17b064868210e3"
        );
        assert!(is_pinned(&parse_hex(SIGNER).unwrap()));
        assert!(!is_pinned(&[0; 32]));
        assert!(verify_signer(&[]).is_err());
        assert!(time_valid(VALID_FROM) && time_valid(VALID_THROUGH));
        assert!(!time_valid(VALID_FROM - 1) && !time_valid(VALID_THROUGH + 1));
    }

    #[test]
    fn every_object_and_every_required_manifest_property_is_checked() {
        let object = |size| {
            BTreeMap::from([
                ("DGST".into(), Bytes(vec![1; size])),
                ("EKEY".into(), Bool(false)),
                ("EPRO".into(), Bool(true)),
                ("ESEC".into(), Bool(true)),
            ])
        };
        let mut m = Manifest {
            properties: BTreeMap::from([
                ("CEPO".into(), Int(1)),
                ("CHIP".into(), Int(0x8103)),
                ("BORD".into(), Int(38)),
                ("SDOM".into(), Int(1)),
                ("CPRO".into(), Bool(true)),
                ("CSEC".into(), Bool(true)),
                ("ECID".into(), Int(42)),
                ("BNCH".into(), Bytes(vec![1; 32])),
                ("snon".into(), Bytes(vec![2; 20])),
            ]),
            objects: BTreeMap::from([("ansf".into(), object(48)), ("test".into(), object(32))]),
        };
        check_constraints(&m).unwrap();
        for (k, v) in m.properties.clone() {
            m.properties.remove(&k);
            assert!(check_constraints(&m).is_err(), "missing {k}");
            m.properties.insert(k.clone(), Int(0));
            if k != "BORD" {
                assert!(check_constraints(&m).is_err(), "bad {k}");
            }
            m.properties.insert(k, v);
        }
        for k in ["DGST", "EKEY", "EPRO", "ESEC"] {
            let mut vals = object(32);
            vals.remove(k);
            m.objects.insert("test".into(), vals);
            assert!(check_constraints(&m).is_err());
        }
        m.objects.insert("test".into(), object(47));
        assert!(check_constraints(&m).is_err());
        m.objects.clear();
        assert!(check_constraints(&m).is_err());
    }
}
