// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! J313 Software Update system firmware ticket coverage. This profile
//! includes RestoreRamDisk and RestoreTrustCache, which the OS stub's TSS
//! builder deliberately omits. Only validate the public component inputs
//! here. There is no request, device identifier, or nonce generation.

pub(super) mod compare;
pub(super) mod restore;
use super::{
    JsonValue as J, PlistValue as P, Result, VerifiedComponent, archive, refuse, unique_dict,
};
use crate::{Error, hash, image4, tss};
use std::collections::{BTreeMap, BTreeSet};

// These mappings were checked against a 26B131 ticket on the same board.
// The optional ramdisk subset also contains all except the OS image.
const METADATA: [(&str, &str); 5] = [
    ("KernelCache", "krnl"),
    ("Ap,SystemVolumeCanonicalMetadata", "msys"),
    ("RestoreRamDisk", "rdsk"),
    ("RestoreKernelCache", "rkrn"),
    ("OS", "rosi"),
];
const FILELESS: [&str; 4] = ["ftap", "ftsp", "rfta", "rfts"];

// BaseSystem's root is covered by csys. The display, secure element and
// timer packages have their own checks. They are not AP ticket objects.
const SEPARATE: [&str; 7] = [
    "BaseSystem",
    "Baobab,TCON",
    "SE,UpdatePayload",
    "Timer,RTKitOS,1",
    "Timer,RTKitOS,2",
    "Timer,RestoreRTKitOS,1",
    "Timer,RestoreRTKitOS,2",
];

fn check_rules(info: &P) -> Result<()> {
    let Some(rules) = info.get("RestoreRequestRules").and_then(P::as_array) else {
        refuse!("missing J313 OTA request rules");
    };
    if rules.is_empty() || rules.len() > 32 {
        refuse!("invalid number of J313 OTA request rules");
    }
    for rule in rules {
        if unique_dict(rule, "OTA rule")?.len() != 2 {
            refuse!("invalid J313 OTA request rule");
        }
        for key in ["Conditions", "Actions"] {
            let parts = rule
                .get(key)
                .ok_or_else(|| Error::Refused(format!("missing rule {key}")))?;
            for (name, value) in unique_dict(parts, "OTA rule fields")? {
                let valid = match (key, name.as_str()) {
                    ("Conditions", "ApDemotionPolicyOverride") => {
                        matches!(value.as_str(), Some("" | "Demote"))
                    }
                    (
                        "Conditions",
                        "ApRawProductionMode"
                        | "ApCurrentProductionMode"
                        | "ApRawSecurityMode"
                        | "ApRequiresImage4"
                        | "ApInRomDFU",
                    )
                    | ("Actions", "EPRO" | "ESEC" | "DPRO" | "DSEC") => value.as_bool().is_some(),
                    _ => false,
                };
                if !valid {
                    refuse!("unsupported J313 OTA rule field {name}");
                }
            }
        }
    }
    // Only the production, secure Update case is supported. The shared
    // evaluator never selects demotion or DFU conditions in this case.
    let mut actions = Vec::new();
    tss::apply_restore_request_rules(&mut actions, rules, true, true);
    let effective = P::Dict(actions);
    if unique_dict(&effective, "effective OTA rules")?.len() != 2
        || ["EPRO", "ESEC"]
            .iter()
            .any(|key| effective.get(key).and_then(P::as_bool) != Some(true))
    {
        refuse!("unrecognized production Update object policy");
    }
    Ok(())
}

fn metadata_coverage<T, U>(metadata: &BTreeMap<String, T>, extra: &BTreeMap<String, U>) -> bool {
    // Either the whole restore set is present or none of it is.
    let extended = extra.contains_key("rdsk");
    let needed = METADATA
        .iter()
        .filter(|(_, t)| !extended || *t == "rosi")
        .count();
    metadata.len() == needed
        && METADATA.iter().all(|(_, t)| {
            let from_archive = extended && *t != "rosi";
            extra.contains_key(*t) == from_archive && metadata.contains_key(*t) != from_archive
        })
}

/// Account for every source entry. Payload digests are already stored in
/// components and additional_ota_objects, so record only the remainder.
pub(super) fn requirements(
    entries: &P,
    components: &[VerifiedComponent],
    extra: &archive::BootObjects,
) -> Result<J> {
    let mut keys = BTreeSet::new();
    let mut tags = BTreeSet::new();
    for c in components {
        if !keys.insert(c.manifest_key.as_str()) || !tags.insert(super::tag_name(c)?) {
            refuse!("duplicate J313 OTA component");
        }
    }
    for (tag, (key, _)) in extra {
        if !keys.insert(key.as_str()) || !tags.insert(tag.as_str()) {
            refuse!("duplicate J313 OTA object");
        }
    }
    let mut metadata = BTreeMap::new();
    let mut missing = BTreeSet::new();
    let mut separate = BTreeSet::new();
    for (key, entry) in unique_dict(entries, "OTA identity")? {
        unique_dict(entry, "OTA component")?;
        let info = entry
            .get("Info")
            .ok_or_else(|| Error::Refused("missing OTA component info".into()))?;
        unique_dict(info, "OTA component info")?;
        if SEPARATE.contains(&key.as_str()) {
            separate.insert(key);
            continue;
        }
        if info.get("IsFTAB").and_then(P::as_bool) != Some(false)
            || entry.get("Trusted").and_then(P::as_bool) != Some(key != "InputDevice")
        {
            refuse!("unsupported J313 OTA trust metadata for {key}");
        }
        check_rules(info)?;
        if keys.remove(key.as_str()) {
            continue;
        }
        if let Some(&(_, tag)) = METADATA.iter().find(|(name, _)| key == name) {
            let Some(digest) = entry
                .get("Digest")
                .and_then(P::as_data)
                .filter(|d| d.len() == 48)
            else {
                refuse!("invalid J313 OTA digest for {key}");
            };
            if !tags.insert(tag)
                || (info.get("HashMethod").is_some()
                    && info.string_at(&["HashMethod"]) != Some("sha2-384"))
                || (info.get("Img4PayloadType").is_some()
                    && info.string_at(&["Img4PayloadType"]) != Some(tag))
            {
                refuse!("ambiguous J313 OTA type for {key}");
            }
            metadata.insert(tag.to_owned(), J::Str(hash::hex(digest)));
        } else if archive::no_payload(key, entry, info) && tags.insert(key) {
            missing.insert(key.as_str());
        } else {
            refuse!("unaccounted J313 OTA object {key}");
        }
    }
    if !keys.is_empty()
        || !metadata_coverage(&metadata, extra)
        || missing != BTreeSet::from(FILELESS)
        || separate.len() != SEPARATE.len()
    {
        refuse!("incomplete J313 OTA signing set");
    }
    Ok(J::Object(BTreeMap::from([
        ("production_mode".into(), J::Bool(true)),
        ("security_mode".into(), J::Bool(true)),
        ("object_count".into(), J::Int(tags.len() as i64)),
        ("manifest_sha384".into(), J::Object(metadata)),
        (
            "without_payload".into(),
            J::Array(missing.into_iter().map(|s| J::Str(s.to_owned())).collect()),
        ),
    ])))
}

fn matches_object(signed: &image4::Manifest, tag: &str, digest: Option<&str>) -> Result<()> {
    let Some(obj) = signed.objects.get(tag) else {
        refuse!("missing signed J313 OTA object {tag}");
    };
    if ["EPRO", "ESEC"]
        .iter()
        .any(|k| obj.get(*k).and_then(image4::Value::bool) != Some(true))
    {
        refuse!("wrong signed J313 OTA object mode for {tag}");
    }
    let ok = match digest {
        Some(hex) => {
            hash::parse_hex::<48>(hex).is_some_and(|d| signed.digest(tag) == Some(d.as_slice()))
        }
        // The manifest makes no claim about the digest value. We can
        // require this object and the declared digest width, nothing more.
        None => FILELESS.contains(&tag) && signed.digest(tag).is_some_and(|d| d.len() == 32),
    };
    if !ok {
        refuse!("wrong J313 OTA object digest for {tag}");
    }
    Ok(())
}

/// Compare the whole profile even when checking a reopened bundle. A good
/// result does not imply a fresh ticket, physical selection or promotion.
pub(crate) fn check(plan: &J, signed: &image4::Manifest) -> Result<()> {
    let Some(req) = plan.get("ota_ticket_requirements") else {
        refuse!("missing J313 OTA ticket requirements");
    };
    if signed.property("CPRO").and_then(image4::Value::bool) != Some(true)
        || signed.property("CSEC").and_then(image4::Value::bool) != Some(true)
        || req.get("production_mode") != Some(&J::Bool(true))
        || req.get("security_mode") != Some(&J::Bool(true))
    {
        refuse!("expected production, secure J313 OTA ticket");
    }
    let Some(items) = plan.get("components").and_then(J::as_array) else {
        refuse!("missing J313 components");
    };
    let Some(extra) = plan.get("additional_ota_objects").and_then(J::as_object) else {
        refuse!("missing J313 OTA boot files");
    };
    let Some(metadata) = req.get("manifest_sha384").and_then(J::as_object) else {
        refuse!("missing J313 OTA manifest digests");
    };
    let expected = J::Array(FILELESS.iter().map(|s| J::Str((*s).into())).collect());
    if req.get("without_payload") != Some(&expected) || !metadata_coverage(metadata, extra) {
        refuse!("incomplete J313 OTA requirements");
    }
    let mut seen = BTreeSet::new();
    let mut require = |tag: &str, digest: Option<&str>| -> Result<()> {
        if !seen.insert(tag.to_owned()) {
            refuse!("duplicate J313 OTA tag {tag}");
        }
        matches_object(signed, tag, digest)
    };
    for item in items {
        let Some(tag) = item.str_field("im4p_tag") else {
            refuse!("missing J313 OTA tag");
        };
        require(tag, item.str_field("sha384"))?;
    }
    for (tag, item) in extra {
        require(tag, item.str_field("sha384"))?;
    }
    for (tag, digest) in metadata {
        require(tag, digest.as_str())?;
    }
    for tag in FILELESS {
        require(tag, None)?;
    }
    if signed.objects.len() != seen.len()
        || req.get("object_count").and_then(J::as_u64) != Some(seen.len() as u64)
    {
        refuse!("unexpected signed J313 OTA object count");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use image4::Value::{Bool, Bytes};

    fn manifest_rules(condition: &str, ep_ro: bool) -> P {
        let rules = P::Array(vec![P::Dict(vec![
            (
                "Conditions".into(),
                P::Dict(vec![(condition.into(), P::Bool(true))]),
            ),
            (
                "Actions".into(),
                P::Dict(vec![
                    ("EPRO".into(), P::Bool(ep_ro)),
                    ("ESEC".into(), P::Bool(true)),
                ]),
            ),
        ])]);
        P::Dict(vec![("RestoreRequestRules".into(), rules)])
    }

    #[test]
    fn requires_known_production_update_rules() {
        assert!(check_rules(&manifest_rules("ApRequiresImage4", true)).is_ok());
        assert!(check_rules(&manifest_rules("ApRawProductionMode", false)).is_err());
        assert!(check_rules(&manifest_rules("ApInRomDFU", true)).is_err());
        assert!(check_rules(&manifest_rules("UnknownMode", true)).is_err());
        assert!(check_rules(&P::Dict(vec![])).is_err());
    }

    fn fixture() -> (J, image4::Manifest) {
        let mut ticket = image4::Manifest::default();
        for flag in ["CPRO", "CSEC"] {
            ticket.properties.insert(flag.to_string(), Bool(true));
        }
        for tag in METADATA
            .iter()
            .map(|(_, tag)| *tag)
            .chain(FILELESS)
            .chain(["illb", "rtsc"])
        {
            let len = if FILELESS.contains(&tag) { 32 } else { 48 };
            ticket.objects.insert(
                tag.into(),
                BTreeMap::from([
                    ("EPRO".into(), Bool(true)),
                    ("ESEC".into(), Bool(true)),
                    ("DGST".into(), Bytes(vec![1; len])),
                ]),
            );
        }
        let digest = J::Str(hash::hex(&[1u8; 48]));
        let manifest = J::Object(
            METADATA
                .iter()
                .map(|(_, t)| (t.to_string(), digest.clone()))
                .collect(),
        );
        let missing = J::Array(FILELESS.iter().map(|k| J::Str(k.to_string())).collect());
        let req = J::Object(BTreeMap::from([
            ("manifest_sha384".into(), manifest),
            ("without_payload".into(), missing),
            ("production_mode".into(), J::Bool(true)),
            ("security_mode".into(), J::Bool(true)),
            ("object_count".into(), J::Int(ticket.objects.len() as i64)),
        ]));
        let selected = J::Object(BTreeMap::from([
            ("im4p_tag".into(), J::Str("illb".into())),
            ("sha384".into(), digest.clone()),
        ]));
        let restore = J::Object(BTreeMap::from([("sha384".into(), digest)]));
        let plan = J::Object(BTreeMap::from([
            ("ota_ticket_requirements".into(), req),
            ("components".into(), J::Array(vec![selected])),
            (
                "additional_ota_objects".into(),
                J::Object(BTreeMap::from([("rtsc".into(), restore)])),
            ),
        ]));
        (plan, ticket)
    }

    #[test]
    fn requires_exact_object_set_modes_and_all_declared_digests() {
        let (plan, mut signed) = fixture();
        check(&plan, &signed).unwrap();
        for flag in ["CPRO", "CSEC"] {
            signed.properties.insert(flag.into(), Bool(false));
            assert!(check(&plan, &signed).is_err());
            signed.properties.insert(flag.into(), Bool(true));
        }
        for tag in [
            "illb", "rtsc", "rdsk", "rkrn", "msys", "rosi", "krnl", "ftap",
        ] {
            let original = signed.objects.remove(tag).unwrap();
            assert!(check(&plan, &signed).is_err());
            for (prop, value) in [
                ("EPRO", Bool(false)),
                ("ESEC", Bool(false)),
                ("DGST", Bytes(vec![3; 48])),
            ] {
                let mut bad = original.clone();
                bad.insert(prop.into(), value);
                signed.objects.insert(tag.into(), bad);
                assert!(check(&plan, &signed).is_err(), "{tag} {prop}");
            }
            signed.objects.insert(tag.into(), original);
        }
        signed
            .objects
            .get_mut("ftap")
            .unwrap()
            .insert("DGST".into(), Bytes(vec![9; 32]));
        // No value claim can be made for a digest absent from the manifest.
        check(&plan, &signed).unwrap();
        signed
            .objects
            .insert("more".into(), signed.objects["illb"].clone());
        assert!(check(&plan, &signed).is_err());
    }

    #[test]
    fn extra_recovery_objects_replace_only_their_own_metadata() {
        let mut metadata = BTreeMap::from(METADATA.map(|(_, tag)| (tag.to_owned(), ())));
        let mut extra = BTreeMap::new();
        assert!(metadata_coverage(&metadata, &extra));
        for tag in ["krnl", "rkrn", "msys", "rdsk"] {
            extra.insert(tag.to_owned(), ());
            assert!(!metadata_coverage(&metadata, &extra));
            metadata.remove(tag);
            assert_eq!(metadata_coverage(&metadata, &extra), tag == "rdsk");
        }
        extra.insert("rosi".to_owned(), ());
        assert!(!metadata_coverage(&metadata, &extra));
    }

    #[test]
    fn edited_ticket_requirements_do_not_silently_downgrade_coverage() {
        let (plan, signed) = fixture();
        for field in [
            "components",
            "additional_ota_objects",
            "ota_ticket_requirements",
        ] {
            let mut changed = plan.clone();
            changed.as_object_mut().unwrap().remove(field);
            assert!(check(&changed, &signed).is_err());
        }
        for field in [
            "manifest_sha384",
            "without_payload",
            "object_count",
            "security_mode",
            "production_mode",
        ] {
            let mut changed = plan.clone();
            changed
                .as_object_mut()
                .unwrap()
                .get_mut("ota_ticket_requirements")
                .unwrap()
                .as_object_mut()
                .unwrap()
                .remove(field);
            assert!(check(&changed, &signed).is_err());
        }
    }
}
