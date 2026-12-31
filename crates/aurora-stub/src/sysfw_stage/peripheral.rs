// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Inspect additional Update packages with format-specific digest scopes.
//! None of these are authenticated by a system ApImg4Ticket. Keep partial
//! checks separate from IM4P results and never publish unchecked containers.
use super::{Archive, PlistValue as P, Result, manifest_text, refuse, unique_dict};
use crate::error::Error;
use crate::hash::{hex, sha256, sha384};
use crate::json::Value as J;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub(super) struct Checks {
    pub reports: BTreeMap<String, J>,
    pub images: BTreeMap<String, Vec<u8>>,
}

fn timer_slot(key: &str) -> bool {
    matches!(
        key.strip_prefix("Timer,RTKitOS,"),
        Some("1" | "2" | "3" | "4" | "5" | "6" | "7" | "8")
    )
}

pub(super) fn timer_path(name: &str) -> bool {
    name.strip_prefix("peripherals/")
        .and_then(|s| s.strip_suffix(".rkos"))
        .is_some_and(timer_slot)
}

fn digest<'a>(obj: &'a P, field: &str, n: usize) -> Result<&'a [u8]> {
    obj.get(field)
        .and_then(P::as_data)
        .filter(|d| d.len() == n)
        .ok_or_else(|| Error::Refused(format!("missing or invalid peripheral {field}")))
}

// The Timer manifest binds the rkos subfile. rrko is a distinct restore
// entry, even on versions where both happen to have identical contents.
fn timer<'a>(raw: &'a [u8], expected: &[u8]) -> Result<&'a [u8]> {
    timer_subfile(raw, expected, b"rkos")
}

pub(super) fn timer_subfile<'a>(
    raw: &'a [u8],
    expected: &[u8],
    wanted: &[u8; 4],
) -> Result<&'a [u8]> {
    let u32le = |bytes: &[u8]| u32::from_le_bytes(bytes.try_into().unwrap()) as usize;
    if raw.len() < 48 || &raw[32..40] != b"rkosftab" || raw[44..48] != [0; 4] {
        refuse!("invalid Timer FTAB header");
    }
    let count = u32le(&raw[40..44]);
    if !(1..=128).contains(&count) || raw.len() < 48 + count * 16 {
        refuse!("invalid Timer FTAB directory");
    }
    let start = 48 + count * 16;
    let mut entries = BTreeSet::new();
    let mut spans = Vec::new();
    let mut found = None;
    for entry in raw[48..start].as_chunks::<16>().0 {
        let tag = &entry[..4];
        let offset = u32le(&entry[4..8]);
        let len = u32le(&entry[8..12]);
        let Some(end) = offset.checked_add(len).filter(|n| *n <= raw.len()) else {
            refuse!("Timer FTAB range exceeds its container")
        };
        if offset < start
            || len == 0
            || !tag.iter().all(u8::is_ascii_graphic)
            || !entries.insert(tag)
            || entry[12..] != [0; 4]
        {
            refuse!("invalid or duplicate Timer FTAB entry")
        }
        spans.push((offset, end));
        if tag == wanted {
            found = Some(&raw[offset..end]);
        }
    }
    spans.sort_unstable();
    if spans.windows(2).any(|pair| pair[0].1 > pair[1].0) {
        refuse!("overlapping Timer FTAB entries")
    }
    let Some(image) = found else {
        refuse!("missing requested Timer subfile")
    };
    if sha384(image).as_slice() != expected {
        refuse!("Timer subfile SHA-384 mismatch");
    }
    Ok(image)
}

fn field<'a>(v: &'a P, k: &str) -> Result<&'a P> {
    v.get(k)
        .ok_or_else(|| Error::Refused(format!("missing TCON {k}")))
}

fn payload(v: &P) -> Result<&[u8]> {
    unique_dict(v, "TCON image")?;
    if !v.get("Version").and_then(P::as_int).is_some_and(|x| x >= 0) {
        refuse!("invalid TCON version");
    }
    field(v, "Payload")?
        .as_data()
        .filter(|data| !data.is_empty())
        .ok_or_else(|| Error::Refused("missing TCON payload".into()))
}

fn tcon(raw: &[u8], expected: &[u8]) -> Result<(usize, usize)> {
    let tree = crate::plist::parse_any(raw)?;
    let [(version, v)] = unique_dict(&tree, "TCON container")? else {
        refuse!("unknown TCON container")
    };
    if version != "1" {
        refuse!("unknown TCON version")
    }
    unique_dict(v, "TCON body")?;
    let main = field(v, "firmware")?;
    payload(main)?;
    // This digest is a descriptor supplied by the package. It is not the
    // SHA-256 of the complete main firmware. Do not export it as verified.
    if digest(main, "Digest", 32)? != expected {
        refuse!("TCON firmware descriptor mismatch");
    }
    let variants = unique_dict(field(v, "device_id")?, "TCON panel variants")?;
    if variants.is_empty() || variants.len() > 128 {
        refuse!("invalid TCON variant count");
    }
    let mut n = 0;
    for (_, panel) in variants {
        let parts = unique_dict(panel, "TCON panel")?;
        if parts.is_empty() || parts.len() > 128 {
            refuse!("invalid TCON part count");
        }
        for (_, part) in parts {
            if sha256(payload(part)?).as_slice() != digest(part, "Digest", 32)? {
                refuse!("TCON panel data SHA-256 mismatch")
            }
            n += 1;
        }
    }
    Ok((variants.len(), n))
}

pub(super) fn load(zip: &Archive, prefix: &str, manifest: &P) -> Result<Checks> {
    let mut out = Checks::default();
    let mut budget = 96u64 << 20;
    for (key, entry) in unique_dict(manifest, "Update Manifest")? {
        if !(timer_slot(key) || matches!(key.as_str(), "Baobab,TCON" | "SE,UpdatePayload")) {
            continue;
        }
        let info = entry
            .get("Info")
            .ok_or_else(|| Error::Refused("missing peripheral Info".into()))?;
        let path = manifest_text(info, "Path")?;
        if !path.starts_with("Firmware/")
            || path.contains('\\')
            || path.split('/').any(|s| matches!(s, "" | "." | ".."))
        {
            refuse!("unsafe peripheral path")
        }
        let path = format!("{prefix}{path}");
        let Some(member) = zip.entry(&path) else {
            refuse!("missing peripheral {key}")
        };
        if member.is_dir()
            || member.is_symlink()
            || member.size == 0
            || member.size > 32 << 20
            || member.size > budget
        {
            refuse!("invalid size or type for {key}")
        }
        budget -= member.size;
        let raw = zip.read(member)?;
        let mut report = BTreeMap::from([
            ("archive_path".into(), J::Str(path)),
            ("container_bytes".into(), J::Int(raw.len() as i64)),
            ("container_sha256".into(), J::Str(hex(&sha256(&raw)))),
            ("whole_container_verified".into(), J::Bool(false)),
            ("ticket_checked".into(), J::Bool(false)),
        ]);
        let scope = match key.as_str() {
            "Baobab,TCON" => {
                let (variants, parts) = tcon(&raw, digest(entry, "Digest", 32)?)?;
                report.insert("panel_variants".into(), J::Int(variants as i64));
                report.insert("panel_digests_checked".into(), J::Int(parts as i64));
                report.insert("main_payload_verified".into(), J::Bool(false));
                "firmware-descriptor-and-panel-data"
            }
            "SE,UpdatePayload" => {
                let [prod, dev] = crate::image4::sefw::check(
                    &raw,
                    digest(entry, "ProductionUpdatePayloadHash", 32)?,
                    digest(entry, "DevelopmentUpdatePayloadHash", 32)?,
                )?;
                report.insert("production_records".into(), J::Int(prod as i64));
                report.insert("development_records".into(), J::Int(dev as i64));
                report.insert("stream_digests_checked".into(), J::Bool(false));
                "upld-headers"
            }
            _ => {
                if info.get("IsFTAB").and_then(P::as_bool) != Some(true) {
                    refuse!("missing Timer IsFTAB flag");
                }
                let bytes = timer(&raw, digest(entry, "Digest", 48)?)?;
                report.insert("rkos_bytes".into(), J::Int(bytes.len() as i64));
                report.insert("rkos_sha384".into(), J::Str(hex(&sha384(bytes))));
                out.images
                    .insert(format!("peripherals/{key}.rkos"), bytes.to_vec());
                "rkos"
            }
        };
        report.insert("checked".into(), J::Str(scope.into()));
        out.reports.insert(key.clone(), J::Object(report));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ftab() -> Vec<u8> {
        let mut b = vec![0; 88];
        b[32..40].copy_from_slice(b"rkosftab");
        b[40] = 2;
        for (idx, tag, off) in [(48, b"rrko", 80), (64, b"rkos", 84)] {
            b[idx..idx + 4].copy_from_slice(tag);
            b[idx + 4] = off;
            b[idx + 8] = 4;
        }
        b[80..].copy_from_slice(b"old!new!");
        b
    }

    #[test]
    fn binds_timer_digest_to_one_update_entry_and_checks_all_extents() {
        let b = ftab();
        let expected = sha384(b"new!");
        assert_eq!(timer(&b, &expected).unwrap(), b"new!");
        assert_eq!(
            timer_subfile(&b, &sha384(b"old!"), b"rrko").unwrap(),
            b"old!"
        );
        assert!(timer_subfile(&b, &expected, b"rrko").is_err());
        assert!(timer(&b, &sha384(b"old!")).is_err());
        for i in 0..b.len() {
            assert!(timer(&b[..i], &expected).is_err());
        }
        for (offset, val) in [
            (40, 255),
            (52, 82),
            (52, 52),
            (56, 0),
            (68, 255),
            (76, 1),
            (87, 9),
        ] {
            let mut q = b.clone();
            q[offset] = val;
            assert!(timer(&q, &expected).is_err());
        }
        let mut dup = b.clone();
        dup[48..52].copy_from_slice(b"rkos");
        assert!(timer(&dup, &expected).is_err());
        assert!(timer_path("peripherals/Timer,RTKitOS,1.rkos"));
        for path in [
            "peripherals/Timer,RestoreRTKitOS,1.rkos",
            "peripherals/Timer,RTKitOS,9.rkos",
            "peripherals/Timer,RTKitOS,../1.rkos",
        ] {
            assert!(!timer_path(path));
        }
    }

    #[test]
    fn panel_variant_checks_do_not_claim_the_entire_display_image() {
        let image = |data: &[u8], hash: [u8; 32]| {
            P::Dict(vec![
                ("Payload".into(), P::Data(data.to_vec())),
                ("Version".into(), P::Integer(2)),
                ("Digest".into(), P::Data(hash.to_vec())),
            ])
        };
        let descriptor = sha256(b"separate descriptor");
        let archive = |panel: &[u8]| {
            crate::plist::to_xml(&P::Dict(vec![(
                "1".into(),
                P::Dict(vec![
                    ("firmware".into(), image(b"firmware", descriptor)),
                    (
                        "device_id".into(),
                        P::Dict(vec![(
                            "panel".into(),
                            P::Dict(vec![("EDID".into(), image(panel, sha256(b"known")))]),
                        )]),
                    ),
                ]),
            )]))
        };
        let good = archive(b"known");
        assert_eq!(tcon(&good, &descriptor).unwrap(), (1, 1));
        assert!(tcon(&good, &sha256(b"firmware")).is_err());
        assert!(tcon(&archive(b"other"), &descriptor).is_err());
        assert!(tcon(b"", &descriptor).is_err());
    }
}
