// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Independent cross-check between the expanded Software Update and the
//! full restore identity for the same release. The two restore environments
//! may differ. Never replace either release's components with the other's.
use super::{BTreeMap, BTreeSet, Error, J, P, Result, hash, refuse};
use crate::zip::Archive;

pub(crate) fn auxiliary_files(
    zip: &Archive,
    plan: &J,
    mut full: BTreeMap<String, J>,
) -> Result<()> {
    for item in full.values_mut() {
        let Some(path) = item.str_field("archive_path") else {
            refuse!("missing peripheral path");
        };
        let source = J::Str(format!("AssetData/boot/{path}"));
        item.as_object_mut()
            .unwrap()
            .insert("archive_path".into(), source);
    }
    if plan.get("peripheral_checks") != Some(&J::Object(full)) {
        refuse!("peripheral package checks differ between OTA and IPSW");
    }
    let Some(artifacts) = plan.get("artifacts").and_then(J::as_array) else {
        refuse!("missing checked OTA artifacts");
    };
    let dir = if plan.get("ticket_digests_checked") == Some(&J::Bool(true)) {
        "sfr-proposed"
    } else {
        "metadata"
    };
    for name in [
        "SystemVersion.plist",
        "RestoreVersion.plist",
        "usr/standalone/bootcaches.plist",
    ] {
        let file = zip
            .entry(name)
            .ok_or_else(|| Error::Refused(format!("missing IPSW {name}")))?;
        if file.is_dir() || file.is_symlink() || !(1..=1 << 20).contains(&file.size) {
            refuse!("invalid IPSW metadata for {name}");
        }
        let path = format!("{dir}/{}", name.rsplit('/').next().unwrap());
        let expected = hash::hex(&hash::sha256(&zip.read(file)?));
        if !artifacts
            .iter()
            .any(|a| a.str_field("path") == Some(&path) && a.str_field("sha256") == Some(&expected))
        {
            refuse!("release metadata differs between OTA and IPSW for {name}");
        }
    }
    Ok(())
}

fn identical(
    key: &str,
    tag: &str,
    expected: &str,
    entries: &P,
    types: &BTreeMap<String, J>,
) -> Result<bool> {
    if !match tag {
        "rdsk" => key == "RestoreRamDisk",
        "rosi" => key == "OS",
        "rtsc" => key == "RestoreTrustCache" && types.get(key).and_then(J::as_str) == Some(tag),
        _ => types.get(key).and_then(J::as_str) == Some(tag),
    } {
        refuse!("incompatible OTA and IPSW keys or tags for {key}");
    }
    let Some(ota) = hash::parse_hex::<48>(expected) else {
        refuse!("bad OTA digest for {key}");
    };
    let Some(restore) = entries
        .get(key)
        .and_then(|v| v.get("Digest"))
        .and_then(P::as_data)
        .filter(|d| d.len() == 48)
    else {
        refuse!("missing IPSW digest for {key}");
    };
    if ota == restore {
        return Ok(true);
    }
    if !matches!(tag, "rdsk" | "rtsc") {
        refuse!("OTA and IPSW digests differ for {key} ({tag})");
    }
    Ok(false)
}

/// Call only on a plan rebuilt from the local OTA and on IPSW image
/// digests verified against decoded files during the current invocation.
pub(crate) fn objects(plan: &J, entries: &P, types: &BTreeMap<String, J>) -> Result<J> {
    let Some(selected) = plan.get("components").and_then(J::as_array) else {
        refuse!("missing OTA components");
    };
    let Some(extra) = plan.get("additional_ota_objects").and_then(J::as_object) else {
        refuse!("missing OTA boot objects");
    };
    let Some(req) = plan.get("ota_ticket_requirements") else {
        refuse!("missing OTA ticket requirements");
    };
    let Some(meta) = req.get("manifest_sha384").and_then(J::as_object) else {
        refuse!("missing OTA metadata");
    };
    let Some(os) = meta
        .get("rosi")
        .and_then(J::as_str)
        .filter(|_| meta.len() == 1)
    else {
        refuse!("IPSW cross-check needs a Software Update subset with --include-ramdisk");
    };
    let mut tags = BTreeSet::new();
    let mut keys = BTreeSet::new();
    let mut different = Vec::new();
    for (tag, item) in selected
        .iter()
        .map(|c| (c.str_field("im4p_tag"), c))
        .chain(extra.iter().map(|(tag, c)| (Some(tag.as_str()), c)))
    {
        let (Some(tag), Some(key), Some(digest)) =
            (tag, item.str_field("key"), item.str_field("sha384"))
        else {
            refuse!("invalid OTA component");
        };
        if !tags.insert(tag) || !keys.insert(key) || tag == "rosi" {
            refuse!("duplicate OTA key or tag");
        }
        if !identical(key, tag, digest, entries, types)? {
            different.push(J::Str(tag.to_owned()));
        }
    }
    if !["krnl", "rkrn", "msys", "rdsk", "rtsc"]
        .iter()
        .all(|t| tags.contains(t))
        || req.get("object_count").and_then(J::as_u64)
            != Some((tags.len() + 1 + super::FILELESS.len()) as u64)
        || !identical("OS", "rosi", os, entries, types)?
    {
        refuse!("incomplete OTA and IPSW object comparison");
    }
    Ok(J::Object(BTreeMap::from([
        (
            "shared_payloads".into(),
            J::Int((tags.len() - different.len()) as i64),
        ),
        ("different_restore_payloads".into(), J::Array(different)),
        ("os_image_sha384_matched".into(), J::Bool(true)),
        ("checked_payloads".into(), J::Int((tags.len() + 1) as i64)),
        ("installation_authorized".into(), J::Bool(false)),
    ])))
}

fn same_fields(key: &str, a: &P, b: &P) -> Result<()> {
    let fields = |p: &P| -> Result<BTreeMap<String, P>> {
        let mut out = BTreeMap::new();
        for (name, v) in super::unique_dict(p, "comparison object")? {
            // File paths, packaging flags and request rules are validated
            // in their own contexts. Compare the actual component fields.
            if name == "Info" {
                continue;
            }
            if name == "Digest" && matches!(key, "RestoreRamDisk" | "RestoreTrustCache") {
                if !v.as_data().is_some_and(|d| d.len() == 48) {
                    refuse!("invalid restore digest");
                }
                continue;
            }
            out.insert(name.clone(), v.clone());
        }
        Ok(out)
    };
    if fields(a)? != fields(b)? {
        refuse!("different OTA and IPSW component fields for {key}");
    }
    Ok(())
}

pub(crate) fn manifests(ota: &str, full: &P, release: &crate::sysfw::Release) -> Result<usize> {
    use crate::sysfw_stage::{checked_update, manifest_text, open_manifest, require_regular_file};
    require_regular_file(std::path::Path::new(ota), "--ipsw")?;
    let zip = Archive::open(crate::source::open(ota)?)?;
    let (bm, prefix) = open_manifest(&zip)?;
    let id = checked_update(
        &bm,
        Some((0x26, 0x8103)),
        Some("j313ap"),
        &crate::sysfw::Facts::default(),
    )?;
    if prefix != "AssetData/boot/"
        || id.variant != "Customer Software Update"
        || manifest_text(&bm, "ProductVersion")? != release.version
        || manifest_text(&bm, "ProductBuildVersion")? != release.build
    {
        refuse!("expected the same J313 Software Update release as the restore IPSW");
    }
    let entries = super::unique_dict(id.entries, "OTA manifest")?;
    for (key, item) in entries {
        let other = full
            .get(key)
            .ok_or_else(|| Error::Refused(format!("missing IPSW component {key}")))?;
        same_fields(key, item, other)?;
    }
    Ok(entries.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn component(byte: u8, trusted: bool) -> P {
        P::Dict(vec![
            ("Digest".into(), P::Data(vec![byte; 48])),
            ("Trusted".into(), P::Bool(trusted)),
        ])
    }

    #[test]
    fn restore_variants_can_change_only_their_digest() {
        let a = component(1, true);
        let b = component(2, true);
        for key in ["RestoreRamDisk", "RestoreTrustCache"] {
            same_fields(key, &a, &b).unwrap();
            assert!(same_fields(key, &a, &component(1, false)).is_err());
            let mut malformed = a.clone();
            *malformed.get_mut("Digest").unwrap() = P::Data(vec![1; 32]);
            assert!(same_fields(key, &a, &malformed).is_err());
        }
        for key in [
            "LLB",
            "SEP",
            "OS",
            "RestoreKernelCache",
            "BaseSystem",
            "Timer,RestoreRTKitOS,2",
        ] {
            same_fields(key, &a, &a).unwrap();
            assert!(same_fields(key, &a, &b).is_err());
        }
    }

    #[test]
    fn signed_type_must_match_before_recording_a_variant() {
        let digest = hash::hex(&[1u8; 48]);
        let entries = P::Dict(vec![
            ("OS".into(), component(1, true)),
            ("LLB".into(), component(2, true)),
            ("RestoreRamDisk".into(), component(2, true)),
            ("RestoreTrustCache".into(), component(2, true)),
        ]);
        let types = BTreeMap::from([
            ("RestoreTrustCache".into(), J::Str("rtsc".into())),
            ("LLB".into(), J::Str("illb".into())),
        ]);
        assert!(identical("OS", "rosi", &digest, &entries, &types).unwrap());
        for (key, tag) in [("RestoreRamDisk", "rdsk"), ("RestoreTrustCache", "rtsc")] {
            assert!(!identical(key, tag, &digest, &entries, &types).unwrap());
        }
        for (key, tag) in [
            ("OS", "rdsk"),
            ("LLB", "illb"),
            ("LLB", "rtsc"),
            ("LLB", "rdsk"),
            ("LLB", "rosi"),
            ("LLB", "sepi"),
        ] {
            assert!(identical(key, tag, &digest, &entries, &types).is_err());
        }
    }

    #[test]
    fn one_missing_os_digest_or_restore_file_stops_the_comparison() {
        let da = hash::hex(&[1u8; 48]);
        let mut other = BTreeMap::new();
        let mut types = BTreeMap::new();
        let mut entries = vec![("OS".into(), component(1, true))];
        for (key, tag) in [
            ("RestoreTrustCache", "rtsc"),
            ("KernelCache", "krnl"),
            ("RestoreKernelCache", "rkrn"),
            ("Ap,SystemVolumeCanonicalMetadata", "msys"),
            ("RestoreRamDisk", "rdsk"),
        ] {
            entries.push((
                key.into(),
                component(if matches!(tag, "rtsc" | "rdsk") { 2 } else { 1 }, true),
            ));
            types.insert(key.into(), J::Str(tag.into()));
            other.insert(
                tag.into(),
                J::Object(BTreeMap::from([
                    ("key".into(), J::Str(key.into())),
                    ("sha384".into(), J::Str(da.clone())),
                ])),
            );
        }
        let mut entries = P::Dict(entries);
        let plan = |extra, os| {
            J::Object(BTreeMap::from([
                ("components".into(), J::Array(vec![])),
                ("additional_ota_objects".into(), J::Object(extra)),
                (
                    "ota_ticket_requirements".into(),
                    J::Object(BTreeMap::from([
                        ("object_count".into(), J::Int(10)),
                        ("manifest_sha384".into(), J::Object(os)),
                    ])),
                ),
            ]))
        };
        let meta = BTreeMap::from([("rosi".into(), J::Str(da))]);
        let good = plan(other.clone(), meta.clone());
        let report = objects(&good, &entries, &types).unwrap();
        assert_eq!(report.get("checked_payloads"), Some(&J::Int(6)));
        assert_eq!(report.get("shared_payloads"), Some(&J::Int(3)));
        assert_eq!(report.get("os_image_sha384_matched"), Some(&J::Bool(true)));
        assert!(objects(&plan(other.clone(), BTreeMap::new()), &entries, &types).is_err());
        other.remove("rdsk");
        assert!(objects(&plan(other, meta), &entries, &types).is_err());
        *entries.get_mut("OS").unwrap() = component(2, true);
        assert!(objects(&good, &entries, &types).is_err());
    }
}
