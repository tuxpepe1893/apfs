// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Account for other assets of the *same* Update identity. Restore-only
//! objects stay outside the firmware proposal. Only this explicit option
//! may ask Apple's public archive service to read an AEA disk image.
use super::{
    Archive, Facts, JsonValue as J, PlistValue as P, Result, checked_update, manifest_text,
    open_manifest, peripheral, refuse, require_regular_file, unique_dict,
};
use crate::error::Error;
use crate::hash::Sha384;
use crate::image4::Im4p;
use crate::sysfw::{self, Release};
use crate::{aea, source};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Write;
use std::path::Path;

// Limits apply to both the compressed input and the decoded image.
// One full J313 identity currently describes ~26 GiB of decoded images.
const IMAGES: [(&str, u64); 6] = [
    ("BaseSystem", 4 << 30),
    ("RestoreRamDisk", 1 << 30),
    ("Cryptex1,AppOS", 1 << 30),
    ("Cryptex1,SystemOS", 8 << 30),
    ("Cryptex1,RosettaOS", 12 << 30),
    ("OS", 32 << 30),
];

#[cfg(target_os = "linux")]
fn scratch() -> Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    // No pathname, executable mode, kernel mount or surviving copy.
    Ok(File::options()
        .read(true)
        .write(true)
        .custom_flags(libc::O_TMPFILE)
        .mode(0o600)
        .open(std::env::temp_dir())?)
}
#[cfg(not(target_os = "linux"))]
fn scratch() -> Result<File> {
    refuse!("archive recovery inspection requires Linux")
}

fn disk_image(
    zip: &Archive,
    entry: &crate::zip::Entry,
    limit: u64,
    digest: &[u8],
    offline: bool,
    mut copy: Option<&mut File>,
) -> Result<u64> {
    if entry.size == 0 || entry.size > limit || entry.is_dir() || entry.is_symlink() {
        refuse!("invalid disk image size or type")
    }
    let mut size = 0u64;
    let mut hash = Sha384::default();
    let mut consume = |data: &[u8]| -> Result<()> {
        if data.len() as u64 > limit - size {
            refuse!("decoded disk image exceeds its limit")
        }
        hash.update(data);
        if let Some(file) = copy.as_mut() {
            file.write_all(data)?;
        }
        size += data.len() as u64;
        Ok(())
    };
    let expected_size = if entry.name.ends_with(".dmg.aea") {
        if offline {
            refuse!("--offline cannot fetch public Apple keys for encrypted disk images")
        }
        let member = zip.stored(entry)?;
        let image = aea::Archive::open(&member, |url| Ok(source::small(url, 16 << 10)?))?;
        if image.size > limit {
            refuse!("oversized encrypted disk image")
        }
        image.copy(&member, &mut consume)?;
        image.size
    } else if entry.name.ends_with(".dmg") {
        zip.stream_image(entry, limit, &mut consume)?;
        entry.size
    } else {
        refuse!("unsupported Update disk image format")
    };
    if expected_size != size || digest != hash.finish().as_slice() {
        refuse!(
            "decoded disk image disagrees with Update manifest: {}",
            entry.name
        )
    }
    Ok(size)
}

pub(super) fn no_payload(key: &str, entry: &P, info: &P) -> bool {
    matches!(key, "ftap" | "ftsp" | "rfta" | "rfts")
        && entry.get("Digest").is_none()
        && info.get("Path").is_none()
        && info.string_at(&["HashMethod"]) == Some("sha2-256")
        && info.get("Personalize").and_then(P::as_bool) == Some(false)
        && info.get("IsFTAB").and_then(P::as_bool) == Some(false)
}

fn check_type(data: &[u8], info: &P, expected: &[u8]) -> Result<String> {
    let im = Im4p::parse(data)?;
    let tag = match info.get("Img4PayloadType") {
        None => im.kind,
        Some(p) => p
            .as_str()
            .and_then(|s| s.as_bytes().try_into().ok())
            .ok_or_else(|| Error::Refused("invalid archive payload type".into()))?,
    };
    if !tag.iter().all(u8::is_ascii_graphic)
        || im.payload.is_empty()
        || im.digest_as(tag).as_slice() != expected
    {
        refuse!("invalid Image4 payload or digest")
    }
    Ok(String::from_utf8_lossy(&tag).into_owned())
}

/// Additional boot files in the firmware-only subset of a J313 OTA.
/// Keep them separate from the payloads selected for staging. In particular
/// never substitute a Restore object for its Update counterpart.
pub(crate) type BootObjects = BTreeMap<String, (String, [u8; 48])>;

pub(super) fn check_ota(
    zip: &Archive,
    entries: &P,
    selected: &[super::VerifiedComponent],
    ticket: Option<&crate::image4::Manifest>,
) -> Result<BootObjects> {
    let mut result = BootObjects::new();
    let mut budget = 256u64 << 20;
    let mut seen = selected
        .iter()
        .map(super::tag_name)
        .collect::<Result<BTreeSet<_>>>()?
        .into_iter()
        .map(String::from)
        .collect::<BTreeSet<_>>();
    for (key, entry) in unique_dict(entries, "OTA Manifest")? {
        if selected.iter().any(|c| c.manifest_key == *key) {
            continue;
        }
        let Some(info) = entry.get("Info") else {
            refuse!("missing OTA Info for {key}")
        };
        unique_dict(info, "OTA Info")?;
        let Some(path) = info.string_at(&["Path"]) else {
            continue;
        };
        if ![".im4p", ".trustcache", ".root_hash"]
            .iter()
            .any(|ext| path.ends_with(ext))
        {
            continue;
        }
        if !path.starts_with("Firmware/")
            || path.contains('\\')
            || path.split('/').any(|n| matches!(n, "" | "." | ".."))
        {
            refuse!("unexpected OTA boot file path for {key}");
        }
        let Some(file) = zip.entry(&format!("AssetData/boot/{path}")) else {
            refuse!("missing OTA boot member for {key}")
        };
        if file.is_dir()
            || file.is_symlink()
            || file.size == 0
            || file.size > 32 << 20
            || file.size > budget
        {
            refuse!("excessive or invalid OTA member for {key}");
        }
        budget -= file.size;
        let Some(digest) = entry
            .get("Digest")
            .and_then(P::as_data)
            .and_then(|d| <[u8; 48]>::try_from(d).ok())
        else {
            refuse!("missing OTA digest for {key}")
        };
        if info.get("HashMethod").is_some() && info.string_at(&["HashMethod"]) != Some("sha2-384") {
            refuse!("unsupported OTA digest for {key}");
        }
        let tag = check_type(&zip.read(file)?, info, &digest)
            .map_err(|e| Error::Refused(format!("OTA boot object {key}: {e}")))?;
        if !seen.insert(tag.clone())
            || ticket.is_some_and(|m| m.digest(&tag) != Some(digest.as_slice()))
        {
            refuse!("duplicate OTA tag or ticket mismatch for {tag}");
        }
        result.insert(tag, (key.clone(), digest));
    }
    super::ota::restore::check(zip, entries, &mut result, ticket)?;
    Ok(result)
}

/// Inspect a local J313 restore image. When the rehearsal came from
/// Software Update, a separate restore image of the exact same build
/// supplies the decoded OS image and an independent payload comparison.
pub(crate) fn inspect(
    source_path: &str,
    plan: &J,
    offline: bool,
    restore: Option<&str>,
) -> Result<J> {
    use super::ota::compare;
    let path = restore.unwrap_or(source_path);
    if path.contains("://") || source_path.contains("://") {
        refuse!("archive inspection requires a local IPSW")
    }
    require_regular_file(Path::new(path), "--ipsw")?;
    let zip = Archive::open(source::open(path)?)?;
    let (bm, prefix) = open_manifest(&zip)?;
    if !prefix.is_empty() {
        refuse!("archive inspection requires a full IPSW")
    }
    let id = checked_update(&bm, Some((0x26, 0x8103)), Some("j313ap"), &Facts::default())?;
    let release = Release {
        version: manifest_text(&bm, "ProductVersion")?.into(),
        build: manifest_text(&bm, "ProductBuildVersion")?.into(),
    };
    if plan.str_field("ipsw_version") != Some(&release.version)
        || plan.str_field("ipsw_build") != Some(&release.build)
        || (restore.is_none() && plan.str_field("variant") != Some(&id.variant))
        || (restore.is_some()
            && (plan.str_field("variant") != Some("Customer Software Update")
                || id.variant != "Customer Upgrade Install (IPSW)"))
        || plan.str_field("device_class") != Some(&id.device_class)
        || plan.str_field("board_id") != Some("0x26")
        || plan.str_field("chip_id") != Some("0x8103")
        || plan.str_field("security_domain") != Some(&format!("{:#x}", id.security_domain))
    {
        refuse!("Update archive identity differs from rehearsal")
    }
    let packages = peripheral::load(&zip, prefix, id.entries)?;
    let compared = if restore.is_some() {
        compare::auxiliary_files(&zip, plan, packages.reports.clone())?;
        Some(compare::manifests(source_path, id.entries, &release)?)
    } else {
        if plan.get("peripheral_checks") != Some(&J::Object(packages.reports.clone())) {
            refuse!("peripheral package checks differ from rehearsal")
        }
        None
    };
    let mut disk = BTreeMap::new();
    let mut objects = BTreeMap::new();
    let mut timers = BTreeMap::new();
    let mut partial = Vec::new();
    let mut absent = Vec::new();
    let mut tags = BTreeSet::new();
    let mut csys = None;
    let mut budget = 1u64 << 30;
    let entries = unique_dict(id.entries, "Update Manifest")?;
    for (key, entry) in entries {
        unique_dict(entry, key)?;
        let Some(info) = entry.get("Info") else {
            refuse!("missing Update Info for {key}")
        };
        unique_dict(info, "Update Info")?;
        if no_payload(key, entry, info) {
            absent.push(J::Str(key.clone()));
            continue;
        }
        if matches!(key.as_str(), "Baobab,TCON" | "SE,UpdatePayload") {
            if !packages.reports.contains_key(key) {
                refuse!("missing package inspection for {key}")
            }
            partial.push(J::Str(key.clone()));
            continue;
        }
        let name = manifest_text(info, "Path")?;
        if name.contains('\\') || name.split('/').any(|s| matches!(s, "" | "." | "..")) {
            refuse!("invalid path for {key}");
        }
        let Some(file) = zip.entry(name) else {
            refuse!("missing Update member for {key}")
        };
        let Some(digest) = entry
            .get("Digest")
            .and_then(P::as_data)
            .filter(|s| s.len() == 48)
        else {
            refuse!("missing SHA-384 digest for {key}")
        };
        if info.get("HashMethod").is_some() && info.string_at(&["HashMethod"]) != Some("sha2-384") {
            refuse!("unsupported Update digest for {key}");
        }
        if IMAGES.iter().any(|(k, _)| *k == key) {
            disk.insert(key.as_str(), (file, digest));
            continue;
        }
        if file.is_dir()
            || file.is_symlink()
            || file.size == 0
            || file.size > 128 << 20
            || file.size > budget
        {
            refuse!("invalid size or type for {key}");
        }
        budget -= file.size;
        let raw = zip.read(file)?;
        if matches!(
            key.as_str(),
            "Timer,RestoreRTKitOS,1" | "Timer,RestoreRTKitOS,2"
        ) {
            if info.get("IsFTAB").and_then(P::as_bool) != Some(true) {
                refuse!("missing Timer FTAB flag")
            }
            peripheral::timer_subfile(&raw, digest, b"rrko")?;
            timers.insert(key.clone(), J::Str("rrko".into()));
            continue;
        }
        if packages
            .reports
            .get(key)
            .and_then(|v| v.str_field("checked"))
            == Some("rkos")
        {
            timers.insert(key.clone(), J::Str("rkos".into()));
            continue;
        }
        let tag = check_type(&raw, info, digest)
            .map_err(|e| Error::Refused(format!("Update object {key}: {e}")))?;
        if !tags.insert(tag.clone()) {
            refuse!("duplicate Update tag {tag}")
        }
        if key == "BaseSystemVolume" {
            let im = Im4p::parse(&raw)?;
            if tag != "csys" || im.payload.len() != 208 {
                refuse!("unsupported BaseSystemVolume")
            }
            csys = Some(im.payload.to_vec());
        }
        objects.insert(key.clone(), J::Str(tag));
    }
    let Some(root) = csys else {
        refuse!("missing BaseSystem root in Update identity")
    };
    let mut images = BTreeMap::new();
    for (key, limit) in IMAGES {
        let Some((file, digest)) = disk.remove(key) else {
            refuse!("missing Update image {key}")
        };
        let mut tmp = if key == "BaseSystem" {
            Some(scratch()?)
        } else {
            None
        };
        let size = disk_image(&zip, file, limit, digest, offline, tmp.as_mut())?;
        if let Some(file) = tmp {
            sysfw::recovery::verify_candidate(file, &root, &release)?;
        }
        images.insert(key.to_owned(), J::Int(size as i64));
    }
    if objects.len() + timers.len() + images.len() + partial.len() + absent.len() != entries.len() {
        refuse!("incomplete Update archive inspection");
    }
    let comparison = if let Some(count) = compared {
        let mut report = compare::objects(plan, id.entries, &objects)?;
        report
            .as_object_mut()
            .unwrap()
            .insert("manifest_entries_compared".into(), J::Int(count as i64));
        Some(report)
    } else {
        None
    };
    let mut result = BTreeMap::from([
        ("manifest_entries".into(), J::Int(entries.len() as i64)),
        ("im4p_sha384".into(), J::Object(objects)),
        ("timer_subfiles_sha384".into(), J::Object(timers)),
        (
            "decoded_image_bytes_sha384_checked".into(),
            J::Object(images),
        ),
        ("partial_package_checks".into(), J::Array(partial)),
        ("no_file_or_digest".into(), J::Array(absent)),
        ("base_system_root_matched".into(), J::Bool(true)),
        ("base_system_release_matched".into(), J::Bool(true)),
        ("installation_authorized".into(), J::Bool(false)),
    ]);
    if let Some(report) = comparison {
        result.insert("ota_comparison".into(), report);
    }
    Ok(J::Object(result))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::sha384;
    use crate::image4::tests::im4p;

    #[test]
    fn auxiliary_objects_use_the_effective_tag_not_the_path() {
        let data = im4p(b"dcpf", b"shared!");
        let restore = im4p(b"rdcp", b"shared!");
        let info = P::Dict(vec![("Img4PayloadType".into(), P::String("rdcp".into()))]);
        assert_eq!(check_type(&data, &info, &sha384(&restore)).unwrap(), "rdcp");
        assert!(check_type(&data, &info, &sha384(&data)).is_err());
        let bad = P::Dict(vec![("Img4PayloadType".into(), P::String("foo".into()))]);
        assert!(check_type(&data, &bad, &sha384(&data)).is_err());
        let empty = im4p(b"rdcp", b"");
        assert!(check_type(&empty, &info, &sha384(&empty)).is_err());
    }

    #[test]
    fn pathless_entries_never_hide_a_requested_member_or_digest() {
        let mut fields = vec![
            ("HashMethod".into(), P::String("sha2-256".into())),
            ("IsFTAB".into(), P::Bool(false)),
            ("Personalize".into(), P::Bool(false)),
        ];
        let info = P::Dict(fields.clone());
        let empty = P::Dict(Vec::new());
        assert!(no_payload("ftsp", &empty, &info));
        assert!(!no_payload("new", &empty, &info));
        assert!(!no_payload(
            "ftsp",
            &P::Dict(vec![("Digest".into(), P::Data(vec![0; 32]))]),
            &info
        ));
        fields.push(("Path".into(), P::String("file".into())));
        assert!(!no_payload("ftsp", &empty, &P::Dict(fields)));
    }

    #[test]
    fn disk_image_is_bounded_hashed_and_offline_cannot_open_aea() {
        let dir = super::super::tests::tmp_dir("archive-image");
        let raw = b"stored disk image".as_slice();
        let zip = super::super::tests::test_archive(
            &dir,
            &[
                ("a.dmg", raw, 0),
                ("b.dmg.aea", raw, 0),
                ("symlink.dmg", raw, 0o120755),
            ],
        );
        let image = zip.entry("a.dmg").unwrap();
        assert_eq!(
            disk_image(&zip, image, 1024, &sha384(raw), true, None).unwrap(),
            raw.len() as u64
        );
        assert!(disk_image(&zip, image, 1024, &[0; 48], true, None).is_err());
        assert!(disk_image(&zip, image, 1, &sha384(raw), true, None).is_err());
        assert!(
            disk_image(
                &zip,
                zip.entry("symlink.dmg").unwrap(),
                1024,
                &sha384(raw),
                true,
                None
            )
            .is_err()
        );
        let error = disk_image(
            &zip,
            zip.entry("b.dmg.aea").unwrap(),
            1024,
            &sha384(raw),
            true,
            None,
        )
        .unwrap_err();
        assert!(error.to_string().contains("--offline"));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
