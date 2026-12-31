// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Optional Apple Software Update ramdisk, kernel cache and volume metadata.
//! Read the single known ramdisk member by exact name. Never resolve '..'
//! from a BuildManifest or write the payloads as filesystem paths.
use super::{P, Result, archive::BootObjects, image4, refuse, unique_dict};
use crate::{
    Error,
    hash::Sha384,
    zip::{Archive, Entry},
};

const KERNEL: &str = "AssetData/boot/kernelcache.release.mac13g";
const RAMDISK: &str = "AssetData/usr/standalone/update/ramdisk/arm64eSURamDisk.dmg";
const TREE: &str = "Ap,SystemVolumeCanonicalMetadata";

/// The two large IM4Ps use a single OCTET STRING, version "0", and
/// four-byte DER lengths. Check that precise envelope before accepting a
/// streaming hash. Refuse compression, optional fields and trailing data.
fn check_envelope(header: &[u8; 27], tag: &str, size: u64) -> Result<()> {
    if size < 27 + (1 << 24)
        || header[..2] != [0x30, 0x84]
        || u64::from(u32::from_be_bytes(header[2..6].try_into().unwrap())) != size - 6
        || &header[6..14] != b"\x16\x04IM4P\x16\x04"
        || &header[14..18] != tag.as_bytes()
        || &header[18..23] != b"\x16\x01\x30\x04\x84"
        || u64::from(u32::from_be_bytes(header[23..].try_into().unwrap())) != size - 27
    {
        refuse!("unsupported OTA {tag} IM4P envelope");
    }
    Ok(())
}

fn stream(zip: &Archive, file: &Entry, tag: &str, max: u64, digest: &[u8; 48]) -> Result<()> {
    let mut prefix = [0u8; 27];
    let mut used = 0;
    let mut hash = Sha384::default();
    zip.stream_image(file, max, |data| {
        let n = (prefix.len() - used).min(data.len());
        prefix[used..used + n].copy_from_slice(&data[..n]);
        used += n;
        hash.update(data);
        Ok(())
    })?;
    check_envelope(&prefix, tag, file.size)?;
    if &hash.finish() != digest {
        refuse!("OTA {tag} digest mismatch");
    }
    Ok(())
}

fn tree_path(path: &str) -> Result<String> {
    let Some(id) = path
        .strip_prefix("Firmware/")
        .and_then(|s| s.strip_suffix(".dmg.aea.mtree"))
    else {
        refuse!("unexpected OTA system-volume metadata path");
    };
    if !(1..=64).contains(&id.len()) || !id.bytes().all(|b| b.is_ascii_digit() || b == b'-') {
        refuse!("unexpected OTA system-volume metadata identifier");
    }
    Ok(format!("AssetData/boot/{path}"))
}

pub(in crate::sysfw_stage) fn check(
    zip: &Archive,
    entries: &P,
    files: &mut BootObjects,
    ticket: Option<&image4::Manifest>,
) -> Result<()> {
    if zip.entry(RAMDISK).is_none()
        && zip.entry(KERNEL).is_none()
        && !zip
            .under("AssetData/boot/Firmware/")
            .any(|e| e.name.ends_with(".mtree"))
    {
        return Ok(());
    }
    let Some(kernel) = zip.entry(KERNEL) else {
        refuse!("incomplete OTA restore set");
    };
    let mut bytes = Vec::new();
    zip.stream_image(kernel, 64 << 20, |part| {
        bytes.extend_from_slice(part);
        Ok(())
    })?;
    let im = image4::Im4p::parse(&bytes)?;
    if im.kind != *b"krnl" || im.payload.is_empty() {
        refuse!("unexpected OTA kernel type");
    }
    for (key, tag) in super::METADATA {
        if key == "OS" {
            continue;
        }
        let entry = entries
            .get(key)
            .ok_or_else(|| Error::Refused(format!("missing OTA {key}")))?;
        unique_dict(entry, "OTA restore object")?;
        let info = entry
            .get("Info")
            .ok_or_else(|| Error::Refused(format!("missing OTA {key} info")))?;
        unique_dict(info, "OTA restore object info")?;
        let Some(path) = info.string_at(&["Path"]) else {
            refuse!("missing OTA restore path for {key}");
        };
        let Some(digest) = entry
            .get("Digest")
            .and_then(P::as_data)
            .and_then(|d| <[u8; 48]>::try_from(d).ok())
        else {
            refuse!("missing OTA restore digest for {key}");
        };
        if (info.get("HashMethod").is_some() && info.string_at(&["HashMethod"]) != Some("sha2-384"))
            || (info.get("Img4PayloadType").is_some()
                && info.string_at(&["Img4PayloadType"]) != Some(tag))
        {
            refuse!("invalid OTA restore metadata for {key}");
        }
        match key {
            "KernelCache" | "RestoreKernelCache" if path == "kernelcache.release.mac13g" => {
                if (tag == "rkrn" && info.string_at(&["Img4PayloadType"]) != Some(tag))
                    || im.digest_as(tag.as_bytes().try_into().unwrap()) != digest
                {
                    refuse!("OTA {key} digest or type mismatch");
                }
            }
            "RestoreRamDisk" if path == "../usr/standalone/update/ramdisk/arm64eSURamDisk.dmg" => {
                let Some(file) = zip.entry(RAMDISK) else {
                    refuse!("missing OTA ramdisk");
                };
                stream(zip, file, tag, 512 << 20, &digest)?;
            }
            TREE => {
                let Some(file) = zip.entry(&tree_path(path)?) else {
                    refuse!("missing OTA system volume metadata");
                };
                stream(zip, file, tag, 128 << 20, &digest)?;
            }
            _ => refuse!("unsupported OTA restore path for {key}"),
        }
        if files.insert(tag.into(), (key.into(), digest)).is_some()
            || ticket.is_some_and(|m| m.digest(tag) != Some(digest.as_slice()))
        {
            refuse!("duplicate or mismatched OTA restore tag {tag}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streaming_im4p_requires_exact_lengths_tag_and_no_trailer() {
        let n = 0x16600000u32;
        let mut header = [0u8; 27];
        header[..2].copy_from_slice(&[0x30, 0x84]);
        header[2..6].copy_from_slice(&(n + 21).to_be_bytes());
        header[6..23].copy_from_slice(b"\x16\x04IM4P\x16\x04rdsk\x16\x01\x30\x04\x84");
        header[23..].copy_from_slice(&n.to_be_bytes());
        let size = u64::from(n) + 27;
        check_envelope(&header, "rdsk", size).unwrap();
        for mismatch in [0, size - 1, size + 1] {
            assert!(check_envelope(&header, "rdsk", mismatch).is_err());
        }
        assert!(check_envelope(&header, "msys", size).is_err());
        for i in 0..header.len() {
            let mut changed = header;
            changed[i] ^= 1;
            assert!(check_envelope(&changed, "rdsk", size).is_err());
        }
    }

    #[test]
    fn metadata_member_requires_one_safe_asset_identifier() {
        assert_eq!(
            tree_path("Firmware/141-78788-090.dmg.aea.mtree").unwrap(),
            "AssetData/boot/Firmware/141-78788-090.dmg.aea.mtree"
        );
        for path in [
            "./Firmware/1.dmg.aea.mtree",
            "Firmware/../x.dmg.aea.mtree",
            "Firmware/feature.dmg.aea.mtree",
            "Firmware/.dmg.aea.mtree",
            "Firmware/1.mtree",
        ] {
            assert!(tree_path(path).is_err());
        }
    }

    #[test]
    fn partial_restore_sets_are_refused() {
        let dir = crate::sysfw_stage::tests::tmp_dir("restore-subset");
        for path in [RAMDISK, KERNEL, "AssetData/boot/Firmware/1.dmg.aea.mtree"] {
            let zip = crate::sysfw_stage::tests::test_archive(&dir, &[(path, b"not an image", 0)]);
            assert!(check(&zip, &P::Dict(vec![]), &mut BootObjects::new(), None).is_err());
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
