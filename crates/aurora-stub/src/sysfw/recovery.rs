// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Link the recovery tickets in iSCPreboot to actual J313 recovery files.
//! The matched boot objects cannot establish physical recovery or fallback.
mod udif;
use super::{Facts, RecoveryContainer, Release};
use crate::error::{Error, Result, refuse};
use crate::hash::{hex_upper, sha384};
use crate::image4::{Img4, Manifest, signature};
use crate::json::Value as J;
use crate::plist::{self, Value as Plist};
use crate::{stub, sysfw_stage, tss};
use apfuse_core::gpt::Partition;
use apfuse_core::volume::VolumeRole;
use apfuse_fs::{Container, Volume};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

// Apple_APFS_ISC 69646961-6700-11AA-AA11-00306543ECAC in GPT byte order.
const ISC_TYPE: [u8; 16] = [
    0x61, 0x69, 0x64, 0x69, 0x00, 0x67, 0xaa, 0x11, 0xaa, 0x11, 0, 0x30, 0x65, 0x43, 0xec, 0xac,
];
const CACHE: &str = "System/Library/Caches";
const FIRMWARE: &str = "usr/standalone/firmware";
// Resolve only known relative paths. Never open paths supplied by a plist.
const BOOT: [(&str, &str, &str); 18] = [
    (
        "KernelCache",
        "krnl",
        "System/Library/Caches/com.apple.kernelcaches/kernelcache",
    ),
    ("BaseSystemVolume", "csys", "base_system_root_hash.img4"),
    ("SystemVolume", "isys", "root_hash.img4"),
    ("DeviceTree", "dtre", "devicetree.img4"),
    ("iBoot", "ibot", "iBoot.img4"),
    ("SEP", "sepi", "sep-firmware.img4"),
    ("ANE", "anef", "FUD/ANE.img4"),
    ("AOP", "aopf", "FUD/AOP.img4"),
    ("AVE", "avef", "FUD/AVE.img4"),
    (
        "Ap,BaseSystemTrustCache",
        "bstc",
        "FUD/BaseSystemTrustCache.img4",
    ),
    ("Ap,DCP2", "dcp2", "FUD/DCP.img4"),
    ("GFX", "gfxf", "FUD/GFX.img4"),
    ("ISP", "ispf", "FUD/ISP.img4"),
    ("InputDevice", "ipdf", "FUD/InputDevice.img4"),
    ("PMP", "pmpf", "FUD/PMP.img4"),
    ("SIO", "siof", "FUD/SIO.img4"),
    ("StaticTrustCache", "trst", "FUD/StaticTrustCache.img4"),
    ("iBootData", "ibdt", "FUD/iBootData.img4"),
];

fn partition(entries: &[Partition], kind: [u8; 16]) -> Result<Partition> {
    let mut matched = entries.iter().filter(|p| p.type_guid == kind);
    let Some(&part) = matched.next() else {
        refuse!("missing iSC or system recovery partition")
    };
    if matched.next().is_some() || part.number == 0 || part.length == 0 {
        refuse!("ambiguous iSC or system recovery partition");
    }
    Ok(part)
}

#[cfg(target_os = "linux")]
fn devices(
    f: &Facts,
    isc: &Path,
    disk: &Path,
) -> Result<(Arc<apfuse_fs::FileDevice>, Arc<apfuse_fs::FileDevice>)> {
    use std::fs;
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let sys_path = |device: &apfuse_fs::FileDevice| -> Result<std::path::PathBuf> {
        let m = device.metadata()?;
        if !m.file_type().is_block_device() || !device.is_read_only() {
            refuse!("recovery inspection requires read-only block descriptors");
        }
        Ok(fs::canonicalize(format!(
            "/sys/dev/block/{}:{}",
            libc::major(m.rdev()),
            libc::minor(m.rdev())
        ))?)
    };
    let dev = Arc::new(apfuse_fs::FileDevice::open(disk, true)?);
    let whole = sys_path(&dev)?;
    if whole.join("partition").exists()
        || fs::canonicalize(whole.join("device/device/driver"))?
            != Path::new("/sys/bus/platform/drivers/nvme-apple")
        || super::read_string(&whole, "nsid").as_deref() != Some("1")
    {
        refuse!("expected the whole internal Apple NVMe data disk");
    }
    let Some(gpt) = super::read_block_gpt(dev, disk)? else {
        refuse!("recovery inspection requires the internal GPT")
    };
    if gpt.warning().is_some() {
        refuse!("inconsistent GPT for recovery inspection");
    }
    let preboot = partition(gpt.partitions(), ISC_TYPE)?;
    let recovery = partition(gpt.partitions(), super::RECOVERY_CONTAINER_TYPE)?;
    if f.recovery_container
        != Some(RecoveryContainer::Present {
            number: recovery.number,
            bytes: recovery.length,
        })
    {
        refuse!("recovery partition changed during inspection");
    }
    let open = |path: &Path, p: Partition| -> Result<_> {
        let dev = stub::open_file_device(path, false)?;
        let sys = sys_path(&dev)?;
        let read = |name: &str| super::read_string(&sys, name).and_then(|s| s.parse::<u64>().ok());
        let bytes = |name: &str| read(name).and_then(|v| v.checked_mul(512));
        if sys.parent() != Some(whole.as_path())
            || read("partition") != Some(u64::from(p.number))
            || bytes("start") != Some(p.offset)
            || bytes("size") != Some(p.length)
        {
            refuse!("kernel partition device disagrees with GPT");
        }
        Ok(dev)
    };
    let name = whole
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| Error::Refused("invalid Apple disk name".into()))?;
    let path = Path::new("/dev").join(format!("{name}p{}", recovery.number));
    Ok((open(isc, preboot)?, open(&path, recovery)?))
}

fn volume(cx: &Arc<Container>, role: VolumeRole, name: &[u8]) -> Result<Arc<Volume<'static>>> {
    let mut found = None;
    for (_, oid) in cx.volume_slots() {
        let sb = Volume::superblock_of(cx, oid, cx.xid())?;
        if sb.role() == role && sb.name() == name {
            if found.is_some() {
                refuse!("ambiguous recovery volume")
            }
            found = Some(Arc::new(Volume::mount(
                apfuse_fs::container::CxRef::owned(cx.clone()),
                oid,
                cx.xid(),
            )?));
        }
    }
    found.ok_or_else(|| Error::Refused("missing iSCPreboot or Recovery volume".into()))
}

fn required(vol: &Volume<'_>, path: &str) -> Result<stub::Node> {
    stub::find(vol, path)?.ok_or_else(|| Error::Refused("incomplete recovery boot set".into()))
}

fn read(vol: &Volume<'_>, path: &str, max: u64) -> Result<Vec<u8>> {
    stub::read(vol, &required(vol, path)?, max)
}

fn release_of(data: &[u8]) -> Result<Release> {
    let v = plist::parse_any(data)?;
    sysfw_stage::unique_dict(&v, "recovery SystemVersion")?;
    let version = v.string_at(&["ProductVersion"]).unwrap_or_default();
    let build = v.string_at(&["ProductBuildVersion"]).unwrap_or_default();
    if !super::is_version(version) || !crate::sysfw_health::build(build) {
        refuse!("invalid SystemRecovery release");
    }
    Ok(Release {
        version: version.into(),
        build: build.into(),
    })
}

fn manifest<'a>(bm: &'a Plist, release: &Release, id: &tss::IscIdentity) -> Result<&'a Plist> {
    sysfw_stage::unique_dict(bm, "recovery BuildManifest")?;
    let Some([identity]) = bm.get("BuildIdentities").and_then(Plist::as_array) else {
        refuse!("expected one recovery identity")
    };
    sysfw_stage::unique_dict(identity, "recovery identity")?;
    let Some(info) = identity.get("Info") else {
        refuse!("missing recovery identity information")
    };
    sysfw_stage::unique_dict(info, "recovery Info")?;
    let number = |key: &str| {
        identity
            .string_at(&[key])
            .and_then(|s| tss::parse_u64(s, key).ok())
    };
    if bm.string_at(&["ProductVersion"]) != Some(release.version.as_str())
        || bm.string_at(&["ProductBuildVersion"]) != Some(release.build.as_str())
        || info.string_at(&["DeviceClass"]) != Some("j313ap")
        || info.string_at(&["Variant"]) != Some("RecoveryOS Customer Software Update")
        || number("ApBoardID") != Some(id.board_id)
        || number("ApChipID") != Some(id.chip_id)
        || number("ApSecurityDomain") != Some(id.security_domain)
    {
        refuse!("recovery manifest disagrees with SFR identity or SystemRecovery release");
    }
    let Some(entries) = identity.get("Manifest") else {
        refuse!("missing recovery manifest entries")
    };
    sysfw_stage::unique_dict(entries, "recovery Manifest")?;
    Ok(entries)
}

fn check_object(
    bytes: &[u8],
    ticket: &[u8],
    signed: &Manifest,
    tag: &str,
    digest: &[u8],
) -> Result<()> {
    let (image, tail) = Img4::split_firmware(bytes, false)?;
    if !tail.is_empty()
        || image.im4m != ticket
        || image.im4p.kind != tag.as_bytes()
        || image.im4p.payload.is_empty()
        || signed.digest(tag) != Some(digest)
        || sha384(image.im4p.raw).as_slice() != digest
    {
        refuse!("recovery {tag} disagrees with ticket, manifest or expected type");
    }
    Ok(())
}

// BuildManifest names the complete local BaseSystem bytes. The ticket
// separately binds a volume root hash. The transport digest is not a seal.
fn base_system(vol: &Volume<'_>, node: &stub::Node, entries: &Plist) -> Result<()> {
    let Some(base) = entries.get("BaseSystem") else {
        refuse!("missing recovery BaseSystem")
    };
    sysfw_stage::unique_dict(base, "BaseSystem")?;
    let Some(expected) = base
        .get("Digest")
        .and_then(Plist::as_data)
        .filter(|b| b.len() == 48)
    else {
        refuse!("invalid recovery BaseSystem digest");
    };
    if node.kind != stub::Kind::File || node.size < 512 || node.size > 8 << 30 {
        refuse!("invalid recovery disk image")
    }
    let inode = vol.inode_required(node.id)?;
    let mut hash = crate::hash::Sha384::default();
    let mut buf = vec![0u8; 2 << 20];
    let mut pos = 0;
    while pos < node.size {
        let count = (node.size - pos).min(buf.len() as u64) as usize;
        let got = vol.read(&inode, pos, &mut buf[..count])?;
        if got == 0 || got > count {
            refuse!("short recovery disk image")
        }
        hash.update(&buf[..got]);
        pos += got as u64;
    }
    if hash.finish().as_slice() != expected {
        refuse!("recovery disk image does not match the BuildManifest")
    }
    Ok(())
}

/// Check the release and seal of a candidate BaseSystem. The csys payload
/// is bound to the supplied Update manifest. A ticket is a separate check.
pub(crate) fn verify_candidate(file: std::fs::File, csys: &[u8], release: &Release) -> Result<()> {
    let expected = udif::volume_root(csys)?;
    if udif::verify_archive(file, &expected)? != *release {
        refuse!("sealed BaseSystem release disagrees with the Update manifest");
    }
    Ok(())
}

fn boot_sets(vol: &Volume<'_>) -> Result<BTreeMap<String, String>> {
    let mut sets = BTreeMap::new();
    for (uuid, node) in stub::list(vol, &required(vol, "")?)? {
        if !node.is_dir() || stub::parse_uuid(&uuid).is_none() {
            continue;
        }
        let Some(dir) = stub::find(vol, &format!("{uuid}/boot"))? else {
            continue;
        };
        for (name, node) in stub::list(vol, &dir)? {
            if !node.is_dir() {
                continue;
            }
            if crate::hash::parse_hex::<48>(&name).is_none()
                || sets.len() >= 8
                || sets
                    .insert(name.clone(), format!("{uuid}/boot/{name}"))
                    .is_some()
            {
                refuse!("invalid or duplicated recovery boot directory");
            }
        }
    }
    Ok(sets)
}

fn correlate(f: &Facts, isc: &Arc<Volume<'static>>, rec: &Arc<Volume<'static>>) -> Result<J> {
    let Some(id) = f.isc_identity.as_ref() else {
        refuse!("missing SFR identity")
    };
    let mut boot = boot_sets(rec)?;
    let mut releases = Vec::new();
    let mut records = Vec::new();
    for (name, node) in stub::list(isc, &required(isc, "SystemRecovery")?)? {
        if !node.is_dir() {
            continue;
        }
        let Some(path) = boot.remove(&name) else {
            refuse!("SystemRecovery has no matching recovery boot directory")
        };
        let base = format!("SystemRecovery/{name}");
        let t = read(isc, &format!("{base}/apticket.der"), 1 << 20)?;
        if hex_upper(&sha384(&t)) != name
            || read(rec, &format!("{path}/{CACHE}/apticket.der"), 1 << 20)? != t
        {
            refuse!("recovery tickets disagree across containers or with directory name");
        }
        let signer = signature::check(&t, None)?;
        if !signature::is_pinned(&signer) {
            refuse!("unrecognized J313 recovery signer")
        }
        let signed = sysfw_stage::verify_stage_ticket(
            &t,
            id.board_id,
            id.chip_id,
            id.security_domain,
            Some(id),
        )?;
        let release = release_of(&read(isc, &format!("{base}/SystemVersion.plist"), 1 << 20)?)?;
        let bm = plist::parse_any(&read(rec, &format!("{path}/BuildManifest.plist"), 4 << 20)?)?;
        let entries = manifest(&bm, &release, id)?;
        let mut verified = BTreeMap::new();
        let mut root = None;
        for (key, tag, rel) in BOOT {
            let Some(entry) = entries.get(key) else {
                refuse!("missing recovery manifest entry {key}")
            };
            sysfw_stage::unique_dict(entry, key)?;
            let Some(digest) = entry.get("Digest").and_then(Plist::as_data) else {
                refuse!("missing recovery digest for {key}")
            };
            let object = if key == "KernelCache" {
                format!("{path}/{rel}")
            } else {
                format!("{path}/{FIRMWARE}/{rel}")
            };
            let raw = read(rec, &object, 64 << 20)?;
            check_object(&raw, &t, &signed, tag, digest)?;
            if tag == "csys" {
                root = Some(udif::volume_root(Img4::parse(&raw)?.im4p.payload)?);
            }
            verified.insert(tag.to_owned(), J::Str(key.into()));
        }
        let dm = required(rec, &format!("{path}/{FIRMWARE}/arm64eBaseSystem.dmg"))?;
        base_system(rec, &dm, entries)?;
        let seal = root.ok_or_else(|| Error::Refused("missing signed BaseSystem root".into()))?;
        if udif::verify(rec.clone(), &dm, &seal)? != release {
            refuse!("sealed BaseSystem release disagrees with SystemRecovery");
        }
        records.push(J::Object(BTreeMap::from([
            ("version".into(), J::Str(release.version.clone())),
            ("build".into(), J::Str(release.build.clone())),
            ("pinned_t8103_profile_verified".into(), J::Bool(true)),
            ("verified_objects".into(), J::Object(verified)),
            ("base_system_bytes".into(), J::Int(dm.size as i64)),
            ("base_system_manifest_digest_checked".into(), J::Bool(true)),
            ("base_system_root_matched".into(), J::Bool(true)),
            ("base_system_release_matched".into(), J::Bool(true)),
        ])));
        releases.push(release);
    }
    if releases.is_empty() || !boot.is_empty() || releases != f.system_recovery {
        refuse!("incomplete or changing SystemRecovery inventory");
    }
    Ok(J::Object(BTreeMap::from([
        ("records".into(), J::Array(records)),
        ("recovery_boot_verified".into(), J::Bool(false)),
        ("firmware_rollback_verified".into(), J::Bool(false)),
    ])))
}

#[cfg(target_os = "linux")]
pub(crate) fn inspect(f: &Facts, isc: &Path, disk: &Path) -> Result<J> {
    let (i, r) = devices(f, isc, disk)?;
    let preboot = Arc::new(Container::open(i.clone())?);
    let recovery = Arc::new(Container::open(r.clone())?);
    let result = correlate(
        f,
        &volume(&preboot, VolumeRole::PREBOOT, b"iSCPreboot")?,
        &volume(&recovery, VolumeRole::RECOVERY, b"Recovery")?,
    )?;
    if Container::open(i)?.xid() != preboot.xid() || Container::open(r)?.xid() != recovery.xid() {
        refuse!("an APFS checkpoint changed during recovery inspection");
    }
    Ok(result)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn inspect(_: &Facts, _: &Path, _: &Path) -> Result<J> {
    refuse!("live recovery inspection requires Linux")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image4::tests::{im4m, im4p, img4};

    #[test]
    fn recovery_partitions_must_be_unique_and_nonempty() {
        let isc = Partition {
            type_guid: ISC_TYPE,
            guid: [2; 16],
            number: 1,
            offset: 4096,
            length: 4096,
        };
        let other = Partition {
            type_guid: super::super::RECOVERY_CONTAINER_TYPE,
            guid: [3; 16],
            number: 2,
            offset: 8192,
            ..isc
        };
        assert_eq!(partition(&[other, isc], ISC_TYPE).unwrap().number, 1);
        for entries in [
            vec![other],
            vec![isc, isc],
            vec![Partition { length: 0, ..isc }],
            vec![Partition { number: 0, ..isc }],
        ] {
            assert!(partition(&entries, ISC_TYPE).is_err());
        }
    }

    #[test]
    fn recovery_object_requires_exact_envelope_ticket_tag_and_two_digests() {
        let p = im4p(b"csys", b"root");
        let digest = sha384(&p);
        let ticket = im4m(&[], &[(b"csys", digest)]);
        let signed = Manifest::parse(&ticket).unwrap();
        let image = img4(&p, &ticket);
        let check = |bytes: &[u8]| check_object(bytes, &ticket, &signed, "csys", &digest);
        check(&image).unwrap();
        let wrong = im4m(&[], &[(b"csys", [0; 48])]);
        assert!(check(&img4(&p, &wrong)).is_err());
        assert!(check(&img4(&im4p(b"csys", b"test"), &ticket)).is_err());
        assert!(check(&[image.as_slice(), &[0]].concat()).is_err());
        assert!(check_object(&image, &ticket, &signed, "isys", &digest).is_err());
        assert!(check_object(&image, &ticket, &signed, "csys", &[0; 48]).is_err());
        let wrong_signed = Manifest::parse(&wrong).unwrap();
        assert!(check_object(&img4(&p, &wrong), &wrong, &wrong_signed, "csys", &digest).is_err());
    }

    #[test]
    fn reject_ambiguous_or_incomplete_recovery_release() {
        let version = ("ProductVersion".into(), Plist::String("26.6.2".into()));
        let build = ("ProductBuildVersion".into(), Plist::String("25G83".into()));
        let release = |fields| release_of(&plist::to_xml(&Plist::Dict(fields)));
        assert_eq!(
            release(vec![version.clone(), build.clone()]).unwrap().build,
            "25G83"
        );
        assert!(release(vec![version.clone()]).is_err());
        assert!(release(vec![version, build.clone(), build]).is_err());
    }
}
