// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Read-only correlation of the two HUFA v1 records observed on J313.
//! The SHA-384 prefix covers the header, independently of IMG4 verification.
//! The generation ordering describes the directory, not physical boot evidence.
use super::{Facts, NorRegion};
use crate::error::{Error, Result, refuse};
use crate::hash::sha384;
use crate::image4::{Img4, Manifest, stitch_img4};
use crate::json::Value as J;
use crate::sysfw_stage as stage;
use std::collections::BTreeMap;

const PAGE: usize = 4096;
const DIRECTORY: usize = 128 * 1024;
pub(crate) const SLOT: usize = 2 * 1024 * 1024;
pub(crate) const J313_REGIONS: [NorRegion; 3] = [
    NorRegion {
        start: 0,
        size: DIRECTORY as u32,
    },
    NorRegion {
        start: DIRECTORY as u32,
        size: SLOT as u32,
    },
    NorRegion {
        start: (DIRECTORY + SLOT) as u32,
        size: SLOT as u32,
    },
];
const END: usize = DIRECTORY + 2 * SLOT;

#[derive(Debug)]
struct Record {
    generation: u32,
    start: u32,
    used: usize,
    envelope_bytes: usize,
    iboot: String,
    ean_key: String,
    matches_sfr: bool,
}

pub(crate) struct Report {
    records: [Record; 2],
    signers: [[u8; 32]; 2],
    ean: BTreeMap<String, EanObservation>,
    baseline: Baseline,
}

pub(crate) struct EanObservation {
    pub(crate) tags: Vec<String>,
    generation: u32,
    digest: [u8; 48],
}

// Keep the installed ticket in memory for exact-release reconstruction.
// No raw hardware objects or device properties enter the report.
#[derive(Default)]
struct Baseline {
    digests: BTreeMap<String, [u8; 48]>,
    ticket: Vec<u8>,
    sep_digest: Option<[u8; 48]>,
    metadata: BTreeMap<String, [u8; 48]>,
}

impl Report {
    /// A discrepancy could reflect fallback or an interrupted transition.
    /// Inspect both records but withhold the layout in that case. decode()
    /// already requires two distinct generations and one SFR ticket match.
    fn highest_generation_matches_sfr(&self) -> bool {
        let [a, b] = &self.records;
        if a.generation > b.generation {
            a.matches_sfr
        } else {
            b.matches_sfr
        }
    }

    /// Transfer geometry and observed object order to an unprivileged
    /// rehearsal. Never include device identifiers, tickets or restore data.
    pub(crate) fn measured(&self, f: &Facts) -> Result<Option<J>> {
        if f.boot_sfr_match() != Some(true) || !self.highest_generation_matches_sfr() {
            return Ok(None);
        }
        let (Some(release), Some(summary)) = (&f.sfr, &f.ean_summary) else {
            refuse!("missing SFR release or EAN directory")
        };
        let mut groups = BTreeMap::new();
        for key in ["ifw1", "ifw2", "nefw"] {
            let (Some(bundle), Some(entry)) = (
                self.ean.get(key),
                summary.entries.iter().find(|e| e.key == key),
            ) else {
                refuse!("missing measured {key} bundle")
            };
            groups.insert(
                key.to_owned(),
                J::Object(BTreeMap::from([
                    ("inner".into(), J::Int(bundle.generation.into())),
                    ("directory".into(), J::Int(entry.generation.into())),
                    (
                        "order".into(),
                        J::Array(bundle.tags.iter().cloned().map(J::Str).collect()),
                    ),
                ])),
            );
        }
        let current = self.current()?;
        let mut slots = BTreeMap::new();
        for r in &self.records {
            slots.insert(r.ean_key.clone(), J::Int(r.generation.into()));
        }
        Ok(Some(J::Object(BTreeMap::from([
            ("sfr_version".into(), J::Str(release.version.clone())),
            ("sfr_build".into(), J::Str(release.build.clone())),
            ("iboot".into(), J::Str(current.iboot.clone())),
            ("matched_ifw".into(), J::Str(current.ean_key.clone())),
            ("nor_generations_by_ifw".into(), J::Object(slots)),
            (
                "nor_envelope_bytes".into(),
                J::Int(current.envelope_bytes as i64),
            ),
            (
                "ticket_bytes".into(),
                J::Int(self.baseline.ticket.len() as i64),
            ),
            (
                "ean_directory_bytes".into(),
                J::Int(summary.total_bytes.into()),
            ),
            ("ean_used_bytes".into(), J::Int(summary.used_bytes.into())),
            ("ean".into(), J::Object(groups)),
        ]))))
    }

    pub(crate) fn require_signer(&self, pin: &[u8; 32]) -> Result<()> {
        if !self
            .records
            .iter()
            .zip(&self.signers)
            .any(|(r, signer)| r.matches_sfr && signer == pin)
        {
            refuse!("SFR/current signing certificate does not match --signer-sha256");
        }
        Ok(())
    }

    pub(crate) fn print(&self) {
        for record in &self.records {
            println!(
                "  NOR {:#x}: HUFA generation {}, {}, {} bytes, {}{}",
                record.start,
                record.generation,
                record.iboot,
                record.used,
                record.ean_key,
                if record.matches_sfr {
                    ", matches SFR/current"
                } else {
                    ""
                }
            );
        }
        println!(
            "  Checked SFR SEP and {} EAN payloads against installed tickets",
            self.ean.values().map(|v| v.tags.len()).sum::<usize>()
        );
        println!(
            "  Both IM4M signatures, the pinned T8103 issuer and certificate constraints match."
        );
        println!(
            "  Both HUFA header checksums match. Highest generation matches SFR/current = {}",
            self.highest_generation_matches_sfr()
        );
        println!("  Freshness and physical selection remain unknown.");
    }

    pub(crate) fn json(&self) -> J {
        let records = self
            .records
            .iter()
            .zip(&self.signers)
            .map(|(r, signer)| {
                J::Object(BTreeMap::from([
                    ("embedded_signature_checked".into(), J::Bool(true)),
                    (
                        "pinned_t8103_profile_verified".into(),
                        J::Bool(crate::image4::signature::is_pinned(signer)),
                    ),
                    (
                        "signer_certificate_sha256".into(),
                        J::Str(crate::hash::hex(signer)),
                    ),
                    ("generation".into(), J::Int(r.generation.into())),
                    ("offset".into(), J::Int(r.start.into())),
                    ("used_bytes".into(), J::Int(r.used as i64)),
                    ("iboot".into(), J::Str(r.iboot.clone())),
                    ("ean_key".into(), J::Str(r.ean_key.clone())),
                    ("matches_sfr".into(), J::Bool(r.matches_sfr)),
                ]))
            })
            .collect();
        J::Object(BTreeMap::from([
            ("records".into(), J::Array(records)),
            (
                "ean_payloads".into(),
                J::Object(
                    self.ean
                        .iter()
                        .map(|(key, tags)| {
                            (
                                key.clone(),
                                J::Array(tags.tags.iter().cloned().map(J::Str).collect()),
                            )
                        })
                        .collect(),
                ),
            ),
            ("sfr_sep_digest_checked".into(), J::Bool(true)),
            ("slot_bytes".into(), J::Int(SLOT as i64)),
            ("active_slot".into(), J::Null),
            ("header_integrity_verified".into(), J::Bool(true)),
            (
                "highest_generation_matches_sfr".into(),
                J::Bool(self.highest_generation_matches_sfr()),
            ),
            ("apple_signature_verified".into(), J::Bool(false)),
        ]))
    }
}

fn layout(f: &Facts) -> Result<()> {
    let Some(adt) = &f.adt_storage else {
        refuse!("missing live ADT")
    };
    if !matches!(adt.boot_backend(), super::BootBackend::SpiNor(n) if n.has_syscfg && n.has_anvram)
        || adt.nor_regions != J313_REGIONS
        || adt.device_class.as_deref() != Some("j313ap")
        || f.identity != Some((0x26, 0x8103))
    {
        refuse!("unsupported NOR layout or identity; expected the observed J313AP firmware map");
    }
    if f.ifw_headers.len() != 2
        || f.recorded_ifw().is_none()
        || f.ifw_error.is_some()
        || f.has_pending_sfr_proposed()
        || f.chosen_conflict
        || f.sources_disagree()
    {
        refuse!("NOR inspection requires consistent SFR and both EAN IFW headers");
    }
    Ok(())
}

/// Only the observed J313 v1 layout. Verify the header before following
/// its offset. This unkeyed checksum does not authenticate the firmware.
fn parse_header(page: &[u8]) -> Result<(u32, u32)> {
    if page.len() != PAGE
        || &page[..8] != b"HUFA\x01\0\0\0"
        || page[16..32].iter().chain(&page[64..]).any(|&b| b != 0xff)
    {
        refuse!("unrecognized HUFA v1 header");
    }
    if sha384(&page[..32])[..32] != page[32..64] {
        refuse!("HUFA v1 header checksum mismatch");
    }
    let generation = u32::from_le_bytes(page[8..12].try_into().unwrap());
    let start = u32::from_le_bytes(page[12..16].try_into().unwrap());
    if generation == 0 || ![DIRECTORY, DIRECTORY + SLOT].contains(&(start as usize)) {
        refuse!("invalid HUFA generation or offset");
    }
    Ok((generation, start))
}

fn parse_record(page: &[u8], images: &[u8], f: &Facts) -> Result<Record> {
    let (generation, start) = parse_header(page)?;
    let slot = images
        .get(start as usize..start as usize + SLOT)
        .ok_or_else(|| Error::Refused("truncated NOR extent".into()))?;
    let (boot, rest) = Img4::split_firmware(slot, true)?;
    let (storage, padding) = Img4::split_firmware(rest, true)?;
    if boot.im4p.kind != *b"illb"
        || storage.im4p.kind != *b"ansf"
        || padding.iter().any(|&b| b != 0)
        || boot.im4m != storage.im4m
    {
        refuse!("unexpected NOR object sequence, ticket or padding");
    }
    let ticket = check_ticket(f, boot.im4m)?;
    check_payload(&boot, &ticket)?;
    check_payload(&storage, &ticket)?;
    let digest = sha384(boot.im4m);
    let mut matching = f.ifw_headers.iter().filter(|h| h.ticket_digest == digest);
    let Some(h) = matching.next() else {
        refuse!("no EAN IFW ticket matches NOR")
    };
    if matching.next().is_some() || (Some(digest) == f.sfr_ticket_sha384) != h.matches_sfr {
        refuse!("ambiguous NOR and EAN correlation");
    }
    let iboot = std::str::from_utf8(boot.im4p.description)
        .ok()
        .filter(|v| crate::sysfw_health::iboot(v) && v.len() <= 96)
        .ok_or_else(|| Error::Refused("unrecognized NOR boot version".into()))?;
    if h.matches_sfr && f.chosen_iboot1.as_deref() != Some(iboot) {
        refuse!("NOR boot version for SFR/current disagrees with running iBoot1");
    }
    Ok(Record {
        generation,
        start,
        used: SLOT - padding.len(),
        envelope_bytes: SLOT - padding.len() - boot.im4p.raw.len() - storage.im4p.raw.len(),
        iboot: iboot.into(),
        ean_key: h.key.clone(),
        matches_sfr: h.matches_sfr,
    })
}

fn decode(data: &[u8], f: &Facts) -> Result<[Record; 2]> {
    if data.len() != END || data[2 * PAGE..DIRECTORY].iter().any(|&b| b != 0xff) {
        refuse!("unknown NOR directory layout");
    }
    let a = parse_record(&data[..PAGE], data, f)?;
    let b = parse_record(&data[PAGE..2 * PAGE], data, f)?;
    if a.start == b.start
        || a.generation == b.generation
        || a.ean_key == b.ean_key
        || a.matches_sfr == b.matches_sfr
    {
        refuse!("NOR records are not distinct or do not uniquely match SFR/current");
    }
    Ok([a, b])
}

#[cfg(target_os = "linux")]
pub(crate) fn inspect(f: &Facts, isc: &std::path::Path) -> Result<Report> {
    use super::read_string;
    use std::fs::{self, OpenOptions};
    use std::os::unix::fs::{FileExt, FileTypeExt, MetadataExt, OpenOptionsExt};
    use std::path::Path;
    layout(f)?;
    if f.nor_firmware_writable() != Some(false) {
        refuse!("expected a read-only firmware partition");
    }
    let class = Path::new("/sys/class/mtd");
    let mut found = None;
    for entry in class.read_dir()? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(index) = name
            .to_str()
            .and_then(|s| s.strip_prefix("mtd"))
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let dir = entry.path();
        if read_string(&dir, "name").as_deref() != Some("firmware") {
            continue;
        }
        let minor = index
            .checked_mul(2)
            .and_then(|m| m.checked_add(1))
            .ok_or_else(|| Error::Refused("invalid NOR MTD number".into()))?;
        let alias = format!("mtd{index}ro");
        if found.is_some()
            || name != format!("mtd{index}").as_str()
            || read_string(&dir, "type").as_deref() != Some("nor")
            || read_string(&dir, "of_node/../../compatible").as_deref() != Some("jedec,spi-nor")
            || read_string(&dir, "offset").as_deref() != Some("0")
            || read_string(&dir, "erasesize").as_deref() != Some("4096")
            || read_string(&dir, "size").as_deref() != Some("7340032")
            || read_string(&dir, "of_node/label").as_deref() != Some("firmware")
            || !dir.join("of_node/read-only").exists()
            || fs::read(dir.join("of_node/reg"))? != [0, 0, 0, 0, 0, 0x70, 0, 0]
            || read_string(&dir, "dev") != Some(format!("90:{}", minor - 1))
            || read_string(&class.join(&alias), "dev") != Some(format!("90:{minor}"))
        {
            refuse!("ambiguous or unsupported NOR MTD mapping");
        }
        found = Some((alias, libc::makedev(90, minor)));
    }
    let Some((alias, expected)) = found else {
        refuse!("no firmware NOR MTD alias")
    };
    let path = Path::new("/dev").join(alias);
    let check = |m: fs::Metadata| -> Result<()> {
        if !m.file_type().is_char_device() || m.rdev() != expected {
            refuse!("read-only NOR alias disagrees with sysfs");
        }
        Ok(())
    };
    check(path.symlink_metadata()?)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)?;
    check(file.metadata()?)?;
    // Only the contiguous, individually checked ADT firmware extents. Never
    // read the remainder of this larger MTD partition (includes syscfg).
    let mut data = vec![0u8; END];
    file.read_exact_at(&mut data, 0)?;
    let mut directory = vec![0u8; DIRECTORY];
    file.read_exact_at(&mut directory, 0)?;
    if directory != data[..DIRECTORY] {
        refuse!("NOR directory changed during read");
    }
    let records = decode(&data, f)?;
    let mut signers = [[0; 32]; 2];
    for (record, signer) in records.iter().zip(&mut signers) {
        let start = record.start as usize;
        let slot = data
            .get(start..start + SLOT)
            .ok_or_else(|| Error::Refused("truncated NOR slot".into()))?;
        let (boot, _) = Img4::split_firmware(slot, true)?;
        *signer = crate::image4::signature::check(boot.im4m, None)?;
        if !crate::image4::signature::is_pinned(signer) {
            refuse!("unrecognized J313 SFR signing certificate");
        }
    }
    let baseline = check_sep(f, isc)?;
    let ean = check_ean(f)?;
    Ok(Report {
        signers,
        records,
        ean,
        baseline,
    })
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn inspect(_: &Facts, _: &std::path::Path) -> Result<Report> {
    refuse!("NOR inspection requires Linux");
}

fn check_ticket(f: &Facts, bytes: &[u8]) -> Result<Manifest> {
    let Some(id) = f.isc_identity.as_ref() else {
        refuse!("missing SFR identity")
    };
    stage::verify_stage_ticket(bytes, id.board_id, id.chip_id, id.security_domain, Some(id))
}

fn check_payload(img: &Img4<'_>, ticket: &Manifest) -> Result<String> {
    let tag = std::str::from_utf8(&img.im4p.kind)
        .ok()
        .filter(|s| s.bytes().all(|b| b.is_ascii_graphic()))
        .ok_or_else(|| Error::Refused("invalid firmware tag".into()))?;
    if img.im4p.payload.is_empty() || ticket.digest(tag) != Some(sha384(img.im4p.raw).as_slice()) {
        refuse!("firmware {tag} digest disagrees with its ticket");
    }
    Ok(tag.to_string())
}

fn check_sep(f: &Facts, isc: &std::path::Path) -> Result<Baseline> {
    use crate::stub;
    use apfuse_core::volume::VolumeRole;
    use apfuse_fs::{Container, Volume};
    let cx = std::sync::Arc::new(Container::open(stub::open_device(isc, false)?)?);
    let mut found = None;
    for (_, oid) in cx.volume_slots() {
        let sb = Volume::superblock_of(&cx, oid, cx.xid())?;
        if sb.role() != VolumeRole::PREBOOT || sb.name() != b"iSCPreboot" {
            continue;
        }
        let vol = Volume::open(&cx, oid)?;
        let Some(node) = stub::find(&vol, "SFR/current/sep-firmware.img4")? else {
            refuse!("missing SFR SEP")
        };
        let bytes = stub::read(&vol, &node, 32 << 20)?;
        let img = Img4::parse(&bytes)?;
        let ticket = check_ticket(f, img.im4m)?;
        if found.is_some()
            || Some(sha384(img.im4m)) != f.sfr_ticket_sha384
            || check_payload(&img, &ticket)? != "sepi"
        {
            refuse!("ambiguous or mismatched SFR SEP");
        }
        let mut baseline = Baseline {
            ticket: img.im4m.to_vec(),
            sep_digest: Some(sha384(&bytes)),
            ..Baseline::default()
        };
        for tag in ticket.objects.keys() {
            if let Some(digest) = ticket.digest(tag).and_then(|d| d.try_into().ok()) {
                baseline.digests.insert(tag.clone(), digest);
            }
        }
        for name in [
            "SystemVersion.plist",
            "RestoreVersion.plist",
            "bootcaches.plist",
        ] {
            if let Some(node) = stub::find(&vol, &format!("SFR/current/{name}"))? {
                let raw = stub::read(&vol, &node, 1 << 20)?;
                baseline.metadata.insert(name.to_owned(), sha384(&raw));
            }
        }
        found = Some(baseline);
    }
    found.ok_or_else(|| Error::Refused("missing iSCPreboot".into()))
}

pub(crate) fn decode_ean(bytes: &[u8], digest: &[u8; 48]) -> Result<EanObservation> {
    let header = stage::parse_ean_inner_header(bytes)
        .ok_or_else(|| Error::Refused("invalid EAN firmware bundle".into()))?;
    if header.boot_manifest_hash != digest.as_slice() {
        refuse!("EAN ticket changed")
    }
    let mut rest = &bytes[header.payload_offset as usize..];
    let mut tags = Vec::new();
    let mut objects = Vec::new();
    while rest.first() == Some(&0x30) {
        if tags.len() >= 64 {
            refuse!("too many EAN firmware objects")
        }
        let (img, tail) = Img4::split_firmware(rest, false)?;
        if sha384(img.im4m) != *digest {
            refuse!("EAN IMG4 has a different ticket")
        }
        let tag = check_payload(&img, &Manifest::parse(img.im4m)?)?;
        if tags.contains(&tag) {
            refuse!("duplicate EAN firmware tag")
        }
        tags.push(tag);
        objects.push(&rest[..rest.len() - tail.len()]);
        rest = tail;
    }
    if rest.len() >= PAGE
        || stage::build_ean_inner_bundle(header.generation, digest, &objects)? != bytes
    {
        refuse!("EAN bundle failed byte-for-byte round trip");
    }
    Ok(EanObservation {
        tags,
        generation: header.generation,
        digest: sha384(bytes),
    })
}

#[cfg(target_os = "linux")]
fn check_ean(f: &Facts) -> Result<BTreeMap<String, EanObservation>> {
    use std::os::unix::fs::{FileExt, FileTypeExt, MetadataExt, OpenOptionsExt};
    use std::path::Path;
    let (Some(name), Some(summary), Some(current)) =
        (&f.ean_block_dev, &f.ean_summary, &f.sfr_ticket_sha384)
    else {
        refuse!("missing live EAN or SFR")
    };
    let path = Path::new("/dev").join(name);
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(&path)?;
    let m = file.metadata()?;
    let dev = format!("{}:{}", libc::major(m.rdev()), libc::minor(m.rdev()));
    if !m.file_type().is_block_device()
        || super::read_string(&Path::new("/sys/class/block").join(name), "dev") != Some(dev)
        || super::read_ean_directory(&mut file, &path)? != *summary
    {
        refuse!("EAN device or directory changed");
    }
    let mut result = BTreeMap::new();
    for key in ["ifw1", "ifw2", "nefw"] {
        let Some(entry) = summary.entries.iter().find(|e| e.key == key) else {
            refuse!("missing EAN {key}")
        };
        if entry.size > 32 << 20 || !entry.size.is_multiple_of(PAGE as u32) {
            refuse!("invalid EAN firmware size")
        }
        let mut bytes = vec![0; entry.size as usize];
        file.read_exact_at(&mut bytes, entry.offset.into())?;
        if apfuse_core::gpt::crc32(0, &bytes) != entry.payload_crc {
            refuse!("EAN {key} checksum mismatch")
        }
        let digest = if key == "nefw" {
            current
        } else {
            &f.ifw_headers
                .iter()
                .find(|h| h.key == key)
                .ok_or_else(|| Error::Refused("missing IFW".into()))?
                .ticket_digest
        };
        result.insert(key.into(), decode_ean(&bytes, digest)?);
    }
    std::io::Seek::rewind(&mut file)?;
    if super::read_ean_directory(&mut file, &path)? != *summary {
        refuse!("EAN changed during inspection")
    }
    Ok(result)
}

impl Report {
    /// Compare files for the exact same release with the installed ticket.
    /// One tag may have a ticket binding but no observed storage location.
    pub(crate) fn reference(
        &self,
        components: &[stage::VerifiedComponent],
        files: &BTreeMap<&str, Vec<u8>>,
    ) -> Result<J> {
        use stage::ComponentRole as Role;
        let mut result = self.compare(components, true)?;
        let mut identical = BTreeMap::new();
        for (name, bytes) in files {
            if self.baseline.metadata.get(*name) != Some(&sha384(bytes)) {
                refuse!("reference metadata differs from SFR/current for {name}");
            }
            identical.insert(name.to_string(), J::Bool(true));
        }
        let current = self.current()?;
        let mut rebuilt = Vec::new();
        let ticket = self.baseline.ticket.as_slice();
        // Only the ticket-bound bytes for this exact release reach here.
        // Rebuild in RAM and compare with the whole installed bundle,
        // including the intermediate IMG4 wrappers, header and end padding.
        for (key, role) in [
            (current.ean_key.as_str(), Role::EanFirmware),
            ("nefw", Role::EanNonEssential),
        ] {
            let observed = &self.ean[key];
            let bytes = stage::layout::rebuild_ean(
                components,
                role,
                ticket,
                &observed.tags,
                observed.generation,
            )?;
            if sha384(&bytes) != observed.digest {
                refuse!("IPSW reconstruction disagrees with the installed {key} bundle");
            }
            rebuilt.push(J::Str(key.into()));
        }
        let sep = components
            .iter()
            .find(|c| c.tag == Some(*b"sepi"))
            .ok_or_else(|| Error::Refused("missing reference SEP firmware".into()))?;
        let expected = stitch_img4(&sep.raw_bytes, ticket)?;
        if Some(sha384(&expected)) != self.baseline.sep_digest {
            refuse!("IPSW reconstruction disagrees with the installed SEP IMG4");
        }
        rebuilt.push(J::Str("sfr-sep".into()));
        let out = result.as_object_mut().unwrap();
        out.insert("identical_sfr_metadata".into(), J::Object(identical));
        out.insert("reconstructed".into(), J::Array(rebuilt));
        Ok(result)
    }

    pub(crate) fn check_ota_ticket(&self, plan: &J) -> Result<()> {
        stage::ota::check(plan, &Manifest::parse(&self.baseline.ticket)?)
    }

    /// Report which entries were rehashed from the reference archive, which
    /// are only matched by a unique manifest digest, and which lack a match.
    /// This does not select, download or authorize any additional components.
    pub(crate) fn coverage(
        &self,
        components: &[stage::VerifiedComponent],
        unselected: &[(String, Option<Vec<u8>>)],
        extra: &stage::archive::BootObjects,
    ) -> Result<J> {
        use std::collections::BTreeSet;
        let ticket = Manifest::parse(&self.baseline.ticket)?;
        let mut selected = components
            .iter()
            .map(stage::tag_name)
            .collect::<Result<BTreeSet<_>>>()?;
        let mut verified = BTreeMap::new();
        for (tag, (name, digest)) in extra {
            if !selected.insert(tag.as_str()) || ticket.digest(tag) != Some(digest.as_slice()) {
                refuse!("reference OTA object {tag} does not match the installed ticket");
            }
            verified.insert(tag.clone(), J::Str(name.clone()));
        }
        let mut by_digest: BTreeMap<&[u8], Vec<&str>> = BTreeMap::new();
        let mut without_digest = BTreeSet::new();
        for (key, value) in unselected {
            if let Some(bytes) = value {
                by_digest.entry(bytes).or_default().push(key);
            } else {
                without_digest.insert(key.as_str());
            }
        }
        let mut counts = BTreeMap::new();
        for tag in ticket.objects.keys() {
            if let Some(digest) = ticket.digest(tag) {
                *counts.entry(digest).or_insert(0usize) += 1;
            }
        }
        let mut matched = BTreeMap::new();
        let mut absent = Vec::new();
        let mut unknown = Vec::new();
        let mut ambiguous = Vec::new();
        for tag in ticket
            .objects
            .keys()
            .filter(|t| !selected.contains(t.as_str()))
        {
            let digest = ticket
                .digest(tag)
                .ok_or_else(|| Error::Refused("missing signed digest".into()))?;
            match by_digest.get(digest).map(Vec::as_slice) {
                Some([name]) if counts[digest] == 1 => {
                    matched.insert(tag.clone(), J::Str((*name).into()));
                }
                Some(_) => ambiguous.push(J::Str(tag.clone())),
                None if without_digest.contains(tag.as_str()) => absent.push(J::Str(tag.clone())),
                None => unknown.push(J::Str(tag.clone())),
            }
        }
        Ok(J::Object(BTreeMap::from([
            ("signed_objects".into(), J::Int(ticket.objects.len() as i64)),
            ("verified_payloads".into(), J::Int(selected.len() as i64)),
            ("additional_ota_objects".into(), J::Object(verified)),
            ("manifest_only".into(), J::Object(matched)),
            ("entries_without_digest".into(), J::Array(absent)),
            ("ambiguous".into(), J::Array(ambiguous)),
            ("unmatched".into(), J::Array(unknown)),
        ])))
    }

    fn current(&self) -> Result<&Record> {
        self.records
            .iter()
            .find(|r| r.matches_sfr)
            .ok_or_else(|| Error::Refused("no SFR-matching NOR record".into()))
    }

    /// Match tags against the installed layout. Do not infer NOR placement
    /// from the primary role. That also selects DeviceTree, iBoot and iBootData.
    pub(crate) fn candidate(&self, components: &[stage::VerifiedComponent]) -> Result<J> {
        self.compare(components, false)
    }

    fn compare(&self, components: &[stage::VerifiedComponent], exact: bool) -> Result<J> {
        use stage::ComponentRole as Role;
        use std::collections::BTreeSet;
        let current = self.current()?;
        let mut expected = BTreeMap::from([
            ("illb", ("nor", Role::PrimaryBoot)),
            ("ansf", ("nor", Role::PrimaryBoot)),
            ("sepi", ("sfr", Role::SepFirmware)),
        ]);
        for (key, group, role) in [
            (current.ean_key.as_str(), "ifw", Role::EanFirmware),
            ("nefw", "nefw", Role::EanNonEssential),
        ] {
            let Some(tags) = self.ean.get(key) else {
                refuse!("no installed {key} payloads")
            };
            for tag in &tags.tags {
                if expected.insert(tag.as_str(), (group, role)).is_some() {
                    refuse!("conflicting installed tag {tag}")
                }
            }
        }
        let mut seen = BTreeSet::new();
        let mut unmapped = Vec::new();
        let mut groups: BTreeMap<String, J> = BTreeMap::new();
        let mut same = Vec::new();
        let mut different = Vec::new();
        let mut unsigned = Vec::new();
        let mut nor_bytes = 0usize;
        for c in components {
            let tag = stage::tag_name(c)?;
            if !seen.insert(tag) {
                refuse!("duplicate candidate tag {tag}")
            }
            let list = match self.baseline.digests.get(tag) {
                Some(digest) if *digest == sha384(&c.raw_bytes) => &mut same,
                _ if exact => {
                    refuse!("reference release does not match the current ticket for {tag}")
                }
                Some(_) => &mut different,
                None => &mut unsigned,
            };
            list.push(J::Str(tag.to_owned()));
            let Some((group, role)) = expected.remove(tag) else {
                unmapped.push(J::Str(tag.into()));
                continue;
            };
            if c.role != role {
                refuse!("candidate role changed for {tag}")
            }
            if group == "nor" {
                nor_bytes = nor_bytes
                    .checked_add(c.raw_bytes.len())
                    .ok_or_else(|| Error::Refused("NOR component size overflow".into()))?;
            }
            groups.insert(tag.into(), J::Str(group.into()));
        }
        if !expected.is_empty() {
            refuse!("candidate is missing installed tags {:?}", expected.keys())
        }
        if nor_bytes >= SLOT {
            refuse!("raw boot objects leave no room for personalization in a single NOR slot")
        }
        Ok(J::Object(BTreeMap::from([
            ("observed_groups".into(), J::Object(groups)),
            ("matches_current_ticket".into(), J::Array(same)),
            ("differs_from_current_ticket".into(), J::Array(different)),
            ("missing_current_digest".into(), J::Array(unsigned)),
            ("unmapped_tags".into(), J::Array(unmapped)),
            ("nor_raw_bytes".into(), J::Int(nor_bytes as i64)),
            (
                "nor_space_before_personalization".into(),
                J::Int((SLOT - nor_bytes) as i64),
            ),
            ("personalized_fit".into(), J::Null),
            ("requires_fresh_im4r".into(), J::Bool(true)),
        ])))
    }
}

#[cfg(test)]
mod tests;
