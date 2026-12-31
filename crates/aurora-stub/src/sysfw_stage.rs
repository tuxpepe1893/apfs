// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Offline staging of Apple silicon system firmware. A rehearsal uses explicit
//! input files only. A live upgrade preview can use an inventory collected
//! read-only by the caller and can never publish files.
//!
//! The ZIP member, effective IM4P tag, BuildManifest digest and any supplied
//! ticket digest must agree. Ticket fields and digests do not prove Apple's
//! signature, freshness or permission to install. Without a ticket we produce
//! only unpersonalized payloads.
//!
//! Backend models use the ADT and image metadata. EAN replacements keep a
//! verified fallback. Observed J313 NOR extents bound a single slot. NAND descriptors
//! are for inspection only. All fixture changes go to private copies that
//! are read back before publishing a single directory. No device writer,
//! startup selection, nonce mutation or boot transition is implemented here.

pub(crate) mod archive;
pub mod bundle;
pub(crate) mod layout;
mod metadata;
mod nor;
pub(crate) mod ota;
mod peripheral;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use apfuse_core::gpt::crc32;
use apfuse_core::volume::VolumeRole;
use apfuse_fs::{Container, Volume};

use crate::edit::{self, Content, Op, ROOT_WHEEL};
use crate::error::{Result, refuse};
use crate::firmware::version_gt;
use crate::hash::{hex, sha256, sha384};
use crate::image4::{self, Im4p, Img4, Manifest, stitch_img4};
use crate::json::Value as JsonValue;
use crate::plist::{self, Value as PlistValue};
use crate::source;
use crate::stub::{self, Role};
use crate::sysfw::{
    self, ANS_NS_EAN, BootBackend, DEFAULT_TARGET, EAN_CRC_OFFSET, EAN_DIR_OFFSET, EAN_ENTRY_LEN,
    EAN_HEADER_LEN, EAN_MAGIC, EAN_MAX_ENTRIES, EanEntry, EanSummary, Facts, NorRegion,
    RecoveryContainer, Verdict,
};
use crate::tss::{self, IscIdentity, parse_u64};
use crate::zip::Archive;

/// Outer EAN bundle generation ceiling (never invoke the destructive reset path).
const EAN_BUNDLE_GEN_MAX: u32 = 0x00ff_fffd;
/// EAN v1 inner bundle header length in bytes.
pub const EAN_INNER_HEADER_LEN: usize = 32;
/// PCIe NAND (`0x0e`) per-image alignment in bytes (16 KiB).
pub const NAND_IMAGE_ALIGN: usize = 16 * 1024;
/// PCIe NAND (`0x0e`) logical block size in bytes (4 KiB).
pub const NAND_BLOCK_BYTES: usize = 4096;
/// PCIe NAND (`0x0e`) v1 host snapshot descriptor maximum entries.
pub const NAND_DESC_MAX_IMAGES: usize = 32;
/// PCIe NAND (`0x0e`) v1 host snapshot descriptor wire transfer size (4 KiB).
pub const NAND_DESC_LEN: usize = 4096;

/// Remaining gates that keep live hardware flashing refused.
pub(crate) fn open_live_commit_gates(facts: &Facts) -> [&'static str; 5] {
    let storage = match facts.adt_storage.as_ref().map(|a| a.boot_backend()) {
        Some(BootBackend::SpiNor(_)) if facts.nor_firmware_writable() == Some(false) => {
            "M2a-storage: SPI NOR is read-only. No verified atomic NOR and EAN transaction is available."
        }
        Some(BootBackend::SpiNor(_)) => {
            "M2a-storage: No verified atomic SPI NOR and EAN transaction is available."
        }
        Some(BootBackend::PcieNand { .. }) => {
            "M2a-storage: No verified atomic ANS boot snapshot and EAN transaction is available."
        }
        _ => "M2a-storage: Identify the boot backend and verify an atomic firmware transaction.",
    };
    [
        storage,
        "M2b-nonces: No supported fresh AP and SEP authorization for the target firmware.",
        "M2c-promotion: SFR promotion, SEP commit, policy renewal and peripheral updates are unverified.",
        "M3-kernel: Linux needs a supported interface for firmware authorization and commit.",
        "M5-recovery: On-device fallback and recovery have not been proven for this Mac.",
    ]
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Selection {
    #[default]
    Core,
    Fud,
    Peripherals,
}

impl Selection {
    fn inspect(
        self,
        zip: &Archive,
        prefix: &str,
        entries: &PlistValue,
    ) -> Result<peripheral::Checks> {
        if self == Self::Peripherals {
            peripheral::load(zip, prefix, entries)
        } else {
            Ok(peripheral::Checks::default())
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct StageArgs {
    pub isc: Option<PathBuf>,
    pub disk: Option<PathBuf>,
    pub adt: Option<PathBuf>,
    pub layout_from: Option<PathBuf>,
    pub ean: Option<PathBuf>,
    pub target: Option<String>,
    /// A declared baseline can prevent a downgrade. It is never boot evidence.
    pub current: Option<String>,
    pub ipsw: String,
    pub device_class: Option<String>,
    pub board_id: Option<String>,
    pub chip_id: Option<String>,
    pub apticket: Option<PathBuf>,
    pub signer_sha256: Option<[u8; 32]>,
    pub allow_same_version: bool,
    pub output: Option<PathBuf>,
    pub stage_isc_image: Option<PathBuf>,
    pub stage_ean_image: Option<PathBuf>,
    pub swap_ean: bool,
    pub selection: Selection,
}

/// Logical destination bucket for a BuildManifest component, derived purely
/// from BuildManifest `Info` flags and component roles (no chip/board gates).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ComponentRole {
    PrimaryBoot,
    SecondaryBoot,
    EanFirmware,
    EanNonEssential,
    SepFirmware,
    SepPatches,
    SystemRecovery,
    PeripheralFtab,
    FirmwareUpdate,
    Other,
}

impl ComponentRole {
    pub fn as_str(self) -> &'static str {
        match self {
            ComponentRole::PrimaryBoot => "primary-boot",
            ComponentRole::SecondaryBoot => "secondary-boot",
            ComponentRole::EanFirmware => "ean-ifw",
            ComponentRole::EanNonEssential => "ean-nefw",
            ComponentRole::SepFirmware => "sep-firmware",
            ComponentRole::SepPatches => "sep-patches",
            ComponentRole::SystemRecovery => "system-recovery",
            ComponentRole::FirmwareUpdate => "fud-im4p",
            ComponentRole::PeripheralFtab => "peripheral-ftab",
            ComponentRole::Other => "other",
        }
    }

    fn requires_im4p_payload(self) -> bool {
        matches!(
            self,
            ComponentRole::PrimaryBoot
                | ComponentRole::SecondaryBoot
                | ComponentRole::EanFirmware
                | ComponentRole::EanNonEssential
                | ComponentRole::SepFirmware
                | ComponentRole::SepPatches
                | ComponentRole::FirmwareUpdate
        )
    }
}

/// One classified and verified firmware component from the IPSW/OTA archive.
#[derive(Clone, Debug)]
pub struct VerifiedComponent {
    pub manifest_key: String,
    pub role: ComponentRole,
    pub archive_path: String,
    pub tag: Option<[u8; 4]>,
    /// IM4P after applying Info.Img4PayloadType, the bytes hashed and stitched.
    pub raw_bytes: Vec<u8>,
    pub stitched_img4: Option<Vec<u8>>,
    pub sha384_hex: String,
    pub manifest_digest_checked: bool,
    pub ticket_digest_checked: bool,
}

/// Decoded EAN v1 inner bundle header (`ifw1`/`ifw2`/`nefw`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EanInnerHeader {
    pub version: u32,
    pub generation: u32,
    pub payload_offset: u32,
    pub hash_offset: u32,
    pub hash_len: u32,
    pub boot_manifest_hash: Vec<u8>,
}

/// Fixture layout relative to the recorded SFR ticket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EanSlotPlan {
    /// The other slot in the fixture.
    pub stage_key: String,
    /// The slot whose inner boot manifest hash matches SFR/current.
    pub preserve_key: String,
    /// Whether a key swap is needed to model the candidate under `ifw1`.
    pub swap_to_activate: bool,
    /// Monotonic inner-bundle generation (`max(existing) + 1`).
    pub next_ifw_generation: u32,
    /// Monotonic inner-bundle generation for `nefw`.
    pub next_nefw_generation: u32,
    /// Human-readable reason for slot selection.
    pub reason: String,
}

/// One extent entry inside the PCIe NAND (`0x0e`) v1 host snapshot descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NandSnapEntry {
    pub snapshot_id: u8,
    pub start_block_4k: u16,
    pub block_count_4k: u16,
}

/// Built PCIe NAND (`0x0e`) payload image + v1 host snapshot descriptor.
#[derive(Clone, Debug)]
pub struct NandSnapshotBundle {
    pub payload: Vec<u8>,
    pub descriptor: [u8; NAND_DESC_LEN],
    pub total_blocks_4k: u16,
    pub entries: Vec<NandSnapEntry>,
}

/// Complete, verified offline staging plan produced by `prepare_stage()`.
pub struct PreparedStage {
    measured: Option<(JsonValue, JsonValue)>,
    ota_boot: archive::BootObjects,
    ota_requirements: Option<JsonValue>,
    metadata: Option<metadata::Metadata>,
    unselected: Vec<(String, Option<Vec<u8>>)>,
    peripherals: peripheral::Checks,
    pub facts: Facts,
    pub verdict: Verdict,
    pub target_floor: String,
    pub declared_current: Option<String>,
    pub ipsw_version: String,
    pub ipsw_build: String,
    pub restore_long_version: Option<String>,
    pub device_class: String,
    pub board_id: u64,
    pub chip_id: u64,
    pub security_domain: u64,
    pub variant: String,
    pub personalized: bool,
    pub boot_manifest_hash: Option<[u8; 48]>,
    pub apticket_bytes: Option<Vec<u8>>,
    checked_signer: Option<[u8; 32]>,
    pub components: Vec<VerifiedComponent>,
    pub ean_slot_plan: Option<EanSlotPlan>,
    pub ean_ifw_bundle: Option<Vec<u8>>,
    pub ean_nefw_bundle: Option<Vec<u8>>,
    pub nand_snapshot: Option<NandSnapshotBundle>,
    pub nor_regions: Vec<NorRegion>,
}

/// Reject block devices, character devices, FIFOs, sockets, directories, and
/// symlinks so fixture writers can never mutate live `/dev/*` storage.
pub fn require_regular_file(path: &Path, flag: &str) -> Result<()> {
    let lmeta = fs::symlink_metadata(path).map_err(|e| {
        crate::Error::Refused(format!("{flag} ({}): cannot stat: {e}", path.display()))
    })?;
    if lmeta.file_type().is_symlink() {
        refuse!(
            "{flag} ({}) is a symlink; pass a regular fixture file (live devices are refused)",
            path.display()
        );
    }
    let real = path.canonicalize()?;
    if !lmeta.file_type().is_file()
        || ["/dev", "/sys", "/proc"]
            .iter()
            .any(|p| real.starts_with(p))
    {
        refuse!(
            "{flag} ({}) is not a regular file; live hardware writes to block/char/MTD devices are refused",
            path.display()
        );
    }
    Ok(())
}

/// Parse an EAN v1 inner bundle header (`ifw1`/`ifw2`/`nefw`).
pub fn parse_ean_inner_header(bytes: &[u8]) -> Option<EanInnerHeader> {
    let size = u32::try_from(bytes.len()).ok()?;
    read_ean_inner_header(&mut std::io::Cursor::new(bytes), 0, size).ok()
}

/// Read only the fixed header and hash. Both offsets are relative to the start
/// of this entry and may be larger than the header buffer.
fn read_ean_inner_header(
    reader: &mut (impl Read + Seek),
    offset: u32,
    size: u32,
) -> Result<EanInnerHeader> {
    if size < EAN_INNER_HEADER_LEN as u32 {
        refuse!("truncated EAN inner header");
    }
    let mut bytes = [0u8; EAN_INNER_HEADER_LEN];
    reader.seek(SeekFrom::Start(u64::from(offset)))?;
    reader.read_exact(&mut bytes)?;
    let u32_le =
        |off: usize| -> u32 { u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap()) };
    let version = u32_le(0);
    let generation = u32_le(4);
    let payload_offset = u32_le(8);
    let hash_offset = u32_le(12);
    let hash_len = u32_le(16);
    if version != 1 || !(1..=EAN_BUNDLE_GEN_MAX).contains(&generation) {
        refuse!("invalid EAN inner version {version} or generation {generation}");
    }
    if !(1..=64).contains(&hash_len)
        || hash_offset < EAN_INNER_HEADER_LEN as u32
        || u64::from(hash_offset) + u64::from(hash_len) > u64::from(payload_offset)
        || payload_offset >= size
    {
        refuse!("invalid EAN inner hash or payload bounds");
    }
    let mut boot_manifest_hash = vec![0; hash_len as usize];
    reader.seek(SeekFrom::Start(u64::from(offset) + u64::from(hash_offset)))?;
    reader.read_exact(&mut boot_manifest_hash)?;
    Ok(EanInnerHeader {
        version,
        generation,
        payload_offset,
        hash_offset,
        hash_len,
        boot_manifest_hash,
    })
}

pub(crate) fn tag_name(component: &VerifiedComponent) -> Result<&str> {
    component
        .tag
        .as_ref()
        .and_then(|tag| std::str::from_utf8(tag).ok())
        .ok_or_else(|| crate::Error::Refused("missing IM4P tag".into()))
}

/// A BuildManifest dictionary has no reliable storage order. Use the order
/// read from the SFR-matching bundle and reject any change in membership.
pub(crate) fn ordered_ean<'a>(
    order: &[String],
    images: impl Iterator<Item = (&'a str, &'a [u8])>,
) -> Result<Vec<&'a [u8]>> {
    let mut by_tag = BTreeMap::new();
    for (tag, image) in images {
        if by_tag.insert(tag, image).is_some() {
            refuse!("duplicate EAN object {tag}");
        }
    }
    let mut result = Vec::new();
    for tag in order {
        let Some(bytes) = by_tag.remove(tag.as_str()) else {
            refuse!("missing or duplicate EAN object in observed layout: {tag}");
        };
        result.push(bytes);
    }
    if !by_tag.is_empty() {
        refuse!("additional EAN objects without an observed position");
    }
    Ok(result)
}

fn ordered_fixture_ean<'a>(
    components: &'a [VerifiedComponent],
    role: ComponentRole,
    key: &str,
    (path, summary, hash): (&Path, &EanSummary, &[u8; 48]),
) -> Result<Vec<&'a [u8]>> {
    let mut objects = Vec::new();
    for c in components.iter().filter(|c| c.role == role) {
        let Some(img) = c.stitched_img4.as_deref() else {
            refuse!("missing personalized EAN object")
        };
        objects.push((tag_name(c)?, img));
    }
    if objects.len() <= 1 {
        return Ok(objects.into_iter().map(|(_, v)| v).collect());
    }
    let Some(entry) = summary.entries.iter().find(|e| e.key == key) else {
        refuse!("no installed {key} layout for multi-object staging");
    };
    if entry.size > 32 << 20 {
        refuse!("EAN {key} bundle exceeds the inspection limit");
    }
    let mut file = open_ean_fixture(path, false)?;
    checked_ean_header(&mut file, summary)?;
    let mut raw = vec![0; entry.size as usize];
    file.seek(SeekFrom::Start(entry.offset.into()))?;
    file.read_exact(&mut raw)?;
    if crc32(0, &raw) != entry.payload_crc {
        refuse!("EAN {key} changed after planning");
    }
    let observed = sysfw::nor::decode_ean(&raw, hash)?;
    ordered_ean(&observed.tags, objects.into_iter())
}

/// Build an EAN v1 inner bundle (`ifw1`/`ifw2` or `nefw`):
/// 32-byte header + boot-manifest hash + concatenated IMG4 payloads, zero-padded
/// to a 4 KiB boundary.
pub fn build_ean_inner_bundle(
    generation: u32,
    boot_manifest_hash: &[u8],
    img4_objects: &[&[u8]],
) -> Result<Vec<u8>> {
    if generation == 0 || generation > EAN_BUNDLE_GEN_MAX {
        refuse!(
            "EAN inner bundle generation {generation} out of safe range 1..={EAN_BUNDLE_GEN_MAX}"
        );
    }
    if boot_manifest_hash.is_empty() || boot_manifest_hash.len() > 64 {
        refuse!(
            "invalid boot-manifest hash length {} for EAN inner bundle",
            boot_manifest_hash.len()
        );
    }
    if img4_objects.is_empty() || img4_objects.iter().any(|obj| obj.is_empty()) {
        refuse!("cannot build an empty EAN inner bundle");
    }
    let hash_offset = EAN_INNER_HEADER_LEN as u32;
    let hash_len = boot_manifest_hash.len() as u32;
    let payload_offset = hash_offset + hash_len;
    let padded_len = img4_objects
        .iter()
        .try_fold(payload_offset as usize, |len, obj| {
            len.checked_add(obj.len())
        })
        .and_then(|len| len.checked_add(EAN_HEADER_LEN - 1))
        .map(|len| len / EAN_HEADER_LEN * EAN_HEADER_LEN)
        .filter(|&len| len <= u32::MAX as usize)
        .ok_or_else(|| crate::Error::Refused("EAN bundle size overflow".into()))?;
    let mut out = vec![0u8; padded_len];
    out[0..4].copy_from_slice(&1u32.to_le_bytes());
    out[4..8].copy_from_slice(&generation.to_le_bytes());
    out[8..12].copy_from_slice(&payload_offset.to_le_bytes());
    out[12..16].copy_from_slice(&hash_offset.to_le_bytes());
    out[16..20].copy_from_slice(&hash_len.to_le_bytes());
    out[EAN_INNER_HEADER_LEN..EAN_INNER_HEADER_LEN + boot_manifest_hash.len()]
        .copy_from_slice(boot_manifest_hash);
    let mut cursor = payload_offset as usize;
    for obj in img4_objects {
        out[cursor..cursor + obj.len()].copy_from_slice(obj);
        cursor += obj.len();
    }
    Ok(out)
}

fn primary_snapshot(
    components: &[VerifiedComponent],
    capacity: Option<u64>,
) -> Result<NandSnapshotBundle> {
    let mut images = Vec::new();
    for c in components.iter().filter(|c| {
        matches!(
            c.role,
            ComponentRole::PrimaryBoot | ComponentRole::SecondaryBoot
        )
    }) {
        let Some(bytes) = c.stitched_img4.as_deref() else {
            refuse!("missing personalized NAND object");
        };
        if images.len() >= NAND_DESC_MAX_IMAGES {
            refuse!("too many NAND images")
        }
        images.push(((images.len() + 1) as u8, bytes));
    }
    build_nand_snapshot(&images, capacity)
}

/// Build the PCIe NAND (`0x0e`) combined image stream (each image padded to
/// 16 KiB) and the 4 KiB-padded v1 host snapshot descriptor (272-byte structure).
pub fn build_nand_snapshot(
    images: &[(u8, &[u8])],
    namespace_bytes: Option<u64>,
) -> Result<NandSnapshotBundle> {
    if images.is_empty() {
        refuse!("cannot build a PCIe NAND snapshot with zero firmware images");
    }
    if images.len() > NAND_DESC_MAX_IMAGES {
        refuse!(
            "PCIe NAND snapshot has {} images, exceeding the {NAND_DESC_MAX_IMAGES}-entry descriptor limit",
            images.len()
        );
    }
    let mut ids = BTreeSet::new();
    let mut payload = Vec::new();
    let mut entries = Vec::with_capacity(images.len());
    for &(snap_id, bytes) in images {
        if snap_id == 0 || !ids.insert(snap_id) {
            refuse!("invalid or duplicate NAND snapshot id {snap_id}");
        }
        if bytes.is_empty() {
            refuse!("empty firmware image for PCIe NAND snapshot id {snap_id}");
        }
        let end = payload
            .len()
            .checked_add(bytes.len())
            .and_then(|len| len.checked_next_multiple_of(NAND_IMAGE_ALIGN))
            .ok_or_else(|| crate::Error::Refused("NAND snapshot size overflow".into()))?;
        if end / NAND_BLOCK_BYTES > usize::from(u16::MAX)
            || namespace_bytes.is_some_and(|limit| end as u64 > limit)
        {
            refuse!("NAND snapshot exceeds the descriptor or ADT namespace capacity");
        }
        let start_block = payload.len() / NAND_BLOCK_BYTES;
        let padded_len = end - payload.len();
        let block_count = padded_len / NAND_BLOCK_BYTES;
        let start_u16 = u16::try_from(start_block)
            .map_err(|_| crate::Error::Refused("NAND snapshot start block exceeds u16".into()))?;
        let count_u16 = u16::try_from(block_count)
            .map_err(|_| crate::Error::Refused("NAND snapshot block count exceeds u16".into()))?;
        payload.extend_from_slice(bytes);
        payload.resize(payload.len() + (padded_len - bytes.len()), 0);
        entries.push(NandSnapEntry {
            snapshot_id: snap_id,
            start_block_4k: start_u16,
            block_count_4k: count_u16,
        });
    }
    let total_blocks = payload.len() / NAND_BLOCK_BYTES;
    let total_u16 = u16::try_from(total_blocks)
        .map_err(|_| crate::Error::Refused("NAND snapshot total blocks exceed u16".into()))?;
    let mut desc = [0u8; NAND_DESC_LEN];
    desc[0..4].copy_from_slice(&1u32.to_le_bytes()); // version = 1
    desc[4..6].copy_from_slice(&total_u16.to_le_bytes());
    desc[8] = entries.len() as u8;
    desc[12..16].copy_from_slice(&0u32.to_le_bytes()); // control = 0
    for (idx, e) in entries.iter().enumerate() {
        let off = 16 + idx * 8;
        desc[off] = e.snapshot_id;
        desc[off + 4..off + 6].copy_from_slice(&e.start_block_4k.to_le_bytes());
        desc[off + 6..off + 8].copy_from_slice(&e.block_count_4k.to_le_bytes());
    }
    Ok(NandSnapshotBundle {
        payload,
        descriptor: desc,
        total_blocks_4k: total_u16,
        entries,
    })
}

fn open_ean_fixture(path: &Path, writable: bool) -> Result<File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let flag = if writable {
        "--stage-ean-image"
    } else {
        "--ean"
    };
    require_regular_file(path, flag)?;
    let file = OpenOptions::new()
        .read(true)
        .write(writable)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || (writable && metadata.nlink() != 1) {
        refuse!("{flag} requires a regular file and refuses hard-linked write targets");
    }
    Ok(file)
}

/// Use the same descriptor for directory, payload and read-back checks.
fn checked_ean_header(file: &mut File, expected: &EanSummary) -> Result<[u8; EAN_HEADER_LEN]> {
    let mut header = [0; EAN_HEADER_LEN];
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut header)?;
    if expected.header_crc_valid != Some(true)
        || sysfw::parse_ean_header(&header).as_ref() != Some(expected)
    {
        refuse!("EAN directory has an invalid CRC-32 or changed after inspection");
    }
    if expected.used_bytes < EAN_HEADER_LEN as u32
        || u64::from(expected.total_bytes) > file.metadata()?.len()
    {
        refuse!("EAN directory size exceeds the fixture or excludes its header");
    }
    Ok(header)
}

/// Stream every referenced extent, including the end padding. A directory
/// checksum alone says nothing about the bytes in either boot slot.
fn checked_ean_digest(file: &mut File, entry: &EanEntry) -> Result<[u8; 48]> {
    let mut hash = crate::hash::Sha384::default();
    let mut crc = 0;
    let mut buf = [0; 16 * 1024];
    let mut remaining = entry.size as usize;
    file.seek(SeekFrom::Start(u64::from(entry.offset)))?;
    while remaining > 0 {
        let n = remaining.min(buf.len());
        file.read_exact(&mut buf[..n])?;
        crc = crc32(crc, &buf[..n]);
        hash.update(&buf[..n]);
        remaining -= n;
    }
    if crc != entry.payload_crc {
        refuse!("EAN payload CRC-32 mismatch for {:?}", entry.key);
    }
    Ok(hash.finish())
}

fn next_ean_generation(current: u32, key: &str) -> Result<u32> {
    if current >= EAN_BUNDLE_GEN_MAX {
        refuse!("EAN {key} generation reached ceiling; refusing destructive reset");
    }
    Ok(current + 1)
}

fn checked_extents(summary: &EanSummary) -> Result<Vec<&EanEntry>> {
    let mut entries: Vec<_> = summary.entries.iter().collect();
    entries.sort_by_key(|entry| entry.offset);
    let mut keys = std::collections::BTreeSet::new();
    let mut end = EAN_HEADER_LEN as u64;
    for entry in &entries {
        let key = entry.key.as_str();
        if !keys.insert(key) {
            refuse!("duplicate EAN directory key {key:?}");
        }
        let entry_end = u64::from(entry.offset) + u64::from(entry.size);
        if u64::from(entry.offset) < end
            || entry.size == 0
            || !entry.offset.is_multiple_of(EAN_HEADER_LEN as u32)
            || entry_end > u64::from(summary.used_bytes)
        {
            refuse!("invalid or overlapping EAN extent for {key:?}");
        }
        end = entry_end;
    }
    Ok(entries)
}

/// Compare only the two IFW inner headers with the recorded SFR ticket. A
/// unique match cannot establish which slot booted. Neither the hash nor
/// unrelated EAN payloads are included in the inventory.
pub(super) fn matching_ifw(
    file: &mut File,
    summary: &EanSummary,
    capacity: u64,
    recorded: &[u8; 48],
) -> Result<Vec<sysfw::IfwHeader>> {
    if summary.header_crc_valid != Some(true) || u64::from(summary.total_bytes) > capacity {
        refuse!("EAN directory checksum or capacity is invalid");
    }
    let mut slots = Vec::new();
    for entry in checked_extents(summary)? {
        if !matches!(entry.key.as_str(), "ifw1" | "ifw2") {
            continue;
        }
        let header = read_ean_inner_header(file, entry.offset, entry.size)?;
        if header.boot_manifest_hash.len() != recorded.len() {
            refuse!("unexpected EAN boot manifest hash size");
        }
        slots.push(sysfw::IfwHeader {
            key: entry.key.clone(),
            generation: header.generation,
            matches_sfr: header.boot_manifest_hash == recorded.as_slice(),
            ticket_digest: header.boot_manifest_hash.try_into().unwrap(),
        });
    }
    let mut readback = [0; EAN_HEADER_LEN];
    file.rewind()?;
    file.read_exact(&mut readback)?;
    if sysfw::parse_ean_header(&readback).as_ref() != Some(summary) {
        refuse!("EAN directory changed while inspecting IFW headers");
    }
    Ok(slots)
}

/// An incomplete or invalid entry must never look like an absent, new slot.
/// Return a digest of the unique matching slot for verification after staging.
fn verified_ean_plan(
    file: &mut File,
    summary: &EanSummary,
    recorded_hash: &[u8; 48],
) -> Result<(EanSlotPlan, [u8; 48])> {
    checked_ean_header(file, summary)?;
    let mut matched = None;
    let mut max_ifw = 0;
    let mut nefw = 0;
    for entry in checked_extents(summary)? {
        let key = entry.key.as_str();
        if !(1..=EAN_BUNDLE_GEN_MAX).contains(&entry.generation) {
            refuse!("invalid EAN directory generation for {key:?}");
        }
        let digest = checked_ean_digest(file, entry)?;
        if !matches!(key, "ifw1" | "ifw2" | "nefw") {
            continue;
        }
        if !entry.size.is_multiple_of(EAN_HEADER_LEN as u32) {
            refuse!("unaligned EAN bundle size for {key:?}");
        }
        next_ean_generation(entry.generation, key)?;
        let header = read_ean_inner_header(file, entry.offset, entry.size)?;
        if header.boot_manifest_hash.len() != recorded_hash.len() {
            refuse!("EAN {key} does not contain a SHA-384 boot manifest hash");
        }
        if key == "nefw" {
            nefw = header.generation;
            continue;
        }
        max_ifw = max_ifw.max(header.generation);
        if header.boot_manifest_hash == recorded_hash.as_slice() {
            if matched.is_some() {
                refuse!("both EAN boot slots match SFR/current. The slot to preserve is ambiguous");
            }
            matched = Some((key, digest));
        }
    }
    let Some((preserve_key, fallback_digest)) = matched else {
        refuse!("no EAN boot slot matches the SFR/current ticket hash");
    };
    let stage_key = if preserve_key == "ifw1" {
        "ifw2"
    } else {
        "ifw1"
    };
    let plan = EanSlotPlan {
        stage_key: stage_key.into(),
        preserve_key: preserve_key.into(),
        swap_to_activate: preserve_key == "ifw1",
        next_ifw_generation: next_ean_generation(max_ifw, "ifw")?,
        next_nefw_generation: next_ean_generation(nefw, "nefw")?,
        reason: format!(
            "{preserve_key} matches the SFR/current ticket hash. Staging into {stage_key} on the copy"
        ),
    };
    Ok((plan, fallback_digest))
}

/// Inspect an EAN fixture image to choose the inactive slot and generations.
fn plan_ean_slots(
    ean_path: Option<&Path>,
    ean_summary: Option<&EanSummary>,
    recorded_hash: Option<&[u8; 48]>,
) -> Result<EanSlotPlan> {
    let (Some(path), Some(summary), Some(hash)) = (ean_path, ean_summary, recorded_hash) else {
        refuse!("EAN planning requires an inspected --ean fixture and SFR/current ticket hash");
    };
    let mut file = open_ean_fixture(path, false)?;
    let (plan, _) = verified_ean_plan(&mut file, summary, hash)?;
    Ok(plan)
}

/// Classify a BuildManifest `Manifest` dictionary entry by its `Info` flags and
/// role name (zero per-chip/board tables).
pub fn classify_component(key: &str, entry: &PlistValue) -> ComponentRole {
    let info_bool = |flag: &str| {
        entry
            .get("Info")
            .and_then(|i| i.get(flag))
            .and_then(PlistValue::as_bool)
            .unwrap_or(false)
    };
    if info_bool("IsFTAB") {
        return ComponentRole::PeripheralFtab;
    }
    if info_bool("IsiBootEANFirmware") {
        return ComponentRole::EanFirmware;
    }
    if info_bool("IsiBootNonEssentialFirmware") {
        return ComponentRole::EanNonEssential;
    }
    if key == "SEP" || key == "RestoreSEP" {
        return ComponentRole::SepFirmware;
    }
    if key == "SEPPatches" || key == "RestoreSEPPatches" {
        return ComponentRole::SepPatches;
    }
    if info_bool("IsFirmwarePayload") || matches!(key, "LLB" | "iBoot" | "iBootData") {
        return ComponentRole::PrimaryBoot;
    }
    if info_bool("IsSecondaryFirmwarePayload") {
        return ComponentRole::SecondaryBoot;
    }
    if matches!(
        key,
        "BaseSystem"
            | "BaseSystemVolume"
            | "Ap,BaseSystemTrustCache"
            | "RestoreTrustCache"
            | "KernelCache"
            | "DeviceTree"
    ) {
        return ComponentRole::SystemRecovery;
    }
    ComponentRole::Other
}

// Unlike the ZIP reader's per-member limit, this budget counts all IM4Ps
// and the copies retained in stitched IMG4s (including the repeated ticket).
const MAX_STAGE_BYTES: u64 = 512 << 20;
const MAX_STAGE_COMPONENTS: usize = 512;
const MAX_MANIFEST_BYTES: u64 = 64 << 20;
const MAX_MANIFEST_ENTRIES: usize = 4096;
const MAX_TICKET_BYTES: u64 = 1 << 20; // Same limit as tss::identity_from_isc.

/// PlistValue::get returns the first matching key. Reject ambiguous inputs
/// before consulting fields that determine what will be staged.
pub(crate) fn unique_dict<'a>(
    v: &'a PlistValue,
    label: &str,
) -> Result<&'a [(String, PlistValue)]> {
    let Some(entries) = v.as_dict() else {
        refuse!("BuildManifest {label} is not a dictionary");
    };
    if entries.len() > MAX_MANIFEST_ENTRIES {
        refuse!("BuildManifest {label} has too many entries");
    }
    let mut keys = BTreeSet::new();
    for (key, _) in entries {
        if !keys.insert(key) {
            refuse!("BuildManifest {label} has duplicate key {key:?}");
        }
    }
    Ok(entries)
}

fn manifest_text<'a>(v: &'a PlistValue, key: &str) -> Result<&'a str> {
    let Some(text) = v.string_at(&[key]) else {
        refuse!("BuildManifest lacks a string {key}");
    };
    if text.is_empty()
        || text.trim() != text
        || text.len() > 512
        || text.chars().any(char::is_control)
    {
        refuse!("BuildManifest has an invalid {key}");
    }
    Ok(text)
}

/// Locate exactly one IPSW or SFR OTA manifest and bind subsequent member
/// lookups to its directory.
pub(crate) fn open_manifest(zip: &Archive) -> Result<(PlistValue, &'static str)> {
    let (entry, prefix) = match (
        zip.entry("BuildManifest.plist"),
        zip.entry("AssetData/boot/BuildManifest.plist"),
    ) {
        (Some(e), None) => (e, ""),
        (None, Some(e)) => (e, "AssetData/boot/"),
        (Some(_), Some(_)) => refuse!("archive contains both IPSW and OTA BuildManifests"),
        (None, None) => refuse!("archive has no IPSW or OTA BuildManifest.plist"),
    };
    if entry.is_symlink() || entry.size > MAX_MANIFEST_BYTES {
        refuse!("archive has a symlink or oversized BuildManifest");
    }
    let raw = zip.read(entry)?;
    let manifest = if prefix.is_empty() {
        plist::parse_any(&raw)?
    } else {
        plist::parse_ota_manifest(&raw)?
    };
    unique_dict(&manifest, "root")?;
    Ok((manifest, prefix))
}

/// Select the unique Update BuildIdentity satisfying all supplied selectors.
pub(crate) fn select_update_identity<'a>(
    manifest: &'a PlistValue,
    board_chip: Option<(u64, u64)>,
    device_class: Option<&str>,
) -> Result<&'a PlistValue> {
    let Some(ids) = manifest
        .get("BuildIdentities")
        .and_then(PlistValue::as_array)
    else {
        refuse!("BuildManifest has no BuildIdentities");
    };
    if ids.len() > MAX_MANIFEST_ENTRIES {
        refuse!("BuildManifest has too many BuildIdentities");
    }
    let mut selected = None;
    let mut os_update = None;
    for id in ids {
        unique_dict(id, "BuildIdentity")?;
        let Some(info) = id.get("Info") else {
            continue;
        };
        unique_dict(info, "BuildIdentity.Info")?;
        if info.string_at(&["RestoreBehavior"]) != Some("Update") {
            continue;
        }
        let class = manifest_text(info, "DeviceClass")?;
        if device_class.is_some_and(|dc| !class.eq_ignore_ascii_case(dc)) {
            continue;
        }
        let board = parse_u64(manifest_text(id, "ApBoardID")?, "ApBoardID")?;
        let chip = parse_u64(manifest_text(id, "ApChipID")?, "ApChipID")?;
        if board_chip.is_some_and(|hw| hw != (board, chip)) {
            continue;
        }
        // Apple's Mac OTA includes two Update identities for a single
        // board. Never choose by array position or by the word Update
        // alone. An OS-only identity cannot supply the SFR boot pair.
        if info.string_at(&["Variant"]) == Some("macOS Customer Software Update") {
            let Some(entries) = id.get("Manifest") else {
                refuse!("missing OS Update manifest")
            };
            unique_dict(entries, "OS Update manifest")?;
            if entries.get("LLB").is_some()
                || entries.get("ANS").is_some()
                || os_update.replace((board, chip, class)).is_some()
            {
                refuse!("ambiguous or conflicting OS-only Update identity");
            }
            continue;
        }
        if selected.replace(id).is_some() {
            refuse!(
                "archive has multiple matching Update BuildIdentities; narrow with --isc or --board-id/--chip-id/--device-class"
            );
        }
    }
    let selected = selected.ok_or_else(|| {
        crate::Error::Refused(
            "archive has no matching Update BuildIdentity for the target hardware".into(),
        )
    })?;
    if let Some((board, chip, class)) = os_update {
        let Some(entries) = selected.get("Manifest") else {
            refuse!("missing SFR Update manifest")
        };
        unique_dict(entries, "SFR Update manifest")?;
        if selected.string_at(&["Info", "Variant"]) != Some("Customer Software Update")
            || selected.string_at(&["Info", "DeviceClass"]) != Some(class)
            || parse_u64(manifest_text(selected, "ApBoardID")?, "ApBoardID")? != board
            || parse_u64(manifest_text(selected, "ApChipID")?, "ApChipID")? != chip
            || ["LLB", "ANS", "SEP"]
                .iter()
                .any(|k| entries.get(k).is_none())
        {
            refuse!("mismatched macOS and SFR Update identities");
        }
    }
    Ok(selected)
}

/// The cache and offline stage must select and validate the same Update image.
struct UpdateIdentity<'a> {
    id: &'a PlistValue,
    entries: &'a PlistValue,
    device_class: String,
    variant: String,
    board_id: u64,
    chip_id: u64,
    security_domain: u64,
}

fn checked_update<'a>(
    manifest: &'a PlistValue,
    board_chip: Option<(u64, u64)>,
    requested_class: Option<&str>,
    facts: &Facts,
) -> Result<UpdateIdentity<'a>> {
    let ipsw_build = manifest_text(manifest, "ProductBuildVersion")?;
    if let Some(product) = facts
        .adt_storage
        .as_ref()
        .and_then(|a| a.product.as_deref())
        && let Some(models) = manifest.get("SupportedProductTypes")
        && !models
            .as_array()
            .is_some_and(|v| v.iter().any(|m| m.as_str() == Some(product)))
    {
        refuse!("BuildManifest does not support the ADT product");
    }
    let adt_class = facts
        .adt_storage
        .as_ref()
        .and_then(|a| a.device_class.as_deref());
    if let (Some(explicit), Some(adt)) = (requested_class, adt_class)
        && !explicit.eq_ignore_ascii_case(adt)
    {
        refuse!("--device-class contradicts ADT");
    }
    let id = select_update_identity(manifest, board_chip, requested_class.or(adt_class))?;
    let board_id = parse_u64(manifest_text(id, "ApBoardID")?, "ApBoardID")?;
    let chip_id = parse_u64(manifest_text(id, "ApChipID")?, "ApChipID")?;
    let security_domain = parse_u64(manifest_text(id, "ApSecurityDomain")?, "ApSecurityDomain")?;
    if let Some(isc) = &facts.isc_identity
        && isc.security_domain != security_domain
    {
        refuse!("Update ApSecurityDomain does not match iSCPreboot SFR/current");
    }
    let Some(info) = id.get("Info") else {
        refuse!("Update BuildIdentity lacks Info");
    };
    let device_class = manifest_text(info, "DeviceClass")?.to_string();
    let variant = manifest_text(info, "Variant")?.to_string();
    if info.get("BuildNumber").is_some() && manifest_text(info, "BuildNumber")? != ipsw_build {
        refuse!("Update BuildIdentity BuildNumber disagrees with ProductBuildVersion");
    }
    if let Some((_, board)) = &facts.soc_board
        && let Some(class_board) = device_class.strip_suffix("ap")
        && !class_board.eq_ignore_ascii_case(board)
    {
        refuse!("Update DeviceClass disagrees with the booted board");
    }
    let Some(entries) = id.get("Manifest") else {
        refuse!("Update BuildIdentity has no Manifest dictionary");
    };
    Ok(UpdateIdentity {
        id,
        entries,
        device_class,
        variant,
        board_id,
        chip_id,
        security_domain,
    })
}

pub(super) fn check_download_payloads(
    zip: &Archive,
    manifest: &PlistValue,
    pair: (u64, u64),
    facts: &Facts,
    selection: Selection,
) -> Result<(usize, JsonValue)> {
    let update = checked_update(manifest, Some(pair), None, facts)?;
    let count =
        verify_components(zip, "", update.entries, None, selection != Selection::Core)?.len();
    let packages = selection.inspect(zip, "", update.entries)?;
    Ok((count, JsonValue::Object(packages.reports)))
}

/// Verify identity and property types only. No live nonce or authorization is
/// available in an offline rehearsal, including when an iSC image is supplied.
pub(crate) fn verify_stage_ticket(
    bytes: &[u8],
    board: u64,
    chip: u64,
    domain: u64,
    isc: Option<&IscIdentity>,
) -> Result<Manifest> {
    let (ticket, ecid) = tss::verify_ticket(
        bytes,
        board,
        chip,
        Some(domain),
        isc.map(|id| id.ecid),
        None,
        None,
    )?;
    if ecid == 0 {
        refuse!("--apticket has a zero ECID");
    }
    for (key, expected) in [
        ("CPRO", isc.map(|id| id.production_mode)),
        ("CSEC", isc.map(|id| id.security_mode)),
    ] {
        let Some(mode) = ticket.property(key).and_then(image4::Value::bool) else {
            refuse!("--apticket lacks a boolean {key} property");
        };
        if expected.is_some_and(|v| v != mode) {
            refuse!("--apticket {key} does not match iSCPreboot SFR/current");
        }
    }
    Ok(ticket)
}

fn read_stage_ticket(path: &Path) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    bundle::open_regular(path, MAX_TICKET_BYTES)?
        .take(MAX_TICKET_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_TICKET_BYTES {
        refuse!("--apticket exceeds {MAX_TICKET_BYTES} bytes");
    }
    Ok(bytes)
}

fn charge_member(remaining: &mut u64, size: u64, ticket_len: Option<usize>) -> Result<()> {
    let cost = match ticket_len {
        Some(len) => size.saturating_mul(2).saturating_add(len as u64),
        None => size,
    };
    *remaining = remaining.checked_sub(cost).ok_or_else(|| {
        crate::Error::Refused("aggregate staging payload size exceeds the memory limit".into())
    })?;
    Ok(())
}

fn validate_component_info(key: &str, entry: &PlistValue) -> Result<ComponentRole> {
    unique_dict(entry, key)?;
    if let Some(info) = entry.get("Info") {
        unique_dict(info, "component Info")?;
        for flag in [
            "IsFTAB",
            "IsFUDFirmware",
            "IsiBootEANFirmware",
            "IsiBootNonEssentialFirmware",
            "IsFirmwarePayload",
            "IsSecondaryFirmwarePayload",
        ] {
            if info.get(flag).is_some_and(|v| v.as_bool().is_none()) {
                refuse!("BuildManifest {key:?} has a non-boolean Info.{flag}");
            }
        }
        if info.get("IsiBootEANFirmware").and_then(PlistValue::as_bool) == Some(true)
            && info
                .get("IsiBootNonEssentialFirmware")
                .and_then(PlistValue::as_bool)
                == Some(true)
        {
            refuse!("BuildManifest {key:?} has conflicting EAN roles");
        }
    }
    let role = classify_component(key, entry);
    if matches!(key, "LLB" | "iBoot" | "iBootData") && !role.requires_im4p_payload()
        || matches!(key, "SEP" | "RestoreSEP") && role != ComponentRole::SepFirmware
        || matches!(key, "SEPPatches" | "RestoreSEPPatches") && role != ComponentRole::SepPatches
    {
        refuse!("BuildManifest {key:?} has conflicting firmware roles");
    }
    Ok(role)
}

fn verify_components(
    zip: &Archive,
    prefix: &str,
    manifest: &PlistValue,
    ticket: Option<(&Manifest, &[u8])>,
    include_fud: bool,
) -> Result<Vec<VerifiedComponent>> {
    let entries = unique_dict(manifest, "Update Manifest")?;
    let mut components = Vec::new();
    let mut tags = BTreeSet::new();
    let mut remaining = MAX_STAGE_BYTES;
    for (key, entry) in entries {
        let mut role = validate_component_info(key, entry)?;
        // This flag also covers filesystem metadata, trust caches and
        // restore-only assets. Only opt in to Update firmware IM4Ps here.
        if include_fud
            && role == ComponentRole::Other
            && !key.starts_with("Restore")
            && !key.contains(",Restore")
            && let Some(info) = entry.get("Info")
            && info.get("IsFUDFirmware").and_then(PlistValue::as_bool) == Some(true)
            && info
                .string_at(&["Path"])
                .is_some_and(|p| p.starts_with("Firmware/") && p.ends_with(".im4p"))
        {
            role = ComponentRole::FirmwareUpdate;
        }
        if !role.requires_im4p_payload() {
            continue;
        }
        // Restore and Update variants can share a path but use different
        // IMG4 tags and digests. Restore-only components cannot replace SEP.
        if matches!(key.as_str(), "RestoreSEP" | "RestoreSEPPatches") {
            continue;
        }
        if components.len() >= MAX_STAGE_COMPONENTS {
            refuse!("Update BuildIdentity exceeds {MAX_STAGE_COMPONENTS} firmware components");
        }
        bundle::component_name(key)?;
        let Some(info) = entry.get("Info") else {
            refuse!("BuildManifest component {key:?} lacks Info");
        };
        let rel = manifest_text(info, "Path")?;
        if rel.contains('\\') || rel.split('/').any(|part| matches!(part, "" | "." | "..")) {
            refuse!("BuildManifest component {key:?} has an invalid Info.Path");
        }
        let Some(expected) = entry
            .get("Digest")
            .and_then(PlistValue::as_data)
            .filter(|d| d.len() == 48)
        else {
            refuse!("BuildManifest component {key:?} lacks a SHA-384 Digest");
        };
        let archive_path = format!("{prefix}{rel}");
        let Some(member) = zip.entry(&archive_path) else {
            refuse!("archive is missing required member {archive_path:?} ({key:?})");
        };
        if member.is_symlink() || member.is_dir() {
            refuse!("archive member {archive_path:?} is not a regular payload");
        }
        charge_member(
            &mut remaining,
            member.size,
            ticket.map(|(_, raw)| raw.len()),
        )?;
        let mut raw_bytes = zip.read(member)?;
        let im4p = Im4p::parse(&raw_bytes).map_err(|e| {
            crate::Error::Refused(format!(
                "member {archive_path:?} ({key}) is not a valid IM4P: {e}"
            ))
        })?;
        if im4p.payload.is_empty() || !im4p.kind.iter().all(u8::is_ascii_graphic) {
            refuse!("member {archive_path:?} has an empty IM4P payload or invalid type");
        }
        let tag: [u8; 4] = match info.get("Img4PayloadType") {
            None => im4p.kind,
            Some(value) => value
                .as_str()
                .filter(|s| s.as_bytes().iter().all(u8::is_ascii_graphic))
                .and_then(|s| s.as_bytes().try_into().ok())
                .ok_or_else(|| crate::Error::Refused(format!("{key}: bad Info.Img4PayloadType")))?,
        };
        let tag_str = std::str::from_utf8(&tag)
            .map_err(|_| crate::Error::Refused(format!("{key}: invalid IM4P tag")))?;
        if !tags.insert(tag) {
            refuse!("duplicate staged IM4P tag {tag_str:?} for {key:?}");
        }
        // Match firmware::plan_ipsw and tss::build_boot_dir. Both digests cover
        // the complete IM4P under its effective tag, as does the stitched IMG4.
        if tag != im4p.kind {
            raw_bytes = im4p.with_tag(tag);
        }
        let digest = sha384(&raw_bytes);
        if digest.as_slice() != expected {
            refuse!("SHA-384 digest mismatch for {key:?} ({archive_path}) against BuildManifest");
        }
        let stitched_img4 = if let Some((ticket, bytes)) = ticket {
            let Some(signed_digest) = ticket.digest(tag_str) else {
                refuse!("--apticket lacks DGST for {key:?} (tag {tag_str:?})");
            };
            if signed_digest != digest.as_slice() {
                refuse!("--apticket digest mismatch for {key:?} (tag {tag_str:?})");
            }
            let stitched = stitch_img4(&raw_bytes, bytes)?;
            let parsed = Img4::parse(&stitched)?;
            if parsed.im4p.raw != raw_bytes.as_slice() || parsed.im4m != bytes {
                refuse!("stitched IMG4 round-trip verification failed for {key:?}");
            }
            Some(stitched)
        } else {
            None
        };
        components.push(VerifiedComponent {
            manifest_key: key.clone(),
            role,
            archive_path,
            tag: Some(tag),
            raw_bytes,
            ticket_digest_checked: stitched_img4.is_some(),
            stitched_img4,
            sha384_hex: hex(&digest),
            manifest_digest_checked: true,
        });
    }
    for role in [ComponentRole::PrimaryBoot, ComponentRole::SepFirmware] {
        if !components.iter().any(|c| c.role == role) {
            refuse!(
                "Update BuildIdentity lacks required {} firmware",
                role.as_str()
            );
        }
    }
    Ok(components)
}

/// Verify and prepare all system firmware staging artifacts without mutating
/// any live hardware.
pub fn prepare_stage(args: &StageArgs) -> Result<PreparedStage> {
    if args.layout_from.is_some()
        && (args.adt.is_some()
            || args.ean.is_some()
            || args.isc.is_some()
            || args.disk.is_some()
            || (args.apticket.is_some() && args.selection == Selection::Core)
            || args.allow_same_version
            || args.current.is_none()
            || args.ipsw.contains("://"))
    {
        return Err(crate::Error::Usage("--layout-from needs --current and a local IPSW without fixtures or a same-version override. Add --include-fud or --include-peripherals for a ticket".into()));
    }
    for (source, destination, flag) in [
        (&args.isc, &args.stage_isc_image, "--isc"),
        (&args.ean, &args.stage_ean_image, "--ean"),
    ] {
        if let Some(image) = destination {
            require_regular_file(image, flag)?;
            if Some(image) != source.as_ref() {
                refuse!("fixture staging requires the same image as {flag}");
            }
            if args.apticket.is_none() {
                refuse!("staging fixture images requires --apticket");
            }
        }
    }
    if args.swap_ean && args.stage_ean_image.is_none() {
        refuse!("--swap-ean requires --stage-ean-image");
    }
    if !args.ipsw.contains("://") {
        require_regular_file(Path::new(&args.ipsw), "--ipsw")?;
    }
    let facts = sysfw::collect_facts(
        sysfw::Inputs::Offline,
        args.isc.as_deref(),
        args.adt.as_deref(),
        args.disk.as_deref(),
        args.ean.as_deref(),
    )?;
    let mut prep = prepare_with_facts(args, facts)?;
    if let Some(path) = &args.layout_from {
        layout::bind(&mut prep, path)?;
    }
    Ok(prep)
}

/// Match the exact installed release to independently read IPSW members.
/// No use of the current ticket to prepare or sign a different build.
pub(super) fn verify_installed(
    facts: &Facts,
    path: &str,
    wanted: (&str, &str),
    nor: &sysfw::nor::Report,
    selection: Selection,
) -> Result<JsonValue> {
    require_regular_file(Path::new(path), "--ipsw")?;
    if !facts
        .sfr
        .as_ref()
        .is_some_and(|v| (v.version.as_str(), v.build.as_str()) == wanted)
    {
        refuse!("reference requires the installed SFR version and build");
    }
    let prep = prepare_with_facts(
        &StageArgs {
            ipsw: path.into(),
            target: Some(wanted.0.into()),
            allow_same_version: true,
            selection,
            ..StageArgs::default()
        },
        facts.clone(),
    )?;
    if (prep.ipsw_version.as_str(), prep.ipsw_build.as_str()) != wanted {
        refuse!("reference IPSW does not match the exact installed release");
    }
    let Some(metadata) = &prep.metadata else {
        refuse!("reference IPSW must include the complete release metadata");
    };
    let plan = build_plan_json(&prep, &[]);
    if plan.str_field("expected_iboot").is_none()
        || plan.str_field("expected_iboot") != facts.chosen_iboot1.as_deref()
    {
        refuse!("reference LLB disagrees with running iBoot1");
    }
    let mut result = nor.reference(&prep.components, &metadata.files)?;
    let coverage = nor.coverage(&prep.components, &prep.unselected, &prep.ota_boot)?;
    if let Some(req) = &prep.ota_requirements {
        nor.check_ota_ticket(&plan)?;
        result
            .as_object_mut()
            .unwrap()
            .insert("ota_ticket_requirements".into(), req.clone());
    }
    result
        .as_object_mut()
        .unwrap()
        .insert("manifest_coverage".into(), coverage);
    Ok(result)
}

/// Verify a local candidate against a read-only inventory. A supplied
/// ticket is checked in memory. This path cannot request one, publish
/// a bundle or open a device for writing.
pub(super) fn preview_upgrade(
    facts: &Facts,
    path: &str,
    target: Option<&str>,
    build: Option<&str>,
    nor: Option<&sysfw::nor::Report>,
    selection: Selection,
    apticket: Option<&Path>,
) -> Result<JsonValue> {
    require_regular_file(Path::new(path), "--ipsw")?;
    if facts.system_firmware().is_none() {
        refuse!("cannot check a candidate without an installed system firmware version");
    }
    if apticket.is_some()
        && (nor.is_none()
            || facts.isc_identity.is_none()
            || facts.boot_sfr_match() != Some(true)
            || selection == Selection::Core)
    {
        refuse!(
            "a supplied update ticket requires a measured SFR identity and expanded firmware selection"
        );
    }
    let args = StageArgs {
        ipsw: path.into(),
        selection,
        apticket: apticket.map(Path::to_owned),
        target: target.map(str::to_owned),
        ..StageArgs::default()
    };
    let mut prep = prepare_with_facts(&args, facts.clone())?;
    if target.is_some_and(|v| v != prep.ipsw_version) || build.is_some_and(|b| b != prep.ipsw_build)
    {
        refuse!("candidate does not match the requested release");
    }
    let mut plan = build_plan_json(&prep, &[]);
    if let Some(report) = nor {
        let Some(iboot) = plan.str_field("expected_iboot") else {
            refuse!("NOR candidate has no recognizable LLB version");
        };
        let boot_version = |name: &str| crate::firmware::parse_iboot_version(name);
        let current = facts.chosen_iboot1.as_deref().and_then(boot_version);
        let expected = boot_version(iboot);
        if !matches!((current,expected),(Some(a),Some(b)) if !sysfw::iboot_lt(&b,&a)) {
            refuse!(
                "candidate boot firmware is older than the running iBoot1 or cannot be compared"
            );
        }
        let coverage = report.candidate(&prep.components)?;
        if let Some(measured) = report.measured(facts)? {
            let projection = layout::project(&measured, &plan)?;
            if prep.personalized {
                layout::assemble(&mut prep, &projection)?;
                plan.as_object_mut().unwrap().insert(
                    "supplied_ticket_matches_device".into(),
                    JsonValue::Bool(true),
                );
            }
            plan.as_object_mut()
                .unwrap()
                .insert("storage_projection".into(), projection);
        }
        plan.as_object_mut()
            .unwrap()
            .insert("storage_comparison".into(), coverage);
    }
    Ok(plan)
}

fn prepare_with_facts(args: &StageArgs, facts: Facts) -> Result<PreparedStage> {
    let target_floor = args.target.as_deref().unwrap_or(DEFAULT_TARGET).to_string();
    if !sysfw::is_version(&target_floor) {
        refuse!("--target {target_floor:?} is not a version such as 27.2");
    }

    facts.require_complete_inputs()?;
    if facts
        .sfr
        .as_ref()
        .is_some_and(|r| !sysfw::is_version(&r.version))
        || (args.isc.is_some() && facts.sfr.is_none())
    {
        refuse!("cannot check downgrade against an invalid SFR/current version");
    }
    let verdict = facts.verdict(&target_floor);

    if facts.has_pending_sfr_proposed() {
        refuse!(
            "iSCPreboot already has {} pending entries in SFR/proposed ({}); resolve or archive the interrupted staging before starting another",
            facts.sfr_proposed.len(),
            facts.sfr_proposed.join(", ")
        );
    }
    if verdict == Verdict::Inconsistent {
        refuse!(
            "system firmware state is INCONSISTENT (iSCPreboot SFR/current and running /chosen disagree); resolve before staging"
        );
    }
    if let Some(RecoveryContainer::Absent) = facts.recovery_container {
        refuse!(
            "the target disk has no RecoveryOSContainer (Apple_APFS_Recovery); system recoveryOS cannot be staged without one"
        );
    }

    let explicit_board = args
        .board_id
        .as_deref()
        .map(|s| parse_u64(s, "--board-id"))
        .transpose()?;
    let explicit_chip = args
        .chip_id
        .as_deref()
        .map(|s| parse_u64(s, "--chip-id"))
        .transpose()?;
    if explicit_board.is_some() != explicit_chip.is_some() {
        refuse!("--board-id and --chip-id must be given together");
    }
    let board_chip = match (facts.identity, explicit_board, explicit_chip) {
        (Some((ib, ic)), Some(eb), Some(ec)) => {
            if (ib, ic) != (eb, ec) {
                refuse!(
                    "--board-id/--chip-id ({eb:#x}/{ec:#x}) disagree with iSCPreboot SFR/current ({ib:#x}/{ic:#x})"
                );
            }
            Some((ib, ic))
        }
        (Some(pair), None, None) => Some(pair),
        (None, Some(b), Some(c)) => Some((b, c)),
        (None, None, None) => None,
        _ => unreachable!(),
    };
    if board_chip.is_none()
        && args.device_class.is_none()
        && facts
            .adt_storage
            .as_ref()
            .and_then(|a| a.device_class.as_ref())
            .is_none()
    {
        refuse!(
            "cannot identify target Mac: give --isc <iSCPreboot> or --board-id/--chip-id (or --device-class)"
        );
    }

    let src = source::open(&args.ipsw)?;
    let zip = Archive::open(src)?;
    let (manifest, prefix) = open_manifest(&zip)?;
    let ipsw_version = manifest_text(&manifest, "ProductVersion")?.to_string();
    let ipsw_build = manifest_text(&manifest, "ProductBuildVersion")?.to_string();
    if !crate::sysfw_health::build(&ipsw_build) {
        refuse!("archive has an invalid ProductBuildVersion");
    }
    if !sysfw::is_version(&ipsw_version) {
        refuse!("archive ProductVersion {ipsw_version:?} is not a valid version");
    }
    if version_gt(&target_floor, &ipsw_version) {
        refuse!(
            "archive macOS {ipsw_version} ({ipsw_build}) is older than --target {target_floor}"
        );
    }
    if let Some(current) = args.current.as_deref() {
        if !sysfw::is_version(current) {
            return Err(crate::Error::Usage(
                "--current requires a dotted version".into(),
            ));
        }
        if facts.system_firmware().is_some_and(|s| s != current) {
            refuse!("--current disagrees with SFR/current");
        }
    }
    if let Some(current) = facts.system_firmware().or(args.current.as_deref()) {
        if version_gt(current, &ipsw_version) {
            refuse!(
                "refusing system firmware downgrade: installed {current} > archive {ipsw_version} ({ipsw_build})"
            );
        }
        if !version_gt(&ipsw_version, current) && !args.allow_same_version {
            refuse!(
                "installed system firmware {current} already meets archive {ipsw_version} ({ipsw_build}); pass --allow-same-version for same-version rehearsal"
            );
        }
    }

    let update = checked_update(&manifest, board_chip, args.device_class.as_deref(), &facts)?;
    let UpdateIdentity {
        id,
        device_class,
        variant,
        board_id,
        chip_id,
        security_domain,
        entries,
    } = update;
    let restore_long_version = if id.get("Ap,OSLongVersion").is_some() {
        Some(manifest_text(id, "Ap,OSLongVersion")?.to_string())
    } else if manifest.get("RestoreVersion").is_some() {
        Some(manifest_text(&manifest, "RestoreVersion")?.to_string())
    } else {
        None
    };

    let apticket_bytes = args
        .apticket
        .as_deref()
        .map(read_stage_ticket)
        .transpose()?;
    // Only a real inspection or a layout rehearsal can enter the measured
    // ticket path. A saved report can never supply the live device identity.
    let live = facts.boot_sfr_match() == Some(true);
    let measured = live || args.layout_from.is_some();
    let checked_signer = match args.signer_sha256.as_ref() {
        pin if pin.is_some() || (measured && apticket_bytes.is_some()) => {
            let Some(bytes) = apticket_bytes.as_deref() else {
                refuse!("a pinned signer requires --apticket")
            };
            let signer = image4::signature::check(bytes, pin)?;
            if measured && !image4::signature::is_pinned(&signer) {
                refuse!("unrecognized signing certificate for a measured J313 ticket");
            }
            if live {
                layout::refuse_installed_ticket(&facts, &sha384(bytes))?;
            }
            Some(signer)
        }
        _ => None,
    };
    let parsed_ticket = apticket_bytes
        .as_deref()
        .map(|bytes| {
            verify_stage_ticket(
                bytes,
                board_id,
                chip_id,
                security_domain,
                facts.isc_identity.as_ref(),
            )
        })
        .transpose()?;
    let components = verify_components(
        &zip,
        prefix,
        entries,
        parsed_ticket.as_ref().zip(apticket_bytes.as_deref()),
        args.selection != Selection::Core,
    )?;
    let (ota_boot, ota_requirements) = if prefix == "AssetData/boot/"
        && variant == "Customer Software Update"
        && device_class == "j313ap"
        && args.selection != Selection::Core
    {
        let files = archive::check_ota(&zip, entries, &components, parsed_ticket.as_ref())?;
        let requirements = ota::requirements(entries, &components, &files)?;
        (files, Some(requirements))
    } else {
        (BTreeMap::new(), None)
    };
    let peripherals = args.selection.inspect(&zip, prefix, entries)?;
    let metadata = metadata::load(
        &zip,
        prefix,
        &ipsw_version,
        &ipsw_build,
        restore_long_version.as_deref(),
        &components,
    )?;
    let boot_manifest_hash = apticket_bytes.as_deref().map(sha384);

    // Plan EAN A/B slot selection using the recorded SFR ticket hash and optional EAN image.
    let ean_slot_plan = args
        .ean
        .as_deref()
        .map(|path| {
            plan_ean_slots(
                Some(path),
                facts.ean_summary.as_ref(),
                facts.sfr_ticket_sha384.as_ref(),
            )
        })
        .transpose()?;

    // Build personalized EAN and backend-specific payloads when a ticket is present.
    let mut ean_ifw_bundle = None;
    let mut ean_nefw_bundle = None;
    let mut nand_snapshot = None;
    let mut nor_regions = Vec::new();

    if let (Some(bmh), Some(plan)) = (&boot_manifest_hash, &ean_slot_plan) {
        let layout = match (
            args.ean.as_deref(),
            facts.ean_summary.as_ref(),
            facts.sfr_ticket_sha384.as_ref(),
        ) {
            (Some(path), Some(summary), Some(hash)) => (path, summary, hash),
            _ => refuse!("missing installed EAN layout"),
        };
        let bundle = |key: &str, role, generation| -> Result<Option<Vec<u8>>> {
            let objects = ordered_fixture_ean(&components, role, key, layout)?;
            if objects.is_empty() {
                return Ok(None);
            }
            Ok(Some(build_ean_inner_bundle(generation, bmh, &objects)?))
        };
        ean_ifw_bundle = bundle(
            &plan.preserve_key,
            ComponentRole::EanFirmware,
            plan.next_ifw_generation,
        )?;
        ean_nefw_bundle = bundle(
            "nefw",
            ComponentRole::EanNonEssential,
            plan.next_nefw_generation,
        )?;
    }

    if let Some(adt) = &facts.adt_storage {
        if let (Some(ean), Some(ns)) = (&facts.ean_summary, adt.namespace_by_kind(ANS_NS_EAN))
            && u64::from(ean.total_bytes) > ns.bytes()
        {
            refuse!("EAN image is larger than the ADT namespace");
        }
        match adt.boot_backend() {
            BootBackend::PcieNand {
                fw_bytes,
                combined_images,
                ..
            } => {
                if apticket_bytes.is_some() && (fw_bytes.is_none() || !combined_images) {
                    refuse!(
                        "a NAND fixture needs a known 0x0e capacity and combined-image support in the ADT"
                    );
                }
                if apticket_bytes.is_some() {
                    nand_snapshot = Some(primary_snapshot(&components, fw_bytes)?);
                }
            }
            BootBackend::SpiNor(fw) => {
                let j313 = nor::is_j313(&device_class, board_id, chip_id)?;
                if j313
                    && (adt.nor_regions != sysfw::nor::J313_REGIONS
                        || !fw.has_syscfg
                        || !fw.has_anvram)
                {
                    refuse!("unexpected J313 NOR layout");
                }
                nor::check_size(j313, fw.bytes, &components)?;
                nor_regions = adt.nor_regions.clone();
            }
            BootBackend::Unknown => {}
        }
    }

    if args.stage_ean_image.is_some() && ean_ifw_bundle.is_none() {
        refuse!("staging EAN requires personalized IsiBootEANFirmware");
    }
    if args.stage_isc_image.is_some() && facts.isc_identity.is_none() {
        refuse!("staging iSCPreboot requires an existing device identity");
    }
    let mut selected: BTreeSet<_> = components.iter().map(|c| c.manifest_key.as_str()).collect();
    for key in peripherals.reports.keys() {
        if !selected.insert(key) {
            refuse!("ambiguous IM4P and peripheral classification for {key}");
        }
    }
    let unselected = unique_dict(entries, "Update Manifest")?
        .iter()
        .filter(|(name, _)| !selected.contains(name.as_str()))
        .map(|(name, entry)| {
            let digest = entry
                .get("Digest")
                .and_then(PlistValue::as_data)
                .filter(|d| matches!(d.len(), 32 | 48))
                .map(<[u8]>::to_vec);
            (name.clone(), digest)
        })
        .collect();
    let prep = PreparedStage {
        measured: None,
        ota_boot,
        ota_requirements,
        peripherals,
        unselected,
        metadata,
        facts,
        verdict,
        target_floor,
        declared_current: args.current.clone(),
        ipsw_version,
        ipsw_build,
        restore_long_version,
        device_class,
        board_id,
        chip_id,
        security_domain,
        variant,
        personalized: apticket_bytes.is_some(),
        boot_manifest_hash,
        apticket_bytes,
        checked_signer,
        components,
        ean_slot_plan,
        ean_ifw_bundle,
        ean_nefw_bundle,
        nand_snapshot,
        nor_regions,
    };
    if prep.ota_requirements.is_some()
        && let Some(signed) = parsed_ticket.as_ref()
    {
        ota::check(&build_plan_json(&prep, &[]), signed)?;
    }
    Ok(prep)
}

/// Build `SystemVersion.plist` XML bytes for `SFR/proposed/`.
fn build_system_version_plist(version: &str, build: &str) -> Vec<u8> {
    plist::to_xml(&PlistValue::Dict(vec![
        (
            "ProductBuildVersion".into(),
            PlistValue::String(build.into()),
        ),
        ("ProductName".into(), PlistValue::String("macOS".into())),
        ("ProductVersion".into(), PlistValue::String(version.into())),
    ]))
}

/// Build `RestoreVersion.plist` XML bytes for `SFR/proposed/`.
fn build_restore_version_plist(version: &str, build: &str, long_version: Option<&str>) -> Vec<u8> {
    let mut dict = vec![
        (
            "ProductBuildVersion".into(),
            PlistValue::String(build.into()),
        ),
        ("ProductVersion".into(), PlistValue::String(version.into())),
    ];
    if let Some(long) = long_version {
        dict.push(("RestoreLongVersion".into(), PlistValue::String(long.into())));
    }
    plist::to_xml(&PlistValue::Dict(dict))
}

/// Collect the exact file set destined for `iSCPreboot/SFR/proposed/`.
fn sfr_proposed_files(prep: &PreparedStage) -> Result<Vec<(String, Vec<u8>)>> {
    let mut out: Vec<(String, Vec<u8>)> = if let Some(metadata) = &prep.metadata {
        metadata
            .files
            .iter()
            .map(|(name, bytes)| ((*name).into(), bytes.clone()))
            .collect()
    } else {
        vec![
            (
                "SystemVersion.plist".into(),
                build_system_version_plist(&prep.ipsw_version, &prep.ipsw_build),
            ),
            (
                "RestoreVersion.plist".into(),
                build_restore_version_plist(
                    &prep.ipsw_version,
                    &prep.ipsw_build,
                    prep.restore_long_version.as_deref(),
                ),
            ),
        ]
    };
    let Some(ticket) = &prep.apticket_bytes else {
        refuse!("an SFR fixture requires a checked ticket");
    };
    out.push(("apticket.der".into(), ticket.clone()));
    for (role, name) in [
        (ComponentRole::SepFirmware, "sep-firmware.img4"),
        (ComponentRole::SepPatches, "sep-patches.img4"),
    ] {
        if let Some(c) = prep.components.iter().find(|c| c.role == role) {
            let Some(bytes) = c.stitched_img4.as_ref() else {
                refuse!("missing personalized {name}");
            };
            out.push((name.into(), bytes.clone()));
        } else if role == ComponentRole::SepFirmware {
            refuse!("SFR proposal requires SEP firmware");
        }
    }
    Ok(out)
}

/// Stage `SFR/proposed/` atomically into a regular-file iSCPreboot APFS image
/// fixture, leaving `SFR/current/` and all LocalPolicy directories untouched,
/// then re-open and verify every written byte.
pub fn stage_isc_image_fixture(
    isc_image: &Path,
    prep: &PreparedStage,
) -> Result<Vec<(String, String)>> {
    require_regular_file(isc_image, "--stage-isc-image")?;
    let files = sfr_proposed_files(prep)?;
    let dev = stub::open_device(isc_image, true)?;
    let cx = Arc::new(Container::open(Arc::clone(&dev))?);
    let mut preboot_oid = None;
    for (_, oid) in cx.volume_slots() {
        let sb = Volume::superblock_of(&cx, oid, cx.xid())?;
        if sb.role() == VolumeRole::PREBOOT && sb.name() == b"iSCPreboot" {
            preboot_oid = Some(oid);
            break;
        }
    }
    let Some(oid) = preboot_oid else {
        refuse!(
            "{}: not an iSCPreboot APFS fixture image (no iSCPreboot volume)",
            isc_image.display()
        );
    };
    let vol = Volume::open(&cx, oid)?;
    if stub::find(&vol, "SFR")?.is_none() {
        refuse!(
            "{}: iSCPreboot fixture has no SFR directory",
            isc_image.display()
        );
    }
    if stub::find(&vol, "SFR/proposed")?.is_some() {
        refuse!(
            "{}: iSCPreboot fixture already has SFR/proposed; refusing to overwrite",
            isc_image.display()
        );
    }
    drop(vol);

    let mut ops = vec![Op::Mkdir {
        path: "SFR/proposed".into(),
    }];
    let mut expected_hashes = Vec::with_capacity(files.len());
    for (name, bytes) in &files {
        let rel = format!("SFR/proposed/{name}");
        expected_hashes.push((rel.clone(), hex(&sha256(bytes))));
        ops.push(Op::Write {
            path: rel,
            content: Content::Bytes(bytes.clone()),
            mode: 0o644,
        });
    }
    let (_, cx_after, _) = edit::apply_volume_as(&dev, &cx, Role::Preboot, oid, &ops, ROOT_WHEEL)?;
    drop(cx_after);
    drop(cx);
    drop(dev);

    // Independent read-back verification.
    let verify_dev = stub::open_device(isc_image, false)?;
    let verify_cx = Arc::new(Container::open(verify_dev)?);
    let verify_vol = Volume::open(&verify_cx, oid)?;
    for (rel, want_sha) in &expected_hashes {
        let Some(node) = stub::find(&verify_vol, rel)? else {
            refuse!("read-back verification failed: {rel} missing after APFS commit");
        };
        let got = stub::read(&verify_vol, &node, 64 << 20)?;
        let got_sha = hex(&sha256(&got));
        if &got_sha != want_sha {
            refuse!("read-back SHA-256 mismatch for {rel}: expected {want_sha}, got {got_sha}");
        }
    }
    Ok(expected_hashes)
}

/// Encode an EAN v1 4 KiB directory header with fresh CRC-32/ISO-HDLC at `0xffc`.
pub fn encode_ean_header(
    total_bytes: u32,
    used_bytes: u32,
    entries: &[EanEntry],
) -> Result<[u8; EAN_HEADER_LEN]> {
    if entries.len() > EAN_MAX_ENTRIES {
        refuse!("EAN directory exceeds {EAN_MAX_ENTRIES} entries");
    }
    let mut hdr = [0u8; EAN_HEADER_LEN];
    hdr[0..4].copy_from_slice(&1u32.to_le_bytes());
    hdr[4..8].copy_from_slice(&EAN_MAGIC.to_le_bytes());
    hdr[8..12].copy_from_slice(&(entries.len() as u32).to_le_bytes());
    hdr[12..16].copy_from_slice(&total_bytes.to_le_bytes());
    hdr[16..20].copy_from_slice(&used_bytes.to_le_bytes());
    for (i, e) in entries.iter().enumerate() {
        let kb = e.key.as_bytes();
        if kb.len() != 4 || !kb.iter().all(|b| b.is_ascii_graphic()) {
            refuse!("invalid 4-character EAN key {:?}", e.key);
        }
        let off = EAN_DIR_OFFSET + i * EAN_ENTRY_LEN;
        hdr[off..off + 4].copy_from_slice(&[kb[3], kb[2], kb[1], kb[0]]);
        hdr[off + 4..off + 8].copy_from_slice(&e.offset.to_le_bytes());
        hdr[off + 8..off + 12].copy_from_slice(&e.size.to_le_bytes());
        hdr[off + 12..off + 16].copy_from_slice(&e.generation.to_le_bytes());
        hdr[off + 16..off + 20].copy_from_slice(&e.payload_crc.to_le_bytes());
    }
    let header_crc = crc32(0, &hdr[..EAN_CRC_OFFSET]);
    hdr[EAN_CRC_OFFSET..EAN_CRC_OFFSET + 4].copy_from_slice(&header_crc.to_le_bytes());
    Ok(hdr)
}

/// Verify that the generated bundle still contains the exact personalized
/// objects used in the plan, in order, followed only by its alignment padding.
fn check_ean_replacement(
    prep: &PreparedStage,
    role: ComponentRole,
    generation: u32,
    ticket_hash: &[u8; 48],
    bundle: &[u8],
) -> Result<()> {
    let Some(header) = parse_ean_inner_header(bundle) else {
        refuse!("malformed staged {} bundle", role.as_str());
    };
    if header.generation != generation
        || header.boot_manifest_hash != ticket_hash.as_slice()
        || header.hash_offset != EAN_INNER_HEADER_LEN as u32
        || header.payload_offset != (EAN_INNER_HEADER_LEN + ticket_hash.len()) as u32
        || bundle[20..EAN_INNER_HEADER_LEN].iter().any(|&b| b != 0)
        || !bundle.len().is_multiple_of(EAN_HEADER_LEN)
    {
        refuse!(
            "staged {} bundle does not match the EAN plan",
            role.as_str()
        );
    }
    let mut remaining = &bundle[header.payload_offset as usize..];
    let mut objects = 0;
    for component in prep.components.iter().filter(|c| c.role == role) {
        let Some(img4) = component
            .stitched_img4
            .as_deref()
            .filter(|obj| !obj.is_empty())
        else {
            refuse!("missing personalized IMG4 for {:?}", component.manifest_key);
        };
        remaining = remaining.strip_prefix(img4).ok_or_else(|| {
            crate::Error::Refused(format!(
                "EAN payload differs for {:?}",
                component.manifest_key
            ))
        })?;
        objects += 1;
    }
    if objects == 0 || remaining.len() >= EAN_HEADER_LEN || remaining.iter().any(|&b| b != 0) {
        refuse!(
            "missing payload or invalid padding for staged {}",
            role.as_str()
        );
    }
    Ok(())
}

/// Stage an inactive IFW bundle and optional NEFW into a regular-file fixture.
/// Validate the full replacement layout before writing either payload. Leave
/// every old extent intact until the new directory is ready to publish.
pub fn stage_ean_image_fixture(
    ean_image: &Path,
    prep: &PreparedStage,
    swap_keys: bool,
) -> Result<EanSummary> {
    let (Some(summary), Some(recorded_hash)) = (
        prep.facts.ean_summary.as_ref(),
        prep.facts.sfr_ticket_sha384.as_ref(),
    ) else {
        refuse!("EAN staging requires an inspected fixture and SFR/current ticket hash");
    };
    let (Some(ifw), Some(ticket), Some(ticket_hash)) = (
        prep.ean_ifw_bundle.as_deref(),
        prep.apticket_bytes.as_deref(),
        prep.boot_manifest_hash.as_ref(),
    ) else {
        refuse!(
            "--stage-ean-image requires a personalized --apticket and IsiBootEANFirmware payload"
        );
    };
    if !prep.personalized || sha384(ticket) != *ticket_hash || ticket_hash == recorded_hash {
        refuse!("EAN staging requires a checked ticket distinct from SFR/current");
    }

    let mut file = open_ean_fixture(ean_image, true)?;
    let (plan, fallback_digest) = verified_ean_plan(&mut file, summary, recorded_hash)?;
    if prep.ean_slot_plan.as_ref() != Some(&plan) {
        refuse!("EAN slot plan no longer matches the target fixture");
    }

    let mut bundles = vec![(
        plan.stage_key.as_str(),
        ComponentRole::EanFirmware,
        plan.next_ifw_generation,
        ifw,
    )];
    if let Some(nefw) = prep.ean_nefw_bundle.as_deref() {
        bundles.push((
            "nefw",
            ComponentRole::EanNonEssential,
            plan.next_nefw_generation,
            nefw,
        ));
    } else if prep
        .components
        .iter()
        .any(|c| c.role == ComponentRole::EanNonEssential)
    {
        refuse!("missing prepared EAN nefw bundle");
    }

    let mut entries = summary.entries.clone();
    let mut used_bytes = u64::from(summary.used_bytes);
    let mut writes = Vec::new();
    for (key, role, generation, payload) in bundles {
        check_ean_replacement(prep, role, generation, ticket_hash, payload)?;
        let size = u32::try_from(payload.len())
            .map_err(|_| crate::Error::Refused("EAN payload exceeds u32".into()))?;
        let block = EAN_HEADER_LEN as u64;
        let offset = used_bytes.div_ceil(block) * block;
        used_bytes = offset + u64::from(size);
        if used_bytes > u64::from(summary.total_bytes) {
            refuse!(
                "EAN fixture has insufficient free space for {key:?} ({size} bytes at {offset:#x})"
            );
        }
        // Directory generations and inner bundle generations are independent.
        // The two IFW keys can swap, so advance past either prior generation.
        let previous = summary
            .entries
            .iter()
            .filter(|e| {
                if key == "nefw" {
                    e.key == "nefw"
                } else {
                    matches!(e.key.as_str(), "ifw1" | "ifw2")
                }
            })
            .map(|e| e.generation)
            .max()
            .unwrap_or(0);
        let entry = EanEntry {
            key: key.into(),
            offset: offset as u32,
            size,
            generation: next_ean_generation(previous, key)?,
            payload_crc: crc32(0, payload),
        };
        if let Some(old) = entries.iter_mut().find(|e| e.key == key) {
            *old = entry.clone();
        } else {
            entries.push(entry.clone());
        }
        writes.push((entry, payload));
    }

    let swap = swap_keys && plan.swap_to_activate;
    if swap {
        for entry in &mut entries {
            match entry.key.as_str() {
                "ifw1" => entry.key = "ifw2".into(),
                "ifw2" => entry.key = "ifw1".into(),
                _ => {}
            }
        }
    }

    // Keep opaque header fields and per-entry reserved words intact.
    let encoded = encode_ean_header(summary.total_bytes, used_bytes as u32, &entries)?;
    let mut header = checked_ean_header(&mut file, summary)?;
    header[..20].copy_from_slice(&encoded[..20]);
    for i in 0..entries.len() {
        let off = EAN_DIR_OFFSET + i * EAN_ENTRY_LEN;
        let len = if i < summary.entries.len() {
            20
        } else {
            EAN_ENTRY_LEN
        };
        header[off..off + len].copy_from_slice(&encoded[off..off + len]);
    }
    let crc = crc32(0, &header[..EAN_CRC_OFFSET]);
    header[EAN_CRC_OFFSET..].copy_from_slice(&crc.to_le_bytes());

    for (entry, payload) in &writes {
        file.seek(SeekFrom::Start(u64::from(entry.offset)))?;
        file.write_all(payload)?;
    }
    file.sync_all()?;
    for (entry, payload) in &writes {
        if checked_ean_digest(&mut file, entry)? != sha384(payload) {
            return Err(crate::Error::Verify(format!(
                "EAN payload differs for {:?}",
                entry.key
            )));
        }
    }

    file.seek(SeekFrom::Start(0))?;
    file.write_all(&header)?;
    file.sync_all()?;
    let mut readback = [0; EAN_HEADER_LEN];
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut readback)?;
    let after = sysfw::parse_ean_header(&readback)
        .ok_or_else(|| crate::Error::Verify("unreadable staged EAN directory".into()))?;
    if readback != header || after.header_crc_valid != Some(true) || after.entries != entries {
        return Err(crate::Error::Verify(
            "staged EAN directory differs from plan".into(),
        ));
    }
    let fallback_key = if swap {
        "ifw2"
    } else {
        plan.preserve_key.as_str()
    };
    let fallback = after
        .entries
        .iter()
        .find(|e| e.key == fallback_key)
        .ok_or_else(|| crate::Error::Verify("missing EAN fallback".into()))?;
    if checked_ean_digest(&mut file, fallback)? != fallback_digest {
        return Err(crate::Error::Verify(
            "preserved EAN fallback changed".into(),
        ));
    }
    Ok(after)
}

fn build_plan_json(prep: &PreparedStage, receipts: &[(String, String, usize)]) -> JsonValue {
    let mut root = BTreeMap::new();
    root.insert("schema_version".into(), JsonValue::Int(1));
    root.insert("live_commit_ready".into(), JsonValue::Bool(false));
    root.insert("action".into(), JsonValue::Str("stage".into()));
    root.insert(
        "peripheral_checks".into(),
        JsonValue::Object(prep.peripherals.reports.clone()),
    );
    root.insert(
        "unselected_manifest_keys".into(),
        JsonValue::Array(
            prep.unselected
                .iter()
                .map(|(k, _)| JsonValue::Str(k.clone()))
                .collect(),
        ),
    );
    root.insert(
        "ipsw_metadata".into(),
        JsonValue::Bool(prep.metadata.is_some()),
    );
    if let Some(req) = &prep.ota_requirements {
        root.insert("ota_ticket_requirements".into(), req.clone());
    }
    if !prep.ota_boot.is_empty() {
        let extra = prep
            .ota_boot
            .iter()
            .map(|(tag, (key, digest))| {
                (
                    tag.clone(),
                    JsonValue::Object(BTreeMap::from([
                        ("key".into(), JsonValue::Str(key.clone())),
                        ("sha384".into(), JsonValue::Str(hex(digest))),
                    ])),
                )
            })
            .collect();
        root.insert("additional_ota_objects".into(), JsonValue::Object(extra));
    }
    if let Some(metadata) = &prep.metadata {
        root.insert(
            "declared_boot_paths".into(),
            JsonValue::Object(metadata.paths.clone()),
        );
    }
    root.insert(
        "verdict".into(),
        JsonValue::Str(prep.verdict.label().into()),
    );
    root.insert("hardware_writes".into(), JsonValue::Bool(false));
    root.insert("published".into(), JsonValue::Bool(!receipts.is_empty()));
    root.insert(
        "installed".into(),
        prep.facts
            .system_firmware()
            .map_or(JsonValue::Null, |s| JsonValue::Str(s.into())),
    );
    if let Some(llb) = prep.components.iter().find(|c| c.manifest_key == "LLB")
        && let Ok(im4p) = Im4p::parse(&llb.raw_bytes)
        && let Ok(description) = std::str::from_utf8(im4p.description)
        && let Some(v) = description.split_ascii_whitespace().next()
        && crate::sysfw_health::iboot(v)
    {
        root.insert("expected_iboot".into(), JsonValue::Str(v.to_string()));
    }
    root.insert(
        "target_floor".into(),
        JsonValue::Str(prep.target_floor.clone()),
    );
    root.insert(
        "ipsw_version".into(),
        JsonValue::Str(prep.ipsw_version.clone()),
    );
    root.insert("ipsw_build".into(), JsonValue::Str(prep.ipsw_build.clone()));
    root.insert(
        "device_class".into(),
        JsonValue::Str(prep.device_class.clone()),
    );
    root.insert("variant".into(), JsonValue::Str(prep.variant.clone()));
    root.insert(
        "board_id".into(),
        JsonValue::Str(format!("{:#x}", prep.board_id)),
    );
    root.insert(
        "chip_id".into(),
        JsonValue::Str(format!("{:#x}", prep.chip_id)),
    );
    root.insert(
        "security_domain".into(),
        JsonValue::Str(format!("{:#x}", prep.security_domain)),
    );
    root.insert(
        "ticket_digests_checked".into(),
        JsonValue::Bool(prep.personalized),
    );
    if let Some(hash) = prep.checked_signer {
        root.insert("checked_signer_sha256".into(), JsonValue::Str(hex(&hash)));
        if let Some(ticket) = prep.apticket_bytes.as_deref()
            && image4::signature::is_pinned(&hash)
        {
            root.insert(
                "supplied_ticket_sha256".into(),
                JsonValue::Str(hex(&sha256(ticket))),
            );
            root.insert(
                "supplied_ticket_bytes".into(),
                JsonValue::Int(ticket.len() as i64),
            );
            root.insert("nonce_freshness_verified".into(), JsonValue::Bool(false));
        }
    }
    root.insert("apple_signature_verified".into(), JsonValue::Bool(false));
    root.insert("installation_authorized".into(), JsonValue::Bool(false));
    root.insert(
        "declared_current".into(),
        prep.declared_current
            .as_ref()
            .map_or(JsonValue::Null, |s| JsonValue::Str(s.clone())),
    );
    root.insert(
        "exit_code".into(),
        JsonValue::Int(i64::from(prep.verdict.code())),
    );

    let backend_str = match prep.facts.adt_storage.as_ref().map(|a| a.boot_backend()) {
        _ if prep.measured.is_some() => "spi-nor",
        Some(BootBackend::PcieNand { .. }) => "pcie-nand",
        Some(BootBackend::SpiNor(_)) => "spi-nor",
        _ => "unknown",
    };
    root.insert("boot_backend".into(), JsonValue::Str(backend_str.into()));

    if let Some((measured, projection)) = &prep.measured {
        root.insert("reported_layout".into(), measured.clone());
        root.insert("storage_projection".into(), projection.clone());
    }

    if let Some(plan) = &prep.ean_slot_plan {
        let mut ean_obj = BTreeMap::new();
        ean_obj.insert("stage_key".into(), JsonValue::Str(plan.stage_key.clone()));
        ean_obj.insert(
            "preserve_key".into(),
            JsonValue::Str(plan.preserve_key.clone()),
        );
        ean_obj.insert(
            "swap_to_activate".into(),
            JsonValue::Bool(plan.swap_to_activate),
        );
        ean_obj.insert(
            "next_ifw_generation".into(),
            JsonValue::Int(i64::from(plan.next_ifw_generation)),
        );
        ean_obj.insert(
            "next_nefw_generation".into(),
            JsonValue::Int(i64::from(plan.next_nefw_generation)),
        );
        if let Some(adt) = &prep.facts.adt_storage
            && let Some(ns) = adt.namespace_by_kind(ANS_NS_EAN)
        {
            ean_obj.insert("adt_nsid".into(), JsonValue::Int(i64::from(ns.nsid)));
        }
        root.insert("ean_plan".into(), JsonValue::Object(ean_obj));
    }

    if let Some(nand) = &prep.nand_snapshot {
        let mut nand_obj = BTreeMap::new();
        nand_obj.insert(
            "total_blocks_4k".into(),
            JsonValue::Int(i64::from(nand.total_blocks_4k)),
        );
        nand_obj.insert(
            "payload_bytes".into(),
            JsonValue::Int(nand.payload.len() as i64),
        );
        nand_obj.insert(
            "image_count".into(),
            JsonValue::Int(nand.entries.len() as i64),
        );
        root.insert("nand_snapshot".into(), JsonValue::Object(nand_obj));
    }

    if !prep.nor_regions.is_empty() {
        let regs: Vec<JsonValue> = prep
            .nor_regions
            .iter()
            .map(|r| {
                let mut m = BTreeMap::new();
                m.insert("start".into(), JsonValue::Str(format!("{:#x}", r.start)));
                m.insert("size".into(), JsonValue::Int(i64::from(r.size)));
                JsonValue::Object(m)
            })
            .collect();
        root.insert("nor_regions".into(), JsonValue::Array(regs));
        if prep.device_class.eq_ignore_ascii_case("j313ap") {
            root.insert("nor_slot_model".into(), nor::slot_model());
        }
    }

    let comp_arr: Vec<JsonValue> = prep
        .components
        .iter()
        .map(|c| {
            let mut m = BTreeMap::new();
            m.insert("key".into(), JsonValue::Str(c.manifest_key.clone()));
            m.insert("role".into(), JsonValue::Str(c.role.as_str().into()));
            m.insert(
                "archive_path".into(),
                JsonValue::Str(c.archive_path.clone()),
            );
            if let Some(tag) = c.tag {
                m.insert(
                    "im4p_tag".into(),
                    JsonValue::Str(String::from_utf8_lossy(&tag).into_owned()),
                );
            }
            m.insert("raw_bytes".into(), JsonValue::Int(c.raw_bytes.len() as i64));
            m.insert(
                "manifest_digest_ok".into(),
                JsonValue::Bool(c.manifest_digest_checked),
            );
            m.insert(
                "ticket_digest_ok".into(),
                JsonValue::Bool(c.ticket_digest_checked),
            );
            m.insert("sha384".into(), JsonValue::Str(c.sha384_hex.clone()));
            JsonValue::Object(m)
        })
        .collect();
    root.insert("components".into(), JsonValue::Array(comp_arr));

    let art_arr: Vec<JsonValue> = receipts
        .iter()
        .map(|(rel, hash, len)| {
            let mut m = BTreeMap::new();
            m.insert("path".into(), JsonValue::Str(rel.clone()));
            m.insert("bytes".into(), JsonValue::Int(*len as i64));
            m.insert("sha256".into(), JsonValue::Str(hash.clone()));
            JsonValue::Object(m)
        })
        .collect();
    root.insert("artifacts".into(), JsonValue::Array(art_arr));

    let mut unmet = open_live_commit_gates(&prep.facts);
    if prep.measured.is_some() {
        unmet[0] = "M2a-storage: Reported J313 SPI NOR layout only. No verified live NOR and EAN transaction.";
    }
    let gates: Vec<JsonValue> = unmet
        .iter()
        .map(|g| JsonValue::Str((*g).to_string()))
        .collect();
    root.insert("open_live_commit_gates".into(), JsonValue::Array(gates));

    JsonValue::Object(root)
}

pub fn print_stage_summary(prep: &PreparedStage) {
    println!("sysfw stage (prototype; live hardware writes refused)");
    println!(
        "  target IPSW: macOS {} ({})  class {}  variant {:?}",
        prep.ipsw_version, prep.ipsw_build, prep.device_class, prep.variant
    );
    println!(
        "  hardware identity: board {:#x}  chip {:#x}  sdom {:#x}",
        prep.board_id, prep.chip_id, prep.security_domain
    );
    match prep.facts.adt_storage.as_ref().map(|a| a.boot_backend()) {
        Some(BootBackend::PcieNand {
            fw_nsid,
            fw_bytes,
            combined_images,
        }) => {
            println!(
                "  boot backend (ADT): pcie-nand (nsid {:?}, {:?} bytes, combined_images={combined_images})",
                fw_nsid, fw_bytes
            );
        }
        Some(BootBackend::SpiNor(fw)) => {
            println!(
                "  boot backend (ADT): spi-nor ({} disjoint firmware regions, {} bytes; syscfg={}, anvram={})",
                fw.regions, fw.bytes, fw.has_syscfg, fw.has_anvram
            );
        }
        Some(BootBackend::Unknown) => {
            println!("  boot backend (ADT): unknown, no populated firmware map")
        }
        None if prep.measured.is_some() => println!("  Reported boot backend is J313 SPI NOR"),
        None => println!("  boot backend (ADT): not provided (--adt)"),
    }
    if let Some((_, projection)) = &prep.measured {
        println!(
            "  Estimated sizes from the supplied report\n{}",
            projection.to_pretty_string()
        );
    }
    if let Some(plan) = &prep.ean_slot_plan {
        println!(
            "  EAN A/B plan: stage -> {} (preserve {}, swap_to_activate={}, next ifw gen={}, next nefw gen={})",
            plan.stage_key,
            plan.preserve_key,
            plan.swap_to_activate,
            plan.next_ifw_generation,
            plan.next_nefw_generation
        );
        println!("  EAN A/B reason: {}", plan.reason);
    }
    println!(
        "  personalization: {}",
        if prep.personalized {
            "IM4M identity and payload digests matched. Apple signature and freshness unverified"
        } else {
            "IM4Ps checked against BuildManifest only. No --apticket supplied"
        }
    );
    println!("  verified firmware payloads ({}):", prep.components.len());
    for c in &prep.components {
        let tag = c
            .tag
            .as_ref()
            .map(|t| String::from_utf8_lossy(t).into_owned())
            .unwrap_or_else(|| "?".into());
        println!(
            "    - {:16} [{}] tag={} {} bytes manifest_dgst={} ticket_dgst={}",
            c.manifest_key,
            c.role.as_str(),
            tag,
            c.raw_bytes.len(),
            c.manifest_digest_checked,
            c.ticket_digest_checked
        );
    }
    if let Some(ifw) = &prep.ean_ifw_bundle {
        println!(
            "  staged EAN ifw bundle: {} bytes (4 KiB aligned)",
            ifw.len()
        );
    }
    if let Some(nefw) = &prep.ean_nefw_bundle {
        println!(
            "  staged EAN nefw bundle: {} bytes (4 KiB aligned)",
            nefw.len()
        );
    }
    if let Some(nand) = &prep.nand_snapshot {
        println!(
            "  staged PCIe NAND 0x0e snapshot: {} images, {} 4 KiB blocks ({} bytes) + 4 KiB v1 descriptor",
            nand.entries.len(),
            nand.total_blocks_4k,
            nand.payload.len()
        );
    }
    println!("  open gates before live Mac writes:");
    for gate in open_live_commit_gates(&prep.facts) {
        println!("    - {gate}");
    }
}

/// The CLI only ever publishes regular-file copies in one new directory.
/// All preflight work completes before creating the private scratch tree.
pub fn run_report(args: &StageArgs, json: bool) -> Result<Verdict> {
    if args.output.is_none() && (args.stage_isc_image.is_some() || args.stage_ean_image.is_some()) {
        return Err(crate::Error::Usage(
            "staging image copies requires a new --output directory".into(),
        ));
    }
    let prep = prepare_stage(args)?;
    let plan = match args.output.as_deref() {
        Some(out) => bundle::publish(out, args, &prep)?,
        None => build_plan_json(&prep, &[]),
    };
    if json {
        println!("{}", plan.to_pretty_string());
    } else {
        sysfw::print_status(&prep.facts, &prep.target_floor);
        print_stage_summary(&prep);
        if let Some(dir) = &args.output {
            println!("  Verified rehearsal published in {}", dir.display());
            println!("  Input images unchanged");
        }
    }
    Ok(prep.verdict)
}

#[cfg(test)]
fn run(args: &StageArgs) -> Result<Verdict> {
    run_report(args, false)
}

#[cfg(test)]
mod tests;
