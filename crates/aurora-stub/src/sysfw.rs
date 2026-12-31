// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! System firmware inventory and read-only plans. The SFR record in
//! iSCPreboot identifies the installed firmware. The boot handoff under
//! `/chosen` can explicitly name the running version or abbreviate it.
//! Inventory, exact boot verification and OS qualification are separate.
//!
//! The Apple device tree describes primary boot storage (SPI NOR or ANS
//! namespace type `0x0e`) and auxiliary EAN (`0x0d`). A Linux partition
//! name alone cannot identify a writable slot. Explicit snapshots and image
//! files are kept separate from the running host's hardware.

use std::io::Read;
use std::path::Path;
#[cfg(test)]
use std::path::PathBuf;
use std::sync::Arc;

use apfuse_fs::{Container, Volume};

use crate::error::{Result, refuse};
use crate::firmware::{parse_iboot_version, parse_version_parts, version_gt};
use crate::plist::{self, Value};
use crate::stub;

#[cfg(target_os = "linux")]
mod phram;
pub(super) mod nor;
pub(super) mod recovery;

/// The macOS release every fleet stub is pinned to; the default `--target`.
/// A version policy, not a hardware gate: any Mac below it gets the same plan.
pub const DEFAULT_TARGET: &str = "27.2";

/// Exit status of `sysfw status` when the firmware is below the target.
pub const EXIT_BELOW: u8 = 3;
/// Exit status when no source names the system firmware version.
pub const EXIT_UNKNOWN: u8 = 4;
/// Exit status when iSCPreboot and the running system disagree.
pub const EXIT_INCONSISTENT: u8 = 5;

/// Default read-only ADT path exported by `drivers/soc/apple/adt-sysfs.c`.
pub const DEFAULT_ADT_PATH: &str = "/sys/firmware/apple/adt";

/// ANS NVMe namespace kind from ADT `/arm-io/ans/namespaces`.
pub const ANS_NS_EAN: u32 = 0x0d;
pub const ANS_NS_FW_BOOT: u32 = 0x0e;

/// One entry from ADT `/arm-io/ans/namespaces` (12-byte LE tuple).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnsNamespace {
    pub nsid: u32,
    pub kind: u32,
    /// Namespace size in 4 KiB blocks (0 for the main storage namespace).
    pub blocks_4k: u32,
}

impl AnsNamespace {
    pub fn bytes(self) -> u64 {
        u64::from(self.blocks_4k) * 4096
    }
}

/// Boot-firmware storage backend selected purely from ADT properties.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootBackend {
    /// `/defaults/pcie-nand-boot-supported` is present; iBoot1/LLB lives in
    /// the ANS `0x0e` namespace rather than SPI NOR.
    PcieNand {
        fw_nsid: Option<u32>,
        fw_bytes: Option<u64>,
        combined_images: bool,
    },
    /// `/defaults/pcie-nand-boot-supported` is absent and `spinor/firmware`
    /// defines one or more firmware regions. No active slot is implied.
    SpiNor(NorFirmware),
    /// ADT did not expose enough properties to classify the backend.
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NorFirmware {
    pub regions: usize,
    pub bytes: u64,
    pub has_syscfg: bool,
    pub has_anvram: bool,
}

/// One validated `(start, size)` byte extent from ADT `spinor/firmware`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NorRegion {
    pub start: u32,
    pub size: u32,
}

/// Boot-firmware storage facts parsed from a binary Apple Device Tree.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdtStorage {
    /// The SFR ticket measured for this boot, distinct from the OS boot
    /// manifest. Only compare it from a live tree and never export the value.
    pub(crate) boot_sfr_hash: Option<[u8; 48]>,
    /// Optional identifiers from the Apple device tree, never a qualification.
    pub device_class: Option<String>,
    pub product: Option<String>,
    pub pcie_nand_boot: bool,
    pub snap_has_combined_images: bool,
    pub ean_storage_present: bool,
    pub nor_firmware: Option<NorFirmware>,
    pub nor_regions: Vec<NorRegion>,
    pub ans_namespaces: Vec<AnsNamespace>,
}

impl AdtStorage {
    pub fn boot_backend(&self) -> BootBackend {
        if self.pcie_nand_boot {
            let fw = self.namespace_by_kind(ANS_NS_FW_BOOT);
            BootBackend::PcieNand {
                fw_nsid: fw.map(|n| n.nsid),
                fw_bytes: fw.map(|n| n.bytes()),
                combined_images: self.snap_has_combined_images,
            }
        } else if let Some(fw) = self.nor_firmware {
            BootBackend::SpiNor(fw)
        } else {
            BootBackend::Unknown
        }
    }

    pub fn namespace_by_kind(&self, kind: u32) -> Option<AnsNamespace> {
        self.ans_namespaces.iter().copied().find(|n| n.kind == kind)
    }
}

/// One key directory entry from an ANS EAN (`0x0d`) namespace header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EanEntry {
    pub key: String,
    pub offset: u32,
    pub size: u32,
    pub generation: u32,
    pub payload_crc: u32,
}

/// Read-only summary of an ANS EAN (`0x0d`) superblock and key directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EanSummary {
    pub version: u32,
    pub total_bytes: u32,
    pub used_bytes: u32,
    pub entries: Vec<EanEntry>,
    /// Stored CRC-32/ISO-HDLC at header offset `0xffc` when a full 4 KiB block was parsed.
    pub header_crc: Option<u32>,
    /// Whether `header_crc` matches `crc32(header[..0xffc])`.
    pub header_crc_valid: Option<bool>,
}

/// A header comparison with the recorded ticket, never proof of activation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IfwHeader {
    pub key: String,
    pub generation: u32,
    pub matches_sfr: bool,
    pub(super) ticket_digest: [u8; 48],
}

/// A release record: `ProductVersion` and `ProductBuildVersion`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub version: String,
    pub build: String,
}

/// One MTD partition of the SPI NOR, from sysfs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mtd {
    pub dev: String,
    pub name: String,
    pub size: u64,
    pub writable: bool,
}

/// Everything `status` reports.
#[derive(Clone, Debug, Default)]
pub struct Facts {
    pub chosen_conflict: bool,
    /// Board and SoC from the Linux device tree, when available.
    pub soc_board: Option<(String, String)>,
    pub chosen_system_fw: Option<String>,
    pub chosen_iboot1: Option<String>,
    pub chosen_os_fw: Option<String>,
    pub chosen_iboot2: Option<String>,
    pub sfr: Option<Release>,
    /// Prior system firmware fallback record (`SFR/fallback/SystemVersion.plist`).
    pub sfr_fallback: Option<Release>,
    /// Even an empty or incompletely created proposal needs investigation.
    pub sfr_proposed_present: bool,
    /// Entries present under `SFR/proposed/` (indicates pending or interrupted staging).
    pub sfr_proposed: Vec<String>,
    pub system_recovery: Vec<Release>,
    /// `(board, chip)` from `SFR/current/apticket.der`.
    pub identity: Option<(u64, u64)>,
    /// Full hardware identity from `SFR/current/apticket.der`.
    pub isc_identity: Option<crate::tss::IscIdentity>,
    /// SHA-384 of the recorded ticket. It cannot prove which slot actually booted.
    pub sfr_ticket_sha384: Option<[u8; 48]>,
    pub nor: Vec<Mtd>,
    /// Why iSCPreboot could not be read, when it was named but failed.
    pub isc_error: Option<String>,
    /// The system recoveryOS container, when a disk was named (`--disk`).
    pub recovery_container: Option<RecoveryContainer>,
    /// Why the disk's GPT could not be read, when it was named but failed.
    pub disk_error: Option<String>,
    /// Boot-firmware storage backend and ANS namespaces from the ADT.
    pub adt_storage: Option<AdtStorage>,
    pub adt_source: Option<&'static str>,
    /// Why an explicitly named `--adt` could not be read or parsed.
    pub adt_error: Option<String>,
    /// Matched Linux block device name for the ANS `0x0e` FW/Boot namespace.
    pub fw_block_dev: Option<String>,
    /// Matched Linux block device name for the ANS `0x0d` EAN namespace.
    pub ean_block_dev: Option<String>,
    /// Read-only EAN superblock + key summary from `ean_block_dev`.
    pub ean_summary: Option<EanSummary>,
    /// Why EAN header read/parse failed when the block device was found.
    pub ean_error: Option<String>,
    pub ifw_headers: Vec<IfwHeader>,
    pub ifw_error: Option<String>,
}

/// Whether the disk has the partition Apple's restore writes the system
/// recoveryOS into.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryContainer {
    Present { number: u32, bytes: u64 },
    Absent,
}

/// GPT type of the system recoveryOS container (`Apple_APFS_Recovery`,
/// 52637672-7900-11AA-AA11-00306543ECAC), in GPT wire byte order.
const RECOVERY_CONTAINER_TYPE: [u8; 16] = [
    0x72, 0x76, 0x63, 0x52, 0x00, 0x79, 0xaa, 0x11, 0xaa, 0x11, 0x00, 0x30, 0x65, 0x43, 0xec, 0xac,
];

/// Find the recoveryOS container in the GPT of `disk`: a regular file is
/// scanned as a disk image, a block device with its logical sector size from
/// sysfs. Opened read only.
pub fn read_recovery_container(disk: &Path) -> Result<RecoveryContainer> {
    let dev = Arc::new(apfuse_fs::FileDevice::open(disk, true)?);
    let map = if std::fs::metadata(disk)?.is_file() {
        apfuse_fs::partition::Gpt::read_image(dev)?
    } else {
        read_block_gpt(dev, disk)?
    };
    let Some(map) = map else {
        refuse!(
            "{} has no GPT; name the whole disk, not a partition",
            disk.display()
        );
    };
    Ok(recovery_container_of(
        map.partitions()
            .iter()
            .map(|p| (p.number, p.type_guid, p.length)),
    ))
}

/// The first `(number, type GUID, length in bytes)` entry of the
/// recoveryOS container type.
pub fn recovery_container_of(
    entries: impl IntoIterator<Item = (u32, [u8; 16], u64)>,
) -> RecoveryContainer {
    entries
        .into_iter()
        .find(|(_, ty, _)| *ty == RECOVERY_CONTAINER_TYPE)
        .map_or(RecoveryContainer::Absent, |(number, _, bytes)| {
            RecoveryContainer::Present { number, bytes }
        })
}

#[cfg(target_os = "linux")]
fn read_block_gpt(
    dev: Arc<apfuse_fs::FileDevice>,
    disk: &Path,
) -> Result<Option<apfuse_fs::partition::Gpt>> {
    Ok(apfuse_fs::partition::Gpt::read_disk(
        dev,
        logical_sector_size(disk)?,
    )?)
}

#[cfg(not(target_os = "linux"))]
fn read_block_gpt(
    _dev: Arc<apfuse_fs::FileDevice>,
    disk: &Path,
) -> Result<Option<apfuse_fs::partition::Gpt>> {
    refuse!(
        "{}: block devices are read on Linux only; give a disk image",
        disk.display()
    )
}

#[cfg(target_os = "linux")]
fn logical_sector_size(disk: &Path) -> Result<usize> {
    let canon = std::fs::canonicalize(disk)?;
    let name = canon.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
        crate::error::Error::Usage(format!("{}: not a disk name", disk.display()))
    })?;
    let sysfs = Path::new("/sys/class/block").join(name);
    if sysfs.join("partition").exists() {
        refuse!(
            "{} is a partition; name the whole disk (e.g. /dev/nvme0n1)",
            disk.display()
        );
    }
    match read_string(&sysfs.join("queue"), "logical_block_size").and_then(|s| s.parse().ok()) {
        Some(n) => Ok(n),
        None => refuse!("{}: no logical sector size in sysfs", disk.display()),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Meets,
    Below,
    Unknown,
    /// iSCPreboot's SFR record and the running iBoot1 name different
    /// releases: a firmware update did not finish (seen after a DFU update
    /// that stopped before it wrote the SFR plists).
    Inconsistent,
}

impl Verdict {
    pub fn code(self) -> u8 {
        match self {
            Self::Meets => 0,
            Self::Below => EXIT_BELOW,
            Self::Unknown => EXIT_UNKNOWN,
            Self::Inconsistent => EXIT_INCONSISTENT,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Meets => "meets",
            Self::Below => "below",
            Self::Unknown => "unknown",
            Self::Inconsistent => "inconsistent",
        }
    }
}

impl Facts {
    /// The system firmware version the verdict uses: iSCPreboot first. A
    /// source whose version does not parse (absent `ProductVersion`,
    /// `27.2.unknown`) is skipped, never compared.
    pub fn system_firmware(&self) -> Option<&str> {
        self.sfr
            .as_ref()
            .map(|r| r.version.as_str())
            .filter(|v| is_version(v))
            .or(self.chosen_system_fw.as_deref().filter(|v| is_version(v)))
    }

    pub fn boot_sfr_match(&self) -> Option<bool> {
        if !matches!(self.adt_source, Some("sysfs" | "phram-ro"))
            || self.adt_error.is_some()
            || self.isc_error.is_some()
        {
            return None;
        }
        let boot = self.adt_storage.as_ref()?.boot_sfr_hash?;
        if boot == [0; 48] {
            return None;
        }
        Some(boot == self.sfr_ticket_sha384?)
    }

    pub fn recorded_ifw(&self) -> Option<&IfwHeader> {
        let mut matches = self.ifw_headers.iter().filter(|h| h.matches_sfr);
        let first = matches.next()?;
        matches.next().is_none().then_some(first)
    }

    pub fn has_pending_sfr_proposed(&self) -> bool {
        self.sfr_proposed_present || !self.sfr_proposed.is_empty()
    }

    pub fn verdict(&self, target: &str) -> Verdict {
        if self.has_pending_sfr_proposed()
            || self.sources_disagree()
            || self.chosen_conflict
            || self.boot_sfr_match() == Some(false)
        {
            return Verdict::Inconsistent;
        }
        if self.isc_error.is_some() {
            return Verdict::Unknown;
        }
        match self.system_firmware() {
            None => Verdict::Unknown,
            Some(v) if version_gt(target, v) => Verdict::Below,
            Some(_) => Verdict::Meets,
        }
    }

    /// iSCPreboot and the running system disagree on the version.
    /// `/chosen` may carry fewer components ("27.2" for an SFR of 27.2.1);
    /// that is agreement, not a conflict.
    pub fn sources_disagree(&self) -> bool {
        let (Some(r), Some(c)) = (&self.sfr, &self.chosen_system_fw) else {
            return false;
        };
        match (parse_version_parts(&r.version), parse_version_parts(c)) {
            (Some(a), Some(b)) => {
                let n = a.len().min(b.len());
                a[..n] != b[..n]
            }
            // An unparseable source is reported on its own and not used.
            _ => false,
        }
    }

    /// A partial record may be useful for diagnostics, never for proceeding.
    pub fn require_complete_inputs(&self) -> Result<()> {
        if self.boot_sfr_match() == Some(false) {
            refuse!("booted SFR manifest hash disagrees with SFR/current ticket");
        }
        if self.chosen_conflict {
            refuse!("contradictory properties in /chosen");
        }
        for (name, error) in [
            ("iSCPreboot", &self.isc_error),
            ("ADT", &self.adt_error),
            ("disk", &self.disk_error),
            ("EAN", &self.ean_error),
        ] {
            if let Some(reason) = error {
                refuse!("cannot use incomplete {name} data: {reason}");
            }
        }
        if let Some(ean) = &self.ean_summary
            && ean.header_crc_valid != Some(true)
        {
            refuse!("EAN directory has no valid CRC");
        }
        Ok(())
    }

    /// Whether the running system firmware is confirmed at or above `floor`
    /// for a Stage 1 update.
    ///
    /// Stage 1 publishes `system-fw-version` from its own release table, so a
    /// release newer than that table (macOS 27.3 under Stage 1 b20) reads
    /// `unknown` while `iboot1-version` still names the running iBoot1. Then
    /// the running firmware is confirmed by the boot itself: system firmware
    /// is never older than the OS firmware it boots, so an iBoot1 at least as
    /// new as the running iBoot2 of an OS firmware that meets `floor`, together
    /// with an iSCPreboot release that meets `floor`, confirms it. A numeric
    /// `system-fw-version` is still required to agree with iSCPreboot.
    pub fn running_firmware_meets(&self, floor: &str) -> bool {
        use crate::sysfw_health::iboot;

        if !is_version(floor)
            || self.verdict(floor) != Verdict::Meets
            || self.sfr.as_ref().is_some_and(|r| !is_version(&r.version))
        {
            return false;
        }
        let parse_boot = |v: &Option<String>| {
            v.as_deref()
                .filter(|s| iboot(s))
                .and_then(parse_iboot_version)
        };
        let Some(first) = parse_boot(&self.chosen_iboot1) else {
            return false;
        };
        let second = parse_boot(&self.chosen_iboot2);
        if self.chosen_iboot2.is_some() && second.as_ref().is_none_or(|v| iboot_lt(&first, v)) {
            return false;
        }
        let os = self.chosen_os_fw.as_deref().filter(|v| is_version(v));
        if let (Some(os), Some(system)) = (os, self.system_firmware())
            && version_gt(os, system)
        {
            return false;
        }
        match self.chosen_system_fw.as_deref() {
            // A major/minor handoff cannot confirm an unreported patch.
            Some(v) if is_version(v) => !version_gt(floor, v),
            Some("unknown") => {
                self.sfr.is_some() && second.is_some() && os.is_some_and(|v| !version_gt(floor, v))
            }
            _ => false,
        }
    }

    /// The firmware region of the NOR is exposed writable to Linux.
    pub fn nor_firmware_writable(&self) -> Option<bool> {
        self.nor
            .iter()
            .find(|m| m.name == "firmware")
            .map(|m| m.writable)
    }
}

/// `a` is an older iBoot than `b` (missing components count as zero).
pub(super) fn iboot_lt(a: &[u32], b: &[u32]) -> bool {
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (a.get(i).copied().unwrap_or(0), b.get(i).copied().unwrap_or(0));
        if x != y {
            return x < y;
        }
    }
    false
}

/// Dotted decimal only, such as `27.2` or `27.2.1`.
pub(super) fn is_version(v: &str) -> bool {
    v == v.trim() && parse_version_parts(v).is_some_and(|p| p.len() >= 2 && p[0] != 0)
}

fn read_string(dir: &Path, name: &str) -> Option<String> {
    std::fs::read(dir.join(name))
        .ok()
        .map(|b| {
            String::from_utf8_lossy(&b)
                .trim_end_matches('\0')
                .trim()
                .to_string()
        })
        .filter(|s| !s.is_empty())
}

const CHOSEN_PREFIXES: [&str; 3] = ["aurora,", "asahi,", ""];

/// Aura publishes aurora,* and older boots may use asahi,* or bare names.
/// Contradictory aliases cannot corroborate a release.
pub fn read_chosen(facts: &mut Facts, chosen: &Path) {
    let mut alias = |name: &str| {
        let mut seen = None;
        for prefix in CHOSEN_PREFIXES {
            if let Some(value) = read_string(chosen, &format!("{prefix}{name}")) {
                if seen.as_ref().is_some_and(|s| s != &value) {
                    facts.chosen_conflict = true;
                }
                seen = Some(value);
            }
        }
        seen
    };
    facts.chosen_system_fw = alias("system-fw-version");
    facts.chosen_iboot1 = alias("iboot1-version");
    facts.chosen_os_fw = alias("os-fw-version");
    facts.chosen_iboot2 = alias("iboot2-version");
}

const MAX_ADT: u64 = 16 * 1024 * 1024;
const ADT_MAX_DEPTH: usize = 32;
const ADT_MAX_NODES: usize = 16_384;
const ADT_PROP_NAME_LEN: usize = 32;
const ADT_PROP_HDR_LEN: usize = ADT_PROP_NAME_LEN + 4;
const ADT_LEN_MASK: u32 = 0x7fff_ffff;

fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let slice = data.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes(slice.try_into().ok()?))
}

fn cstr_prefix(bytes: &[u8]) -> &str {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    std::str::from_utf8(&bytes[..end]).unwrap_or("")
}

// One flash can contain several firmware regions plus unrelated factory data.
// Preserve the parent node identity until all of its children have been read.
#[derive(Default)]
struct NorMap {
    parent: Option<usize>,
    firmware: Option<Vec<u8>>,
    syscfg: Option<Vec<u8>>,
    anvram: Option<Vec<u8>>,
}

impl NorMap {
    fn record(&mut self, parent: usize, name: &str, reg: Vec<u8>, repeated: bool) -> Result<()> {
        let field = match name {
            "firmware" => &mut self.firmware,
            "syscfg" => &mut self.syscfg,
            "anvram" => &mut self.anvram,
            _ => return Ok(()),
        };
        if *self.parent.get_or_insert(parent) != parent {
            refuse!("multiple SPI NOR devices describe boot storage");
        }
        if repeated || field.replace(reg).is_some() {
            refuse!("duplicate SPI NOR {name} map");
        }
        Ok(())
    }

    fn finish(self, nand: bool) -> Result<Option<(NorFirmware, Vec<NorRegion>)>> {
        let Some(fw) = self.firmware.as_deref().filter(|b| !b.is_empty()) else {
            return Ok(None);
        };
        if nand {
            refuse!("both PCIe NAND and SPI NOR describe boot firmware");
        }
        let mut ranges = Vec::new();
        let mut fw_regions = Vec::new();
        let mut bytes = 0u64;
        for (role, data) in [
            ("firmware", fw),
            ("syscfg", self.syscfg.as_deref().unwrap_or_default()),
            ("anvram", self.anvram.as_deref().unwrap_or_default()),
        ] {
            if !data.len().is_multiple_of(8) {
                refuse!("invalid SPI NOR {role} map length");
            }
            for pair in data.as_chunks::<8>().0 {
                let start = u32::from_le_bytes(pair[..4].try_into().unwrap());
                let size = u32::from_le_bytes(pair[4..].try_into().unwrap());
                // Inclusive last byte permits a region ending at the address limit.
                let Some(last) = size.checked_sub(1).and_then(|n| start.checked_add(n)) else {
                    refuse!("empty or overflowing SPI NOR {role} region");
                };
                ranges.push((start, last));
                if role == "firmware" {
                    bytes += u64::from(size);
                    fw_regions.push(NorRegion { start, size });
                }
            }
        }
        ranges.sort_unstable();
        if ranges.windows(2).any(|w| w[0].1 >= w[1].0) {
            refuse!("overlapping SPI NOR regions");
        }
        fw_regions.sort_by_key(|r| r.start);
        Ok(Some((
            NorFirmware {
                regions: fw.len() / 8,
                bytes,
                has_syscfg: self.syscfg.is_some_and(|v| !v.is_empty()),
                has_anvram: self.anvram.is_some_and(|v| !v.is_empty()),
            },
            fw_regions,
        )))
    }
}

/// The same bounded traversal handles ordinary files and the phram device.
/// Read headers, then fetch only the values that the storage inventory uses.
/// In particular the raw RAM tree can contain unrelated boot-time data.
struct AdtReader<'a> {
    size: usize,
    read_at: &'a dyn Fn(usize, &mut [u8]) -> std::io::Result<()>,
}

impl AdtReader<'_> {
    fn read(&self, off: usize, bytes: &mut [u8]) -> Result<()> {
        if off
            .checked_add(bytes.len())
            .is_none_or(|end| end > self.size)
        {
            refuse!("truncated ADT at offset {off:#x}");
        }
        (self.read_at)(off, bytes)?;
        Ok(())
    }

    fn value(&self, (off, len): (usize, usize)) -> Result<Vec<u8>> {
        if len > 64 * 1024 {
            refuse!("oversized ADT storage property");
        }
        let mut bytes = vec![0; len];
        self.read(off, &mut bytes)?;
        Ok(bytes)
    }
}

fn walk_adt_node(
    data: &AdtReader<'_>,
    mut off: usize,
    (parent_path, parent_id): (&str, usize),
    depth: usize,
    visited: &mut usize,
    out: &mut AdtStorage,
    nor: &mut NorMap,
) -> Result<usize> {
    // A repeated path can still describe two distinct parent nodes.
    let node_id = off;
    if depth > ADT_MAX_DEPTH {
        refuse!("ADT nesting exceeds {ADT_MAX_DEPTH} levels");
    }
    *visited += 1;
    if *visited > ADT_MAX_NODES {
        refuse!("ADT node count exceeds {ADT_MAX_NODES}");
    }
    let mut header = [0; 8];
    data.read(off, &mut header)?;
    let nprops = u32::from_le_bytes(header[..4].try_into().unwrap());
    let nchildren = u32::from_le_bytes(header[4..].try_into().unwrap());
    if nprops > 4096 || nchildren > 4096 {
        refuse!("excessive ADT node property or child count");
    }
    off += 8;

    let mut node_name: Option<String> = None;
    let mut pcie_nand_prop = false;
    let mut snap_combined_prop = false;
    let mut ean_present_prop = false;
    let mut reg_val = None;
    let mut repeated_reg = false;
    let mut ns_val = None;
    let mut repeated_ns = false;
    let mut boot_hash = None;
    let mut repeated_boot_hash = false;

    for _ in 0..nprops {
        let mut hdr = [0; ADT_PROP_HDR_LEN];
        data.read(off, &mut hdr)?;
        let prop_name = cstr_prefix(&hdr[..ADT_PROP_NAME_LEN]);
        let plen = (u32::from_le_bytes(hdr[ADT_PROP_NAME_LEN..ADT_PROP_HDR_LEN].try_into().unwrap())
            & ADT_LEN_MASK) as usize;
        off += ADT_PROP_HDR_LEN;
        let value = (off, plen);
        let pad = (4 - (plen & 3)) & 3;
        let Some(next) = off.checked_add(plen).and_then(|n| n.checked_add(pad)) else {
            refuse!("ADT property offset overflow");
        };
        if next > data.size {
            refuse!("truncated ADT property at offset {off:#x}");
        }
        off = next;

        match prop_name {
            "aurora,synthetic" if depth == 0 => refuse!("synthetic ADT cannot identify storage"),
            "compatible" if depth == 0 => {
                let val = data.value(value)?;
                for item in val.split(|b| *b == 0) {
                    let Ok(name) = std::str::from_utf8(item) else {
                        continue;
                    };
                    if name.len() > 64
                        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b',')
                    {
                        continue;
                    }
                    if name.to_ascii_lowercase().ends_with("ap")
                        && name.starts_with(['j', 'J', 'k', 'K'])
                    {
                        if out
                            .device_class
                            .replace(name.to_ascii_lowercase())
                            .is_some()
                        {
                            refuse!("ambiguous DeviceClass in ADT root");
                        }
                    } else if name.contains("Mac")
                        && name.contains(',')
                        && out.product.replace(name.to_string()).is_some()
                    {
                        refuse!("ambiguous Mac product in ADT root");
                    }
                }
            }
            "name" => {
                let bytes = data.value(value)?;
                let name = cstr_prefix(&bytes);
                // The path comparisons below depend on each name being a
                // single unambiguous path component.
                if node_name.replace(name.to_string()).is_some() || name.contains('/') {
                    refuse!("ambiguous ADT node name");
                }
            }
            "pcie-nand-boot-supported" => pcie_nand_prop = true,
            "snap-has-combined-images" => snap_combined_prop = true,
            "ean-storage-present" => ean_present_prop = true,
            "reg" => repeated_reg |= reg_val.replace(value).is_some(),
            "namespaces" => repeated_ns |= ns_val.replace(value).is_some(),
            "sfr-manifest-hash" => repeated_boot_hash |= boot_hash.replace(value).is_some(),
            _ => {}
        }
    }

    let cur_path = if parent_path.is_empty() {
        "/".to_string()
    } else {
        let seg = node_name.as_deref().unwrap_or("");
        if parent_path == "/" {
            format!("/{seg}")
        } else {
            format!("{parent_path}/{seg}")
        }
    };

    if cur_path == "/chosen/secure-boot-hashes"
        && let Some((at, len)) = boot_hash
    {
        if repeated_boot_hash || out.boot_sfr_hash.is_some() || len != 48 {
            refuse!("ambiguous or invalid ADT SFR manifest hash");
        }
        let mut hash = [0; 48];
        data.read(at, &mut hash)?;
        out.boot_sfr_hash = Some(hash);
    } else if cur_path == "/defaults" {
        out.pcie_nand_boot |= pcie_nand_prop;
        out.snap_has_combined_images |= snap_combined_prop;
        out.ean_storage_present |= ean_present_prop;
    } else if parent_path.ends_with("/spinor")
        && let Some(name @ ("firmware" | "syscfg" | "anvram")) = node_name.as_deref()
    {
        let reg = reg_val
            .map(|v| data.value(v))
            .transpose()?
            .unwrap_or_default();
        nor.record(parent_id, name, reg, repeated_reg)?;
    } else if cur_path == "/arm-io/ans"
        && let Some(loc) = ns_val
    {
        let raw = data.value(loc)?;
        if repeated_ns || !out.ans_namespaces.is_empty() {
            refuse!("multiple ANS namespace tables");
        }
        if raw.is_empty() || !raw.len().is_multiple_of(12) {
            refuse!("invalid ANS namespace table length");
        }
        let mut ids = std::collections::BTreeSet::new();
        let mut roles = std::collections::BTreeSet::new();
        for chunk in raw.as_chunks::<12>().0 {
            let nsid = u32::from_le_bytes(chunk[0..4].try_into().unwrap());
            let kind = u32::from_le_bytes(chunk[4..8].try_into().unwrap());
            let blocks_4k = u32::from_le_bytes(chunk[8..12].try_into().unwrap());
            if nsid == 0 || nsid == u32::MAX || !ids.insert(nsid) {
                refuse!("reserved or duplicate ANS namespace ID");
            }
            if matches!(kind, ANS_NS_EAN | ANS_NS_FW_BOOT)
                && (blocks_4k == 0 || !roles.insert(kind))
            {
                refuse!("empty or ambiguous ANS firmware namespace");
            }
            out.ans_namespaces.push(AnsNamespace {
                nsid,
                kind,
                blocks_4k,
            });
        }
    }

    for _ in 0..nchildren {
        off = walk_adt_node(
            data,
            off,
            (&cur_path, node_id),
            depth + 1,
            visited,
            out,
            nor,
        )?;
    }
    Ok(off)
}

/// Parse boot-firmware storage properties from a raw binary Apple Device Tree.
pub fn parse_adt_storage(data: &[u8]) -> Result<AdtStorage> {
    parse_adt_from(&AdtReader {
        size: data.len(),
        read_at: &|off, dest| {
            dest.copy_from_slice(&data[off..off + dest.len()]);
            Ok(())
        },
    })
}

fn parse_adt_from(data: &AdtReader<'_>) -> Result<AdtStorage> {
    if !(8..=MAX_ADT as usize).contains(&data.size) {
        refuse!("expected an ADT of 8 bytes to 16 MiB");
    }
    let mut out = AdtStorage::default();
    let mut visited = 0usize;
    let mut nor = NorMap::default();
    walk_adt_node(data, 0, ("", 0), 0, &mut visited, &mut out, &mut nor)?;
    if let Some((fw, regions)) = nor.finish(out.pcie_nand_boot)? {
        out.nor_firmware = Some(fw);
        out.nor_regions = regions;
    }
    Ok(out)
}

/// Read and parse a binary ADT file (at most 16 MiB).
pub fn read_adt_storage(path: &Path) -> Result<AdtStorage> {
    let file = std::fs::File::open(path)?;
    if file.metadata()?.len() > MAX_ADT {
        refuse!("{}: ADT exceeds 16 MiB", path.display());
    }
    read_adt_stream(file, path)
}

fn read_adt_stream(reader: impl Read, path: &Path) -> Result<AdtStorage> {
    // A sysfs file can report a short size and an offline image can grow.
    // Read one byte past the limit to distinguish overflow from an exact fit.
    let mut bytes = Vec::new();
    reader.take(MAX_ADT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_ADT {
        refuse!("{}: ADT exceeds 16 MiB", path.display());
    }
    parse_adt_storage(&bytes)
}

/// Match an ADT ANS namespace (`0x0d` EAN or `0x0e` FW/Boot) against a Linux
/// `/sys/class/block`-shaped directory by `(nsid, byte_size)`.
///
/// Require the controller's `device/device/driver` link to identify
/// `nvme-apple`. An external drive can have the same namespace ID and size.
pub fn find_ans_block_dev(sys_block: &Path, ns: AnsNamespace) -> Option<String> {
    if ns.blocks_4k == 0 {
        return None;
    }
    let expected_sectors_512 = u64::from(ns.blocks_4k) * 8;
    let Ok(dir) = std::fs::read_dir(sys_block) else {
        return None;
    };
    let matches: Vec<String> = dir
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            if !name.starts_with("nvme") || !name.contains('n') {
                return None;
            }
            let p = e.path();
            if p.join("partition").exists() {
                return None;
            }
            let nsid: u32 = read_string(&p, "nsid")?.parse().ok()?;
            if nsid != ns.nsid {
                return None;
            }
            let sectors: u64 = read_string(&p, "size")?.parse().ok()?;
            if sectors != expected_sectors_512 {
                return None;
            }
            let ctrl_driver = p.join("device").join("device").join("driver");
            let target = std::fs::read_link(ctrl_driver).ok()?;
            if target.file_name()? != "nvme-apple" {
                return None;
            }
            Some(name)
        })
        .collect();
    // Sorting the names cannot establish which controller owns this namespace.
    if matches.len() != 1 {
        return None;
    }
    matches.into_iter().next()
}

fn probe_ans(storage: &AdtStorage, sys_block: &Path, dev_root: &Path, facts: &mut Facts) {
    let find = |kind| {
        storage
            .namespace_by_kind(kind)
            .and_then(|ns| find_ans_block_dev(sys_block, ns))
    };
    let fw = find(ANS_NS_FW_BOOT);
    let ean = find(ANS_NS_EAN);

    // Both roles came from a single ANS node. Two independent, unique matches
    // can still belong to different controllers using the same driver.
    if let (Some(boot), Some(aux)) = (&fw, &ean) {
        let controller = |dev: &str| sys_block.join(dev).join("device").canonicalize();
        if !matches!((controller(boot), controller(aux)), (Ok(a), Ok(b)) if a == b) {
            facts.ean_error =
                Some("cannot confirm a common ANS controller for boot and EAN".into());
            return;
        }
    }
    facts.fw_block_dev = fw;
    facts.ean_block_dev = ean;
    if let (Some(dev), Some(ns)) = (&facts.ean_block_dev, storage.namespace_by_kind(ANS_NS_EAN)) {
        inspect_ean(facts, &dev_root.join(dev), Some(ns.bytes()));
    }
}

pub(crate) const EAN_MAGIC: u32 = 0xeaea_eaea;
pub(crate) const EAN_DIR_OFFSET: usize = 0x1ec;
pub(crate) const EAN_ENTRY_LEN: usize = 24;
pub(crate) const EAN_MAX_ENTRIES: usize = 64;
pub(crate) const EAN_HEADER_LEN: usize = 4096;
pub(crate) const EAN_CRC_OFFSET: usize = 0xffc;

/// Parse an ANS EAN (`0x0d`) superblock and key directory from its first
/// 4 KiB block (read only).
pub fn parse_ean_header(buf: &[u8]) -> Option<EanSummary> {
    if buf.len() < EAN_DIR_OFFSET {
        return None;
    }
    let version = read_u32_le(buf, 0)?;
    let magic = read_u32_le(buf, 4)?;
    let count = read_u32_le(buf, 8)? as usize;
    let total_bytes = read_u32_le(buf, 12)?;
    let used_bytes = read_u32_le(buf, 16)?;
    if version != 1 || magic != EAN_MAGIC || total_bytes == 0 || used_bytes > total_bytes {
        return None;
    }
    if count > EAN_MAX_ENTRIES {
        return None;
    }
    let dir_end = EAN_DIR_OFFSET.checked_add(count.checked_mul(EAN_ENTRY_LEN)?)?;
    if dir_end > buf.len() {
        return None;
    }
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let off = EAN_DIR_OFFSET + i * EAN_ENTRY_LEN;
        let raw_key = [buf[off + 3], buf[off + 2], buf[off + 1], buf[off]];
        if !raw_key.iter().all(|b| b.is_ascii_graphic()) {
            return None;
        }
        let key = String::from_utf8(raw_key.to_vec()).ok()?;
        let offset = read_u32_le(buf, off + 4)?;
        let size = read_u32_le(buf, off + 8)?;
        let generation = read_u32_le(buf, off + 12)?;
        let payload_crc = read_u32_le(buf, off + 16)?;
        if u64::from(offset) + u64::from(size) > u64::from(total_bytes) {
            return None;
        }
        entries.push(EanEntry {
            key,
            offset,
            size,
            generation,
            payload_crc,
        });
    }
    let (header_crc, header_crc_valid) = if buf.len() >= EAN_HEADER_LEN {
        let stored = read_u32_le(buf, EAN_CRC_OFFSET)?;
        let computed = apfuse_core::gpt::crc32(0, &buf[..EAN_CRC_OFFSET]);
        (Some(stored), Some(stored == computed))
    } else {
        (None, None)
    };
    Some(EanSummary {
        version,
        total_bytes,
        used_bytes,
        entries,
        header_crc,
        header_crc_valid,
    })
}

/// Read the directory and optional IFW header evidence from one read-only
/// descriptor. Keep the directory report even if a header is unsupported.
fn inspect_ean(facts: &mut Facts, dev: &Path, capacity: Option<u64>) {
    use std::os::unix::fs::OpenOptionsExt;
    let read = || -> Result<_> {
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(dev)?;
        let bytes = match capacity {
            Some(len) => len,
            None => file.metadata()?.len(),
        };
        let summary = read_ean_directory(&mut file, dev)?;
        Ok((file, summary, bytes))
    };
    match read() {
        Ok((mut file, summary, bytes)) => {
            if let Some(hash) = facts.sfr_ticket_sha384.as_ref() {
                match crate::sysfw_stage::matching_ifw(&mut file, &summary, bytes, hash) {
                    Ok(headers) => facts.ifw_headers = headers,
                    Err(e) => facts.ifw_error = Some(e.to_string()),
                }
            }
            facts.ean_summary = Some(summary);
        }
        Err(e) => facts.ean_error = Some(e.to_string()),
    }
}

#[cfg(test)]
pub fn read_ean_summary(dev: &Path) -> Result<EanSummary> {
    read_ean_directory(&mut std::fs::File::open(dev)?, dev)
}

fn read_ean_directory(f: &mut std::fs::File, dev: &Path) -> Result<EanSummary> {
    let mut buf = [0u8; EAN_HEADER_LEN];
    f.read_exact(&mut buf)?;
    match parse_ean_header(&buf) {
        Some(s) => Ok(s),
        None => refuse!("{}: unrecognized EAN superblock header", dev.display()),
    }
}

/// MTD_WRITEABLE in `include/uapi/mtd/mtd-abi.h`.
const MTD_WRITEABLE: u64 = 0x400;

/// Read the NOR partitions from a `/sys/class/mtd`-shaped directory.
pub fn read_mtd(class: &Path) -> Vec<Mtd> {
    let Ok(dir) = std::fs::read_dir(class) else {
        return Vec::new();
    };
    let mut out: Vec<Mtd> = dir
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let dev = e.file_name().to_string_lossy().into_owned();
            // mtdN only, not the mtdNro aliases.
            let n = dev.strip_prefix("mtd")?;
            if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let p = e.path();
            if read_string(&p, "type").as_deref() != Some("nor") {
                return None;
            }
            let num = |f: &str| -> Option<u64> {
                let s = read_string(&p, f)?;
                match s.strip_prefix("0x") {
                    Some(h) => u64::from_str_radix(h, 16).ok(),
                    None => s.parse().ok(),
                }
            };
            Some(Mtd {
                name: read_string(&p, "name")?,
                size: num("size")?,
                writable: num("flags")? & MTD_WRITEABLE != 0,
                dev,
            })
        })
        .collect();
    out.sort_by(|a, b| a.dev.cmp(&b.dev));
    out
}

fn release_of(bytes: &[u8]) -> Result<Release> {
    let v = plist::parse(bytes)?;
    let field = |k: &str| v.string_at(&[k]).unwrap_or("?").to_string();
    Ok(Release {
        version: field("ProductVersion"),
        build: field("ProductBuildVersion"),
    })
}

/// Read `SFR/current`, optional `SFR/fallback` and `SFR/proposed`, and every
/// `SystemRecovery/<nsih>` record from the iSCPreboot container at `isc`
/// (opened read only).
pub fn read_isc(facts: &mut Facts, isc: &Path) -> Result<()> {
    let dev = stub::open_device(isc, false)?;
    let cx = Arc::new(Container::open(dev)?);
    for (_, oid) in cx.volume_slots() {
        let Ok(vol) = Volume::open(&cx, oid) else {
            continue;
        };
        let Some(sv) = stub::find(&vol, "SFR/current/SystemVersion.plist")? else {
            continue;
        };
        facts.sfr = Some(release_of(&stub::read(&vol, &sv, 1 << 20)?)?);
        if let Some(fb) = stub::find(&vol, "SFR/fallback/SystemVersion.plist")? {
            facts.sfr_fallback = Some(release_of(&stub::read(&vol, &fb, 1 << 20)?)?);
        }
        if let Some(prop) = stub::find(&vol, "SFR/proposed")? {
            facts.sfr_proposed_present = true;
            if !prop.is_dir() {
                refuse!("SFR/proposed exists but is not a directory");
            }
            let mut names: Vec<String> = stub::list(&vol, &prop)?
                .into_iter()
                .map(|(name, _)| name)
                .collect();
            names.sort();
            facts.sfr_proposed = names;
        }
        if let Some(t) = stub::find(&vol, "SFR/current/apticket.der")? {
            let ticket_bytes = stub::read(&vol, &t, 1 << 20)?;
            facts.sfr_ticket_sha384 = Some(crate::hash::sha384(&ticket_bytes));
            let id = crate::tss::identity_from_apticket(&ticket_bytes)?;
            facts.identity = Some((id.board_id, id.chip_id));
            facts.isc_identity = Some(id);
        }
        if let Some(dir) = stub::find(&vol, "SystemRecovery")? {
            for (name, node) in stub::list(&vol, &dir)? {
                if !node.is_dir() {
                    continue;
                }
                let path = format!("SystemRecovery/{name}/SystemVersion.plist");
                if let Some(n) = stub::find(&vol, &path)? {
                    facts
                        .system_recovery
                        .push(release_of(&stub::read(&vol, &n, 1 << 20)?)?);
                }
            }
        }
        return Ok(());
    }
    refuse!(
        "no volume in {} has SFR/current/SystemVersion.plist; is it the iSCPreboot container?",
        isc.display()
    )
}

/// Gather the facts from the running system and, if named, iSCPreboot.
pub fn gather(isc: Option<&Path>, chosen: &Path, mtd: &Path) -> Facts {
    let mut f = Facts::default();
    read_chosen(&mut f, chosen);
    if let Some(parent) = chosen.parent()
        && let Ok(bytes) = std::fs::read(parent.join("compatible"))
    {
        f.soc_board = crate::qualify::soc_board_from_compatible(&bytes);
    }
    f.nor = read_mtd(mtd);
    if let Some(isc) = isc
        && let Err(e) = read_isc(&mut f, isc)
    {
        f.isc_error = Some(e.to_string());
    }
    f
}

fn opt(s: &Option<String>) -> &str {
    s.as_deref().unwrap_or("(absent)")
}

pub fn print_status(f: &Facts, target: &str) -> Verdict {
    println!("system firmware");
    if let Some((soc, board)) = &f.soc_board {
        println!("  Linux device tree: {board} ({soc})");
    }
    if let Some(adt) = &f.adt_storage
        && let Some(product) = &adt.product
    {
        println!(
            "  Apple device tree: {product} ({})",
            opt(&adt.device_class)
        );
    }
    match &f.sfr {
        Some(r) => println!(
            "  iSCPreboot SFR/current: macOS {} ({})",
            r.version, r.build
        ),
        None => match &f.isc_error {
            Some(e) => println!("  iSCPreboot: unreadable: {e}"),
            None => println!("  iSCPreboot: not given (--isc)"),
        },
    }
    if let Some(fb) = &f.sfr_fallback {
        println!(
            "  iSCPreboot SFR/fallback: macOS {} ({})",
            fb.version, fb.build
        );
    }
    if f.has_pending_sfr_proposed() {
        println!(
            "  iSCPreboot SFR/proposed: PENDING ({} entries: {})",
            f.sfr_proposed.len(),
            f.sfr_proposed.join(", ")
        );
    }
    println!(
        "  running (/chosen): system-fw {}  iBoot1 {}",
        opt(&f.chosen_system_fw),
        opt(&f.chosen_iboot1)
    );
    println!(
        "  booted OS firmware (/chosen): os-fw {}  iBoot2 {}",
        opt(&f.chosen_os_fw),
        opt(&f.chosen_iboot2)
    );
    if let (Some(a), Some(b)) = (
        f.chosen_iboot1.as_deref().and_then(parse_iboot_version),
        f.chosen_iboot2.as_deref().and_then(parse_iboot_version),
    ) && iboot_lt(&a, &b)
    {
        println!("  note: the booted OS's iBoot2 is newer than the system iBoot1");
    }
    for r in &f.system_recovery {
        println!(
            "  system recoveryOS record: macOS {} ({})",
            r.version, r.build
        );
    }
    match (&f.recovery_container, &f.disk_error) {
        (Some(RecoveryContainer::Present { number, bytes }), _) => println!(
            "  recoveryOS container (GPT): partition {number}, {:.1} GB",
            *bytes as f64 / 1e9
        ),
        (Some(RecoveryContainer::Absent), _) => {
            println!("  recoveryOS container (GPT): ABSENT (no Apple_APFS_Recovery partition)")
        }
        (None, Some(e)) => println!("  recoveryOS container: disk unreadable: {e}"),
        (None, None) => println!("  recoveryOS container: not checked (--disk)"),
    }
    if let Some((board, chip)) = f.identity {
        println!("  identity (SFR apticket): board {board:#x} chip {chip:#x}");
    }
    if let Some(source) = f.adt_source {
        println!("  Apple device tree source  {source}");
    }
    if let Some(e) = &f.ifw_error {
        println!("  EAN slot matching unavailable. {e}");
    } else if let Some(header) = f.recorded_ifw() {
        println!(
            "  {} generation {} matches the recorded ticket. Active slot unknown.",
            header.key, header.generation
        );
    } else if !f.ifw_headers.is_empty() {
        println!("  No unique IFW match for the recorded SFR ticket. Active slot unknown.");
    }
    if let Some(adt) = &f.adt_storage {
        match adt.boot_backend() {
            BootBackend::PcieNand {
                fw_nsid,
                fw_bytes,
                combined_images,
            } => {
                let ns_desc = match (fw_nsid, &f.fw_block_dev, fw_bytes) {
                    (Some(nsid), Some(dev), Some(b)) => format!(
                        "ANS nsid {nsid} -> /dev/{dev}, {:.1} MiB",
                        b as f64 / (1024.0 * 1024.0)
                    ),
                    (Some(nsid), None, Some(b)) => {
                        format!("ANS nsid {nsid}, {:.1} MiB", b as f64 / (1024.0 * 1024.0))
                    }
                    _ => "ANS FW/Boot namespace not listed".to_string(),
                };
                let comb = if combined_images {
                    ", combined-images"
                } else {
                    ""
                };
                println!("  boot firmware storage (ADT): pcie-nand ({ns_desc}{comb})");
            }
            BootBackend::SpiNor(fw) => {
                println!(
                    "  boot firmware storage (ADT): spi-nor ({} firmware regions, {} bytes, active slot unknown)",
                    fw.regions, fw.bytes
                );
                let coverage = |present| if present { "disjoint" } else { "unchecked" };
                println!(
                    "  NOR region checks (ADT): syscfg {}, anvram {}. A firmware partition may include factory data.",
                    coverage(fw.has_syscfg), coverage(fw.has_anvram)
                );
            }
            BootBackend::Unknown => {
                println!("  boot firmware storage (ADT): unknown");
            }
        }
        if let Some(ean_ns) = adt.namespace_by_kind(ANS_NS_EAN) {
            let dev_str = match &f.ean_block_dev {
                Some(dev) if f.adt_source == Some("fixture") => {
                    format!("ANS nsid {} image {dev}", ean_ns.nsid)
                }
                Some(dev) => format!("ANS nsid {} -> /dev/{dev}", ean_ns.nsid),
                None => format!("ANS nsid {}", ean_ns.nsid),
            };
            match (&f.ean_summary, &f.ean_error) {
                (Some(ean), _) => {
                    let keys: Vec<&str> = ean.entries.iter().map(|e| e.key.as_str()).collect();
                    let crc_note = match ean.header_crc_valid {
                        Some(true) => ", header CRC ok",
                        Some(false) => ", header CRC MISMATCH",
                        None => "",
                    };
                    println!(
                        "  EAN storage (ADT): {dev_str} ({:.0} MiB, {} keys, {:.1} MiB used{crc_note}: {})",
                        ean.total_bytes as f64 / (1024.0 * 1024.0),
                        ean.entries.len(),
                        ean.used_bytes as f64 / (1024.0 * 1024.0),
                        keys.join(", ")
                    );
                }
                (None, Some(e)) => println!("  EAN storage (ADT): {dev_str} (unreadable: {e})"),
                (None, None) => println!(
                    "  EAN storage (ADT): {dev_str} ({:.0} MiB)",
                    ean_ns.bytes() as f64 / (1024.0 * 1024.0)
                ),
            }
        }
    } else if let Some(e) = &f.adt_error {
        println!("  boot firmware storage (ADT): unreadable: {e}");
    }
    if f.adt_storage.is_none() {
        match (&f.ean_summary, &f.ean_error, &f.ean_block_dev) {
            (Some(ean), _, dev) => {
                let keys: Vec<&str> = ean.entries.iter().map(|e| e.key.as_str()).collect();
                let crc_note = match ean.header_crc_valid {
                    Some(true) => ", header CRC ok",
                    Some(false) => ", header CRC MISMATCH",
                    None => "",
                };
                let label = dev.as_deref().unwrap_or("(image)");
                println!(
                    "  EAN storage: {label} ({:.0} MiB, {} keys, {:.1} MiB used{crc_note}: {})",
                    ean.total_bytes as f64 / (1024.0 * 1024.0),
                    ean.entries.len(),
                    ean.used_bytes as f64 / (1024.0 * 1024.0),
                    keys.join(", ")
                );
            }
            (None, Some(e), dev) => {
                let label = dev.as_deref().unwrap_or("(image)");
                println!("  EAN storage: {label} (unreadable: {e})");
            }
            _ => {}
        }
    }
    match f.nor_firmware_writable() {
        Some(true) => println!("  NOR firmware partition: WRITABLE from Linux (unexpected)"),
        Some(false) => println!("  NOR firmware partition: read only from Linux"),
        None => println!("  NOR firmware partition: not exposed"),
    }
    if let Some(r) = f.sfr.as_ref().filter(|r| !is_version(&r.version)) {
        println!(
            "  WARNING: iSCPreboot SFR version {:?} is not a version; ignored",
            r.version
        );
    }
    if let Some(c) = f.chosen_system_fw.as_deref().filter(|c| !is_version(c)) {
        println!("  WARNING: /chosen system-fw {c:?} is not a version; ignored");
    }
    let v = f.verdict(target);
    match v {
        Verdict::Meets => println!(
            "Minimum version met. System firmware {} >= target {target}",
            f.system_firmware().unwrap_or("?")
        ),
        Verdict::Below => println!(
            "Below minimum version. System firmware {} < target {target}. See `aurora-stub sysfw plan` for options.",
            f.system_firmware().unwrap_or("?")
        ),
        Verdict::Inconsistent => {
            if f.chosen_conflict {
                println!("verdict: INCONSISTENT: conflicting firmware properties in /chosen");
            } else if f.boot_sfr_match() == Some(false) {
                println!("verdict: INCONSISTENT: booted SFR manifest hash disagrees with SFR/current");
            } else if f.has_pending_sfr_proposed() {
                println!(
                    "verdict: INCONSISTENT: iSCPreboot SFR/proposed has {} pending entries; \
                     an update was staged or interrupted and must be resolved before starting another",
                    f.sfr_proposed.len()
                );
            } else {
                println!(
                    "verdict: INCONSISTENT: iSCPreboot SFR/current says {} but this boot's system firmware is {}: \
                     the records disagree. `create` and `policy` use iSCPreboot. \
                     Resolve the discrepancy before relying on either",
                    f.sfr.as_ref().map(|r| r.version.as_str()).unwrap_or("?"),
                    opt(&f.chosen_system_fw)
                );
            }
        }
        Verdict::Unknown => println!(
            "verdict: UNKNOWN: no source names the system firmware (give --isc <iSCPreboot partition>)"
        ),
    }
    v
}

/// The routes `plan` knows, safest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    /// A non-erase DFU "update" restore driven by another host
    /// (idevicerestore). Proven on lab Macs.
    DfuUpdate,
    /// Apple's installer run in a recoveryOS, onto a new throwaway volume.
    RecoveryInstall,
    /// Software Update inside a macOS that is still installed on this Mac.
    MacosUpdate,
    /// Apple's installer app on an external USB disk built from Linux.
    /// Runs a full macOS install onto a target volume (no standalone
    /// firmware-only prompt; tested on T8140 2026-12-10).
    InstallerUsb,
    /// A Linux-made stub whose own recoveryOS installs the update.
    /// Refused: it does not work on hardware (see `route_steps`).
    StubFinish,
    /// Single-machine Linux checks and offline rehearsal. The CLI returns
    /// the blocked status when an update is needed. No live installer.
    LinuxNative,
}

impl Route {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "dfu-update" => Route::DfuUpdate,
            "recovery-install" => Route::RecoveryInstall,
            "macos-update" => Route::MacosUpdate,
            "installer-usb" => Route::InstallerUsb,
            "stub-finish" => Route::StubFinish,
            "linux-native" => Route::LinuxNative,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Route::DfuUpdate => "dfu-update",
            Route::RecoveryInstall => "recovery-install",
            Route::MacosUpdate => "macos-update",
            Route::InstallerUsb => "installer-usb",
            Route::StubFinish => "stub-finish",
            Route::LinuxNative => "linux-native",
        }
    }
}

/// The ordered steps of a route; every step names who acts and where.
pub fn route_steps(route: Route, target: &str) -> Result<Vec<String>> {
    let s = |x: &str| x.to_string();
    Ok(match route {
        Route::DfuUpdate => vec![
            s(
                "host: a second machine running Linux with idevicerestore + usbmuxd, cabled to the target's DFU port",
            ),
            format!(
                "host: fetch the signed UniversalMac IPSW (>= {target}); check it has an Update identity for this board/chip"
            ),
            s(
                "target: record `aurora-stub sysfw status --isc <iSCPreboot>`, the default boot entry and a GPT backup",
            ),
            s(
                "target: the disk must have a RecoveryOSContainer (Apple_APFS_Recovery) partition (`--disk` checks it); \
                 without one the update writes NOR and SEP firmware, then stops before the SFR records (INCONSISTENT)",
            ),
            s("host: put the target in DFU (VDM over the tether, or the key combination)"),
            s(
                "host: idevicerestore update (never erase): personalizes via TSS and writes system firmware + system recoveryOS",
            ),
            s(
                "target: the restore clears the startup disk choice, so the Mac may boot another OS (or sit at its \
                 setup) instead of this one; then hold power to Startup Options, pick this OS and choose Always Use",
            ),
            s(
                "target: run `sysfw status` again: SFR/current must name the new release, with a system recoveryOS record",
            ),
            s(
                "target: the raise also replaced the sepOS: check that aurora-sep.service is active before relying on \
                 SEP keys or Touch ID; a refused unlock while `sysfw status` says INCONSISTENT means the update did \
                 not finish: finish it, and keep the key bag",
            ),
        ],
        Route::RecoveryInstall => vec![
            s(
                "target: create a throwaway APFS volume for the installer to target (macOS diskutil in recoveryOS)",
            ),
            format!(
                "recoveryOS: run Apple's installer for macOS >= {target} onto that volume (owner authenticates)"
            ),
            s(
                "Apple's installer updates the system firmware as part of the install; the main macOS and Linux stay untouched",
            ),
            s(
                "target: back in Linux, `sysfw status` must name the new release; then delete the throwaway volume",
            ),
        ],
        Route::MacosUpdate => vec![
            s(
                "target: needs a macOS on this Mac that starts by itself (it has its own startup security \
                 policy); a whole-disk Aurora install has none: use installer-usb or recovery-install. \
                 Write down the startup disk and `sysfw status` first",
            ),
            s(
                "owner: shut down, hold the power button, pick the macOS volume in Startup Options, log in",
            ),
            format!(
                "owner: System Settings > General > Software Update: install macOS {target} or newer \
                 (an upgrade, not a smaller update of the current major version), owner password"
            ),
            s(
                "Apple's updater commits iBoot/EAN/SEP firmware from the running macOS, updates system \
                 recoveryOS, and re-signs all volume groups' LocalPolicies; Aurora Linux stubs stay \
                 bootable (custom-kernel macOS volumes need `kmutil configure-boot` in 1TR afterwards)",
            ),
            s(
                "owner: the update leaves the updated macOS as the startup disk; to put back the one that was \
                 the startup disk before (written down in the first step), shut down, hold the power button, \
                 pick that volume, Option + 'Always Use'",
            ),
            s(
                "target: back in Linux, `sysfw status` must name the new release; the raise also replaced \
                 the sepOS: check that aurora-sep.service is active",
            ),
        ],
        Route::InstallerUsb => vec![
            s(
                "target: note that a macOS installer USB runs a FULL macOS install onto a target volume \
                 (there is no standalone firmware-only prompt; verified on T8140 2026-12-10). If a macOS \
                 install is already present, use macos-update instead",
            ),
            format!(
                "any Linux machine: build an HFS+ 'Install macOS' volume (>= {target}) from Apple's public \
                 InstallAssistant package (full polyglot pkgdmg, checked against Apple's catalog) on an \
                 erasable EXTERNAL USB disk of 32 GB or more; the internal disk is not touched"
            ),
            s(
                "owner: plug the USB disk into the Mac, shut down, hold the power button, pick the \
                 'Install macOS' volume in Startup Options",
            ),
            s(
                "recoveryOS: install macOS onto a throwaway APFS volume (owner password); system firmware \
                 and system recoveryOS rise as part of the install while Aurora Linux stays untouched",
            ),
            s(
                "owner: shut down, hold the power button, pick the volume that was the startup disk before, \
                 Option + 'Always Use'",
            ),
            s(
                "target: back in Linux, `sysfw status` must name the new release; check that aurora-sep.service \
                 is active (new sepOS); then delete the throwaway volume and reuse the USB disk",
            ),
        ],
        Route::StubFinish => refuse!(
            "stub-finish does not work: a stub newer than the system firmware, picked in Startup Options, \
             stalls at the Apple logo and never offers the update (T8140 on 26.6.2 system firmware with a 27.2 stub, \
             2026-12-07, with and without a Data volume); use macos-update, recovery-install or dfu-update"
        ),
        Route::LinuxNative => vec![
            s("Inspect the running firmware, SFR/current and boot storage with sysfw status --isc <iSCPreboot> --disk <disk>. On J313 add --inspect-nor."),
            format!("Select a compatible release at or above {target} with sysfw check, then verify its Update identity and payloads with sysfw download."),
            s("Run sysfw upgrade --dry-run --offline with the local IPSW. On J313 use --inspect-nor and --reference-ipsw to compare this boot with the installed release."),
            s("Use sysfw stage --offline --output <new-directory> and sysfw verify --bundle <directory> to check the local files."),
            s("Stop here. Live authorization, installation and recovery remain unavailable."),
        ],
    })
}

/// What `plan` checks in an IPSW's BuildManifest for this Mac.
pub fn update_identities(manifest: &Value, board: u64, chip: u64) -> Vec<(String, String)> {
    let num = |v: &str| crate::tss::parse_u64(v, "id").ok();
    let Some(ids) = manifest.get("BuildIdentities").and_then(Value::as_array) else {
        return Vec::new();
    };
    ids.iter()
        .filter(|i| {
            i.string_at(&["ApBoardID"]).and_then(num) == Some(board)
                && i.string_at(&["ApChipID"]).and_then(num) == Some(chip)
                && i.string_at(&["Info", "RestoreBehavior"]) == Some("Update")
        })
        .map(|i| {
            (
                i.string_at(&["Info", "Variant"]).unwrap_or("?").to_string(),
                i.string_at(&["Info", "DeviceClass"])
                    .unwrap_or("?")
                    .to_string(),
            )
        })
        .collect()
}

fn check_ipsw(location: &str, facts: &Facts, target: &str) -> Result<(String, Vec<String>)> {
    let src = crate::source::open(location)?;
    let zip = crate::zip::Archive::open(src)?;
    let (manifest, _) = crate::sysfw_stage::open_manifest(&zip)?;
    let version = manifest.string_at(&["ProductVersion"]).unwrap_or("?");
    let build = manifest.string_at(&["ProductBuildVersion"]).unwrap_or("?");
    let mut details = vec![format!("IPSW: macOS {version} ({build})")];
    if !is_version(version) {
        refuse!("the IPSW's ProductVersion {version:?} is not a version");
    }
    if version_gt(target, version) {
        refuse!("the IPSW's macOS {version} is older than the target {target}");
    }
    let Some((board, chip)) = facts.identity else {
        details.push("IPSW: identity unknown (give --isc)".into());
        return Ok((version.to_string(), details));
    };
    let ids = update_identities(&manifest, board, chip);
    if ids.is_empty() {
        refuse!("the IPSW has no Update identity for board {board:#x} chip {chip:#x}");
    }
    for (variant, class) in ids {
        details.push(format!("IPSW: Update identity {class} {variant:?}"));
    }
    Ok((version.to_string(), details))
}

/// A fixture always describes another system. Do not fill gaps in it with
/// the running Mac's chosen, MTD, ADT or ANS data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Inputs<'a> {
    Host,
    Offline,
    Snapshot(&'a Path),
}

impl Inputs<'_> {
    pub fn detect(
        isc: Option<&Path>,
        adt: Option<&Path>,
        disk: Option<&Path>,
        ean: Option<&Path>,
    ) -> Self {
        use std::os::unix::fs::FileTypeExt;
        let block = |p: &Path| p.metadata().is_ok_and(|m| m.file_type().is_block_device());
        if adt.is_some() || ean.is_some() || [isc, disk].into_iter().flatten().any(|p| !block(p)) {
            Self::Offline
        } else {
            Self::Host
        }
    }
}

pub fn collect_facts(
    inputs: Inputs<'_>,
    isc: Option<&Path>,
    adt: Option<&Path>,
    disk: Option<&Path>,
    ean: Option<&Path>,
) -> Result<Facts> {
    if inputs != Inputs::Host {
        for (name, path) in [
            ("--isc", isc),
            ("--adt", adt),
            ("--disk", disk),
            ("--ean", ean),
        ] {
            if let Some(path) = path {
                crate::sysfw_stage::require_regular_file(path, name)?;
            }
        }
    }
    let mut facts = match inputs {
        Inputs::Host => gather(
            isc,
            Path::new("/proc/device-tree/chosen"),
            Path::new("/sys/class/mtd"),
        ),
        Inputs::Offline => {
            let mut f = Facts::default();
            if let Some(path) = isc {
                read_isc(&mut f, path)?;
            }
            f
        }
        Inputs::Snapshot(root) => {
            let chosen = root.join("proc/device-tree/chosen");
            let mtd = root.join("sys/class/mtd");
            validate_snapshot(root, &chosen, &mtd)?;
            gather(isc, &chosen, &mtd)
        }
    };
    let source = if let Some(path) = adt {
        Ok(Some(("fixture", path)))
    } else if inputs == Inputs::Host {
        let path = Path::new(DEFAULT_ADT_PATH);
        path.try_exists()
            .map(|exists| exists.then_some(("sysfs", path)))
    } else {
        Ok(None)
    };
    let storage = match source {
        Ok(Some((kind, path))) => {
            facts.adt_source = Some(kind);
            read_adt_storage(path).map(Some)
        }
        #[cfg(target_os = "linux")]
        Ok(None) if inputs == Inputs::Host => {
            let found = phram::storage();
            if !matches!(found, Ok(None)) {
                facts.adt_source = Some("phram-ro");
            }
            found
        }
        Ok(None) => Ok(None),
        Err(e) => Err(e.into()),
    };
    match storage {
        Ok(Some(storage)) => {
            if inputs == Inputs::Host {
                probe_ans(
                    &storage,
                    Path::new("/sys/class/block"),
                    Path::new("/dev"),
                    &mut facts,
                );
            }
            facts.adt_storage = Some(storage);
        }
        Ok(None) => {}
        Err(e) => facts.adt_error = Some(e.to_string()),
    }
    if let Some(ean_path) = ean {
        facts.ean_block_dev = Some(ean_path.display().to_string());
        inspect_ean(&mut facts, ean_path, None);
    }
    if let Some(disk) = disk {
        match read_recovery_container(disk) {
            Ok(rc) => facts.recovery_container = Some(rc),
            Err(e) => facts.disk_error = Some(e.to_string()),
        }
    }
    Ok(facts)
}

/// Check the paths actually read by gather. Refuse redirects into host sysfs,
/// special files, and unbounded values in a synthetic boot snapshot.
fn validate_snapshot(root: &Path, chosen: &Path, mtd: &Path) -> Result<()> {
    let canonical = root.canonicalize()?;
    if canonical == Path::new("/")
        || !canonical.is_dir()
        || root.is_symlink()
        || ["/sys", "/dev", "/proc"]
            .iter()
            .any(|p| canonical.starts_with(p))
    {
        refuse!("--fixture-root must be a private snapshot directory");
    }
    let check = |path: &Path, dir: bool| -> Result<()> {
        let meta = match path.symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            other => other?,
        };
        if (dir && !meta.is_dir())
            || (!dir && (!meta.is_file() || meta.len() > 4096))
            || !path.canonicalize()?.starts_with(&canonical)
        {
            refuse!("invalid snapshot entry {}", path.display());
        }
        Ok(())
    };
    for suffix in [
        "proc",
        "proc/device-tree",
        "proc/device-tree/chosen",
        "sys",
        "sys/class",
        "sys/class/mtd",
    ] {
        check(&root.join(suffix), true)?;
    }
    for key in [
        "system-fw-version",
        "iboot1-version",
        "os-fw-version",
        "iboot2-version",
    ] {
        for prefix in CHOSEN_PREFIXES {
            check(&chosen.join(format!("{prefix}{key}")), false)?;
        }
    }
    check(&root.join("proc/device-tree/compatible"), false)?;
    if mtd.try_exists()? {
        for entry in mtd.read_dir()? {
            let device = entry?.path();
            check(&device, true)?;
            for key in ["name", "type", "size", "flags"] {
                check(&device.join(key), false)?;
            }
        }
    }
    Ok(())
}

/// An update restore writes the NOR and SEP firmware, then the system
/// recoveryOS into the `Apple_APFS_Recovery` partition, and only then the SFR
/// records. On a disk without that partition it stops in between and leaves
/// the Mac INCONSISTENT, so the plan refuses such a disk. A disk that was not
/// named is reported as unknown. A named unreadable disk blocks planning.
fn check_recovery_container(facts: &Facts) -> Result<&'static str> {
    match (&facts.recovery_container, &facts.disk_error) {
        (Some(RecoveryContainer::Absent), _) => refuse!(
            "the disk has no recoveryOS container (Apple_APFS_Recovery): an update restore would write the NOR and \
             SEP firmware, then stop before the SFR records; make room for the container first"
        ),
        (Some(RecoveryContainer::Present { .. }), _) => {
            Ok("recoveryOS container present, recovery capability untested")
        }
        (None, Some(_)) => refuse!("cannot check the recoveryOS container on the supplied disk"),
        (None, None) => Ok("recoveryOS container not checked (give --disk <whole disk>)"),
    }
}

pub struct Plan {
    pub route: Route,
    pub target: String,
    pub evidence: Vec<String>,
    pub steps: Vec<String>,
}

pub fn make_plan(
    facts: &Facts,
    verdict: Verdict,
    route: Option<&str>,
    ipsw: Option<&str>,
    target: &str,
) -> Result<Plan> {
    facts.require_complete_inputs()?;
    let route = match route {
        None => Route::LinuxNative,
        Some(r) => Route::parse(r).ok_or_else(|| {
            crate::Error::Usage(
                "--route is dfu-update, recovery-install, macos-update, installer-usb, stub-finish or linux-native"
                    .into(),
            )
        })?,
    };
    if verdict == Verdict::Inconsistent {
        refuse!(
            "resolve the pending or contradictory system firmware records before planning another update"
        );
    }
    let (version, mut evidence) = match ipsw {
        Some(location) => check_ipsw(location, facts, target)?,
        None => (target.to_string(), Vec::new()),
    };
    if matches!(route, Route::DfuUpdate | Route::LinuxNative) {
        evidence.push(check_recovery_container(facts)?.into());
    }
    // A new local image can raise the goal above a floor that is already
    // satisfied. Never tell the user it is installed just because the older
    // minimum is met.
    let goal = if route == Route::LinuxNative {
        version
    } else {
        target.to_string()
    };
    let mut steps = route_steps(route, &goal)?;
    if verdict == Verdict::Meets && facts.verdict(&goal) == Verdict::Meets {
        steps.clear();
    }
    Ok(Plan {
        route,
        target: goal,
        evidence,
        steps,
    })
}

#[cfg(test)]
fn plan(
    facts: &Facts,
    verdict: Verdict,
    route: Option<&str>,
    ipsw: Option<&str>,
    target: &str,
) -> Result<Verdict> {
    make_plan(facts, verdict, route, ipsw, target)?;
    Ok(verdict)
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn tmp(tag: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("aurora-stub-sysfw-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// aurora-silicon/apfs#192: Stage 1 b20 on macOS 27.3 (26C62) publishes
    /// system-fw-version "unknown" beside iBoot1 mBoot-20457.61.4.
    #[test]
    fn running_firmware_unknown_release() {
        let release = |v: &str| Some(Release { version: v.into(), build: "26C62".into() });
        let reported = Facts {
            chosen_system_fw: Some("unknown".into()),
            chosen_iboot1: Some("mBoot-20457.61.4".into()),
            chosen_os_fw: Some("27.2".into()),
            chosen_iboot2: Some("mBoot-20457.41.3".into()),
            sfr: release("27.3"),
            ..Facts::default()
        };
        assert!(reported.running_firmware_meets("27.2"));
        // A numeric /chosen value still has to agree with iSCPreboot.
        let mut f = reported.clone();
        f.chosen_system_fw = Some("27.3".into());
        assert!(f.running_firmware_meets("27.2"));
        f.chosen_system_fw = Some("26.2".into());
        assert!(!f.running_firmware_meets("27.2"));
        // Nothing published: an older Stage 1, not confirmed.
        f.chosen_system_fw = None;
        assert!(!f.running_firmware_meets("27.2"));
        // An unknown release is confirmed only by the boot itself.
        let refuse = |edit: &dyn Fn(&mut Facts), why: &str| {
            let mut f = reported.clone();
            edit(&mut f);
            assert!(!f.running_firmware_meets("27.2"), "{why}");
        };
        refuse(&|f| f.chosen_iboot1 = Some("mBoot-20457.1.29".into()), "iBoot1 older than iBoot2");
        refuse(&|f| f.chosen_iboot1 = None, "no iBoot1");
        refuse(&|f| f.chosen_iboot1 = Some("mBoot-20457".into()), "short iBoot1");
        refuse(&|f| f.chosen_iboot2 = None, "no iBoot2");
        refuse(&|f| f.chosen_iboot2 = Some("garbage".into()), "bad iBoot2");
        refuse(&|f| f.chosen_os_fw = Some("26.6".into()), "OS firmware below the floor");
        refuse(&|f| f.chosen_os_fw = Some("unknown".into()), "OS firmware unknown");
        refuse(&|f| f.chosen_os_fw = None, "no OS firmware");
        refuse(&|f| f.sfr = release("26.2"), "iSCPreboot below the floor");
        refuse(&|f| f.sfr = None, "no iSCPreboot release");
        refuse(&|f| f.sfr = release("?"), "unreadable iSCPreboot release");
        refuse(
            &|f| f.chosen_iboot1 = Some("garbage-99999.99.9".into()),
            "invalid iBoot prefix",
        );
        refuse(
            &|f| f.chosen_system_fw = Some("invalid".into()),
            "unexpected version",
        );
        // Same iBoot as the OS firmware: system firmware equals the OS release.
        let mut f = reported.clone();
        f.chosen_iboot1 = Some("mBoot-20457.41.3".into());
        assert!(f.running_firmware_meets("27.2"));
    }

    #[test]
    fn sysfw_running_floor_requires_matching_boot_evidence() {
        let mut f = Facts {
            chosen_system_fw: Some("27.2".into()),
            chosen_iboot1: Some("mBoot-20457.41.3".into()),
            chosen_iboot2: Some("iBoot-8422.141.2".into()),
            chosen_os_fw: Some("13.5".into()),
            sfr: Some(Release {
                version: "27.2.1".into(),
                build: "26B131".into(),
            }),
            ..Facts::default()
        };
        assert!(f.running_firmware_meets("27.2"));
        assert!(!f.running_firmware_meets("27.2.1"));
        f.chosen_iboot2 = Some("mBoot-20457.41.3.0".into());
        assert!(f.running_firmware_meets("27.2"));
        f.chosen_iboot2 = Some("mBoot-20457.61.4".into());
        assert!(!f.running_firmware_meets("27.2"));
        f.chosen_iboot2 = None;
        f.chosen_os_fw = Some("27.3".into());
        assert!(!f.running_firmware_meets("27.2"));
        f.chosen_os_fw = None;
        f.chosen_iboot1 = Some("iBoot-0.2.3".into());
        assert!(!f.running_firmware_meets("27.2"));
        f.chosen_iboot1 = Some("mBoot-20457.41.3".into());
        f.sfr.as_mut().unwrap().version = "unknown".into();
        assert!(!f.running_firmware_meets("27.2"));
        f.sfr_proposed_present = true;
        assert!(make_plan(&f, f.verdict("27.3"), Some("macos-update"), None, "27.3").is_err());
    }

    #[test]
    fn isolated_facts_only_use_explicit_sources() {
        let root = tmp("snapshot");
        let chosen = root.join("proc/device-tree/chosen");
        std::fs::create_dir_all(&chosen).unwrap();
        std::fs::write(chosen.join("asahi,system-fw-version"), "26.1").unwrap();
        let read = |mode| collect_facts(mode, None, None, None, None);
        let f = read(Inputs::Offline).unwrap();
        assert_eq!(f.chosen_system_fw, None);
        assert!(f.nor.is_empty() && f.adt_storage.is_none() && f.ean_block_dev.is_none());
        assert_eq!(
            read(Inputs::Snapshot(&root))
                .unwrap()
                .chosen_system_fw
                .as_deref(),
            Some("26.1")
        );
        std::os::unix::fs::symlink(&chosen, chosen.join("asahi,iboot1-version")).unwrap();
        assert!(read(Inputs::Snapshot(&root)).is_err());
        for mode in [
            Inputs::detect(Some(&root), None, None, None),
            Inputs::detect(None, Some(&root), None, None),
            Inputs::detect(None, None, Some(&root), None),
            Inputs::detect(None, None, None, Some(&root)),
        ] {
            assert_eq!(mode, Inputs::Offline);
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn partial_and_empty_proposals_block_boot_approval() {
        let mut f = Facts {
            chosen_system_fw: Some("27.2".into()),
            ..Facts::default()
        };
        f.isc_error = Some("interrupted read".into());
        assert_eq!(f.verdict("27.2"), Verdict::Unknown);
        assert!(f.require_complete_inputs().is_err());
        f.sfr_proposed_present = true;
        assert_eq!(f.verdict("27.2"), Verdict::Inconsistent);
        assert!(!f.running_firmware_meets("27.2"));
    }

    #[test]
    fn chosen_aliases_must_agree() {
        let d = tmp("aliases");
        std::fs::write(d.join("aurora,system-fw-version"), b"27.2\0").unwrap();
        std::fs::write(d.join("aurora,iboot1-version"), b"mBoot-20457.41.3\0").unwrap();
        let read = || {
            let mut f = Facts::default();
            read_chosen(&mut f, &d);
            f
        };
        assert!(read().running_firmware_meets("27.2"));
        std::fs::write(d.join("asahi,system-fw-version"), "27.2").unwrap();
        assert!(!read().chosen_conflict);
        std::fs::write(d.join("system-fw-version"), "26.4").unwrap();
        assert_eq!(read().verdict("27.2"), Verdict::Inconsistent);
        assert!(!read().running_firmware_meets("27.2"));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn chosen_and_verdict() {
        let d = tmp("chosen");
        std::fs::write(d.join("asahi,system-fw-version"), b"26.2\0").unwrap();
        std::fs::write(d.join("asahi,iboot1-version"), b"iBoot-13822.61.10\0").unwrap();
        std::fs::write(d.join("asahi,os-fw-version"), b"13.5\0").unwrap();
        let mut f = Facts::default();
        read_chosen(&mut f, &d);
        assert_eq!(f.chosen_system_fw.as_deref(), Some("26.2"));
        assert_eq!(f.chosen_iboot2, None);
        assert_eq!(f.verdict("27.2"), Verdict::Below);
        assert_eq!(f.verdict("26.2"), Verdict::Meets);
        assert_eq!(f.verdict("13.5"), Verdict::Meets);
        // iSCPreboot wins over /chosen, and the disagreement is visible.
        f.sfr = Some(Release {
            version: "27.2.1".into(),
            build: "26B131".into(),
        });
        assert_eq!(f.verdict("27.2"), Verdict::Inconsistent);
        assert!(f.sources_disagree());
        f.chosen_system_fw = Some("27.2".into());
        assert!(!f.sources_disagree(), "/chosen truncates the patch level");
        assert_eq!(f.verdict("27.2"), Verdict::Meets);
        f.chosen_system_fw = Some("27.3".into());
        assert!(f.sources_disagree());
        // The j316s after a DFU update that stopped at 41%: NOR runs 27.2,
        // the SFR plist still says 26.2. Neither OK nor BELOW.
        f.sfr = Some(Release {
            version: "26.2".into(),
            build: "25C56".into(),
        });
        f.chosen_system_fw = Some("27.2".into());
        assert_eq!(f.verdict("27.2"), Verdict::Inconsistent);
        assert_eq!(f.verdict("13.5"), Verdict::Inconsistent);
        assert_eq!(Facts::default().verdict("27.2"), Verdict::Unknown);
        // A malformed or missing SFR version is skipped, never compared.
        for bad in ["?", "27.2.unknown", "", "27..2"] {
            f.sfr = Some(Release {
                version: bad.into(),
                build: "?".into(),
            });
            f.chosen_system_fw = Some("27.2".into());
            assert_eq!(f.verdict("27.2"), Verdict::Meets, "{bad:?} masked /chosen");
            assert!(!f.sources_disagree());
            f.chosen_system_fw = None;
            assert_eq!(f.verdict("27.2"), Verdict::Unknown, "{bad:?}");
            f.chosen_system_fw = Some("27.x".into());
            assert_eq!(f.verdict("27.2"), Verdict::Unknown, "{bad:?} + bad /chosen");
        }
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn mtd_flags() {
        let d = tmp("mtd");
        for (dev, name, size, flags, ty) in [
            ("mtd3", "nvram", "1048576", "0xc00", "nor"),
            ("mtd4", "firmware", "7340032", "0x800", "nor"),
            ("mtd0", "aura_stage1.log", "16384", "0x1c00", "ram"),
        ] {
            let p = d.join(dev);
            std::fs::create_dir_all(&p).unwrap();
            for (f, v) in [
                ("name", name),
                ("size", size),
                ("flags", flags),
                ("type", ty),
            ] {
                std::fs::write(p.join(f), format!("{v}\n")).unwrap();
            }
        }
        std::fs::create_dir_all(d.join("mtd4ro")).unwrap();
        let m = read_mtd(&d);
        assert_eq!(m.len(), 2);
        assert_eq!(m[0].name, "nvram");
        assert!(m[0].writable);
        assert_eq!(m[1].size, 0x700000);
        let f = Facts {
            nor: m,
            ..Default::default()
        };
        assert_eq!(f.nor_firmware_writable(), Some(false));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn plan_checks_route_and_ipsw_even_when_met() {
        let f = Facts {
            chosen_system_fw: Some("27.2".into()),
            ..Default::default()
        };
        let v = f.verdict("27.2");
        assert_eq!(v, Verdict::Meets);
        let met = make_plan(&f, v, Some("linux-native"), None, "27.2").unwrap();
        assert!(met.steps.is_empty());
        assert!(plan(&f, v, Some("nor"), None, "27.2").is_err());
        let missing = std::env::temp_dir().join("aurora-stub-sysfw-no-such.ipsw");
        assert!(plan(&f, v, None, Some(missing.to_str().unwrap()), "27.2").is_err());
        assert_eq!(plan(&f, v, None, None, "27.2").unwrap(), Verdict::Meets);
        let below = Facts {
            chosen_system_fw: Some("26.2".into()),
            ..Default::default()
        };
        for route in [None, Some("linux-native")] {
            let read_only = make_plan(&below, Verdict::Below, route, None, "27.2").unwrap();
            assert_eq!(read_only.route, Route::LinuxNative);
            assert_eq!(read_only.target, "27.2");
            let steps = read_only.steps.join(" ");
            assert!(steps.contains("upgrade --dry-run"));
            assert!(!steps.contains("DFU") && !steps.contains("macOS"));
        }
        assert_eq!(
            plan(&below, Verdict::Below, Some("dfu-update"), None, "27.2").unwrap(),
            Verdict::Below
        );
    }

    /// A 64-sector GPT image with 4 KiB sectors (the internal NVMe's
    /// logical size), one partition per `(type GUID, first, last)`.
    fn gpt_image(tag: &str, parts: &[([u8; 16], u64, u64)]) -> PathBuf {
        use apfuse_core::gpt::crc32;
        const BS: usize = 4096;
        const SECTORS: u64 = 64;
        let mut img = vec![0u8; BS * SECTORS as usize];
        // Protective MBR.
        img[446 + 4] = 0xee;
        img[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&((SECTORS - 1) as u32).to_le_bytes());
        img[510] = 0x55;
        img[511] = 0xaa;
        let mut array = vec![0u8; 128 * 128];
        for (n, (ty, first, last)) in parts.iter().enumerate() {
            let e = &mut array[n * 128..(n + 1) * 128];
            e[..16].copy_from_slice(ty);
            e[16] = 0x10 + n as u8; // unique, nonzero partition GUID
            e[31] = 0x5a;
            e[32..40].copy_from_slice(&first.to_le_bytes());
            e[40..48].copy_from_slice(&last.to_le_bytes());
        }
        let array_crc = crc32(0, &array);
        let (first_usable, last_usable) = (6u64, SECTORS - 6);
        for (lba, other, array_lba) in [(1u64, SECTORS - 1, 2u64), (SECTORS - 1, 1, SECTORS - 5)] {
            let mut h = [0u8; 92];
            h[..8].copy_from_slice(b"EFI PART");
            h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
            h[12..16].copy_from_slice(&92u32.to_le_bytes());
            h[24..32].copy_from_slice(&lba.to_le_bytes());
            h[32..40].copy_from_slice(&other.to_le_bytes());
            h[40..48].copy_from_slice(&first_usable.to_le_bytes());
            h[48..56].copy_from_slice(&last_usable.to_le_bytes());
            h[56] = 0xd1; // nonzero disk GUID
            h[72..80].copy_from_slice(&array_lba.to_le_bytes());
            h[80..84].copy_from_slice(&128u32.to_le_bytes());
            h[84..88].copy_from_slice(&128u32.to_le_bytes());
            h[88..92].copy_from_slice(&array_crc.to_le_bytes());
            let crc = crc32(0, &h);
            h[16..20].copy_from_slice(&crc.to_le_bytes());
            let at = lba as usize * BS;
            img[at..at + 92].copy_from_slice(&h);
            let at = array_lba as usize * BS;
            img[at..at + array.len()].copy_from_slice(&array);
        }
        let path = tmp(tag).join("disk.img");
        std::fs::write(&path, img).unwrap();
        path
    }

    /// Apple APFS container type (7C3457EF-0000-11AA-AA11-00306543ECAC).
    const APFS_TYPE: [u8; 16] = [
        0xef, 0x57, 0x34, 0x7c, 0x00, 0x00, 0xaa, 0x11, 0xaa, 0x11, 0x00, 0x30, 0x65, 0x43, 0xec,
        0xac,
    ];

    #[test]
    fn recovery_logical_gpt_requires_readonly_matching_headers_and_mbr() {
        use apfuse_fs::{FileDevice, partition::read_only_partitions};
        let path = gpt_image("ro-gpt", &[(APFS_TYPE, 6, 40)]);
        let inspect = |ro, bs| read_only_partitions(&FileDevice::open(&path, ro).unwrap(), bs);
        let parts = inspect(true, 4096).unwrap();
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].offset, 6 * 4096);
        assert!(inspect(false, 4096).is_err());
        for bs in [0, 512, 1023, 131072] {
            assert!(inspect(true, bs).is_err());
        }
        let clean = std::fs::read(&path).unwrap();
        for at in [510, 4096, 8192, 59 * 4096, 63 * 4096] {
            let mut damaged = clean.clone();
            damaged[at] ^= 1;
            std::fs::write(&path, damaged).unwrap();
            assert!(inspect(true, 4096).is_err());
        }
    }

    #[test]
    fn recovery_container_from_gpt() {
        let with = gpt_image(
            "rc-with",
            &[(APFS_TYPE, 6, 40), (RECOVERY_CONTAINER_TYPE, 41, 58)],
        );
        assert_eq!(
            read_recovery_container(&with).unwrap(),
            RecoveryContainer::Present {
                number: 2,
                bytes: 18 * 4096
            }
        );
        // The j316s shape: containers, but no Apple_APFS_Recovery.
        let without = gpt_image("rc-without", &[(APFS_TYPE, 6, 40), (APFS_TYPE, 41, 58)]);
        assert_eq!(
            read_recovery_container(&without).unwrap(),
            RecoveryContainer::Absent
        );
        // A file with no GPT is refused, not reported as Absent.
        let blank = tmp("rc-blank").join("blank.img");
        std::fs::write(&blank, vec![0u8; 64 * 4096]).unwrap();
        assert!(read_recovery_container(&blank).is_err());
    }

    #[test]
    fn dfu_update_plan_refuses_a_disk_without_recovery_container() {
        let below = Facts {
            chosen_system_fw: Some("26.2".into()),
            ..Default::default()
        };
        assert_eq!(below.verdict("27.2"), Verdict::Below);
        let mut f = below.clone();
        f.recovery_container = Some(RecoveryContainer::Absent);
        assert!(plan(&f, Verdict::Below, None, None, "27.2").is_err());
        assert!(plan(&f, Verdict::Below, Some("dfu-update"), None, "27.2").is_err());
        // Other routes do not go through the update restore.
        assert!(plan(&f, Verdict::Below, Some("recovery-install"), None, "27.2").is_ok());
        // Refused even when the target is met: same rule as the IPSW check.
        assert!(plan(&f, Verdict::Meets, None, None, "27.2").is_err());
        f.recovery_container = Some(RecoveryContainer::Present {
            number: 7,
            bytes: 5_000_000_000,
        });
        assert_eq!(
            plan(&f, Verdict::Below, None, None, "27.2").unwrap(),
            Verdict::Below
        );
        // Omitted disk is unknown. A supplied unreadable disk blocks the plan.
        assert!(plan(&below, Verdict::Below, None, None, "27.2").is_ok());
        let mut unreadable = below.clone();
        unreadable.disk_error = Some("permission denied".into());
        assert!(plan(&unreadable, Verdict::Below, None, None, "27.2").is_err());
    }

    #[test]
    fn routes() {
        assert!(route_steps(Route::DfuUpdate, "27.2").unwrap().len() > 3);
        assert!(route_steps(Route::LinuxNative, "27.2").unwrap().last().unwrap().contains("Stop here"));
        assert!(route_steps(Route::StubFinish, "27.2").is_err());
        assert!(
            route_steps(Route::MacosUpdate, "27.2")
                .unwrap()
                .iter()
                .any(|l| l.contains("27.2"))
        );
        for r in [
            "dfu-update",
            "recovery-install",
            "macos-update",
            "installer-usb",
            "stub-finish",
            "linux-native",
        ] {
            assert_eq!(Route::parse(r).unwrap().name(), r);
        }
        assert!(Route::parse("nor").is_none());
        let usb = route_steps(Route::InstallerUsb, "27.2").unwrap();
        assert!(
            usb.iter()
                .any(|l| l.contains("EXTERNAL") && l.contains("27.2"))
        );
        assert!(usb.iter().any(|l| l.contains("no standalone firmware-only")));
    }

    fn build_adt_node(name: &str, props: &[(&str, &[u8])], children: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        let nprops = (props.len() + 1) as u32;
        out.extend_from_slice(&nprops.to_le_bytes());
        out.extend_from_slice(&(children.len() as u32).to_le_bytes());
        let push_prop = |buf: &mut Vec<u8>, k: &str, v: &[u8]| {
            let mut key = [0u8; 32];
            let kb = k.as_bytes();
            key[..kb.len()].copy_from_slice(kb);
            buf.extend_from_slice(&key);
            buf.extend_from_slice(&(v.len() as u32).to_le_bytes());
            buf.extend_from_slice(v);
            let pad = (4 - (v.len() & 3)) & 3;
            buf.extend_from_slice(&vec![0u8; pad]);
        };
        let mut nval = name.as_bytes().to_vec();
        nval.push(0);
        push_prop(&mut out, "name", &nval);
        for (k, v) in props {
            push_prop(&mut out, k, v);
        }
        for c in children {
            out.extend_from_slice(c);
        }
        out
    }

    fn ns_bytes(entries: &[(u32, u32, u32)]) -> Vec<u8> {
        let mut out = Vec::new();
        for &(nsid, kind, blocks) in entries {
            out.extend_from_slice(&nsid.to_le_bytes());
            out.extend_from_slice(&kind.to_le_bytes());
            out.extend_from_slice(&blocks.to_le_bytes());
        }
        out
    }

    fn nor_regs(ranges: &[(u32, u32)]) -> Vec<u8> {
        ranges
            .iter()
            .flat_map(|&(start, size)| start.to_le_bytes().into_iter().chain(size.to_le_bytes()))
            .collect()
    }

    fn nor_tree(parts: &[Vec<u8>]) -> Vec<u8> {
        build_adt_node("device-tree", &[], &[build_adt_node("arm-io", &[], parts)])
    }

    fn nor_child(name: &str, reg: &[u8]) -> Vec<u8> {
        build_adt_node(name, &[("reg", reg)], &[])
    }

    #[test]
    fn adt_nor_rejects_bad_extents() {
        for bad in [
            vec![0; 7],
            vec![0; 9],
            nor_regs(&[(4, 0)]),
            nor_regs(&[(u32::MAX, 2)]),
            nor_regs(&[(0, 8), (4, 8)]),
            nor_regs(&[(8, 2), (0, 12)]),
            nor_regs(&[(0, 4), (0, 4)]),
        ] {
            let chip = build_adt_node("spinor", &[], &[nor_child("firmware", &bad)]);
            assert!(parse_adt_storage(&nor_tree(&[chip])).is_err());
        }
    }

    #[test]
    fn adt_nor_separates_factory_data() {
        let firmware = nor_child("firmware", &nor_regs(&[(12, 4), (0, 4)]));
        let make = |key, reg: &[u8]| {
            let extra = nor_child(key, reg);
            let chip = build_adt_node("spinor", &[], &[extra, firmware.clone()]);
            parse_adt_storage(&nor_tree(&[chip]))
        };
        for name in ["syscfg", "anvram"] {
            assert!(make(name, &nor_regs(&[(4, 9)])).is_err());
            assert!(make(name, &nor_regs(&[(4, 4), (13, 1)])).is_err());
            assert!(make(name, &nor_regs(&[(4, 8)])).is_ok());
        }
        assert!(make("firmware", &nor_regs(&[(4, 8)])).is_err());
    }

    #[test]
    fn adt_nor_rejects_mixed_sources() {
        let a = nor_regs(&[(0, 4)]);
        let b = nor_regs(&[(4, 4)]);
        let repeated = build_adt_node("firmware", &[("reg", &a), ("reg", &b)], &[]);
        let chip = |node| build_adt_node("spinor", &[], &[node]);
        assert!(parse_adt_storage(&nor_tree(&[chip(repeated)])).is_err());
        let first = chip(nor_child("firmware", &a));
        let second = chip(nor_child("syscfg", &b));
        assert!(parse_adt_storage(&nor_tree(&[first.clone(), second])).is_err());
        let nand = build_adt_node("defaults", &[("pcie-nand-boot-supported", &[])], &[]);
        let tree = build_adt_node("device-tree", &[], &[nand, first]);
        assert!(parse_adt_storage(&tree).is_err());
    }

    #[test]
    fn adt_nor_counts_bytes_without_including_gaps() {
        let chip = build_adt_node(
            "spinor",
            &[],
            &[
                nor_child("syscfg", &nor_regs(&[(4, 2), (8, 4)])),
                nor_child("firmware", &nor_regs(&[(12, 4), (0, 4)])),
                nor_child("anvram", &nor_regs(&[(16, 4)])),
            ],
        );
        let map = parse_adt_storage(&nor_tree(&[chip])).unwrap();
        assert_eq!(
            map.nor_firmware,
            Some(NorFirmware {
                regions: 2,
                bytes: 8,
                has_syscfg: true,
                has_anvram: true,
            })
        );
        let top = nor_child("firmware", &nor_regs(&[(u32::MAX, 1)]));
        let chip = build_adt_node("spinor", &[], &[top]);
        assert_eq!(
            parse_adt_storage(&nor_tree(&[chip]))
                .unwrap()
                .nor_firmware
                .unwrap()
                .bytes,
            1
        );
    }

    #[test]
    fn adt_storage_selects_nor_vs_pcie_nand_by_properties() {
        const ANS_NS_MAIN: u32 = 0x01;
        const ANS_NS_PANIC: u32 = 0x08;
        // Three consecutive regions and a separate EAN namespace.
        let nor_reg = nor_regs(&[(0, 4), (4, 12), (16, 12)]);
        let nor_ns = ns_bytes(&[(1, ANS_NS_MAIN, 0), (2, ANS_NS_PANIC, 0x300), (3, ANS_NS_EAN, 0x8000)]);
        let nor_adt = build_adt_node(
            "device-tree",
            &[],
            &[
                build_adt_node("defaults", &[("ean-storage-present", &[])], &[]),
                build_adt_node(
                    "arm-io",
                    &[],
                    &[
                        build_adt_node("ans", &[("namespaces", &nor_ns)], &[]),
                        build_adt_node(
                            "spi0",
                            &[],
                            &[build_adt_node(
                                "spinor",
                                &[],
                                &[build_adt_node("firmware", &[("reg", &nor_reg)], &[])],
                            )],
                        ),
                    ],
                ),
            ],
        );
        let parsed = parse_adt_storage(&nor_adt).unwrap();
        assert_eq!(
            parsed.boot_backend(),
            BootBackend::SpiNor(NorFirmware {
                regions: 3,
                bytes: 28,
                has_syscfg: false,
                has_anvram: false,
            })
        );
        assert_eq!(parsed.namespace_by_kind(ANS_NS_EAN).unwrap().nsid, 3);
        assert_eq!(parsed.namespace_by_kind(ANS_NS_FW_BOOT), None);

        // PCIe NAND Mac (Neo T8140 shape): n2=FW/Boot(0x0e), n4=EAN(0x0d).
        let neo_ns = ns_bytes(&[
            (1, ANS_NS_MAIN, 0),
            (2, ANS_NS_FW_BOOT, 0x800),
            (3, ANS_NS_PANIC, 0x300),
            (4, ANS_NS_EAN, 0x8000),
        ]);
        let neo_adt = build_adt_node(
            "device-tree",
            &[],
            &[
                build_adt_node(
                    "defaults",
                    &[
                        ("pcie-nand-boot-supported", &[]),
                        ("snap-has-combined-images", &[]),
                        ("ean-storage-present", &[]),
                    ],
                    &[],
                ),
                build_adt_node("arm-io", &[], &[build_adt_node("ans", &[("namespaces", &neo_ns)], &[])]),
            ],
        );
        let parsed = parse_adt_storage(&neo_adt).unwrap();
        assert_eq!(
            parsed.boot_backend(),
            BootBackend::PcieNand {
                fw_nsid: Some(2),
                fw_bytes: Some(8 * 1024 * 1024),
                combined_images: true,
            }
        );
        assert_eq!(parsed.namespace_by_kind(ANS_NS_EAN).unwrap().nsid, 4);

        // PCIe NAND Mac (M5 T8152 shape): swapped NSIDs n3=EAN(0x0d), n4=FW/Boot(0x0e).
        let m5_ns = ns_bytes(&[
            (1, ANS_NS_MAIN, 0),
            (2, ANS_NS_PANIC, 0x300),
            (3, ANS_NS_EAN, 0x8000),
            (4, ANS_NS_FW_BOOT, 0x800),
        ]);
        let m5_adt = build_adt_node(
            "device-tree",
            &[],
            &[
                build_adt_node(
                    "defaults",
                    &[("pcie-nand-boot-supported", &[]), ("ean-storage-present", &[])],
                    &[],
                ),
                build_adt_node(
                    "arm-io",
                    &[],
                    &[
                        build_adt_node("ans", &[("namespaces", &m5_ns)], &[]),
                        build_adt_node(
                            "spinor",
                            &[],
                            &[build_adt_node("firmware", &[("reg", &[])], &[])],
                        ),
                    ],
                ),
            ],
        );
        let parsed = parse_adt_storage(&m5_adt).unwrap();
        assert_eq!(
            parsed.boot_backend(),
            BootBackend::PcieNand {
                fw_nsid: Some(4),
                fw_bytes: Some(8 * 1024 * 1024),
                combined_images: false,
            }
        );
        assert_eq!(parsed.namespace_by_kind(ANS_NS_EAN).unwrap().nsid, 3);

        // Malformed / truncated ADT is rejected cleanly.
        assert!(parse_adt_storage(&[]).is_err());
        assert!(parse_adt_storage(&[1, 0, 0, 0, 0, 0, 0, 0]).is_err());
    }

    #[test]
    fn storage_mapping_requires_one_complete_ans_table() {
        let ans = |ns: &[u8]| build_adt_node("ans", &[("namespaces", ns)], &[]);
        let tree = |nodes: &[Vec<u8>]| {
            build_adt_node("device-tree", &[], &[build_adt_node("arm-io", &[], nodes)])
        };
        let ean = ns_bytes(&[(3, ANS_NS_EAN, 32)]);
        let mut truncated = ean.clone();
        truncated.push(0);
        for raw in [
            vec![],
            truncated,
            ns_bytes(&[(0, ANS_NS_EAN, 32)]),
            ns_bytes(&[(u32::MAX, ANS_NS_FW_BOOT, 32)]),
            ns_bytes(&[(3, ANS_NS_EAN, 0)]),
            ns_bytes(&[(3, ANS_NS_FW_BOOT, 0)]),
            ns_bytes(&[(3, ANS_NS_EAN, 32), (3, 1, 0)]),
            ns_bytes(&[(3, ANS_NS_EAN, 32), (4, ANS_NS_EAN, 32)]),
            ns_bytes(&[(3, ANS_NS_FW_BOOT, 32), (4, ANS_NS_FW_BOOT, 32)]),
        ] {
            assert!(parse_adt_storage(&tree(&[ans(&raw)])).is_err());
        }
        let repeated = build_adt_node("ans", &[("namespaces", &ean), ("namespaces", &ean)], &[]);
        assert!(parse_adt_storage(&tree(&[repeated])).is_err());
        assert!(parse_adt_storage(&tree(&[ans(&ean), ans(&ean)])).is_err());
        // Ignore a different bus with a child of the same name. Other
        // namespace types need not have unique roles or nonzero sizes.
        let other = build_adt_node("other", &[], &[ans(&ean)]);
        let raw = ns_bytes(&[(1, 1, 0), (2, 1, 0), (5, ANS_NS_EAN, 32)]);
        let parsed = parse_adt_storage(&tree(&[other, ans(&raw)])).unwrap();
        assert_eq!(parsed.namespace_by_kind(ANS_NS_EAN).unwrap().nsid, 5);
    }

    #[test]
    fn ean_header_parse_and_validation() {
        let mut buf = vec![0u8; 4096];
        buf[0..4].copy_from_slice(&1u32.to_le_bytes());
        buf[4..8].copy_from_slice(&EAN_MAGIC.to_le_bytes());
        buf[8..12].copy_from_slice(&2u32.to_le_bytes());
        buf[12..16].copy_from_slice(&(128u32 * 1024 * 1024).to_le_bytes());
        buf[16..20].copy_from_slice(&(4u32 * 1024 * 1024).to_le_bytes());
        // Entry 0: "ifw1" stored reversed as "1wfi"
        let e0 = EAN_DIR_OFFSET;
        buf[e0..e0 + 4].copy_from_slice(b"1wfi");
        buf[e0 + 4..e0 + 8].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[e0 + 8..e0 + 12].copy_from_slice(&0x30_0000u32.to_le_bytes());
        buf[e0 + 12..e0 + 16].copy_from_slice(&5u32.to_le_bytes());
        // Entry 1: "nefw" stored reversed as "wfen"
        let e1 = EAN_DIR_OFFSET + EAN_ENTRY_LEN;
        buf[e1..e1 + 4].copy_from_slice(b"wfen");
        buf[e1 + 4..e1 + 8].copy_from_slice(&0x30_1000u32.to_le_bytes());
        buf[e1 + 8..e1 + 12].copy_from_slice(&0x0b_e000u32.to_le_bytes());
        buf[e1 + 12..e1 + 16].copy_from_slice(&8u32.to_le_bytes());

        let s = parse_ean_header(&buf).unwrap();
        assert_eq!(s.entries.len(), 2);
        assert_eq!(s.entries[0].key, "ifw1");
        assert_eq!(s.entries[0].size, 0x30_0000);
        assert_eq!(s.entries[0].generation, 5);
        assert_eq!(s.entries[1].key, "nefw");

        // Bad magic rejected.
        let mut bad = buf.clone();
        bad[4] = 0;
        assert!(parse_ean_header(&bad).is_none());

        // Out-of-bounds entry rejected.
        let mut oob = buf.clone();
        oob[e0 + 4..e0 + 8].copy_from_slice(&(128u32 * 1024 * 1024).to_le_bytes());
        assert!(parse_ean_header(&oob).is_none());
    }

    #[test]
    fn only_live_chosen_secure_boot_hashes_can_bind_sfr_to_this_boot() {
        let hash = [13u8; 48];
        let make = |props: &[(&str, &[u8])]| {
            let secure = build_adt_node("secure-boot-hashes", props, &[]);
            let chosen = build_adt_node("chosen", &[("boot-manifest-hash", &[55; 48])], &[secure]);
            build_adt_node(
                "device-tree",
                &[("sfr-manifest-hash", &[55; 48])],
                &[chosen],
            )
        };
        let name = "sfr-manifest-hash";
        assert!(parse_adt_storage(&make(&[(name, &hash), (name, &hash)])).is_err());
        assert!(parse_adt_storage(&make(&[(name, &[0; 47])])).is_err());
        assert!(
            parse_adt_storage(&make(&[]))
                .unwrap()
                .boot_sfr_hash
                .is_none()
        );
        let mut f = Facts {
            adt_storage: Some(parse_adt_storage(&make(&[(name, &hash)])).unwrap()),
            adt_source: Some("fixture"),
            sfr_ticket_sha384: Some(hash),
            ..Facts::default()
        };
        assert_eq!(f.boot_sfr_match(), None);
        f.adt_source = Some("sysfs");
        assert_eq!(f.boot_sfr_match(), Some(true));
        f.adt_source = Some("phram-ro");
        f.sfr_ticket_sha384 = Some([55; 48]);
        assert_eq!(f.boot_sfr_match(), Some(false));
        assert_eq!(f.verdict("27.2"), Verdict::Inconsistent);
        assert!(f.require_complete_inputs().is_err());
        f.adt_storage.as_mut().unwrap().boot_sfr_hash = Some([0; 48]);
        assert_eq!(f.boot_sfr_match(), None);
    }

    #[test]
    fn sparse_adt_inventory_skips_unrelated_property_values() {
        // Reject every read intersecting any part of an unrelated value.
        let unused = [0x5a; 241];
        let chosen = build_adt_node("chosen", &[("random-seed", &unused), ("reg", &unused)], &[]);
        let ns = [3u32, ANS_NS_EAN, 0x8000]
            .iter()
            .flat_map(|n| n.to_le_bytes())
            .collect::<Vec<_>>();
        let ans = build_adt_node("ans", &[("namespaces", &ns)], &[]);
        let io = build_adt_node("arm-io", &[], &[ans]);
        let tree = build_adt_node(
            "device-tree",
            &[
                ("compatible", b"J313AP\0MacBookAir10,1\0"),
                ("other", &unused),
            ],
            &[chosen, io],
        );
        let skipped = tree
            .windows(unused.len())
            .enumerate()
            .filter(|(_, v)| *v == unused)
            .map(|(i, _)| i..i + unused.len())
            .collect::<Vec<_>>();
        assert_eq!(skipped.len(), 3);
        let read = |off: usize, bytes: &mut [u8]| {
            let end = off + bytes.len();
            assert!(skipped.iter().all(|r| end <= r.start || off >= r.end));
            bytes.copy_from_slice(&tree[off..end]);
            Ok(())
        };
        let result = parse_adt_from(&AdtReader {
            size: tree.len(),
            read_at: &read,
        })
        .unwrap();
        assert_eq!(result.product.as_deref(), Some("MacBookAir10,1"));
        assert_eq!(result.ans_namespaces[0].bytes(), 128 << 20);
        assert!(
            parse_adt_from(&AdtReader {
                size: tree.len() - 1,
                read_at: &read
            })
            .is_err()
        );
        let synthetic = build_adt_node("device-tree", &[("aurora,synthetic", &[])], &[]);
        assert!(parse_adt_storage(&synthetic).is_err());
    }

    #[test]
    fn adt_read_bounds_the_stream_even_without_a_reported_length() {
        // An empty root node followed by padding would parse even if truncated.
        let path = Path::new("stream");
        assert!(read_adt_stream(std::io::repeat(0).take(MAX_ADT), path).is_ok());
        let mut oversized = std::io::repeat(0).take(MAX_ADT + 2);
        let err = read_adt_stream(&mut oversized, path).unwrap_err();
        assert!(err.to_string().contains("ADT exceeds 16 MiB"));
        assert_eq!(oversized.limit(), 1);
    }

    #[test]
    fn find_ans_block_dev_requires_driver_nsid_and_size() {
        use std::os::unix::fs::symlink;

        let d = tmp("ans-sysfs");
        let n2 = d.join("nvme0n2");
        std::fs::create_dir_all(n2.join("device/device")).unwrap();
        std::fs::write(n2.join("nsid"), "2\n").unwrap();
        std::fs::write(n2.join("size"), format!("{}\n", 0x800u64 * 8)).unwrap();
        let fw_ns = AnsNamespace {
            nsid: 2,
            kind: ANS_NS_FW_BOOT,
            blocks_4k: 0x800,
        };
        let driver = n2.join("device/device/driver");
        assert_eq!(find_ans_block_dev(&d, fw_ns), None);
        std::fs::write(&driver, "nvme-apple").unwrap();
        assert_eq!(find_ans_block_dev(&d, fw_ns), None);
        std::fs::remove_file(&driver).unwrap();
        symlink("../../../drivers/nvme", &driver).unwrap();
        assert_eq!(find_ans_block_dev(&d, fw_ns), None);
        std::fs::remove_file(&driver).unwrap();
        symlink("../../../drivers/nvme-apple", &driver).unwrap();
        assert_eq!(find_ans_block_dev(&d, fw_ns).as_deref(), Some("nvme0n2"));
        let second = d.join("nvme1n2");
        symlink(&n2, &second).unwrap();
        assert_eq!(find_ans_block_dev(&d, fw_ns), None);
        std::fs::remove_file(second).unwrap();
        assert_eq!(find_ans_block_dev(&d, fw_ns).as_deref(), Some("nvme0n2"));
        let wrong_id = AnsNamespace { nsid: 4, ..fw_ns };
        let wrong_size = AnsNamespace {
            blocks_4k: 0x8000,
            ..fw_ns
        };
        assert_eq!(find_ans_block_dev(&d, wrong_id), None);
        assert_eq!(find_ans_block_dev(&d, wrong_size), None);
        std::fs::write(n2.join("partition"), "1\n").unwrap();
        assert_eq!(find_ans_block_dev(&d, fw_ns), None);
    }

    #[test]
    fn boot_and_ean_must_share_a_controller() {
        use std::fs;
        use std::os::unix::fs::symlink;

        let root = tmp("ans-pair");
        let sys = root.join("block");
        let boot = AnsNamespace {
            nsid: 2,
            kind: ANS_NS_FW_BOOT,
            blocks_4k: 2048,
        };
        let ean = AnsNamespace {
            nsid: 4,
            kind: ANS_NS_EAN,
            blocks_4k: 32768,
        };
        let mut storage = AdtStorage {
            pcie_nand_boot: true,
            ean_storage_present: true,
            ans_namespaces: vec![boot, ean],
            ..Default::default()
        };
        for (name, ns, ctrl) in [("nvme0n2", boot, "a"), ("nvme1n4", ean, "b")] {
            let disk = sys.join(name);
            let parent = root.join(ctrl);
            fs::create_dir_all(&disk).unwrap();
            fs::create_dir_all(parent.join("device")).unwrap();
            symlink("../../drivers/nvme-apple", parent.join("device/driver")).unwrap();
            symlink(parent, disk.join("device")).unwrap();
            fs::write(disk.join("nsid"), ns.nsid.to_string()).unwrap();
            fs::write(disk.join("size"), (ns.bytes() / 512).to_string()).unwrap();
        }
        let mut header = [0u8; 4096];
        header[..4].copy_from_slice(&1u32.to_le_bytes());
        header[4..8].copy_from_slice(&EAN_MAGIC.to_le_bytes());
        header[12..16].copy_from_slice(&(ean.bytes() as u32).to_le_bytes());
        fs::write(root.join("nvme1n4"), header).unwrap();
        let probe = |storage: &AdtStorage| {
            let mut facts = Facts::default();
            probe_ans(storage, &sys, &root, &mut facts);
            facts
        };
        let split = probe(&storage);
        assert!(split.ean_summary.is_none());
        assert!(split.fw_block_dev.is_none() && split.ean_block_dev.is_none());
        assert!(split.ean_error.unwrap().contains("controller"));

        // Follow sysfs links. Neither disk names nor matching driver names identify the controller.
        fs::remove_file(sys.join("nvme1n4/device")).unwrap();
        symlink("../../a", sys.join("nvme1n4/device")).unwrap();
        let paired = probe(&storage);
        assert_eq!(paired.fw_block_dev.as_deref(), Some("nvme0n2"));
        assert_eq!(paired.ean_block_dev.as_deref(), Some("nvme1n4"));
        assert!(paired.ean_summary.is_some());

        storage.ans_namespaces = vec![ean];
        storage.pcie_nand_boot = false;
        assert!(probe(&storage).ean_summary.is_some());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn manifest_update_identity() {
        let id = |board: &str, behavior: &str| {
            Value::Dict(vec![
                ("ApBoardID".into(), Value::String(board.into())),
                ("ApChipID".into(), Value::String("0x6000".into())),
                (
                    "Info".into(),
                    Value::Dict(vec![
                        ("RestoreBehavior".into(), Value::String(behavior.into())),
                        ("Variant".into(), Value::String("macOS Customer".into())),
                        ("DeviceClass".into(), Value::String("j316sap".into())),
                    ]),
                ),
            ])
        };
        let m = Value::Dict(vec![(
            "BuildIdentities".into(),
            Value::Array(vec![
                id("0x0A", "Erase"),
                id("0x0A", "Update"),
                id("0x08", "Update"),
            ]),
        )]);
        let got = update_identities(&m, 0x0a, 0x6000);
        assert_eq!(got, vec![("macOS Customer".into(), "j316sap".into())]);
        assert!(update_identities(&m, 0x0b, 0x6000).is_empty());
    }

    #[test]
    fn ean_header_crc32_and_sfr_proposed_inconsistent() {
        let mut buf = vec![0u8; EAN_HEADER_LEN];
        buf[0..4].copy_from_slice(&1u32.to_le_bytes());
        buf[4..8].copy_from_slice(&EAN_MAGIC.to_le_bytes());
        buf[8..12].copy_from_slice(&0u32.to_le_bytes());
        buf[12..16].copy_from_slice(&(128u32 * 1024 * 1024).to_le_bytes());
        buf[16..20].copy_from_slice(&(4096u32).to_le_bytes());
        let crc = apfuse_core::gpt::crc32(0, &buf[..EAN_CRC_OFFSET]);
        buf[EAN_CRC_OFFSET..EAN_CRC_OFFSET + 4].copy_from_slice(&crc.to_le_bytes());
        let good = parse_ean_header(&buf).unwrap();
        assert_eq!(good.header_crc, Some(crc));
        assert_eq!(good.header_crc_valid, Some(true));

        buf[EAN_CRC_OFFSET] ^= 1;
        let bad = parse_ean_header(&buf).unwrap();
        assert_eq!(bad.header_crc_valid, Some(false));

        let mut f = Facts {
            sfr: Some(Release {
                version: "27.2.1".into(),
                build: "26B131".into(),
            }),
            chosen_system_fw: Some("27.2".into()),
            ..Default::default()
        };
        assert_eq!(f.verdict("27.2"), Verdict::Meets);
        f.sfr_proposed = vec!["sep-firmware.img4".into()];
        assert_eq!(f.verdict("27.2"), Verdict::Inconsistent);
    }
}
