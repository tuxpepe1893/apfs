// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Publish one self-contained rehearsal. Inputs are immutable. If staging
//! stops before the final directory rename the old images remain usable.

mod recheck;
pub(crate) use recheck::against_ipsw;

use super::{
    ComponentRole, JsonValue, PreparedStage, StageArgs, build_plan_json, require_regular_file,
    sfr_proposed_files, stage_ean_image_fixture, stage_isc_image_fixture,
};
use crate::error::{Error, Result, refuse};
use crate::hash::{Sha256, hex, sha256};
use crate::{journal, json, sysfw};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const PLAN: &str = "stage-plan.json";
const SEAL: &str = "stage-plan.sha256";
const MAX_PLAN: u64 = 8 << 20;
const MAX_FIXTURE: u64 = 4 << 30;

pub(super) fn component_name(key: &str) -> Result<()> {
    if key.is_empty()
        || key.len() > 240
        || key == "."
        || key.contains("..")
        || key.contains(['/', '\\'])
        || key.chars().any(char::is_control)
    {
        refuse!("invalid BuildManifest firmware component name");
    }
    Ok(())
}

fn artifact_name(rel: &str) -> Result<()> {
    match rel {
        s if super::peripheral::timer_path(s) => Ok(()),
        "metadata/SystemVersion.plist"
        | "metadata/RestoreVersion.plist"
        | "metadata/bootcaches.plist"
        | "sfr-proposed/bootcaches.plist"
        | "sfr-proposed/SystemVersion.plist"
        | "sfr-proposed/RestoreVersion.plist"
        | "sfr-proposed/apticket.der"
        | "sfr-proposed/sep-firmware.img4"
        | "sfr-proposed/sep-patches.img4"
        | "ean/ifw-bundle.bin"
        | "ean/nefw-bundle.bin"
        | "nand/fw-payload.bin"
        | "nand/snap-desc.bin"
        | "fixtures/isc.img"
        | "fixtures/ean.img" => Ok(()),
        _ => {
            let Some(key) = rel
                .strip_prefix("nor/")
                .or_else(|| rel.strip_prefix("boot-objects/"))
                .or_else(|| rel.strip_prefix("fud/"))
                .and_then(|s| s.strip_suffix(".img4"))
                .or_else(|| {
                    rel.strip_prefix("payloads/")
                        .and_then(|s| s.strip_suffix(".im4p"))
                })
            else {
                refuse!("unrecognized staging artifact {rel:?}");
            };
            component_name(key)
        }
    }
}

pub(crate) fn open_regular(path: &Path, limit: u64) -> Result<File> {
    require_regular_file(path, "staging artifact")?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let m = file.metadata()?;
    if !m.is_file() || m.nlink() != 1 || m.len() == 0 || m.len() > limit {
        refuse!(
            "expected a bounded regular file with no aliases at {}",
            path.display()
        );
    }
    Ok(file)
}

fn create(path: &Path) -> Result<File> {
    Ok(OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?)
}

fn store(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = create(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

fn digest(path: &Path, len: u64) -> Result<String> {
    let mut f = open_regular(path, MAX_FIXTURE)?;
    if f.metadata()?.len() != len {
        refuse!("staging artifact length changed for {}", path.display());
    }
    let mut hash = Sha256::new();
    let mut buf = vec![0; 128 << 10];
    let mut total = 0;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > len {
            refuse!("staging artifact grew during verification");
        }
        hash.update(&buf[..n]);
    }
    if total != len {
        refuse!("short staging artifact read");
    }
    Ok(hex(&hash.finish()))
}

/// Use one private, exclusively created sibling directory. Cleanup is scoped
/// to this transaction, never to a user-provided output path.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        if !self.0.as_os_str().is_empty() {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

impl Scratch {
    fn new(out: &Path) -> Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        if out.file_name().is_none() || out.try_exists()? || out.is_symlink() {
            refuse!("--output must name a new directory");
        }
        let parent = out
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let parent = parent.canonicalize()?;
        if ["/proc", "/sys", "/dev"]
            .iter()
            .any(|p| parent.starts_with(p))
        {
            refuse!("--output must be on an ordinary filesystem");
        }
        let scratch = parent.join(format!(
            ".sysfw-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&scratch)?;
        Ok(Self(scratch))
    }

    fn path(&self, rel: &str) -> Result<PathBuf> {
        artifact_name(rel)?;
        let path = self.0.join(rel);
        let parent = path.parent().unwrap();
        if !parent.try_exists()? {
            fs::DirBuilder::new().mode(0o700).create(parent)?;
        }
        if !parent.symlink_metadata()?.is_dir() {
            refuse!("invalid staging subdirectory");
        }
        Ok(path)
    }

    fn publish(mut self, out: &Path) -> Result<()> {
        for entry in self.0.read_dir()? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                File::open(entry.path())?.sync_all()?;
            }
        }
        File::open(&self.0)?.sync_all()?;
        journal::archive_exclusive(&self.0, out)?;
        self.0.clear();
        journal::sync_dir(out)
    }
}

fn copy_fixture(source: &Path, path: &Path) -> Result<()> {
    let f = open_regular(source, MAX_FIXTURE)?;
    let len = f.metadata()?.len();
    let mut out = create(path)?;
    if std::io::copy(&mut f.take(len + 1), &mut out)? != len {
        refuse!("fixture length changed during copy");
    }
    out.sync_all()?;
    Ok(())
}

// Use the same artifact layout for publication and a fresh reconstruction
// from source. Copies of user fixtures are verified separately by receipt.
fn visit_files(
    prep: &PreparedStage,
    has_nor: bool,
    mut write: impl FnMut(&str, &[u8]) -> Result<()>,
) -> Result<()> {
    for (name, bytes) in &prep.peripherals.images {
        write(name, bytes)?;
    }
    if prep.personalized {
        for c in prep
            .components
            .iter()
            .filter(|c| c.role == ComponentRole::FirmwareUpdate)
        {
            let bytes = c
                .stitched_img4
                .as_deref()
                .ok_or_else(|| Error::Refused("missing FUD IMG4".into()))?;
            write(&format!("fud/{}.img4", c.manifest_key), bytes)?;
        }
        for (name, bytes) in sfr_proposed_files(prep)? {
            write(&format!("sfr-proposed/{name}"), &bytes)?;
        }
    } else {
        if let Some(metadata) = &prep.metadata {
            for (name, bytes) in &metadata.files {
                write(&format!("metadata/{name}"), bytes)?;
            }
        }
        // Raw IM4Ps are not installable IMG4s. Never put them into an SFR
        // proposal or give them a personalized firmware extension.
        for component in &prep.components {
            write(
                &format!("payloads/{}.im4p", component.manifest_key),
                &component.raw_bytes,
            )?;
        }
    }
    if let Some(ifw) = &prep.ean_ifw_bundle {
        write("ean/ifw-bundle.bin", ifw)?;
    }
    if let Some(nefw) = &prep.ean_nefw_bundle {
        write("ean/nefw-bundle.bin", nefw)?;
    }
    if let Some(nand) = &prep.nand_snapshot {
        write("nand/fw-payload.bin", &nand.payload)?;
        write("nand/snap-desc.bin", &nand.descriptor)?;
    }
    if prep.personalized && has_nor {
        let j313 = super::nor::is_j313(&prep.device_class, prep.board_id, prep.chip_id)?;
        for c in prep
            .components
            .iter()
            .filter(|c| c.role == ComponentRole::PrimaryBoot)
        {
            let bytes = c
                .stitched_img4
                .as_deref()
                .ok_or_else(|| Error::Refused("missing stitched primary IMG4".into()))?;
            let dir = super::nor::primary_dir(j313, &c.manifest_key, super::tag_name(c)?)?;
            write(&format!("{dir}/{}.img4", c.manifest_key), bytes)?;
        }
    }
    Ok(())
}

pub(super) fn publish(out: &Path, args: &StageArgs, prep: &PreparedStage) -> Result<JsonValue> {
    // Validate every archive-derived filename before creating anything.
    let mut names = BTreeSet::new();
    for c in &prep.components {
        component_name(&c.manifest_key)?;
        if !names.insert(c.manifest_key.to_ascii_lowercase()) {
            refuse!("ambiguous firmware component names");
        }
    }

    let scratch = Scratch::new(out)?;
    let mut receipts = Vec::new();
    let write = |rel: &str, bytes: &[u8]| -> Result<()> {
        store(&scratch.path(rel)?, bytes)?;
        receipts.push((rel.to_string(), hex(&sha256(bytes)), bytes.len()));
        Ok(())
    };
    visit_files(prep, !prep.nor_regions.is_empty(), write)?;
    for (rel, source) in [
        ("fixtures/ean.img", args.stage_ean_image.as_deref()),
        ("fixtures/isc.img", args.stage_isc_image.as_deref()),
    ] {
        let Some(source) = source else { continue };
        let path = scratch.path(rel)?;
        copy_fixture(source, &path)?;
        if rel == "fixtures/isc.img" {
            let mut copy = sysfw::Facts::default();
            sysfw::read_isc(&mut copy, &path)?;
            if copy.sfr != prep.facts.sfr
                || copy.sfr_ticket_sha384 != prep.facts.sfr_ticket_sha384
                || copy.has_pending_sfr_proposed()
            {
                refuse!("iSCPreboot fixture changed after preflight");
            }
            stage_isc_image_fixture(&path, prep)?;
        } else {
            stage_ean_image_fixture(&path, prep, args.swap_ean)?;
        }
        let f = File::open(&path)?;
        f.sync_all()?;
        let size = f.metadata()?.len();
        receipts.push((rel.to_string(), digest(&path, size)?, size as usize));
    }
    let mut plan = build_plan_json(prep, &receipts);
    let swapped = args.swap_ean
        && prep
            .ean_slot_plan
            .as_ref()
            .is_some_and(|p| p.swap_to_activate);
    plan.as_object_mut().unwrap().insert(
        "fixtures".into(),
        JsonValue::Object(BTreeMap::from([
            (
                "isc_staged".into(),
                JsonValue::Bool(args.stage_isc_image.is_some()),
            ),
            (
                "ean_staged".into(),
                JsonValue::Bool(args.stage_ean_image.is_some()),
            ),
            ("ean_keys_swapped".into(), JsonValue::Bool(swapped)),
        ])),
    );
    let bytes = plan.to_pretty_string();
    store(&scratch.0.join(PLAN), bytes.as_bytes())?;
    store(
        &scratch.0.join(SEAL),
        hex(&sha256(bytes.as_bytes())).as_bytes(),
    )?;
    if verify(&scratch.0)? != plan {
        refuse!("staging receipt read-back mismatch");
    }
    scratch.publish(out)?;
    Ok(plan)
}

/// Derive the required files independently of the receipts. A truncated
/// artifact list must not make an incomplete rehearsal look complete.
fn planned_files(plan: &JsonValue) -> Result<BTreeSet<String>> {
    let flag = |v: &JsonValue, name: &str| {
        v.get(name)
            .and_then(JsonValue::as_bool)
            .ok_or_else(|| Error::Refused(format!("missing staging flag {name}")))
    };
    let personalized = flag(plan, "ticket_digests_checked")?;
    let fixtures = plan
        .get("fixtures")
        .ok_or_else(|| Error::Refused("missing fixture status".into()))?;
    let isc = flag(fixtures, "isc_staged")?;
    let ean = flag(fixtures, "ean_staged")?;
    let swapped = flag(fixtures, "ean_keys_swapped")?;
    let ean_plan = plan.get("ean_plan");
    let has_bundles = ean_plan.is_some() || plan.get("reported_layout").is_some();
    if ((isc || ean) && !personalized)
        || (ean && ean_plan.is_none())
        || (swapped
            && (!ean
                || ean_plan
                    .and_then(|v| v.get("swap_to_activate"))
                    .and_then(JsonValue::as_bool)
                    != Some(true)))
    {
        refuse!("inconsistent fixture status");
    }
    let components = plan
        .get("components")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| Error::Refused("missing component list".into()))?;
    if components.is_empty() || components.len() > super::MAX_STAGE_COMPONENTS {
        refuse!("invalid component count");
    }
    let mut required = BTreeSet::new();
    let mut keys = BTreeSet::new();
    let mut roles = BTreeSet::new();
    let j313 = super::nor::check_model(plan)?;
    super::layout::check(plan, j313)?;
    let mut nor_tags = BTreeSet::new();
    for c in components {
        let (Some(key), Some(role)) = (c.str_field("key"), c.str_field("role")) else {
            refuse!("missing component key or role");
        };
        component_name(key)?;
        if !keys.insert(key.to_ascii_lowercase())
            || !flag(c, "manifest_digest_ok")?
            || flag(c, "ticket_digest_ok")? != personalized
        {
            refuse!("inconsistent payload checks for {key}");
        }
        roles.insert(role);
        if !personalized {
            required.insert(format!("payloads/{key}.im4p"));
        } else if role == ComponentRole::FirmwareUpdate.as_str() {
            required.insert(format!("fud/{key}.img4"));
        }
        if plan.get("nor_regions").is_some() && role == ComponentRole::PrimaryBoot.as_str() {
            let tag = c.str_field("im4p_tag").unwrap_or_default();
            let dir = super::nor::primary_dir(j313, key, tag)?;
            if dir == "nor" {
                nor_tags.insert(tag);
            }
            if personalized {
                required.insert(format!("{dir}/{key}.img4"));
            }
        }
    }
    if j313 && nor_tags != BTreeSet::from(["illb", "ansf"]) {
        refuse!("missing J313 NOR pair in staging plan");
    }
    if let Some(packages) = plan.get("peripheral_checks") {
        let Some(packages) = packages.as_object() else {
            refuse!("invalid peripheral checks")
        };
        for (key, item) in packages {
            if !keys.insert(key.to_ascii_lowercase())
                || flag(item, "whole_container_verified")?
                || flag(item, "ticket_checked")?
            {
                refuse!("invalid or ambiguous peripheral check for {key}");
            }
            match (key.as_str(), item.str_field("checked")) {
                ("SE,UpdatePayload", Some("upld-headers"))
                    if !flag(item, "stream_digests_checked")? => {}
                ("Baobab,TCON", Some("firmware-descriptor-and-panel-data"))
                    if !flag(item, "main_payload_verified")? => {}
                (_, Some("rkos")) => {
                    let name = format!("peripherals/{key}.rkos");
                    if !super::peripheral::timer_path(&name) {
                        refuse!("invalid Timer key")
                    }
                    required.insert(name);
                }
                _ => refuse!("invalid peripheral digest scope for {key}"),
            }
        }
    }
    let has = |role: ComponentRole| roles.contains(role.as_str());
    if !has(ComponentRole::PrimaryBoot)
        || !has(ComponentRole::SepFirmware)
        || ean && !has(ComponentRole::EanFirmware)
    {
        refuse!("missing required firmware in staging plan");
    }
    if plan.get("ipsw_metadata").is_some() && flag(plan, "ipsw_metadata")? {
        let prefix = if personalized {
            "sfr-proposed"
        } else {
            "metadata"
        };
        for name in [
            "SystemVersion.plist",
            "RestoreVersion.plist",
            "bootcaches.plist",
        ] {
            required.insert(format!("{prefix}/{name}"));
        }
    }
    if personalized {
        for key in [
            "SystemVersion.plist",
            "RestoreVersion.plist",
            "apticket.der",
            "sep-firmware.img4",
        ] {
            required.insert(format!("sfr-proposed/{key}"));
        }
        for (needed, name) in [
            (
                has(ComponentRole::SepPatches),
                "sfr-proposed/sep-patches.img4",
            ),
            (
                has_bundles && has(ComponentRole::EanFirmware),
                "ean/ifw-bundle.bin",
            ),
            (
                has_bundles && has(ComponentRole::EanNonEssential),
                "ean/nefw-bundle.bin",
            ),
            (plan.get("nand_snapshot").is_some(), "nand/fw-payload.bin"),
            (plan.get("nand_snapshot").is_some(), "nand/snap-desc.bin"),
            (isc, "fixtures/isc.img"),
            (ean, "fixtures/ean.img"),
        ] {
            if needed {
                required.insert(name.into());
            }
        }
    }
    Ok(required)
}

/// Recheck the complete set of artifacts. The sidecar detects accidental
/// changes and incomplete publication. It cannot authenticate a third party.
pub fn verify(root: &Path) -> Result<JsonValue> {
    if !root.symlink_metadata()?.is_dir() {
        refuse!("--bundle must be a directory, not a link");
    }
    let read = |name: &str, max: u64| -> Result<String> {
        let mut text = String::new();
        open_regular(&root.join(name), max)?
            .take(max + 1)
            .read_to_string(&mut text)?;
        if text.len() as u64 > max {
            refuse!("oversized staging receipt");
        }
        Ok(text)
    };
    let bytes = read(PLAN, MAX_PLAN)?;
    if read(SEAL, 64)? != hex(&sha256(bytes.as_bytes())) {
        refuse!("staging plan checksum mismatch");
    }
    let plan = json::parse(&bytes)?;
    if plan.get("schema_version").and_then(JsonValue::as_u64) != Some(1)
        || plan.str_field("action") != Some("stage")
        || !plan
            .str_field("ipsw_version")
            .is_some_and(sysfw::is_version)
        || !plan
            .str_field("ipsw_build")
            .is_some_and(crate::sysfw_health::build)
        || plan.get("published").and_then(JsonValue::as_bool) != Some(true)
        || [
            "live_commit_ready",
            "hardware_writes",
            "installation_authorized",
            "apple_signature_verified",
        ]
        .iter()
        .any(|key| plan.get(key).and_then(JsonValue::as_bool) != Some(false))
    {
        refuse!("not an offline staging receipt");
    }
    let artifacts = plan
        .get("artifacts")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| Error::Refused("missing artifacts in staging plan".into()))?;
    let mut pending = planned_files(&plan)?;
    if artifacts.len() != pending.len() {
        refuse!("incomplete staging receipts");
    }
    let mut expected = BTreeSet::new();
    for receipt in artifacts {
        let Some(rel) = receipt.str_field("path") else {
            refuse!("missing artifact name");
        };
        artifact_name(rel)?;
        let path = root.join(rel);
        if !pending.remove(rel) || !path.parent().unwrap().symlink_metadata()?.is_dir() {
            refuse!("invalid or duplicate staging artifact {rel:?}");
        }
        expected.insert(rel);
        let Some(len) = receipt.get("bytes").and_then(JsonValue::as_u64) else {
            refuse!("missing size for {rel}");
        };
        if receipt.str_field("sha256") != Some(digest(&path, len)?.as_str()) {
            refuse!("staging artifact checksum mismatch for {rel}");
        }
        if let Some(key) = rel
            .strip_prefix("peripherals/")
            .and_then(|s| s.strip_suffix(".rkos"))
        {
            let item = plan
                .get("peripheral_checks")
                .and_then(|p| p.get(key))
                .ok_or_else(|| Error::Refused("missing Timer record".into()))?;
            let mut raw = Vec::new();
            open_regular(&path, 32 << 20)?
                .take((32 << 20) + 1)
                .read_to_end(&mut raw)?;
            if raw.len() as u64 != len
                || item.get("rkos_bytes").and_then(JsonValue::as_u64) != Some(len)
                || item.str_field("rkos_sha384") != Some(hex(&crate::hash::sha384(&raw)).as_str())
            {
                refuse!("Timer image does not match its rkos digest or size")
            }
        }
    }
    for item in root.read_dir()? {
        let item = item?;
        if item.file_name() == PLAN || item.file_name() == SEAL {
            continue;
        }
        if !item.file_type()?.is_dir() {
            refuse!("unexpected file in staging directory");
        }
        let mut children = item.path().read_dir()?.peekable();
        if children.peek().is_none() {
            refuse!("unexpected empty directory in staging bundle");
        }
        for child in children {
            let path = child?.path();
            if !path
                .strip_prefix(root)
                .ok()
                .and_then(Path::to_str)
                .is_some_and(|name| expected.remove(name))
            {
                refuse!("unlisted staging artifact");
            }
        }
    }
    if !expected.is_empty() {
        refuse!("incomplete staging directory");
    }
    if let Some(hash) = plan.get("checked_signer_sha256") {
        let pin = hash
            .as_str()
            .and_then(crate::hash::parse_hex::<32>)
            .ok_or_else(|| Error::Refused("invalid signing certificate hash".into()))?;
        if plan
            .get("ticket_digests_checked")
            .and_then(JsonValue::as_bool)
            != Some(true)
        {
            refuse!("a checked signer requires a personalized rehearsal");
        }
        let mut ticket = Vec::new();
        let path = root.join("sfr-proposed/apticket.der");
        open_regular(&path, super::MAX_TICKET_BYTES)?
            .take(super::MAX_TICKET_BYTES + 1)
            .read_to_end(&mut ticket)?;
        crate::image4::signature::check(&ticket, Some(&pin))?;
        if plan.get("reported_layout").is_some() {
            super::layout::check_ticket_receipt(&plan, &ticket)?;
        }
    }
    Ok(plan)
}
