// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Command boundary for read-only inventory, downloads and offline rehearsal.
//! A checked artifact, a recorded release and installation authorization are
//! separate outcomes. No sysfw action opens a live device for writing.

mod prepare;

use std::collections::BTreeMap;
use std::path::Path;

use crate::Args;
use crate::error::{Error, Result, refuse};
use crate::firmware::Mode;
use crate::json::Value as J;
use crate::sysfw::{self, BootBackend, Facts, Inputs, Verdict};
use crate::sysfw_catalog::{self as catalog, Release};
use crate::{qualify, sysfw_cache, sysfw_health, sysfw_stage as stage};

pub const ACTIONS: &[&str] = &[
    "status", "plan", "stage", "list", "check", "download", "prepare", "upgrade", "verify",
    "recover", "history",
];

/// Correctly formed request for an operation whose prerequisites are not met.
const BLOCKED: u8 = 6;
type Object = BTreeMap<String, J>;

pub fn options(action: &str) -> &'static [&'static str] {
    match action {
        "prepare" => &[
            "--reference-ota",
            "--reference-ipsw",
            "--include-ramdisk",
            "--inspect-archive",
            "--cache-dir",
            "--output",
            "--offline",
            "--catalog",
            "--apticket",
            "--json",
        ],
        "status" => &[
            "--inspect-nor",
            "--inspect-recovery",
            "--json",
            "--target",
            "--disk",
            "--adt",
            "--ean",
            "--fixture-root",
        ],
        "plan" => &[
            "--json",
            "--target",
            "--disk",
            "--adt",
            "--ean",
            "--fixture-root",
            "--route",
            "--ipsw",
            "--offline",
        ],
        "stage" => &[
            "--layout-from",
            "--signer-sha256",
            "--include-fud",
            "--include-peripherals",
            "--json",
            "--current",
            "--target",
            "--ipsw",
            "--disk",
            "--adt",
            "--ean",
            "--device-class",
            "--board-id",
            "--chip-id",
            "--apticket",
            "--allow-same-version",
            "--dry-run",
            "--output",
            "--stage-isc-image",
            "--stage-ean-image",
            "--swap-ean",
            "--offline",
        ],
        "list" => &[
            "--json",
            "--catalog",
            "--product",
            "--board-id",
            "--chip-id",
            "--adt",
            "--offline",
        ],
        "check" => &[
            "--json",
            "--catalog",
            "--product",
            "--board-id",
            "--chip-id",
            "--adt",
            "--target",
            "--current",
            "--build",
            "--offline",
            "--fixture-root",
        ],
        "download" => &[
            "--include-fud",
            "--include-peripherals",
            "--json",
            "--catalog",
            "--product",
            "--board-id",
            "--chip-id",
            "--adt",
            "--target",
            "--current",
            "--build",
            "--offline",
            "--cache-dir",
            "--sha256",
        ],
        "verify" => &[
            "--layout-from",
            "--inspect-archive",
            "--restore-ipsw",
            "--signer-sha256",
            "--inspect-nor",
            "--inspect-recovery",
            "--ipsw",
            "--include-peripherals",
            "--include-fud",
            "--offline",
            "--json",
            "--target",
            "--build",
            "--bundle",
            "--fixture-root",
            "--expected-iboot",
            "--disk",
            "--adt",
            "--ean",
        ],
        "history" => &["--json", "--bundle"],
        "recover" => &["--json", "--bundle"],
        "upgrade" => &[
            "--apticket",
            "--reference-ipsw",
            "--include-fud",
            "--include-peripherals",
            "--inspect-nor",
            "--inspect-recovery",
            "--json",
            "--ipsw",
            "--build",
            "--offline",
            "--dry-run",
            "--target",
            "--disk",
            "--adt",
            "--ean",
            "--fixture-root",
        ],
        _ => &[],
    }
}

fn usage(text: &str) -> Error {
    Error::Usage(text.into())
}

fn base(action: &str) -> Object {
    Object::from([
        ("schema_version".into(), J::Int(1)),
        ("action".into(), J::Str(action.into())),
        ("live_commit_ready".into(), J::Bool(false)),
        ("installation_authorized".into(), J::Bool(false)),
    ])
}

pub fn report_error(error: Error) -> u8 {
    let code = if matches!(error, Error::Usage(_)) {
        2
    } else {
        1
    };
    let mut root = base("error");
    let text = error.to_string();
    root.insert(
        "error".into(),
        J::Str(text.lines().next().unwrap_or("").into()),
    );
    root.insert("exit_code".into(), J::Int(i64::from(code)));
    println!("{}", J::Object(root).to_pretty_string());
    code
}

fn text(value: Option<&str>) -> J {
    value.map_or(J::Null, |s| J::Str(s.into()))
}
fn number(n: Option<u64>) -> J {
    n.and_then(|n| i64::try_from(n).ok())
        .map_or(J::Null, J::Int)
}
fn strings(list: &[String]) -> J {
    J::Array(list.iter().cloned().map(J::Str).collect())
}
fn release(r: &sysfw::Release) -> J {
    J::Object(Object::from([
        ("version".into(), J::Str(r.version.clone())),
        ("build".into(), J::Str(r.build.clone())),
    ]))
}

fn facts(a: &Args, isolated: bool) -> Result<(Inputs<'_>, Facts)> {
    let (isc, adt, disk, ean) = (
        a.isc.as_deref(),
        a.adt.as_deref(),
        a.disk.as_deref(),
        a.ean.as_deref(),
    );
    let source = if let Some(root) = a.fixture_root.as_deref() {
        Inputs::Snapshot(root)
    } else if isolated && isc.is_none() {
        Inputs::Offline
    } else {
        Inputs::detect(isc, adt, disk, ean)
    };
    let f = sysfw::collect_facts(source, isc, adt, disk, ean)?;
    Ok((source, f))
}

fn inventory(root: &mut Object, f: &Facts, target: &str, verdict: Verdict) {
    let adt = f.adt_storage.as_ref();
    let ean = adt.and_then(|a| a.namespace_by_kind(sysfw::ANS_NS_EAN));
    let boot = adt.map_or(BootBackend::Unknown, |a| a.boot_backend());
    let (backend, bytes) = match boot {
        BootBackend::PcieNand { fw_bytes, .. } => ("pcie-nand", fw_bytes),
        BootBackend::SpiNor(fw) => ("spi-nor", Some(fw.bytes)),
        BootBackend::Unknown => ("unknown", None),
    };
    root.insert("verdict".into(), J::Str(verdict.label().into()));
    root.insert(
        "minimum_version_verdict".into(),
        J::Str(f.verdict(target).label().into()),
    );
    root.insert("target".into(), J::Str(target.into()));
    root.insert("installed".into(), text(f.system_firmware()));
    root.insert(
        "product".into(),
        text(adt.and_then(|a| a.product.as_deref())),
    );
    root.insert(
        "device_class".into(),
        text(adt.and_then(|a| a.device_class.as_deref())),
    );
    root.insert(
        "soc".into(),
        text(f.soc_board.as_ref().map(|v| v.0.as_str())),
    );
    root.insert(
        "board".into(),
        text(f.soc_board.as_ref().map(|v| v.1.as_str())),
    );
    root.insert("board_id".into(), number(f.identity.map(|v| v.0)));
    root.insert("chip_id".into(), number(f.identity.map(|v| v.1)));
    root.insert(
        "sfr_current".into(),
        f.sfr.as_ref().map_or(J::Null, release),
    );
    root.insert(
        "sfr_fallback".into(),
        f.sfr_fallback.as_ref().map_or(J::Null, release),
    );
    root.insert(
        "boot_sfr_ticket_match".into(),
        f.boot_sfr_match().map_or(J::Null, J::Bool),
    );
    root.insert("pending".into(), J::Bool(f.has_pending_sfr_proposed()));
    root.insert("sfr_proposed".into(), strings(&f.sfr_proposed));
    root.insert(
        "system_recovery".into(),
        J::Array(f.system_recovery.iter().map(release).collect()),
    );
    root.insert(
        "recovery_container".into(),
        match f.recovery_container {
            None => J::Null,
            Some(sysfw::RecoveryContainer::Absent) => J::Bool(false),
            Some(sysfw::RecoveryContainer::Present { .. }) => J::Bool(true),
        },
    );
    root.insert("adt_source".into(), text(f.adt_source));
    root.insert(
        "ean_ticket_match".into(),
        text(f.recorded_ifw().map(|h| h.key.as_str())),
    );
    root.insert("ifw_header_error".into(), text(f.ifw_error.as_deref()));
    root.insert(
        "ifw_headers".into(),
        J::Array(
            f.ifw_headers
                .iter()
                .map(|h| {
                    J::Object(Object::from([
                        ("key".into(), J::Str(h.key.clone())),
                        ("generation".into(), J::Int(i64::from(h.generation))),
                        ("matches_sfr".into(), J::Bool(h.matches_sfr)),
                    ]))
                })
                .collect(),
        ),
    );
    root.insert("boot_backend".into(), J::Str(backend.into()));
    root.insert(
        "ean_directory_bytes".into(),
        number(f.ean_summary.as_ref().map(|e| u64::from(e.total_bytes))),
    );
    root.insert(
        "ean_used_bytes".into(),
        number(f.ean_summary.as_ref().map(|e| u64::from(e.used_bytes))),
    );
    root.insert(
        "nor_regions".into(),
        number(adt.and_then(|a| a.nor_firmware).map(|n| n.regions as u64)),
    );
    root.insert(
        "fw_nsid".into(),
        number(
            adt.and_then(|a| a.namespace_by_kind(sysfw::ANS_NS_FW_BOOT))
                .map(|n| u64::from(n.nsid)),
        ),
    );
    root.insert("boot_region_bytes".into(), number(bytes));
    root.insert("ean_nsid".into(), number(ean.map(|ns| u64::from(ns.nsid))));
    root.insert("ean_bytes".into(), number(ean.map(|ns| ns.bytes())));
    root.insert(
        "ean_crc_valid".into(),
        f.ean_summary
            .as_ref()
            .and_then(|v| v.header_crc_valid)
            .map_or(J::Null, J::Bool),
    );
    root.insert(
        "nor_writable".into(),
        f.nor_firmware_writable().map_or(J::Null, J::Bool),
    );
    root.insert(
        "input_errors".into(),
        J::Object(
            [
                ("isc", &f.isc_error),
                ("disk", &f.disk_error),
                ("adt", &f.adt_error),
                ("ean", &f.ean_error),
            ]
            .into_iter()
            .filter_map(|(k, v)| v.clone().map(|v| (k.into(), J::Str(v))))
            .collect(),
        ),
    );
}

fn listed(r: &Release) -> J {
    J::Object(Object::from([
        ("version".into(), J::Str(r.version.clone())),
        ("build".into(), J::Str(r.build.clone())),
        ("url".into(), J::Str(r.url.clone())),
        ("sha1".into(), J::Str(r.sha1.clone())),
    ]))
}

/// A cache hit must still be the requested release, product and Update
/// identity. This also rejects OTAs and the Erase identity in a restore image.
fn validate_download(
    path: &Path,
    release: &Release,
    pair: (u64, u64),
    facts: &Facts,
    selection: stage::Selection,
) -> Result<(usize, J)> {
    let location = path
        .to_str()
        .ok_or_else(|| usage("invalid IPSW cache path"))?;
    let archive = crate::zip::Archive::open(crate::source::open(location)?)?;
    let (manifest, prefix) = stage::open_manifest(&archive)?;
    if !prefix.is_empty()
        || manifest.string_at(&["ProductVersion"]) != Some(&release.version)
        || manifest.string_at(&["ProductBuildVersion"]) != Some(&release.build)
        || !manifest
            .get("SupportedProductTypes")
            .and_then(crate::plist::Value::as_array)
            .is_some_and(|models| {
                models
                    .iter()
                    .any(|model| model.as_str() == Some(&release.product))
            })
    {
        refuse!("cached restore manifest disagrees with the selected Apple release");
    }
    stage::check_download_payloads(&archive, &manifest, pair, facts, selection)
}

fn discovery(action: &str, a: &Args) -> Result<u8> {
    if a.offline && a.catalog.is_none() {
        return Err(usage("--offline requires a saved --catalog"));
    }
    let pair = match (a.board_id.as_deref(), a.chip_id.as_deref()) {
        (Some(b), Some(c)) => Some((
            crate::tss::parse_u64(b, "--board-id")?,
            crate::tss::parse_u64(c, "--chip-id")?,
        )),
        (None, None) => None,
        _ => return Err(usage("provide both --board-id and --chip-id")),
    };
    let (_, f) = facts(
        a,
        pair.is_some() || a.product.is_some() || a.current.is_some() || a.offline,
    )?;
    f.require_complete_inputs()?;
    if pair.zip(f.identity).is_some_and(|(x, y)| x != y) {
        refuse!("requested board and chip disagree with SFR/current");
    }
    let pair = pair.or(f.identity);
    let detected = f.adt_storage.as_ref().and_then(|v| v.product.as_deref());
    if a.product
        .as_deref()
        .zip(detected)
        .is_some_and(|(x, y)| x != y)
    {
        refuse!("requested product disagrees with the Apple device tree");
    }
    if a.current
        .as_deref()
        .zip(f.system_firmware())
        .is_some_and(|(x, y)| x != y)
    {
        refuse!("--current disagrees with the installed system firmware");
    }
    let current = f.system_firmware().or(a.current.as_deref());
    if action != "list" && f.verdict(sysfw::DEFAULT_TARGET) == Verdict::Inconsistent {
        refuse!("resolve the incomplete or contradictory system firmware records first");
    }
    if action == "download" && (a.cache_dir.is_none() || pair.is_none()) {
        return Err(usage(
            "download needs --cache-dir and an identity from --isc or --board-id and --chip-id",
        ));
    }
    let releases = catalog::releases(
        a.catalog.as_deref(),
        a.product.as_deref().or(detected),
        pair,
    )?;
    let mut root = base(action);
    root.insert("product".into(), J::Str(releases[0].product.clone()));
    root.insert(
        "source".into(),
        J::Str(
            if a.catalog.is_some() {
                "saved"
            } else {
                "apple"
            }
            .into(),
        ),
    );
    root.insert("catalog_freshness_verified".into(), J::Bool(false));
    if a.catalog.is_some() && !a.json {
        println!("Using a saved catalog. Newer releases may have been published.");
    }
    let mut code = 0;
    if action == "list" {
        root.insert(
            "releases".into(),
            J::Array(releases.iter().map(listed).collect()),
        );
        if !a.json {
            for r in &releases {
                println!(
                    "{}  macOS {} ({})  {}",
                    r.product, r.version, r.build, r.url
                );
            }
        }
    } else {
        let r = catalog::select(&releases, a.target.as_deref(), a.build.as_deref())?;
        let newer = current.map(|v| catalog::is_upgrade(r, v)).transpose()?;
        root.insert("current".into(), text(current));
        root.insert("release".into(), listed(r));
        root.insert("newer_available".into(), newer.map_or(J::Null, J::Bool));
        if !a.json {
            println!(
                "{}  installed {}  selected {} ({})",
                r.product,
                current.unwrap_or("unknown"),
                r.version,
                r.build
            );
        }
        if action == "download" {
            if newer != Some(true) {
                refuse!("download requires a known installed version and a strictly newer release");
            }
            if !a.json {
                eprintln!("Checking the cache and verifying the selected IPSW");
            }
            let mut checked = 0;
            let mut peripherals = J::Object(Object::new());
            let cached = sysfw_cache::download(
                a.cache_dir.as_deref().unwrap(),
                r,
                a.sha256.as_deref(),
                a.offline,
                |path| {
                    (checked, peripherals) =
                        validate_download(path, r, pair.unwrap(), &f, a.sysfw_selection)?;
                    Ok(())
                },
            )?;
            root.insert("path".into(), J::Str(cached.path.display().to_string()));
            root.insert("bytes".into(), number(Some(cached.size)));
            root.insert("sha256".into(), J::Str(cached.sha256.clone()));
            root.insert("manifest_checked".into(), J::Bool(true));
            root.insert("peripheral_checks".into(), peripherals);
            root.insert("payload_digests_checked".into(), J::Int(checked as i64));
            root.insert(
                "sha256_pin_matched".into(),
                a.sha256.as_ref().map_or(J::Null, |_| J::Bool(true)),
            );
            root.insert("apple_signature_verified".into(), J::Bool(false));
            root.insert("reused".into(), J::Bool(cached.reused));
            root.insert("resumed_from".into(), number(Some(cached.resumed_from)));
            if !a.json {
                if cached.reused {
                    println!("Rechecked existing cache entry");
                } else if cached.resumed_from != 0 {
                    println!("Resumed download at byte {}", cached.resumed_from);
                }
                println!(
                    "Checked {checked} payload digests against the Update build manifest. Installation authorization remains unverified."
                );
                println!(
                    "Verified {} bytes at {}\nSHA-256 {}",
                    cached.size,
                    cached.path.display(),
                    cached.sha256
                );
            }
        } else {
            let (outcome, message) = match newer {
                Some(true) => (sysfw::EXIT_BELOW, "Newer restore release listed"),
                Some(false) => (0, "No newer release selected"),
                None => (sysfw::EXIT_UNKNOWN, "Installed version unknown"),
            };
            code = outcome;
            if !a.json {
                println!("{message}. Apple installation authorization is unverified.");
            }
        }
    }
    root.insert("exit_code".into(), J::Int(i64::from(code)));
    if a.json {
        println!("{}", J::Object(root).to_pretty_string());
    }
    Ok(code)
}

fn signer_pin(a: &Args) -> Result<Option<[u8; 32]>> {
    a.signer_sha256
        .as_deref()
        .map(|pin| {
            crate::hash::parse_hex::<32>(pin)
                .ok_or_else(|| usage("--signer-sha256 requires 64 hex digits"))
        })
        .transpose()
}

fn rehearsal(a: Args) -> Result<u8> {
    let signer_sha256 = signer_pin(&a)?;
    if signer_sha256.is_some() && a.apticket.is_none() {
        return Err(usage("--signer-sha256 requires --apticket for stage"));
    }
    if a.mode == Some(Mode::DryRun)
        && (a.output.is_some()
            || a.stage_isc_image.is_some()
            || a.stage_ean_image.is_some()
            || a.swap_ean)
    {
        return Err(usage(
            "sysfw stage --dry-run cannot write --output or stage fixture images",
        ));
    }
    if a.swap_ean && a.stage_ean_image.is_none() {
        return Err(usage("--swap-ean requires --stage-ean-image"));
    }
    let ipsw = a.ipsw.ok_or_else(|| usage("sysfw stage requires --ipsw"))?;
    let args = stage::StageArgs {
        isc: a.isc,
        disk: a.disk,
        adt: a.adt,
        layout_from: a.layout_from,
        ean: a.ean,
        target: a.target,
        current: a.current,
        ipsw,
        device_class: a.device_class,
        board_id: a.board_id,
        chip_id: a.chip_id,
        apticket: a.apticket,
        signer_sha256,
        allow_same_version: a.allow_same_version,
        output: a.output,
        stage_isc_image: a.stage_isc_image,
        stage_ean_image: a.stage_ean_image,
        swap_ean: a.swap_ean,
        selection: a.sysfw_selection,
    };
    stage::run_report(&args, a.json).map(Verdict::code)
}

fn inspect_bundle(a: &Args, action: &str, path: &Path) -> Result<u8> {
    if a.isc.is_some()
        || a.disk.is_some()
        || a.adt.is_some()
        || a.ean.is_some()
        || a.fixture_root.is_some()
        || a.expected_iboot.is_some()
    {
        return Err(usage("inspect --bundle separately from installed firmware"));
    }
    let mut root = base(action);
    let plan = match stage::bundle::verify(path) {
        Ok(plan) => plan,
        Err(error) if action == "recover" && path.symlink_metadata().is_ok_and(|m| m.is_dir()) => {
            // An interrupted private scratch tree and a changed bundle are
            // both unsuitable for reuse. Never infer that a device needs repair.
            let advice = "Keep the input files unchanged. Rehearse again in a new directory. No device or bundle was modified.";
            let code = sysfw::EXIT_INCONSISTENT;
            if a.json {
                root.insert("exit_code".into(), J::Int(i64::from(code)));
                root.insert("artifacts_verified".into(), J::Bool(false));
                root.insert("recovery_performed".into(), J::Bool(false));
                root.insert("error".into(), J::Str(error.to_string()));
                root.insert("advice".into(), J::Str(advice.into()));
                println!("{}", J::Object(root).to_pretty_string());
            } else {
                println!("Incomplete or inconsistent offline bundle. {error}\n{advice}");
            }
            return Ok(code);
        }
        Err(error) => return Err(error),
    };
    if let Some(pin) = signer_pin(a)?
        && plan.str_field("checked_signer_sha256") != Some(crate::hash::hex(&pin).as_str())
    {
        refuse!("bundle does not have a verified ticket matching --signer-sha256");
    }
    if a.target
        .as_deref()
        .is_some_and(|v| plan.str_field("ipsw_version") != Some(v))
        || a.build
            .as_deref()
            .is_some_and(|v| plan.str_field("ipsw_build") != Some(v))
    {
        refuse!("staging receipt does not match the requested release");
    }
    if let Some(report) = a.layout_from.as_deref() {
        stage::layout::compare(&plan, report)?;
        root.insert("layout_report_matched".into(), J::Bool(true));
    }
    if let Some(source) = a.ipsw.as_deref() {
        let count = stage::bundle::against_ipsw(path, &plan, source, a.sysfw_selection)?;
        root.insert("source_artifacts_verified".into(), J::Int(count as i64));
        if a.inspect_archive {
            let details =
                stage::archive::inspect(source, &plan, a.offline, a.restore_ipsw.as_deref())?;
            if !a.json {
                println!("Update archive checks\n{}", details.to_pretty_string())
            }
            root.insert("archive_inspection".into(), details);
        }
        if !a.json {
            println!("Reconstructed {count} firmware artifacts from the local archive");
        }
    }
    root.insert("exit_code".into(), J::Int(0));
    let advice =
        "Rehearsal only. Keep the unchanged source images. Retry from them into a new directory.";
    if action == "recover" {
        root.insert("advice".into(), J::Str(advice.into()));
        root.insert("recovery_performed".into(), J::Bool(false));
    }
    if a.json {
        root.insert("artifacts_verified".into(), J::Bool(true));
        root.insert("plan".into(), plan);
        println!("{}", J::Object(root).to_pretty_string());
    } else {
        println!(
            "Rehearsal for {} ({})  {}  {} verified artifacts",
            plan.str_field("ipsw_version").unwrap_or("?"),
            plan.str_field("ipsw_build").unwrap_or("?"),
            plan.str_field("device_class").unwrap_or("?"),
            plan.get("artifacts")
                .and_then(J::as_array)
                .map_or(0, |a| a.len())
        );
        if action == "recover" {
            println!("{advice}");
        }
    }
    Ok(0)
}

fn os_handoff(f: &Facts) -> Result<J> {
    let (Some((soc, board)), Some(_)) = (&f.soc_board, &f.sfr) else {
        return Ok(J::Null);
    };
    let table = qualify::QualificationTable::builtin()?;
    let version = qualify::DEFAULT_TARGET_FIRMWARE;
    let mut os = Object::from([
        ("firmware".into(), J::Str(version.into())),
        (
            "running_floor_confirmed".into(),
            J::Bool(f.running_firmware_meets(version)),
        ),
        ("qualified".into(), J::Bool(false)),
    ]);
    match crate::upgrade_host::os_qualification(&table, soc, board, version) {
        Ok(row) => {
            os.insert("build".into(), text(row.matched_build.as_deref()));
            os.insert("qualified".into(), J::Bool(row.qualified));
            os.insert("reasons".into(), strings(&row.reasons));
        }
        Err(e) => {
            os.insert("reasons".into(), strings(&[e.to_string()]));
        }
    }
    Ok(J::Object(os))
}

pub fn run(a: Args) -> Result<u8> {
    if a.device.is_some() || a.commit || a.journal.is_some() || a.container.is_some() {
        return Err(usage(
            "sysfw refuses --device, --container-uuid, --journal and --commit",
        ));
    }
    if a.offline && a.ipsw.as_deref().is_some_and(|s| s.contains("://")) {
        return Err(usage("--offline requires a local IPSW"));
    }
    let action = a
        .sysfw_action
        .as_deref()
        .ok_or_else(|| usage("missing sysfw action"))?;
    match action {
        "list" | "check" | "download" => return discovery(action, &a),
        "stage" => return rehearsal(a),
        "prepare" => return prepare::run(&a),
        _ => (),
    }
    if let Some(path) = &a.restore_ipsw
        && (!a.inspect_archive || path.contains("://") || a.ipsw.as_ref() == Some(path))
    {
        return Err(usage(
            "--restore-ipsw requires --inspect-archive and two distinct local sources",
        ));
    }
    if a.inspect_archive
        && (a.bundle.is_none()
            || a.ipsw.is_none()
            || a.sysfw_selection != stage::Selection::Peripherals)
    {
        return Err(usage(
            "--inspect-archive requires --bundle, a local --ipsw and --include-peripherals",
        ));
    }
    if action == "verify" && a.layout_from.is_some() && (a.ipsw.is_none() || a.bundle.is_none()) {
        return Err(usage(
            "verify --layout-from needs --bundle and a local --ipsw",
        ));
    }
    if a.inspect_recovery && !a.inspect_nor {
        return Err(usage(
            "--inspect-recovery requires --inspect-nor and the internal disk",
        ));
    }
    if a.inspect_nor
        && (a.bundle.is_some()
            || a.isc.is_none()
            || a.disk.is_none()
            || a.adt.is_some()
            || a.ean.is_some()
            || a.fixture_root.is_some()
            || (action == "upgrade" && a.mode != Some(Mode::DryRun)))
    {
        return Err(usage(
            "--inspect-nor requires live --isc and --disk, and --dry-run for upgrade",
        ));
    }
    if action == "verify" && a.bundle.is_some() {
        if a.ipsw.as_ref().is_some_and(|p| p.contains("://"))
            || (a.ipsw.is_none() && (a.sysfw_selection != stage::Selection::Core || a.offline))
        {
            return Err(usage(
                "source verification needs --bundle and a local --ipsw",
            ));
        }
    } else if action == "verify" && a.sysfw_selection == stage::Selection::Peripherals {
        return Err(usage(
            "verify --include-peripherals requires --bundle and a local --ipsw",
        ));
    } else if action == "verify"
        && (a.ipsw.is_some() || a.sysfw_selection != stage::Selection::Core || a.offline)
        && (!a.inspect_nor || a.ipsw.as_deref().is_none_or(|p| p.contains("://")))
    {
        return Err(usage(
            "reference verification needs --inspect-nor and a local --ipsw",
        ));
    }
    if let Some(path) = &a.bundle {
        return inspect_bundle(&a, action, path);
    }
    if a.signer_sha256.is_some() && !a.inspect_nor {
        return Err(usage(
            "--signer-sha256 requires --inspect-nor or --bundle for verify",
        ));
    }
    if action == "recover" {
        return Err(usage(
            "recover needs an offline --bundle. Live recovery is disabled",
        ));
    }
    let target = a.target.as_deref().unwrap_or(sysfw::DEFAULT_TARGET);
    if !sysfw::is_version(target) {
        return Err(usage("--target requires a dotted version"));
    }
    let wanted = if action == "verify" {
        let (Some(version), Some(build)) = (a.target.as_deref(), a.build.as_deref()) else {
            return Err(usage("verify needs --target and --build, or --bundle"));
        };
        if !sysfw_health::build(build) {
            return Err(usage("invalid --build"));
        }
        Some((version, build))
    } else {
        None
    };
    if action == "upgrade" {
        if a.apticket.is_some()
            && (!a.inspect_nor
                || a.mode != Some(Mode::DryRun)
                || a.ipsw.is_none()
                || a.sysfw_selection == stage::Selection::Core)
        {
            return Err(usage(
                "upgrade --apticket requires --dry-run --inspect-nor --ipsw and --include-fud or --include-peripherals",
            ));
        }
        if a.reference_ipsw
            .as_ref()
            .is_some_and(|path| path.contains("://") || !a.inspect_nor || a.ipsw.is_none())
        {
            return Err(usage(
                "--reference-ipsw requires a local file, --inspect-nor, --dry-run and --ipsw",
            ));
        }
        if a.sysfw_selection != stage::Selection::Core && a.ipsw.is_none() {
            return Err(usage(
                "extended firmware selection needs --dry-run and --ipsw for upgrade",
            ));
        }
        if a.ipsw.is_some() && a.mode != Some(Mode::DryRun) {
            return Err(usage("checking an upgrade candidate requires --dry-run"));
        }
        if a.ipsw.as_deref().is_some_and(|v| v.contains("://")) {
            return Err(usage("upgrade --dry-run needs a local --ipsw file"));
        }
        if a.build
            .as_deref()
            .is_some_and(|b| a.ipsw.is_none() || !sysfw_health::build(b))
        {
            return Err(usage("--build needs a valid build and a local --ipsw"));
        }
    }
    let pin = signer_pin(&a)?;
    let (inputs, f) = facts(&a, false)?;
    let nor = if a.inspect_nor {
        if inputs != Inputs::Host {
            refuse!("--inspect-nor cannot mix live firmware with offline inputs");
        }
        f.require_complete_inputs()?;
        Some(sysfw::nor::inspect(&f, a.isc.as_deref().unwrap())?)
    } else {
        None
    };
    let mut health = match inputs {
        Inputs::Snapshot(root) => sysfw_health::assess_offline_at(&f, wanted, root),
        _ => sysfw_health::assess(&f, wanted, inputs == Inputs::Host),
    };
    if let Some(expected) = &a.expected_iboot {
        if !sysfw_health::iboot(expected) {
            return Err(usage("invalid --expected-iboot"));
        }
        health.expect_iboot(expected);
    }
    let reference = match (a.ipsw.as_deref(), nor.as_ref(), wanted) {
        (Some(path), Some(report), Some(request)) => Some(stage::verify_installed(
            &f,
            path,
            request,
            report,
            a.sysfw_selection,
        )?),
        (_, Some(report), None) if a.reference_ipsw.is_some() => {
            let Some(current) = f.sfr.as_ref() else {
                refuse!("missing current SFR for the reference verification")
            };
            let scope = if a.sysfw_selection == stage::Selection::Core {
                stage::Selection::Core
            } else {
                stage::Selection::Fud
            };
            Some(stage::verify_installed(
                &f,
                a.reference_ipsw.as_deref().unwrap(),
                (&current.version, &current.build),
                report,
                scope,
            )?)
        }
        _ => None,
    };
    if reference.is_some() {
        health.confirm_reference();
    }
    let verdict = if action == "verify" {
        f.require_complete_inputs()?;
        health.verdict()
    } else {
        f.verdict(target)
    };
    let mut root = base(action);
    inventory(&mut root, &f, target, verdict);
    root.insert("health".into(), health.json());
    if let Some(report) = &nor {
        if let Some(pin) = pin {
            report.require_signer(&pin)?;
            root.insert("signer_pin_matched".into(), J::Bool(true));
        }
        root.insert("nor_inspection".into(), report.json());
        if let Some(layout) = report.measured(&f)? {
            root.insert("reported_layout".into(), layout);
        }
        if !a.json {
            report.print();
        }
    }
    if a.inspect_recovery {
        let recovery =
            sysfw::recovery::inspect(&f, a.isc.as_deref().unwrap(), a.disk.as_deref().unwrap())?;
        if !a.json {
            println!("  Stored recovery checks\n{}", recovery.to_pretty_string());
        }
        root.insert("recovery_inspection".into(), recovery);
    }
    root.insert("os_stub".into(), os_handoff(&f)?);
    if !a.json {
        sysfw::print_status(&f, target);
        if matches!(action, "status" | "verify" | "upgrade") {
            println!("{}", health.human());
        }
    }
    let mut blocked_plan = false;
    if action == "plan" {
        let plan = sysfw::make_plan(&f, verdict, a.route.as_deref(), a.ipsw.as_deref(), target)?;
        if plan.route == sysfw::Route::LinuxNative {
            blocked_plan = !plan.steps.is_empty();
            root.insert("hardware_writes".into(), J::Bool(false));
            root.insert("plan_target".into(), J::Str(plan.target.clone()));
            root.insert(
                "plan_target_verdict".into(),
                J::Str(f.verdict(&plan.target).label().into()),
            );
        }
        root.insert("route".into(), J::Str(plan.route.name().into()));
        root.insert("evidence".into(), strings(&plan.evidence));
        root.insert("steps".into(), strings(&plan.steps));
        if !a.json {
            println!("Dry-run plan for {}", plan.route.name());
            for line in plan.evidence {
                println!("  {line}");
            }
            if plan.steps.is_empty() {
                println!("  Already meets {}", plan.target);
            }
            for (index, line) in plan.steps.iter().enumerate() {
                println!("  {}. {line}", index + 1);
            }
        }
    }
    if let Some(reference) = reference {
        if !a.json {
            println!("  Reference comparison\n{}", reference.to_pretty_string());
        }
        root.insert("reference".into(), reference);
    }
    if action == "verify" {
        root.insert("expected_iboot".into(), text(a.expected_iboot.as_deref()));
        if !a.json {
            println!("Exact requested release check  {verdict:?}");
            println!("Device authorization, activation and recovery remain unverified.");
        }
    }
    let code = if action == "upgrade" || blocked_plan {
        if action == "upgrade"
            && let Some(path) = a.ipsw.as_deref()
        {
            if inputs == Inputs::Host && (f.sfr.is_none() || f.isc_identity.is_none()) {
                refuse!(
                    "checking a candidate on this Mac requires --isc with its current SFR ticket"
                );
            }
            let candidate = stage::preview_upgrade(
                &f,
                path,
                a.target.as_deref(),
                a.build.as_deref(),
                nor.as_ref(),
                a.sysfw_selection,
                a.apticket.as_deref(),
            )?;
            if !a.json {
                println!(
                    "Checked {} payload digests for {} ({}) on {}",
                    candidate
                        .get("components")
                        .and_then(J::as_array)
                        .map_or(0, |v| v.len()),
                    candidate.str_field("ipsw_version").unwrap_or("?"),
                    candidate.str_field("ipsw_build").unwrap_or("?"),
                    candidate.str_field("device_class").unwrap_or("?")
                );
            }
            if !a.json
                && let Some(comparison) = candidate.get("storage_comparison")
            {
                println!(
                    "  Installed layout comparison\n{}",
                    comparison.to_pretty_string()
                );
            }
            root.insert("candidate".into(), candidate);
        }
        root.insert("hardware_writes".into(), J::Bool(false));
        let mut gates: Vec<_> = stage::open_live_commit_gates(&f)
            .iter()
            .map(|s| s.to_string())
            .collect();
        if let Err(e) = f.require_complete_inputs() {
            gates.push(e.to_string());
        }
        if f.isc_identity.is_none() {
            gates.push("No identity from SFR/current".into());
        }
        if f.adt_storage
            .as_ref()
            .is_none_or(|adt| adt.boot_backend() == BootBackend::Unknown)
        {
            gates.push("The Apple device tree does not establish the boot storage layout".into());
        }
        if !matches!(
            f.recovery_container,
            Some(sysfw::RecoveryContainer::Present { .. })
        ) {
            gates.push("System recovery container presence has not been confirmed".into());
        }
        if f.ean_summary.is_none() {
            gates.push("No checked EAN directory".into());
        } else if f.recorded_ifw().is_none() {
            gates.push("No unique EAN IFW header matches SFR/current".into());
        }
        if !health.power_ok() {
            gates.push("Power requirements have not been confirmed".into());
        }
        if !health.sep_ok() {
            gates.push("SEP health has not been confirmed".into());
        }
        if health.verdict() != Verdict::Meets {
            gates.push("Inconsistent or incomplete boot evidence".into());
        }
        if !a.json {
            println!("Live upgrade disabled. No changes made.");
            for gate in &gates {
                println!("  {gate}");
            }
        }
        root.insert("open_live_commit_gates".into(), strings(&gates));
        BLOCKED
    } else {
        verdict.code()
    };
    root.insert("exit_code".into(), J::Int(i64::from(code)));
    if a.json {
        println!("{}", J::Object(root).to_pretty_string());
    }
    Ok(code)
}
