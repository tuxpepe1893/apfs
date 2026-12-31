// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Observed release and read-only diagnostics. A matching SFR and boot handoff
//! cannot establish which update ran, whether fallback works, or SEP commit.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::fs;
use std::path::{Path, PathBuf};

use crate::firmware::{parse_iboot_version, version_gt};
use crate::growth_power::{check_growth_power_in, detect_chassis_requires_battery, read_supply};
use crate::json::Value;
use crate::sysfw::{Facts, Verdict, is_version as version};

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Pass,
    Fail,
    Unknown,
}
use State::{Fail, Pass, Unknown};

impl State {
    fn label(self) -> &'static str {
        match self {
            Pass => "pass",
            Fail => "fail",
            Unknown => "unknown",
        }
    }
}

struct Check {
    state: State,
    observed: Option<String>,
    expected: Option<String>,
}

impl Check {
    fn new(state: State, observed: Option<&str>, expected: Option<&str>) -> Self {
        Self {
            state,
            observed: observed.map(str::to_owned),
            expected: expected.map(str::to_owned),
        }
    }

    fn compare(observed: Option<&str>, expected: Option<&str>, valid: fn(&str) -> bool) -> Self {
        let state = match observed {
            Some(s) if valid(s) => match expected {
                Some(want) if !valid(want) => Unknown,
                Some(want) if s != want => Fail,
                _ => Pass,
            },
            _ => Unknown,
        };
        Self::new(state, observed, expected)
    }
}

pub struct Report {
    source: &'static str,
    release: State,
    checks: BTreeMap<&'static str, Check>,
}

impl Report {
    /// Pin the running iBoot1 to the caller's exact identifier. A match
    /// cannot supply a missing patch level or clear another contradiction.
    pub fn expect_iboot(&mut self, expected: &str) {
        let actual = self.checks["iboot1"].observed.as_deref();
        let check = Check::compare(actual, Some(expected), iboot);
        if check.state == Fail || self.release == Pass {
            self.release = check.state;
        }
        self.checks.insert("iboot1", check);
    }

    /// Called only after the exact IPSW, installed SFR metadata, NOR,
    /// both EAN bundles, SEP and running iBoot1 have been cross-checked.
    /// A matching live SFR measurement resolves an abbreviated handoff.
    /// The original system_fw reading and independent checks stay intact.
    pub(crate) fn confirm_reference(&mut self) {
        let handoff = &self.checks["system_fw"];
        let abbreviated = matches!(
            (&handoff.observed, &handoff.expected),
            (Some(v), Some(full)) if version(v) && version(full)
                && full.strip_prefix(v).is_some_and(|rest| rest.starts_with('.'))
        );
        if self.source != "live"
            || self.release == Fail
            || (handoff.state != Pass && !abbreviated)
            || [
                "boot_sfr_manifest",
                "sfr_version",
                "sfr_build",
                "sfr_proposed",
                "iboot1",
                "iboot2",
                "os_fw",
            ]
            .iter()
            .any(|key| self.checks[*key].state != Pass)
        {
            return;
        }
        self.checks.insert(
            "booted_reference",
            Check::new(Pass, Some("matched"), Some("matched")),
        );
        self.release = Pass;
    }

    /// Only the release records and running boot evidence contribute here.
    /// Neither this verdict nor the diagnostics grant permission to write.
    pub fn verdict(&self) -> Verdict {
        match self.release {
            Pass => Verdict::Meets,
            Fail => Verdict::Inconsistent,
            Unknown => Verdict::Unknown,
        }
    }

    pub fn power_ok(&self) -> bool {
        self.checks["power"].state == Pass
    }

    pub fn sep_ok(&self) -> bool {
        SEP.iter()
            .all(|(name, _, _)| self.checks[*name].state == Pass)
    }

    pub fn json(&self) -> Value {
        let optional = |s: &Option<String>| s.clone().map_or(Value::Null, Value::Str);
        let checks = self
            .checks
            .iter()
            .map(|(name, c)| {
                (
                    (*name).into(),
                    Value::Object(BTreeMap::from([
                        ("status".into(), Value::Str(c.state.label().into())),
                        ("observed".into(), optional(&c.observed)),
                        ("expected".into(), optional(&c.expected)),
                    ])),
                )
            })
            .collect();
        Value::Object(BTreeMap::from([
            ("schema_version".into(), Value::Int(1)),
            ("source".into(), Value::Str(self.source.into())),
            ("release".into(), Value::Str(self.release.label().into())),
            ("power_ok".into(), Value::Bool(self.power_ok())),
            ("sep_ok".into(), Value::Bool(self.sep_ok())),
            ("checks".into(), Value::Object(checks)),
        ]))
    }

    pub fn human(&self) -> String {
        let mut out = format!(
            "Observed release ({})  {}\n",
            self.source,
            self.release.label()
        );
        let system = &self.checks["system_fw"];
        if let (Some(running), Some(recorded)) =
            (system.observed.as_deref(), system.expected.as_deref())
            && version(running)
            && version(recorded)
            && recorded
                .strip_prefix(running)
                .is_some_and(|s| s.starts_with('.'))
        {
            if self.checks.contains_key("booted_reference") {
                let _ = writeln!(
                    out,
                    "  /chosen reports {running}. The boot manifest and exact reference match SFR/current version {recorded}."
                );
            } else {
                let _ = writeln!(
                    out,
                    "  /chosen reports {running}, which may be abbreviated. This boot cannot confirm the full SFR/current version {recorded}."
                );
            }
        }
        match self.checks["power"].state {
            Unknown => out.push_str("  Power is unknown. No usable host power readings were available.\n"),
            Fail => out.push_str("  Check external power and ensure any host battery is above 50% and is not discharging.\n"),
            Pass => (),
        }
        if SEP
            .iter()
            .any(|(key, _, _)| self.checks[*key].state == Fail)
        {
            out.push_str("  A SEP diagnostic failed. See the individual readings below.\n");
        } else if !self.sep_ok() {
            out.push_str(
                "  SEP health is unknown. Driver diagnostics are missing or inconclusive.\n",
            );
        }
        for (name, c) in &self.checks {
            let _ = write!(out, "  {name:<24} {}", c.state.label());
            if let Some(v) = &c.observed {
                let _ = write!(out, "  {v:?}");
            }
            if let Some(v) = &c.expected {
                let _ = write!(out, "  expected {v:?}");
            }
            out.push('\n');
        }
        out
    }
}

pub(super) fn build(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_digit())
        && s.bytes().all(|b| b.is_ascii_alphanumeric())
        && s.bytes().any(|b| b.is_ascii_uppercase())
}

pub(super) fn iboot(s: &str) -> bool {
    (s.starts_with("iBoot-") || s.starts_with("mBoot-"))
        && !s.bytes().any(|b| b.is_ascii_whitespace())
        && parse_iboot_version(s).is_some_and(|v| v.len() >= 3 && v[0] != 0)
}

/// `requested` is the exact version and build for verification. Preflight
/// passes None to assess consistency without assigning a target to this boot.
pub fn assess(facts: &Facts, requested: Option<(&str, &str)>, live: bool) -> Report {
    let root = live.then_some(Path::new("/"));
    report(facts, requested, root, live)
}

/// The fixture root mirrors /sys and /proc. No missing field falls back to the
/// host. Use an immutable test tree with real directories and ordinary files.
pub fn assess_offline_at(facts: &Facts, requested: Option<(&str, &str)>, root: &Path) -> Report {
    let root = root.canonicalize().ok().filter(|p| {
        p != Path::new("/")
            && !["/proc", "/sys", "/dev"]
                .iter()
                .any(|base| p.starts_with(base))
    });
    report(facts, requested, root.as_deref(), false)
}

fn report(f: &Facts, requested: Option<(&str, &str)>, root: Option<&Path>, live: bool) -> Report {
    let mut checks = BTreeMap::new();
    if f.chosen_conflict {
        checks.insert(
            "chosen_aliases",
            Check::new(Fail, Some("conflict"), Some("consistent")),
        );
    }
    let sfr = f.sfr.as_ref().filter(|_| f.isc_error.is_none());
    let recorded = sfr.map(|r| r.version.as_str());
    let running = f.chosen_system_fw.as_deref();
    let pending = match (f.has_pending_sfr_proposed(), sfr) {
        (true, _) => Check::new(Fail, Some("present"), Some("absent")),
        (false, Some(_)) => Check::new(Pass, Some("absent"), Some("absent")),
        _ => Check::new(Unknown, None, Some("absent")),
    };
    checks.insert("sfr_proposed", pending);
    checks.insert(
        "sfr_version",
        Check::compare(recorded, requested.map(|r| r.0), version),
    );
    checks.insert(
        "sfr_build",
        Check::compare(sfr.map(|r| r.build.as_str()), requested.map(|r| r.1), build),
    );
    let mut system = Check::compare(running, recorded, version);
    // Stage 1 can publish a shorter version. Prefix agreement is insufficient
    // to verify an exact release, even when it satisfies a minimum floor.
    if recorded.is_none() || (system.state == Fail && !f.sources_disagree()) {
        system.state = Unknown;
    }
    checks.insert("system_fw", system);
    let first = f.chosen_iboot1.as_deref();
    let second = f.chosen_iboot2.as_deref();
    checks.insert("iboot1", Check::compare(first, None, iboot));
    let mut release = if checks.values().any(|c| c.state == Fail) {
        Fail
    } else if checks.values().all(|c| c.state == Pass) {
        Pass
    } else {
        Unknown
    };
    let boot_hash = match live.then(|| f.boot_sfr_match()).flatten() {
        Some(true) => Check::new(Pass, Some("matched"), Some("matched")),
        Some(false) => {
            release = Fail;
            Check::new(Fail, Some("different"), Some("matched"))
        }
        None => Check::new(Unknown, None, Some("matched")),
    };
    checks.insert("boot_sfr_manifest", boot_hash);
    let mut os_boot = Check::compare(second, None, iboot);
    fn numeric(s: Option<&str>) -> Option<&str> {
        s.filter(|v| iboot(v))?.split_once('-').map(|(_, n)| n)
    }
    if let (Some(a), Some(b)) = (numeric(first), numeric(second))
        && version_gt(b, a)
    {
        os_boot.state = Fail;
        os_boot.expected = Some("no newer than iBoot1".into());
        release = Fail;
    } else if second.is_some() && os_boot.state == Unknown && release == Pass {
        release = Unknown;
    }
    checks.insert("iboot2", os_boot);
    // The OS firmware can be older than the system firmware. Only a newer
    // version is contradictory. A missing OS handoff cannot corroborate it.
    let os = f.chosen_os_fw.as_deref();
    let mut os_fw = Check::compare(os, None, version);
    if let (Some(a), Some(b)) = (recorded.filter(|s| version(s)), os.filter(|s| version(s)))
        && version_gt(b, a)
    {
        os_fw.state = Fail;
        os_fw.expected = Some("no newer than system firmware".into());
        release = Fail;
    }
    checks.insert("os_fw", os_fw);
    checks.insert("power", power(root, live));
    let diag = root.and_then(|p| sep_diag(p, live));
    for (key, file, want) in SEP {
        let value = diag.as_ref().and_then(|d| attribute(&d.join(file), live));
        let state = match value.as_deref() {
            Some(v) if v == want => Pass,
            Some("failed" | "closed" | "missing" | "unavailable" | "absent") => Fail,
            _ => Unknown,
        };
        checks.insert(key, Check::new(state, value.as_deref(), Some(want)));
    }
    // None of these follow from a boot handoff, keybag presence, or pnon.
    for key in [
        "active_slot",
        "sep_commit",
        "policy_renewal",
        "volume_unlock",
        "fallback_boot",
        "dfu_revive",
    ] {
        checks.insert(key, Check::new(Unknown, None, None));
    }
    let source = if live {
        "live"
    } else if root.is_some() {
        "fixture"
    } else {
        "offline"
    };
    Report {
        source,
        release,
        checks,
    }
}

// Aurora Linux Documentation/ABI/testing/sysfs-driver-apple-sep. Only passive
// status attributes. Do not read local_policy_digest or open a SEP device.
const SEP: [(&str, &str, &str); 5] = [
    ("sep_attach", "attach", "attached"),
    ("sep_keystore", "keystore", "open"),
    ("sep_keybag", "keybag", "present"),
    ("sep_pnon", "pnon", "read"),
    ("sep_os_identity", "os_identity", "chosen"),
];

// Real sysfs entries are symlinks. Synthetic ones must stay in the fixture.
fn directory(root: &Path, relative: &str, live: bool) -> Option<PathBuf> {
    let mut p = root.to_owned();
    for part in relative.split('/') {
        p.push(part);
        if !live && !fs::symlink_metadata(&p).ok()?.is_dir() {
            return None;
        }
    }
    Some(p)
}

fn ordinary(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && m.len() <= 4096)
}

fn attribute(path: &Path, live: bool) -> Option<String> {
    if !live && !ordinary(path) {
        return None;
    }
    read_supply(path).ok()
}

fn sep_diag(root: &Path, live: bool) -> Option<PathBuf> {
    let devices = directory(root, "sys/bus/platform/devices", live)?;
    let mut diag = None;
    for entry in fs::read_dir(&devices).ok()? {
        let name = entry.ok()?.file_name();
        let unit = name.to_str()?;
        if unit.ends_with(".sep") {
            if diag.is_some() {
                return None;
            }
            diag = Some(directory(&devices, &format!("{unit}/diag"), live)?);
        }
    }
    diag
}

fn power(root: Option<&Path>, live: bool) -> Check {
    let unknown = Check::new(Unknown, None, Some("external power and safe battery level"));
    let Some(root) = root else { return unknown };
    let Some(dir) = directory(root, "sys/class/power_supply", live) else {
        return unknown;
    };
    let chassis = if live {
        None
    } else {
        let file = directory(root, "proc/device-tree", false).map(|d| d.join("chassis-type"));
        Some(
            file.filter(|p| ordinary(p))
                .and_then(|p| fs::read_to_string(p).ok())
                .unwrap_or_default(),
        )
    };
    let require_battery = detect_chassis_requires_battery(chassis.as_deref());
    let Ok(entries) = fs::read_dir(&dir) else {
        return unknown;
    };
    let mut host_supply = false;
    for entry in entries {
        let Ok(entry) = entry else { return unknown };
        let p = entry.path();
        if !live {
            if !entry.file_type().is_ok_and(|ty| ty.is_dir()) {
                return unknown;
            }
            for name in ["scope", "type", "present", "status", "capacity", "online"] {
                let field = p.join(name);
                if !ordinary(&field)
                    && !matches!(fs::symlink_metadata(&field), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
                {
                    return unknown;
                }
            }
        }
        // Growth permits a battery-free desktop with no Mains telemetry.
        // Without any host supply we cannot report observed AC power.
        if attribute(&p.join("scope"), live).as_deref() != Some("Device")
            && matches!(
                attribute(&p.join("type"), live).as_deref(),
                Some("Battery" | "Mains")
            )
        {
            host_supply = true;
        }
    }
    if !host_supply {
        return unknown;
    }
    match check_growth_power_in(&dir, require_battery) {
        Ok(()) => Check::new(Pass, Some("external power and safe battery level"), None),
        Err(e) => Check::new(Fail, Some(&e.to_string()), None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sysfw::Release;

    const TARGET: Option<(&str, &str)> = Some(("27.2.1", "26B131"));

    fn facts() -> Facts {
        Facts {
            sfr: Some(Release {
                version: "27.2.1".into(),
                build: "26B131".into(),
            }),
            chosen_system_fw: Some("27.2.1".into()),
            chosen_iboot1: Some("mBoot-20457.61.4".into()),
            chosen_iboot2: Some("iBoot-20457.41.3".into()),
            ..Facts::default()
        }
    }

    #[test]
    fn exact_release_is_distinct_from_telemetry_and_commit() {
        let f = facts();
        let r = assess(&f, TARGET, false);
        assert_eq!(r.verdict(), Verdict::Meets);
        assert!(!r.power_ok() && !r.sep_ok());
        let json = crate::json::parse(&r.json().to_pretty_string()).unwrap();
        assert_eq!(json.str_field("source"), Some("offline"));
        assert_eq!(json.str_field("release"), Some("pass"));
        let checks = json.get("checks").unwrap();
        for name in [
            "power",
            "sep_attach",
            "sep_commit",
            "volume_unlock",
            "fallback_boot",
        ] {
            assert_eq!(
                checks.get(name).unwrap().str_field("status"),
                Some("unknown")
            );
        }
        assert!(r.human().contains("26B131"));
        assert_eq!(assess(&f, None, false).verdict(), Verdict::Meets);
        for requested in [("27.2", "26B131"), ("27.2.1", "26B132")] {
            assert_eq!(
                assess(&f, Some(requested), false).verdict(),
                Verdict::Inconsistent
            );
        }
    }

    #[test]
    fn proposed_or_contradictory_evidence_blocks_a_match() {
        let mut f = facts();
        f.chosen_system_fw = Some("27.3".into());
        assert_eq!(assess(&f, TARGET, false).verdict(), Verdict::Inconsistent);
        f = facts();
        f.chosen_iboot2 = Some("iBoot-20457.61.4.1".into());
        assert_eq!(assess(&f, TARGET, false).verdict(), Verdict::Inconsistent);
        f = facts();
        f.chosen_os_fw = Some("27.3".into());
        assert_eq!(assess(&f, TARGET, false).verdict(), Verdict::Inconsistent);
        f.chosen_os_fw = Some("27.2".into());
        assert_eq!(assess(&f, TARGET, false).verdict(), Verdict::Meets);
        f = Facts::default();
        f.sfr_proposed.push("SystemVersion.plist".into());
        assert_eq!(assess(&f, TARGET, false).verdict(), Verdict::Inconsistent);
    }

    #[test]
    fn insufficient_boot_or_partial_isc_is_unknown() {
        let mut f = facts();
        for value in [None, Some("27.2"), Some("unknown")] {
            f.chosen_system_fw = value.map(str::to_owned);
            assert_eq!(assess(&f, TARGET, false).verdict(), Verdict::Unknown);
        }
        f = facts();
        for value in [
            None,
            Some("x-1.2.3"),
            Some("mBoot-1.2"),
            Some("iBoot- 1.2.3"),
        ] {
            f.chosen_iboot1 = value.map(str::to_owned);
            assert_eq!(assess(&f, TARGET, false).verdict(), Verdict::Unknown);
        }
        f = facts();
        f.isc_error = Some("partial read".into());
        assert_eq!(assess(&f, TARGET, false).verdict(), Verdict::Unknown);
        f = facts();
        f.sfr.as_mut().unwrap().build = "?".into();
        assert_eq!(assess(&f, None, false).verdict(), Verdict::Unknown);
    }

    #[test]
    fn expected_iboot_agrees_with_the_release_verdict_and_diagnostics() {
        let expected = "mBoot-20457.61.4";
        for (observed, verdict, status) in [
            (Some(expected), Verdict::Meets, "pass"),
            (Some("mBoot-20457.41.3"), Verdict::Inconsistent, "fail"),
            (None, Verdict::Unknown, "unknown"),
            (Some("unknown"), Verdict::Unknown, "unknown"),
        ] {
            let mut f = facts();
            f.chosen_iboot1 = observed.map(str::to_owned);
            let mut report = assess(&f, TARGET, false);
            report.expect_iboot(expected);
            assert_eq!(report.verdict(), verdict);
            let json = report.json();
            assert_eq!(json.str_field("release"), Some(status));
            let iboot = json.get("checks").unwrap().get("iboot1").unwrap();
            assert_eq!(iboot.str_field("status"), Some(status));
            assert_eq!(iboot.str_field("observed"), observed);
            assert_eq!(iboot.str_field("expected"), Some(expected));
            assert!(report.human().contains(&format!("expected {expected:?}")));
        }
        let mut f = facts();
        f.sfr_proposed_present = true;
        let mut report = assess(&f, TARGET, false);
        report.expect_iboot(expected);
        assert_eq!(report.verdict(), Verdict::Inconsistent);
    }

    #[test]
    fn resolving_abbreviated_handoff_requires_live_exact_reference_and_current_ticket() {
        let mut f = facts();
        f.chosen_system_fw = Some("27.2".into());
        f.chosen_os_fw = Some("13.5".into());
        f.adt_source = Some("sysfs");
        f.adt_storage = Some(crate::sysfw::AdtStorage {
            boot_sfr_hash: Some([7; 48]),
            ..Default::default()
        });
        f.sfr_ticket_sha384 = Some([7; 48]);
        let live = |f: &Facts| report(f, TARGET, None, true);
        let mut good = live(&f);
        assert_eq!(good.verdict(), Verdict::Unknown);
        good.confirm_reference();
        assert_eq!(good.verdict(), Verdict::Meets);
        assert!(good.checks["system_fw"].state == Unknown);
        assert!(good.checks["active_slot"].state == Unknown);
        let mut fixture = assess(&f, TARGET, false);
        fixture.confirm_reference();
        assert_eq!(fixture.verdict(), Verdict::Unknown);
        let mut wrong = live(&f);
        wrong.expect_iboot("mBoot-20457.41.3");
        wrong.confirm_reference();
        assert_eq!(wrong.verdict(), Verdict::Inconsistent);
        f.sfr_ticket_sha384 = None;
        let mut missing = live(&f);
        missing.confirm_reference();
        assert_eq!(missing.verdict(), Verdict::Unknown);
        f.sfr_ticket_sha384 = Some([8; 48]);
        let mut conflict = live(&f);
        conflict.confirm_reference();
        assert_eq!(conflict.verdict(), Verdict::Inconsistent);
    }

    #[test]
    fn abbreviated_j313_boot_and_independent_power_and_sep_findings() {
        let root = std::env::temp_dir().join(format!("aurora-health-j313-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let bat = root.join("sys/class/power_supply/BAT");
        fs::create_dir_all(&bat).unwrap();
        fs::write(bat.join("type"), "Battery").unwrap();
        fs::write(bat.join("status"), "Discharging").unwrap();
        fs::write(bat.join("capacity"), "90").unwrap();
        let mut f = facts();
        f.chosen_system_fw = Some("27.2".into());
        f.chosen_iboot1 = Some("mBoot-20457.41.3".into());
        let mut report = assess_offline_at(&f, TARGET, &root);
        report.expect_iboot("mBoot-20457.41.3");
        assert_eq!(f.verdict("27.2"), Verdict::Meets);
        assert_eq!(report.verdict(), Verdict::Unknown);
        assert!(report.checks["iboot1"].state == Pass);
        assert!(report.checks["power"].state == Fail);
        assert!(report.checks["sep_attach"].state == Unknown);
        let message = report.human();
        assert!(message.contains("27.2, which may be abbreviated"));
        assert!(message.contains("SFR/current version 27.2.1"));
        assert!(message.contains("SEP health is unknown"));
        assert!(message.contains("is discharging"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn synthetic_sysfs_never_fills_gaps_from_the_host() {
        let root = std::env::temp_dir().join(format!("aurora-health-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let devices = root.join("sys/bus/platform/devices");
        let diag = devices.join("1.sep/diag");
        fs::create_dir_all(&diag).unwrap();
        for (_, file, want) in SEP {
            fs::write(diag.join(file), format!("{want}\n")).unwrap();
        }
        let supplies = root.join("sys/class/power_supply");
        let bat = supplies.join("BAT");
        let ac = supplies.join("AC");
        fs::create_dir_all(&bat).unwrap();
        fs::create_dir_all(&ac).unwrap();
        fs::write(ac.join("type"), "Mains").unwrap();
        fs::write(ac.join("online"), "1").unwrap();
        fs::write(bat.join("type"), "Battery").unwrap();
        fs::write(bat.join("capacity"), "51").unwrap();
        let read = || assess_offline_at(&facts(), TARGET, &root);
        let r = read();
        assert!(r.power_ok() && r.sep_ok());
        assert_eq!(r.json().str_field("source"), Some("fixture"));
        fs::write(bat.join("capacity"), "50").unwrap();
        assert!(!read().power_ok());
        fs::write(diag.join("attach"), "failed").unwrap();
        assert!(!read().sep_ok());
        assert!(read().human().contains("SEP diagnostic failed"));
        fs::write(diag.join("attach"), "attached").unwrap();
        fs::create_dir_all(devices.join("2.sep/diag")).unwrap();
        assert!(!read().sep_ok());
        fs::remove_dir_all(devices.join("2.sep")).unwrap();
        fs::remove_file(diag.join("attach")).unwrap();
        assert!(!read().sep_ok());
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            fs::write(root.join("value"), "attached").unwrap();
            symlink(root.join("value"), diag.join("attach")).unwrap();
            fs::write(root.join("power"), "90").unwrap();
            fs::remove_file(bat.join("capacity")).unwrap();
            symlink(root.join("power"), bat.join("capacity")).unwrap();
            assert!(!read().sep_ok() && !read().power_ok());
        }
        fs::remove_dir_all(root).unwrap();
    }
}
