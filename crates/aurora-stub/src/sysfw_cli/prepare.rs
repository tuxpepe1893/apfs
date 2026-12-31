// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! One-host entry point for the same release and hardware checks exercised
//! by the hardware harness. Embed both scripts at build time. Do not look
//! for support files in the caller's working directory or a second checkout.
use super::{Args, Error, J, Result, usage};
use std::path::Path;
use std::process::{Command, Stdio};

#[cfg(target_os = "linux")]
const WORKFLOW: &str = concat!(
    "aurora_prepare_ota() {\n/usr/bin/python3 -I -B - \"$@\" <<'AURORA_END_PYTHON'\n",
    include_str!("../../tools/sysfw_ota.py"),
    "\nAURORA_END_PYTHON\n}\n",
    include_str!("../../tools/sysfw-preflight.sh")
);

fn validate(a: &Args) -> Result<()> {
    if a.isc.is_some() || a.reference_ota && a.reference_ipsw.is_some() {
        return Err(usage(
            "prepare discovers iSC and accepts only one installed-release source",
        ));
    }
    if a.offline && a.catalog.is_none() {
        return Err(usage(
            "prepare --offline requires --catalog and a populated cache",
        ));
    }
    if a.inspect_archive && (a.offline || a.catalog.is_some()) {
        return Err(usage(
            "prepare --inspect-archive needs access to Apple's archive service",
        ));
    }
    if a.reference_ipsw
        .as_deref()
        .is_some_and(|s| s.contains("://"))
    {
        return Err(usage("--reference-ipsw requires a local file"));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn command(a: &Args, exe: &Path, output: &Path) -> Command {
    let mut cmd = Command::new("/usr/bin/bash");
    // The embedded programs are constant. No option value, user path or
    // device observation is interpolated into shell or Python source.
    cmd.args(["--noprofile", "--norc", "-p", "-c", WORKFLOW])
        .arg(exe)
        .args(["--latest", "--ota", "--cli"])
        .arg(exe)
        .arg("--output")
        .arg(output)
        .env("PATH", "/usr/bin:/bin")
        .env_remove("BASH_ENV")
        .env_remove("ENV")
        .env_remove("CDPATH")
        .stdin(Stdio::null());
    if a.reference_ota {
        cmd.arg("--reference-ota");
    }
    if a.include_ramdisk || a.inspect_archive {
        cmd.arg("--include-ramdisk");
    }
    if a.inspect_archive {
        cmd.arg("--inspect-archive");
    }
    if let Some(reference) = &a.reference_ipsw {
        cmd.arg("--reference-ipsw").arg(reference);
    }
    for (option, value) in [
        ("--cache-dir", a.cache_dir.as_ref()),
        ("--offline-catalog", a.catalog.as_ref()),
        ("--apticket", a.apticket.as_ref()),
    ] {
        if let Some(file) = value {
            cmd.arg(option).arg(file);
        }
    }
    if a.json {
        cmd.stdout(Stdio::null());
    }
    cmd
}

fn summary(dir: &Path, code: u8) -> Result<J> {
    use std::io::Read;
    let mut raw = String::new();
    let file = super::stage::bundle::open_regular(&dir.join("summary.json"), 128 << 10)?;
    file.take((128 << 10) + 1).read_to_string(&mut raw)?;
    if raw.len() > 128 << 10 {
        return Err(Error::Refused("oversized preparation summary".into()));
    }
    let report = crate::json::parse(&raw)?;
    if !matches!(code, 0 | 4 | 6)
        || report.get("exit_code").and_then(J::as_u64) != Some(u64::from(code))
        || report.str_field("action") != Some("prepare")
        || report.get("bundle_verified") != Some(&J::Bool(code == 6))
        || [
            "hardware_writes",
            "installation_authorized",
            "live_commit_ready",
        ]
        .iter()
        .any(|k| report.get(k) != Some(&J::Bool(false)))
        || (code == 6
            && !report
                .get("open_live_commit_gates")
                .and_then(J::as_array)
                .is_some_and(|s| !s.is_empty()))
    {
        return Err(Error::Refused(
            "inconsistent firmware preparation result".into(),
        ));
    }
    Ok(report)
}

#[cfg(target_os = "linux")]
pub(super) fn run(a: &Args) -> Result<u8> {
    validate(a)?;
    // SAFETY: these process identity getters take no arguments.
    if unsafe { libc::geteuid() == 0 || libc::getuid() != libc::geteuid() } {
        return Err(usage(
            "run sysfw prepare as the ordinary user. Only the read-only device commands use sudo -n",
        ));
    }
    let exe = std::env::current_exe()?;
    let output = a.output.clone().unwrap_or_else(|| {
        let now = chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now());
        let time = now.format("%Y%m%dT%H%M%SZ");
        format!("sysfw-preflight-{time}-{}", std::process::id()).into()
    });
    let status = command(a, &exe, &output).status()?;
    let code = match status.code() {
        Some(code @ (0 | 4 | 6)) => code as u8,
        Some(2) => return Err(usage("invalid preparation options or missing local input")),
        _ => {
            return Err(Error::Refused(format!(
                "preparation stopped. Check the inputs and any partial reports in {}",
                output.display()
            )));
        }
    };
    let report = summary(&output, code)?;
    if a.json {
        println!("{}", report.to_pretty_string());
    }
    Ok(code)
}

#[cfg(not(target_os = "linux"))]
pub(super) fn run(_a: &Args) -> Result<u8> {
    Err(usage("sysfw prepare requires Linux"))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn embedded_program_takes_only_separate_arguments() {
        let value = "/new result with spaces and $literal";
        let exe = Path::new("/path with spaces/aurora-stub");
        let a = Args {
            reference_ota: true,
            inspect_archive: true,
            cache_dir: Some("/cache name".into()),
            ..Args::default()
        };
        let cmd = command(&a, exe, Path::new(value));
        let args: Vec<_> = cmd.get_args().map(|v| v.to_str().unwrap()).collect();
        assert!(args.contains(&value));
        assert!(args.contains(&"/cache name"));
        assert!(args.contains(&"--include-ramdisk"));
        assert!(args.contains(&"--reference-ota"));
        assert!(!WORKFLOW.contains(value));
        assert!(WORKFLOW.len() < 128 << 10);
        assert!(
            Command::new("/usr/bin/bash")
                .args(["-n", "-c", WORKFLOW])
                .status()
                .unwrap()
                .success()
        );
    }

    #[test]
    fn requires_consistent_preparation_options() {
        let mut a = Args::default();
        validate(&a).unwrap();
        a.offline = true;
        assert!(validate(&a).is_err());
        a.catalog = Some("saved.xml".into());
        validate(&a).unwrap();
        a.inspect_archive = true;
        assert!(validate(&a).is_err());
        a.inspect_archive = false;
        a.reference_ipsw = Some("https://example.invalid/file".into());
        assert!(validate(&a).is_err());
        a.reference_ipsw = Some("local.ipsw".into());
        validate(&a).unwrap();
        a.reference_ota = true;
        assert!(validate(&a).is_err());
    }
}
