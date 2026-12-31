// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! A hypothetical SFR transition in disposable test images. Directory renames
//! model observations only. They provide no evidence of a real firmware commit.

use super::*;
use crate::sysfw_health;

const OLD: (&str, &str) = ("26.6.2", "25F50");
const NEW: (&str, &str) = ("27.2.1", "26B131");

/// Each observation starts with an empty frame and its own synthetic /chosen.
fn observe(isc: &Path, root: &Path, version: Option<&str>) -> Facts {
    let chosen = root.join("proc/device-tree/chosen");
    fs::create_dir_all(&chosen).unwrap();
    if let Some(version) = version {
        let firmware = chosen.join("aurora,system-fw-version");
        fs::write(firmware, format!("{version}\0")).unwrap();
        fs::write(chosen.join("aurora,iboot1-version"), b"mBoot-20457.61.4\0").unwrap();
    }
    let mut facts = Facts::default();
    sysfw::read_isc(&mut facts, isc).unwrap();
    sysfw::read_chosen(&mut facts, &chosen);
    facts
}

fn check_release(facts: &Facts, root: &Path, target: (&str, &str), expected: Verdict) {
    let report = sysfw_health::assess_offline_at(facts, Some(target), root);
    assert_eq!(report.verdict(), expected);
    assert!(!report.sep_ok());
    let json = report.json();
    assert_eq!(json.str_field("source"), Some("fixture"));
    let checks = json.get("checks").unwrap();
    for key in [
        "active_slot",
        "fallback_boot",
        "sep_attach",
        "sep_commit",
        "policy_renewal",
        "volume_unlock",
        "dfu_revive",
    ] {
        let status = checks.get(key).unwrap().str_field("status");
        assert_eq!(status, Some("unknown"), "{key}");
    }
}

#[test]
fn interrupted_stage_hypothetical_handoff_and_rollback_are_distinct() {
    let dir = tmp_dir("offline-lifecycle");
    let fx = build_for_device(&dir, NEW.0, NEW.1, false, (0x26, 0x8103, "j313ap"));
    let original_isc = fs::read(&fx.isc_path).unwrap();
    let original_ean = fs::read(&fx.ean_path).unwrap();
    let mut args = ean_stage_args(&fx);
    fs::write(args.adt.as_ref().unwrap(), synthetic_nor_profile(true)).unwrap();
    let out = dir.join("staged");
    args.output = Some(out.clone());
    args.stage_isc_image = args.isc.clone();
    assert_eq!(run(&args).unwrap(), Verdict::Below);
    let receipt = bundle::verify(&out).unwrap();
    assert_eq!(
        bundle::against_ipsw(&out, &receipt, &args.ipsw, Selection::Core).unwrap(),
        receipt.get("artifacts").unwrap().as_array().unwrap().len() - 2
    );
    assert_eq!(receipt.str_field("device_class"), Some("j313ap"));
    assert_eq!(receipt.str_field("boot_backend"), Some("spi-nor"));
    assert_eq!(receipt.get("nor_slot_model"), Some(&nor::slot_model()));
    for object in ["LLB", "ANS"] {
        assert!(out.join(format!("nor/{object}.img4")).is_file());
    }
    for object in ["DeviceTree", "iBoot", "iBootData"] {
        assert!(out.join(format!("boot-objects/{object}.img4")).is_file());
        assert!(!out.join(format!("nor/{object}.img4")).exists());
    }
    let mut bad = receipt.clone();
    let fields = bad.as_object_mut().unwrap();
    fields.remove("nor_slot_model");
    assert!(nor::check_model(&bad).is_err());
    let staged_isc = out.join("fixtures/isc.img");
    let staged_ean = out.join("fixtures/ean.img");

    let interrupted = dir.join("interrupted");
    let pending = observe(&staged_isc, &interrupted, Some(OLD.0));
    assert!(pending.has_pending_sfr_proposed());
    assert_eq!(pending.sfr_ticket_sha384, Some(fx.old_sfr_ticket_sha384));
    check_release(&pending, &interrupted, OLD, Verdict::Inconsistent);
    let retry = dir.join("retry");
    args.output = Some(retry.clone());
    args.isc = Some(staged_isc.clone());
    args.stage_isc_image = args.isc.clone();
    args.ean = Some(staged_ean.clone());
    args.stage_ean_image = args.ean.clone();
    assert!(run(&args).unwrap_err().to_string().contains("SFR/proposed"));
    assert!(!retry.exists());

    // Inject a possible post-boot state on a new copy outside the sealed bundle.
    let clone = dir.join("hypothetical.img");
    fs::copy(&staged_isc, &clone).unwrap();
    {
        let dev = stub::open_device(&clone, true).unwrap();
        let cx = Arc::new(Container::open(Arc::clone(&dev)).unwrap());
        let oid = cx.volume_slots()[0].1; // make_isc_fixture creates iSCPreboot first.
        let ops = [
            Op::Rename {
                from: "SFR/current".into(),
                to: "SFR/fallback".into(),
            },
            Op::Rename {
                from: "SFR/proposed".into(),
                to: "SFR/current".into(),
            },
        ];
        let (_, after, _) =
            edit::apply_volume_as(&dev, &cx, Role::Preboot, oid, &ops, ROOT_WHEEL).unwrap();
        let vol = Volume::open(&after, oid).unwrap();
        let read = |path: &str| {
            let node = stub::find(&vol, path).unwrap().unwrap();
            stub::read(&vol, &node, 1 << 20).unwrap()
        };
        assert_eq!(
            sha384(&read("SFR/fallback/apticket.der")),
            fx.old_sfr_ticket_sha384
        );
        assert_eq!(read("SFR/current/apticket.der"), fx.ticket_bytes);
        assert_eq!(
            read("SFR/current/sep-firmware.img4"),
            fs::read(out.join("sfr-proposed/sep-firmware.img4")).unwrap()
        );
    }

    let no_boot = dir.join("no-boot");
    let promoted = observe(&clone, &no_boot, None);
    assert!(!promoted.has_pending_sfr_proposed());
    assert_eq!(promoted.sfr_fallback, pending.sfr);
    assert_eq!(promoted.sfr_ticket_sha384, Some(sha384(&fx.ticket_bytes)));
    check_release(&promoted, &no_boot, NEW, Verdict::Unknown);
    let handoff = dir.join("handoff");
    let matching = observe(&clone, &handoff, Some(NEW.0));
    check_release(&matching, &handoff, NEW, Verdict::Meets);
    let wrong_build = (NEW.0, "26B132");
    check_release(&matching, &handoff, wrong_build, Verdict::Inconsistent);

    // An old handoff against new SFR records is contradictory. Model rollback
    // by observing the original image again in a fresh frame.
    let mismatch = dir.join("mismatch");
    let stale = observe(&clone, &mismatch, Some(OLD.0));
    check_release(&stale, &mismatch, NEW, Verdict::Inconsistent);
    let rollback = dir.join("rollback");
    let previous = observe(&fx.isc_path, &rollback, Some(OLD.0));
    check_release(&previous, &rollback, NEW, Verdict::Inconsistent);
    check_release(&previous, &rollback, OLD, Verdict::Meets);
    assert_eq!(previous.sfr_ticket_sha384, Some(fx.old_sfr_ticket_sha384));

    let summary = sysfw::read_ean_summary(&staged_ean).unwrap();
    for (frame, key) in [(&matching, "ifw1"), (&previous, "ifw2")] {
        let plan = plan_ean_slots(
            Some(&staged_ean),
            Some(&summary),
            frame.sfr_ticket_sha384.as_ref(),
        )
        .unwrap();
        assert_eq!(plan.preserve_key, key);
    }
    assert_eq!(bundle::verify(&out).unwrap(), receipt);
    assert_eq!(fs::read(&fx.isc_path).unwrap(), original_isc);
    assert_eq!(fs::read(&fx.ean_path).unwrap(), original_ean);
    fs::remove_dir_all(dir).unwrap();
}
