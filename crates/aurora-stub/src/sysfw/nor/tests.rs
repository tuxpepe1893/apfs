// SPDX-License-Identifier: MIT OR GPL-2.0-only
use super::*;
use crate::image4::tests::{boolean, im4m, im4p, im4p_with_desc, img4, int_u64, nor_img4};
use crate::sysfw::{AdtStorage, IfwHeader, NorFirmware};

fn sample() -> (Facts, Vec<u8>) {
    let mut facts = Facts {
        chosen_iboot1: Some("mBoot-20200.4.1".into()),
        identity: Some((0x26, 0x8103)),
        adt_storage: Some(AdtStorage {
            device_class: Some("j313ap".into()),
            nor_firmware: Some(NorFirmware {
                regions: 3,
                bytes: END as u64,
                has_syscfg: true,
                has_anvram: true,
            }),
            nor_regions: vec![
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
            ],
            ..Default::default()
        }),
        ..Default::default()
    };
    let mut data = vec![0; END];
    data[..DIRECTORY].fill(0xff);
    for i in 0..2 {
        let start = DIRECTORY + i * SLOT;
        let page = &mut data[i * PAGE..][..PAGE];
        page[..8].copy_from_slice(b"HUFA\x01\0\0\0");
        page[8..12].copy_from_slice(&(10 - i as u32).to_le_bytes());
        page[12..16].copy_from_slice(&(start as u32).to_le_bytes());
        let digest = sha384(&page[..32]);
        page[32..64].copy_from_slice(&digest[..32]);
        let boot = im4p_with_desc(
            b"illb",
            format!("mBoot-20200.{}.1", 4 - i).as_bytes(),
            b"boot",
        );
        let storage = im4p(b"ansf", b"storage");
        let ticket = im4m(
            &[
                (b"ECID", int_u64(123)),
                (b"BORD", int_u64(38)),
                (b"CHIP", int_u64(0x8103)),
                (b"SDOM", int_u64(1)),
                (b"CPRO", boolean(true)),
                (b"CSEC", boolean(true)),
            ],
            &[(b"illb", sha384(&boot)), (b"ansf", sha384(&storage))],
        );
        let digest = sha384(&ticket);
        if i == 0 {
            facts.isc_identity = Some(crate::tss::identity_from_apticket(&ticket).unwrap());
            facts.sfr_ticket_sha384 = Some(digest);
        }
        facts.ifw_headers.push(IfwHeader {
            key: format!("ifw{}", 1 + i),
            generation: 50 - i as u32,
            matches_sfr: i == 0,
            ticket_digest: digest,
        });
        let objects = [
            nor_img4(&boot, &ticket, &[0; 8]),
            nor_img4(&storage, &ticket, &[0; 8]),
        ]
        .concat();
        data[start..start + objects.len()].copy_from_slice(&objects);
    }
    (facts, data)
}

#[test]
fn correlates_tickets_without_selecting_by_index_or_generation() {
    let (mut f, mut data) = sample();
    layout(&f).unwrap();
    f.ifw_headers.reverse();
    let (a, b) = data.split_at_mut(PAGE);
    a.swap_with_slice(&mut b[..PAGE]);
    let r = Report {
        signers: [[1; 32], [2; 32]],
        records: decode(&data, &f).unwrap(),
        ean: BTreeMap::new(),
        baseline: Baseline::default(),
    };
    assert_eq!(r.records[1].ean_key, "ifw1");
    assert_eq!(r.records[1].generation, 10);
    assert!(r.records[1].matches_sfr);
    assert_eq!(r.json().get("active_slot"), Some(&J::Null));
    assert_eq!(
        r.json().get("header_integrity_verified"),
        Some(&J::Bool(true))
    );
    assert_eq!(
        r.json().get("highest_generation_matches_sfr"),
        Some(&J::Bool(true))
    );
    assert!(!r.json().to_pretty_string().contains("ECID"));
}

#[test]
fn checks_both_hufa_v1_headers_before_using_their_offsets() {
    let (facts, mut data) = sample();
    // Independent test vectors for the two synthetic 32-byte header prefixes.
    for (i, digest) in [
        "853869d414aaf62ebd13df3628af050a5e99813e2e87945124f767fa846bbde8",
        "8808f30dc9fe638fa1d4f03da48216a984ba66c5ecc2f7f4360b3f6ca8145b74",
    ]
    .iter()
    .enumerate()
    {
        let start = i * PAGE;
        let page = &mut data[start..start + PAGE];
        assert_eq!(crate::hash::hex(&page[32..64]), *digest);
        assert_eq!(
            parse_header(page).unwrap(),
            (10 - i as u32, (DIRECTORY + i * SLOT) as u32)
        );
        for bit in 0..64 * 8 {
            page[bit / 8] ^= 1 << (bit % 8);
            assert!(parse_header(page).is_err(), "header {i} bit {bit}");
            page[bit / 8] ^= 1 << (bit % 8);
        }
        for len in [0, 31, 32, 63, 64, PAGE - 1] {
            assert!(parse_header(&page[..len]).is_err());
        }
        data[start + 63] ^= 1;
        assert!(
            decode(&data, &facts)
                .unwrap_err()
                .to_string()
                .contains("checksum mismatch")
        );
        data[start + 63] ^= 1;
    }
}

#[test]
fn conflicting_nor_priority_is_visible_and_never_identifies_an_active_slot() {
    let (mut f, mut data) = sample();
    let page = &mut data[PAGE..2 * PAGE];
    page[8..12].copy_from_slice(&11u32.to_le_bytes());
    let digest = sha384(&page[..32]);
    page[32..64].copy_from_slice(&digest[..32]);
    let r = Report {
        signers: [[1; 32], [2; 32]],
        records: decode(&data, &f).unwrap(),
        ean: BTreeMap::new(),
        baseline: Baseline::default(),
    };
    assert_eq!(
        r.json().get("highest_generation_matches_sfr"),
        Some(&J::Bool(false))
    );
    assert_eq!(r.json().get("active_slot"), Some(&J::Null));
    f.adt_source = Some("sysfs");
    f.adt_storage.as_mut().unwrap().boot_sfr_hash = f.sfr_ticket_sha384;
    assert_eq!(f.boot_sfr_match(), Some(true));
    assert!(r.measured(&f).unwrap().is_none());
}

#[test]
fn refuses_changed_geometry_or_incomplete_associations() {
    let (f, data) = sample();
    let mut bad = f.clone();
    bad.adt_storage.as_mut().unwrap().nor_regions[2].start += 1;
    assert!(layout(&bad).is_err());
    bad = f.clone();
    bad.ifw_headers[1].ticket_digest = bad.ifw_headers[0].ticket_digest;
    assert!(decode(&data, &bad).is_err());
    bad = f.clone();
    bad.isc_identity.as_mut().unwrap().ecid += 1;
    assert!(decode(&data, &bad).is_err());
    bad = f.clone();
    bad.chosen_iboot1 = Some("mBoot-1.2.3".into());
    assert!(decode(&data, &bad).is_err());
    bad = f;
    bad.sfr_proposed_present = true;
    assert!(layout(&bad).is_err());
}

#[test]
fn rejects_torn_headers_corrupt_objects_and_trailing_data() {
    let (f, mut data) = sample();
    for pos in [
        0,
        4,
        12,
        16,
        PAGE,
        2 * PAGE,
        DIRECTORY,
        DIRECTORY + SLOT,
        END - 1,
    ] {
        data[pos] ^= 1;
        assert!(decode(&data, &f).is_err(), "offset {pos}");
        data[pos] ^= 1;
    }
    for length in [0, 1, PAGE, DIRECTORY, END - 1] {
        assert!(decode(&data[..length], &f).is_err())
    }
    let at = data.windows(7).position(|s| s == b"storage").unwrap();
    data[at] ^= 1;
    assert!(decode(&data, &f).is_err());
    data[at] ^= 1;
    data[PAGE + 12..PAGE + 16].copy_from_slice(&(DIRECTORY as u32).to_le_bytes());
    let digest = sha384(&data[PAGE..PAGE + 32]);
    data[PAGE + 32..PAGE + 64].copy_from_slice(&digest[..32]);
    assert!(decode(&data, &f).is_err());
}

#[test]
fn distinguishes_restore_fields_from_plain_firmware() {
    let inner = im4p(b"illb", b"payload");
    let ticket = im4m(&[], &[]);
    let plain = img4(&inner, &ticket);
    assert!(Img4::split_firmware(&plain, true).is_err());
    let nor = nor_img4(&inner, &ticket, &[0; 8]);
    assert!(Img4::split_firmware(&nor, false).is_err());
    for len in [0, 7, 9] {
        assert!(Img4::split_firmware(&nor_img4(&inner, &ticket, &vec![0; len]), true).is_err());
    }
}

#[test]
fn checks_inner_bundle_ticket_digests_duplicates_and_padding() {
    let p = im4p(b"dcpf", b"test display");
    let t = im4m(&[], &[(b"dcpf", sha384(&p))]);
    let d = sha384(&t);
    let obj = img4(&p, &t);
    let mut good = stage::build_ean_inner_bundle(9, &d, &[&obj]).unwrap();
    assert_eq!(decode_ean(&good, &d).unwrap().tags, ["dcpf"]);
    assert!(decode_ean(&good, &[0; 48]).is_err());
    *good.last_mut().unwrap() = 1;
    assert!(decode_ean(&good, &d).is_err());
    let twice = stage::build_ean_inner_bundle(9, &d, &[&obj, &obj]).unwrap();
    assert!(decode_ean(&twice, &d).is_err());
    let altered = img4(&im4p(b"dcpf", b"different"), &t);
    let changed = stage::build_ean_inner_bundle(9, &d, &[&altered]).unwrap();
    assert!(decode_ean(&changed, &d).is_err());
}

#[test]
fn checks_payloads_against_one_observed_extent() {
    use stage::ComponentRole::*;
    let (f, data) = sample();
    let mut report = Report {
        signers: [[0; 32]; 2],
        records: decode(&data, &f).unwrap(),
        ean: BTreeMap::new(),
        baseline: Baseline::default(),
    };
    let component = |tag: &[u8; 4], role| stage::VerifiedComponent {
        manifest_key: String::new(),
        role,
        archive_path: String::new(),
        tag: Some(*tag),
        raw_bytes: im4p(tag, b"fixture"),
        stitched_img4: None,
        sha384_hex: String::new(),
        manifest_digest_checked: true,
        ticket_digest_checked: false,
    };
    let mut candidate = vec![
        component(b"illb", PrimaryBoot),
        component(b"ansf", PrimaryBoot),
        component(b"sepi", SepFirmware),
        component(b"aupr", EanNonEssential),
        component(b"dcpf", EanFirmware),
        component(b"ibot", PrimaryBoot),
    ];
    let ticket = im4m(
        &[],
        &candidate
            .iter()
            .map(|c| (c.tag.as_ref().unwrap(), sha384(&c.raw_bytes)))
            .collect::<Vec<_>>(),
    );
    report.baseline.ticket = ticket.clone();
    let hash = sha384(&ticket);
    let image = |idx: usize| stitch_img4(&candidate[idx].raw_bytes, &ticket).unwrap();
    report.baseline.sep_digest = Some(sha384(&image(2)));
    for (key, idx) in [("ifw1", 4), ("nefw", 3)] {
        let bytes = stage::build_ean_inner_bundle(1, &hash, &[&image(idx)]).unwrap();
        report
            .ean
            .insert(key.into(), decode_ean(&bytes, &hash).unwrap());
    }
    let j = report.candidate(&candidate).unwrap();
    let raw_size = candidate[0].raw_bytes.len() + candidate[1].raw_bytes.len();
    assert_eq!(j.get("nor_raw_bytes"), Some(&J::Int(raw_size as i64)));
    assert_eq!(
        j.get("unmapped_tags"),
        Some(&J::Array(vec![J::Str("ibot".into())]))
    );
    let files = BTreeMap::from([("SystemVersion.plist", b"exact".to_vec())]);
    assert!(report.reference(&candidate, &files).is_err());
    for c in &candidate[..5] {
        let name = String::from_utf8(c.tag.unwrap().into()).unwrap();
        report.baseline.digests.insert(name, sha384(&c.raw_bytes));
    }
    report
        .baseline
        .metadata
        .insert("SystemVersion.plist".into(), sha384(b"exact"));
    assert!(report.reference(&candidate, &files).is_err());
    report
        .baseline
        .digests
        .insert("ibot".into(), sha384(&candidate[5].raw_bytes));
    let reference = report.reference(&candidate, &files).unwrap();
    assert_eq!(
        reference
            .get("reconstructed")
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        3
    );
    assert!(
        report
            .reference(
                &candidate,
                &BTreeMap::from([("SystemVersion.plist", b"wrong".to_vec())])
            )
            .is_err()
    );
    report.ean.get_mut("nefw").unwrap().generation += 1;
    assert!(report.reference(&candidate, &files).is_err());
    report.ean.get_mut("nefw").unwrap().generation -= 1;
    assert_eq!(
        reference
            .get("identical_sfr_metadata")
            .unwrap()
            .get("SystemVersion.plist"),
        Some(&J::Bool(true))
    );
    assert_eq!(
        reference.get("missing_current_digest"),
        Some(&J::Array(vec![]))
    );
    candidate[0].raw_bytes[0] = 1;
    assert!(report.reference(&candidate, &files).is_err());
    assert!(report.candidate(&candidate[1..]).is_err());
    let limit = SLOT - candidate[1].raw_bytes.len();
    candidate[0].raw_bytes.resize(limit, 0);
    assert!(report.candidate(&candidate).is_err());
}

#[test]
fn separates_verified_payloads_from_unread_or_ambiguous_manifest_digests() {
    let (facts, data) = sample();
    let ticket = im4m(
        &[],
        &[
            (b"illb", [1; 48]),
            (b"krnl", [2; 48]),
            (b"rdsk", [3; 48]),
            (b"rdtr", [4; 48]),
            (b"ftap", [5; 48]),
            (b"rtsc", [6; 48]),
            (b"ibss", [6; 48]),
        ],
    );
    let report = Report {
        signers: [[0; 32]; 2],
        records: decode(&data, &facts).unwrap(),
        ean: BTreeMap::new(),
        baseline: Baseline {
            ticket,
            ..Default::default()
        },
    };
    let observed = report
        .coverage(
            &[],
            &[
                ("KernelCache".into(), Some(vec![2; 48])),
                ("RestoreDeviceTree".into(), Some(vec![4; 48])),
                ("OtherTree".into(), Some(vec![4; 48])),
                ("ftap".into(), None),
                ("iBSS".into(), Some(vec![6; 48])),
            ],
            &BTreeMap::new(),
        )
        .unwrap();
    let mut extra = BTreeMap::from([("rdtr".into(), ("RestoreDeviceTree".into(), [4; 48]))]);
    let verified = report.coverage(&[], &[], &extra).unwrap();
    assert_eq!(verified.get("verified_payloads"), Some(&J::Int(1)));
    assert_eq!(
        verified
            .get("additional_ota_objects")
            .unwrap()
            .str_field("rdtr"),
        Some("RestoreDeviceTree")
    );
    extra.get_mut("rdtr").unwrap().1[0] ^= 1;
    assert!(report.coverage(&[], &[], &extra).is_err());
    assert_eq!(observed.get("signed_objects"), Some(&J::Int(7)));
    assert_eq!(observed.get("verified_payloads"), Some(&J::Int(0)));
    let declared = observed.get("manifest_only").unwrap();
    assert_eq!(declared.str_field("krnl"), Some("KernelCache"));
    assert_eq!(declared.as_object().unwrap().len(), 1);
    for (field, expected) in [
        ("entries_without_digest", vec!["ftap"]),
        ("ambiguous", vec!["ibss", "rdtr", "rtsc"]),
        ("unmatched", vec!["illb", "rdsk"]),
    ] {
        let values = J::Array(expected.into_iter().map(|s| J::Str(s.into())).collect());
        assert_eq!(observed.get(field), Some(&values));
    }
}
