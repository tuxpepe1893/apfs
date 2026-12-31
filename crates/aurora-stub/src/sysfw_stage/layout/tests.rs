// SPDX-License-Identifier: MIT OR GPL-2.0-only
use super::*;
use crate::hash::sha384;
use crate::image4::{
    stitch_img4,
    tests::{im4m, im4p},
};

fn sample() -> (J, J) {
    let layout = json::parse(
        r#"{
        "sfr_version":"27.2.1","sfr_build":"26B131","iboot":"mBoot-20457.41.3",
        "matched_ifw":"ifw2","nor_generations_by_ifw":{"ifw1":52,"ifw2":51},
        "ticket_bytes":4000,"nor_envelope_bytes":8104,
        "ean_directory_bytes":134217728,"ean_used_bytes":16777216,
        "ean":{
            "ifw1":{"directory":40,"inner":51,"order":["panl"]},
            "ifw2":{"directory":29,"inner":53,"order":["dcpf","bat0"]},
            "nefw":{"directory":12,"inner":13,"order":["aubt"]}
        }
    }"#,
    )
    .unwrap();
    let plan = json::parse(
        r#"{
        "board_id":"0x26","chip_id":"0x8103","device_class":"j313ap","security_domain":"0x1",
        "ipsw_version":"27.3.1","expected_iboot":"mBoot-20457.61.4","ticket_digests_checked":false,
        "installed":null,"declared_current":"27.2.1",
        "components":[
            {"im4p_tag":"illb","role":"primary-boot","raw_bytes":805000},
            {"im4p_tag":"ibot","role":"primary-boot","raw_bytes":4500000},
            {"im4p_tag":"ansf","role":"primary-boot","raw_bytes":950000},
            {"im4p_tag":"sepi","role":"sep-firmware","raw_bytes":4000000},
            {"im4p_tag":"bat0","role":"ean-ifw","raw_bytes":8000},
            {"im4p_tag":"dcpf","role":"ean-ifw","raw_bytes":100000},
            {"im4p_tag":"aubt","role":"ean-nefw","raw_bytes":40000}
        ]
    }"#,
    )
    .unwrap();
    (layout, plan)
}

fn set(v: &mut J, k: &str, value: J) {
    v.as_object_mut().unwrap().insert(k.into(), value);
}

#[test]
fn separates_generation_domains_and_uses_the_matching_bundle_order() {
    let (layout, mut plan) = sample();
    let p = project(&layout, &plan).unwrap();
    assert_eq!(p.get("active_slot"), Some(&J::Null));
    assert_eq!(p.get("personalized_fit"), Some(&J::Null));
    assert_eq!(number(&p, "nor_estimated_bytes").unwrap(), 1763104);
    let ifw = field(&p, "ifw").unwrap();
    assert_eq!(number(ifw, "next_directory_generation").unwrap(), 41);
    assert_eq!(number(ifw, "next_inner_generation").unwrap(), 54);
    assert_eq!(
        ifw.get("payload_order"),
        Some(&json::parse(r#"["dcpf","bat0"]"#).unwrap())
    );
    assert_eq!(number(ifw, "estimated_bytes").unwrap(), 29 * 4096);
    let nefw = field(&p, "nefw").unwrap();
    assert_eq!(number(nefw, "next_directory_generation").unwrap(), 13);
    assert_eq!(number(nefw, "next_inner_generation").unwrap(), 14);
    assert_eq!(
        number(&p, "ean_estimated_append_margin").unwrap(),
        (112 << 20) - 40 * 4096
    );
    set(&mut plan, "reported_layout", layout);
    assert!(check(&plan, true).is_err());
    set(&mut plan, "storage_projection", p);
    check(&plan, true).unwrap();
    assert!(check(&plan, false).is_err());
    set(&mut plan, "declared_current", J::Str("27.2".into()));
    assert!(check(&plan, true).is_err());
}

#[test]
fn rejects_untrusted_shapes_versions_tags_and_generation_reset() {
    let (layout, plan) = sample();
    for (name, value) in [
        ("sfr_version", J::Str("27.4".into())),
        ("iboot", J::Str("mBoot-20457.61.5".into())),
        ("matched_ifw", J::Str("ifw3".into())),
        ("offset", int(4096)),
        ("ean_used_bytes", int(200 << 20)),
        ("ean_used_bytes", int((128 << 20) - 4096)),
        ("ticket_bytes", int(1 << 25)),
        ("nor_envelope_bytes", int(42)),
    ] {
        let mut source = layout.clone();
        set(&mut source, name, value);
        assert!(project(&source, &plan).is_err(), "{name}");
    }
    for (name, value) in [
        ("inner", int(super::super::EAN_BUNDLE_GEN_MAX.into())),
        ("directory", int(0)),
        ("order", json::parse(r#"["dcpf","dcpf"]"#).unwrap()),
        ("order", json::parse(r#"["dcpf"]"#).unwrap()),
        ("order", json::parse(r#"["dcpf","aubt"]"#).unwrap()),
    ] {
        let mut source = layout.clone();
        let groups = source.as_object_mut().unwrap().get_mut("ean").unwrap();
        set(
            groups.as_object_mut().unwrap().get_mut("ifw2").unwrap(),
            name,
            value,
        );
        assert!(project(&source, &plan).is_err(), "{name}");
    }
    for (name, value) in [
        ("chip_id", J::Str("0x8112".into())),
        ("board_id", J::Str("0x27".into())),
        ("device_class", J::Str("j274ap".into())),
        ("security_domain", J::Str("0x0".into())),
        ("ticket_digests_checked", J::Bool(true)),
    ] {
        let mut bad = plan.clone();
        set(&mut bad, name, value);
        assert!(project(&layout, &bad).is_err(), "{name}");
    }
}

#[test]
fn estimated_ean_encoding_matches_real_der_length_boundaries() {
    for len in [0, 1, 95, 96, 128, 255, 256, 65000, 65536] {
        let p = im4p(b"bat0", &vec![1; len]);
        let ticket = im4m(&[], &[(b"bat0", sha384(&p))]);
        let encoded_len = encoded(6 + p.len() as u64 + encoded(ticket.len() as u64));
        assert_eq!(encoded_len, stitch_img4(&p, &ticket).unwrap().len() as u64);
    }
}
