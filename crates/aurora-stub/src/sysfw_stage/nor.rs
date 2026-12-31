// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! The primary-boot role identifies more components than are present in
//! either J313 NOR slot. Only use the observed split with matching identity
//! and geometry. The model never selects a slot or emits a flashable image.
use super::{ComponentRole, JsonValue as J, Result, VerifiedComponent, refuse, tag_name};
use crate::sysfw::nor::{J313_REGIONS, SLOT};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn is_j313(class: &str, board: u64, chip: u64) -> Result<bool> {
    let j313 = class.eq_ignore_ascii_case("j313ap");
    if j313 != ((board, chip) == (0x26, 0x8103)) {
        refuse!("conflicting J313 NOR identity");
    }
    Ok(j313)
}

pub(super) fn primary_dir(j313: bool, key: &str, tag: &str) -> Result<&'static str> {
    if !j313 {
        return Ok("nor");
    }
    match (key, tag) {
        ("LLB", "illb") | ("ANS", "ansf") => Ok("nor"),
        ("iBoot", "ibot") | ("iBootData", "ibdt") | ("DeviceTree", "dtre") => Ok("boot-objects"),
        _ => refuse!("unknown J313 primary firmware {key} ({tag})"),
    }
}

pub(super) fn check_size(
    j313: bool,
    aggregate: u64,
    components: &[VerifiedComponent],
) -> Result<()> {
    let mut tags = BTreeSet::new();
    let mut required = 0u64;
    for c in components
        .iter()
        .filter(|c| c.role == ComponentRole::PrimaryBoot)
    {
        let tag = tag_name(c)?;
        if primary_dir(j313, &c.manifest_key, tag)? != "nor" {
            continue;
        }
        if !tags.insert(tag) {
            refuse!("duplicate NOR component {tag}");
        }
        required += c.stitched_img4.as_ref().unwrap_or(&c.raw_bytes).len() as u64;
    }
    if j313 {
        if tags != BTreeSet::from(["illb", "ansf"]) {
            refuse!("J313 NOR requires both LLB and ANS");
        }
        // Even with a supplied ticket these objects lack restore records.
        if required >= SLOT as u64 {
            refuse!("J313 boot pair leaves no room for restore records in a single NOR slot");
        }
    } else if required > aggregate {
        refuse!("primary boot payloads exceed the disjoint ADT firmware regions");
    }
    Ok(())
}

pub(super) fn slot_model() -> J {
    J::Object(BTreeMap::from([
        ("slot_bytes".into(), J::Int(SLOT as i64)),
        (
            "payload_order".into(),
            J::Array(["illb", "ansf"].map(|v| J::Str(v.into())).into()),
        ),
        ("restore_records_included".into(), J::Bool(false)),
        ("personalized_fit".into(), J::Null),
    ]))
}

pub(super) fn check_model(plan: &J) -> Result<bool> {
    let model = plan.get("nor_slot_model");
    let regions = plan.get("nor_regions");
    let j313 = regions.is_some()
        && (plan
            .str_field("device_class")
            .is_some_and(|v| v.eq_ignore_ascii_case("j313ap"))
            || (plan.str_field("board_id"), plan.str_field("chip_id"))
                == (Some("0x26"), Some("0x8103")));
    if !j313 {
        if model.is_some() {
            refuse!("unexpected NOR slot model");
        }
        return Ok(false);
    }
    let good_regions = regions.and_then(J::as_array).is_some_and(|rs| {
        rs.len() == J313_REGIONS.len()
            && rs.iter().zip(J313_REGIONS).all(|(r, e)| {
                r.str_field("start") == Some(format!("{:#x}", e.start).as_str())
                    && r.get("size").and_then(J::as_u64) == Some(u64::from(e.size))
            })
    });
    if !good_regions
        || plan.str_field("boot_backend") != Some("spi-nor")
        || !plan
            .str_field("device_class")
            .is_some_and(|s| s.eq_ignore_ascii_case("j313ap"))
        || plan.str_field("board_id") != Some("0x26")
        || plan.str_field("chip_id") != Some("0x8103")
        || model != Some(&slot_model())
    {
        refuse!("missing or inconsistent J313 NOR slot model");
    }
    Ok(true)
}
