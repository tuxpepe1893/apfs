// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Unprivileged rehearsal using a J313 read-only report. The report is
//! untrusted. It supplies lengths, counters and order only, never addresses,
//! a live Facts value, tickets, permission to install or a slot to activate.
use super::{ComponentRole as Role, PreparedStage, bundle, next_ean_generation, nor};
use crate::error::{Error, Result, refuse};
use crate::firmware::{parse_iboot_version, version_gt};
use crate::json::{self, Value as J};
use crate::sysfw::{
    self,
    nor::{J313_REGIONS, SLOT},
};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;

const BLOCK: u64 = sysfw::EAN_HEADER_LEN as u64;

fn field<'a>(v: &'a J, k: &str) -> Result<&'a J> {
    v.get(k)
        .ok_or_else(|| Error::Refused(format!("missing layout field {k}")))
}

fn string<'a>(v: &'a J, k: &str) -> Result<&'a str> {
    field(v, k)?
        .as_str()
        .ok_or_else(|| Error::Refused(format!("invalid layout string {k}")))
}

fn number(v: &J, k: &str) -> Result<u64> {
    field(v, k)?
        .as_u64()
        .filter(|n| (1..=u32::MAX as u64).contains(n))
        .ok_or_else(|| Error::Refused(format!("invalid layout number {k}")))
}

fn keys(v: &J, expected: &[&str]) -> Result<()> {
    if !v
        .as_object()
        .is_some_and(|o| o.len() == expected.len() && expected.iter().all(|k| o.contains_key(*k)))
    {
        refuse!("unexpected layout fields");
    }
    Ok(())
}

fn int(n: u64) -> J {
    J::Int(n as i64)
}

// Size of a DER value with a single-octet tag. All inputs below are
// bounded by u32 lengths and a maximum of 64 IMG4 objects per EAN group.
fn encoded(n: u64) -> u64 {
    n + 2
        + if n < 128 {
            0
        } else {
            u64::from(n.ilog2() / 8 + 1)
        }
}

/// Recompute the order and size estimates independently at preview, stage
/// and bundle verification. A new ticket and restore data may differ in size.
pub(crate) fn project(layout: &J, plan: &J) -> Result<J> {
    keys(
        layout,
        &[
            "sfr_version",
            "sfr_build",
            "iboot",
            "matched_ifw",
            "nor_generations_by_ifw",
            "nor_envelope_bytes",
            "ticket_bytes",
            "ean_directory_bytes",
            "ean_used_bytes",
            "ean",
        ],
    )?;
    let current = string(layout, "sfr_version")?;
    let version = string(plan, "ipsw_version")?;
    let iboot = string(layout, "iboot")?;
    let expected = string(plan, "expected_iboot")?;
    if !sysfw::is_version(current)
        || !sysfw::is_version(version)
        || !version_gt(version, current)
        || !crate::sysfw_health::build(string(layout, "sfr_build")?)
        || !crate::sysfw_health::iboot(iboot)
        || !crate::sysfw_health::iboot(expected)
        || !matches!((parse_iboot_version(iboot),parse_iboot_version(expected)),
                     (Some(a),Some(b)) if !sysfw::iboot_lt(&b,&a))
        || string(plan, "device_class")? != "j313ap"
        || string(plan, "board_id")? != "0x26"
        || string(plan, "chip_id")? != "0x8103"
        || string(plan, "security_domain")? != "0x1"
    {
        refuse!("J313 layout disagrees with candidate identity or firmware version");
    }
    let nor = field(layout, "nor_generations_by_ifw")?;
    keys(nor, &["ifw1", "ifw2"])?;
    let ticket = number(layout, "ticket_bytes")?;
    let overhead = number(layout, "nor_envelope_bytes")?;
    let used = number(layout, "ean_used_bytes")?;
    let capacity = number(layout, "ean_directory_bytes")?;
    if ticket > super::MAX_TICKET_BYTES
        || !(2 * ticket + 1..=2 * ticket + 2 * BLOCK).contains(&overhead)
        || used < 4 * BLOCK
        || used > capacity
        || !capacity.is_multiple_of(BLOCK)
    {
        refuse!("invalid J313 layout sizes or counters");
    }
    // NOR retains the measured IM4R overhead. A supplied ticket gives
    // exact EAN sizes, while the NOR estimate still excludes any change
    // in the restore record or length encoding of the outer sequence.
    let (overhead, ticket) = if let Some(supplied) = supplied_ticket(plan)? {
        let Some(base) = overhead.checked_sub(2 * encoded(ticket)) else {
            refuse!("invalid NOR ticket overhead")
        };
        (base + 2 * encoded(supplied), supplied)
    } else {
        (overhead, ticket)
    };
    let groups = field(layout, "ean")?;
    keys(groups, &["ifw1", "ifw2", "nefw"])?;
    let keep = string(layout, "matched_ifw")?;
    let other = match keep {
        "ifw1" => "ifw2",
        "ifw2" => "ifw1",
        _ => refuse!("invalid SFR-matching IFW"),
    };
    let highest = number(nor, keep)?;
    if highest <= number(nor, other)? || highest == u64::from(u32::MAX) {
        refuse!("SFR must match the highest NOR generation with room for an increment");
    }
    let mut sizes = BTreeMap::new();
    for c in field(plan, "components")?
        .as_array()
        .ok_or_else(|| Error::Refused("missing components".into()))?
    {
        let tag = string(c, "im4p_tag")?;
        let len = number(c, "raw_bytes")?;
        if len > super::MAX_STAGE_BYTES || sizes.insert(tag, (string(c, "role")?, len)).is_some() {
            refuse!("duplicate or oversize firmware object {tag}");
        }
    }
    let mut take = |tag: &str, role: Role| -> Result<u64> {
        match sizes.remove(tag) {
            Some((name, len)) if name == role.as_str() => Ok(len),
            _ => refuse!("layout requires a unique {tag} in {}", role.as_str()),
        }
    };
    let pair = take("illb", Role::PrimaryBoot)? + take("ansf", Role::PrimaryBoot)?;
    take("sepi", Role::SepFirmware)?;
    if pair >= SLOT as u64 {
        refuse!("raw NOR payloads exhaust the J313 slot");
    }
    let mut projection = BTreeMap::from([
        ("nor_estimated_bytes".to_owned(), int(pair + overhead)),
        (
            "nor_estimated_margin".to_owned(),
            J::Int(SLOT as i64 - (pair + overhead) as i64),
        ),
        ("personalized_fit".to_owned(), J::Null),
        ("active_slot".to_owned(), J::Null),
        ("matched_ifw".to_owned(), J::Str(keep.into())),
    ]);
    let mut end = used.next_multiple_of(BLOCK);
    let mut minimum = end;
    for (name, key, role) in [
        ("ifw", keep, Role::EanFirmware),
        ("nefw", "nefw", Role::EanNonEssential),
    ] {
        let group = field(groups, key)?;
        let previous = if name == "ifw" {
            field(groups, other)?
        } else {
            group
        };
        for g in [group, previous] {
            keys(g, &["inner", "directory", "order"])?;
            let Some(tags) = field(g, "order")?.as_array() else {
                refuse!("missing EAN tag list")
            };
            let mut seen = BTreeSet::new();
            if !(1..=64).contains(&tags.len())
                || !tags.iter().all(|t| {
                    t.as_str().is_some_and(|s| {
                        s.len() == 4 && s.bytes().all(|b| b.is_ascii_graphic()) && seen.insert(s)
                    })
                })
            {
                refuse!("invalid or duplicate EAN tags");
            }
        }
        let next = |k: &str| -> Result<J> {
            let high = number(group, k)?.max(number(previous, k)?);
            Ok(int(next_ean_generation(high as u32, k)?.into()))
        };
        let order = field(group, "order")?;
        // Same shape as build_ean_inner_bundle: header, SHA-384 BMH,
        // concatenated IMG4s and final block padding.
        let mut raw = super::EAN_INNER_HEADER_LEN as u64 + 48;
        let mut estimate = raw;
        for v in order.as_array().unwrap() {
            let len = take(v.as_str().unwrap(), role)?;
            raw += len;
            estimate += encoded(6 + len + encoded(ticket));
        }
        let bytes = estimate.next_multiple_of(BLOCK);
        end += bytes;
        minimum += raw.next_multiple_of(BLOCK);
        projection.insert(
            name.into(),
            J::Object(BTreeMap::from([
                ("payload_order".into(), order.clone()),
                ("next_inner_generation".into(), next("inner")?),
                ("next_directory_generation".into(), next("directory")?),
                ("minimum_bytes".into(), int(raw.next_multiple_of(BLOCK))),
                ("estimated_bytes".into(), int(bytes)),
            ])),
        );
    }
    if minimum > capacity {
        refuse!("raw IFW and NEFW bundles exceed the remaining append space in EAN");
    }
    if sizes.values().any(|(r, _)| {
        [Role::EanFirmware, Role::EanNonEssential, Role::SepFirmware]
            .iter()
            .any(|role| *r == role.as_str())
    }) {
        refuse!("unmapped candidate EAN or SEP object");
    }
    projection.insert(
        "ean_estimated_append_margin".into(),
        J::Int(capacity as i64 - end as i64),
    );
    Ok(J::Object(projection))
}

fn read_report(path: &Path, plan: &J, require_candidate: bool) -> Result<(J, J)> {
    const LIMIT: u64 = 2 << 20;
    let mut json = String::new();
    bundle::open_regular(path, LIMIT)?
        .take(LIMIT + 1)
        .read_to_string(&mut json)?;
    if json.len() as u64 > LIMIT {
        refuse!("layout report too large")
    }
    let report = json::parse(&json)?;
    from_report(&report, plan, require_candidate)
}

fn from_report(report: &J, plan: &J, require_candidate: bool) -> Result<(J, J)> {
    let live = field(report, "health")?;
    let layout = field(report, "reported_layout")?;
    let nor = field(report, "nor_inspection")?;
    let release = field(report, "sfr_current")?;
    let matched = string(layout, "matched_ifw")?;
    if number(report, "schema_version")? != 1
        || string(live, "source")? != "live"
        || !matches!(live.str_field("release"), Some("pass" | "unknown"))
        || number(report, "board_id")? != 38
        || number(report, "chip_id")? != 0x8103
        || string(report, "device_class")? != "j313ap"
        || string(report, "boot_backend")? != "spi-nor"
        || !matches!(report.str_field("adt_source"), Some("sysfs" | "phram-ro"))
        || number(report, "nor_regions")? != 3
        || number(report, "boot_region_bytes")?
            != J313_REGIONS.iter().map(|r| u64::from(r.size)).sum()
        || number(nor, "slot_bytes")? != SLOT as u64
        || field(nor, "active_slot")? != &J::Null
        || field(nor, "header_integrity_verified")? != &J::Bool(true)
        || field(nor, "highest_generation_matches_sfr")? != &J::Bool(true)
        || field(nor, "sfr_sep_digest_checked")? != &J::Bool(true)
        || ![
            "ean_crc_valid",
            "recovery_container",
            "boot_sfr_ticket_match",
        ]
        .iter()
        .all(|k| report.get(k) == Some(&J::Bool(true)))
        || ![
            "pending",
            "live_commit_ready",
            "installation_authorized",
            "nor_writable",
        ]
        .iter()
        .all(|k| report.get(k) == Some(&J::Bool(false)))
        || field(report, "ifw_header_error")? != &J::Null
        || !field(report, "sfr_proposed")?
            .as_array()
            .is_some_and(<[_]>::is_empty)
        || !field(report, "input_errors")?
            .as_object()
            .is_some_and(BTreeMap::is_empty)
        || string(report, "ean_ticket_match")? != matched
        || number(report, "ean_directory_bytes")? > number(report, "ean_bytes")?
        || ["ean_directory_bytes", "ean_used_bytes"]
            .iter()
            .any(|k| report.get(k) != layout.get(k))
        || string(layout, "sfr_version")? != string(release, "version")?
        || string(layout, "sfr_build")? != string(release, "build")?
        || field(field(field(live, "checks")?, "iboot1")?, "observed")? != field(layout, "iboot")?
        || string(plan, "declared_current")? != string(release, "version")?
        || string(report, "installed")? != string(release, "version")?
    {
        refuse!("incomplete or inconsistent J313 firmware inventory");
    }
    let records = field(nor, "records")?
        .as_array()
        .ok_or_else(|| Error::Refused("missing NOR records".into()))?;
    let headers = field(report, "ifw_headers")?
        .as_array()
        .ok_or_else(|| Error::Refused("missing IFW headers".into()))?;
    let groups = field(layout, "ean")?;
    let generations = field(layout, "nor_generations_by_ifw")?;
    if records.len() != 2 || headers.len() != 2 {
        refuse!("expected two NOR and IFW records")
    }
    for key in ["ifw1", "ifw2", "nefw"] {
        let group = field(groups, key)?;
        if field(group, "order")? != field(field(nor, "ean_payloads")?, key)? {
            refuse!("inconsistent {key} order")
        }
        if key == "nefw" {
            continue;
        }
        let ok = J::Bool(key == matched);
        if !records.iter().any(|r| {
            r.str_field("ean_key") == Some(key)
                && r.get("matches_sfr") == Some(&ok)
                && r.get("embedded_signature_checked") == Some(&J::Bool(true))
                && r.get("pinned_t8103_profile_verified") == Some(&J::Bool(true))
                && r.get("generation") == generations.get(key)
                && (key != matched || r.get("iboot") == layout.get("iboot"))
        }) || !headers.iter().any(|h| {
            h.str_field("key") == Some(key)
                && h.get("matches_sfr") == Some(&ok)
                && h.get("generation") == group.get("inner")
        }) {
            refuse!("inconsistent NOR and IFW records for {key}");
        }
    }
    let projection = project(layout, plan)?;
    match (
        report.str_field("action"),
        report.get("exit_code").and_then(J::as_u64),
    ) {
        (Some("upgrade"), Some(6)) => {
            let candidate = field(report, "candidate")?;
            if (supplied_ticket(plan)?.is_some()
                && candidate.get("supplied_ticket_matches_device") != Some(&J::Bool(true)))
                || report.get("hardware_writes") != Some(&J::Bool(false))
                || candidate.get("storage_projection") != Some(&projection)
                || !nor::check_model(candidate)?
                || candidate.get("installed") != layout.get("sfr_version")
                || candidate.get("published") != Some(&J::Bool(false))
                || candidate.get("hardware_writes") != Some(&J::Bool(false))
            {
                refuse!("missing or contradictory J313 preview");
            }
            for k in [
                "ipsw_version",
                "ipsw_build",
                "expected_iboot",
                "variant",
                "board_id",
                "chip_id",
                "device_class",
                "security_domain",
                "components",
                "peripheral_checks",
                "declared_boot_paths",
                "additional_ota_objects",
                "ota_ticket_requirements",
                "unselected_manifest_keys",
                "target_floor",
                "ticket_digests_checked",
                "checked_signer_sha256",
                "supplied_ticket_sha256",
                "supplied_ticket_bytes",
                "nonce_freshness_verified",
            ] {
                if plan.get(k) != candidate.get(k) {
                    refuse!("preview disagrees with staging {k}")
                }
            }
        }
        (Some("status"), Some(0 | 3)) if !require_candidate && supplied_ticket(plan)?.is_none() => {
        }
        _ => refuse!("expected a live J313 read-only report, with an upgrade preview for staging"),
    }
    Ok((layout.clone(), projection))
}

pub(super) fn bind(prep: &mut PreparedStage, path: &Path) -> Result<()> {
    let plan = super::build_plan_json(prep, &[]);
    let measured = read_report(path, &plan, true)?;
    // Geometry is fixed by the compiled-in profile. No imported address
    // or file name can become an output path or a device destination.
    nor::check_size(true, 0, &prep.components)?;
    if prep.personalized {
        assemble(prep, &measured.1)?;
    }
    prep.nor_regions = J313_REGIONS.to_vec();
    prep.measured = Some(measured);
    Ok(())
}

pub(super) fn check(plan: &J, j313: bool) -> Result<()> {
    match (plan.get("reported_layout"), plan.get("storage_projection")) {
        (None, None) => Ok(()),
        (Some(layout), Some(p))
            if j313
                && plan.get("ean_plan").is_none()
                && plan.get("installed") == Some(&J::Null)
                && string(plan, "declared_current")? == string(layout, "sfr_version")?
                && &project(layout, plan)? == p =>
        {
            Ok(())
        }
        _ => refuse!("invalid layout or storage projection in staging bundle"),
    }
}

pub(crate) fn compare(plan: &J, path: &Path) -> Result<()> {
    let (layout, projection) = read_report(path, plan, false)?;
    if plan.get("reported_layout") != Some(&layout)
        || plan.get("storage_projection") != Some(&projection)
    {
        refuse!("staged firmware layout differs from the supplied report");
    }
    Ok(())
}

mod ticket;
pub(crate) use ticket::rebuild_ean;
use ticket::supplied_ticket;
pub(super) use ticket::{assemble, check_ticket_receipt, refuse_installed_ticket};

#[cfg(test)]
mod tests;
