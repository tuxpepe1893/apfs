// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Rebuild the firmware artifacts from a separately supplied local archive.
//! Only use the bundle for the target, supplied ticket, and fixture layout.
//! Never use a path from a receipt as an input to the archive reader.
use super::{Error, JsonValue as J, Result, open_regular, refuse, visit_files};
use crate::hash::{hex, parse_hex, sha256};
use crate::sysfw;
use crate::sysfw_stage::{self as stage, ComponentRole, PreparedStage, Selection, StageArgs};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

fn ean(
    root: &Path,
    prep: &PreparedStage,
    role: ComponentRole,
    layout: &J,
    generation: &str,
    name: &str,
) -> Result<Option<Vec<u8>>> {
    let mut images = Vec::new();
    for c in prep.components.iter().filter(|c| c.role == role) {
        let Some(image) = c.stitched_img4.as_deref() else {
            refuse!("missing EAN ticket during source verification");
        };
        images.push((stage::tag_name(c)?, image));
    }
    if images.is_empty() {
        return Ok(None);
    }
    let Some(hash) = prep.boot_manifest_hash else {
        refuse!("missing EAN manifest hash")
    };
    let Some(next) = layout
        .get(generation)
        .and_then(J::as_u64)
        .and_then(|v| u32::try_from(v).ok())
    else {
        refuse!("missing EAN generation");
    };
    let mut data = Vec::new();
    open_regular(&root.join(name), 32 << 20)?
        .take((32 << 20) + 1)
        .read_to_end(&mut data)?;
    if data.len() > 32 << 20 {
        refuse!("oversized EAN image")
    }
    // Recover only the order. Match the exact set of tags to the archive,
    // rebuild the objects with the checked ticket and regenerate all padding.
    let order = sysfw::nor::decode_ean(&data, &hash)?.tags;
    let objects = stage::ordered_ean(&order, images.into_iter())?;
    Ok(Some(stage::build_ean_inner_bundle(next, &hash, &objects)?))
}

/// The caller has already checked all receipts and the directory layout.
/// Masking a changed artifact with a newly computed sidecar is insufficient
/// when the original IPSW is provided. This does not authenticate the IPSW.
pub(crate) fn against_ipsw(
    root: &Path,
    plan: &J,
    ipsw: &str,
    selection: Selection,
) -> Result<usize> {
    if ipsw.contains("://") {
        refuse!("local archives only for bundle verification")
    }
    let text = |k: &str| {
        plan.str_field(k)
            .map(String::from)
            .ok_or_else(|| Error::Refused(format!("missing {k} in staging plan")))
    };
    let personalized = plan.get("ticket_digests_checked").and_then(J::as_bool) == Some(true);
    let signer = plan
        .get("checked_signer_sha256")
        .map(|h| {
            h.as_str()
                .and_then(parse_hex::<32>)
                .ok_or_else(|| Error::Refused("invalid signer fingerprint".into()))
        })
        .transpose()?;
    let args = StageArgs {
        ipsw: ipsw.into(),
        target: Some(text("target_floor")?),
        board_id: Some(text("board_id")?),
        chip_id: Some(text("chip_id")?),
        device_class: Some(text("device_class")?),
        apticket: personalized.then(|| root.join("sfr-proposed/apticket.der")),
        signer_sha256: signer,
        selection,
        ..StageArgs::default()
    };
    let mut prep = stage::prepare_stage(&args)?;
    let expected = stage::build_plan_json(&prep, &[]);
    for field in [
        "ipsw_version",
        "ipsw_build",
        "device_class",
        "board_id",
        "chip_id",
        "security_domain",
        "variant",
        "ipsw_metadata",
        "declared_boot_paths",
        "additional_ota_objects",
        "ota_ticket_requirements",
        "expected_iboot",
        "components",
        "unselected_manifest_keys",
        "peripheral_checks",
        "ticket_digests_checked",
        "checked_signer_sha256",
    ] {
        if plan.get(field) != expected.get(field) {
            refuse!("staging {field} disagrees with the source archive or component selection")
        }
    }
    let has_nor = plan.get("nor_regions").is_some();
    if has_nor != (plan.str_field("boot_backend") == Some("spi-nor"))
        || plan.get("nand_snapshot").is_some()
            != (personalized && plan.str_field("boot_backend") == Some("pcie-nand"))
    {
        refuse!("inconsistent staging storage backend");
    }
    if personalized {
        if plan.get("reported_layout").is_some() {
            for k in [
                "supplied_ticket_bytes",
                "supplied_ticket_sha256",
                "nonce_freshness_verified",
            ] {
                if expected.get(k) != plan.get(k) {
                    refuse!("supplied ticket differs from the measured bundle")
                }
            }
            let Some(projection) = plan.get("storage_projection") else {
                refuse!("missing J313 projection")
            };
            stage::layout::assemble(&mut prep, projection)?;
        } else if let Some(layout) = plan.get("ean_plan") {
            prep.ean_ifw_bundle = ean(
                root,
                &prep,
                ComponentRole::EanFirmware,
                layout,
                "next_ifw_generation",
                "ean/ifw-bundle.bin",
            )?;
            prep.ean_nefw_bundle = ean(
                root,
                &prep,
                ComponentRole::EanNonEssential,
                layout,
                "next_nefw_generation",
                "ean/nefw-bundle.bin",
            )?;
        }
        if let Some(snapshot) = plan.get("nand_snapshot") {
            let nand = stage::primary_snapshot(&prep.components, None)?;
            for (field, expected) in [
                ("total_blocks_4k", u64::from(nand.total_blocks_4k)),
                ("payload_bytes", nand.payload.len() as u64),
                ("image_count", nand.entries.len() as u64),
            ] {
                if snapshot.get(field).and_then(J::as_u64) != Some(expected) {
                    refuse!("NAND snapshot disagrees with the source archive")
                }
            }
            prep.nand_snapshot = Some(nand);
        }
    }
    let Some(artifacts) = plan.get("artifacts").and_then(J::as_array) else {
        refuse!("missing staging receipts")
    };
    let mut remaining = BTreeMap::new();
    for receipt in artifacts {
        let Some(name) = receipt.str_field("path") else {
            refuse!("missing receipt path")
        };
        if !name.starts_with("fixtures/") && remaining.insert(name, receipt).is_some() {
            refuse!("duplicate firmware receipt");
        }
    }
    let count = remaining.len();
    visit_files(&prep, has_nor, |name, bytes| {
        let Some(receipt) = remaining.remove(name) else {
            refuse!("missing reconstructed artifact {name}")
        };
        if receipt.str_field("sha256") != Some(hex(&sha256(bytes)).as_str())
            || receipt.get("bytes").and_then(J::as_u64) != Some(bytes.len() as u64)
        {
            refuse!("rebuilt {name} disagrees with staged artifact");
        }
        Ok(())
    })?;
    if !remaining.is_empty() {
        refuse!("bundle contains additional firmware not reconstructed from archive")
    }
    Ok(count)
}
