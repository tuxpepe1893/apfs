// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! The input ticket always comes from the caller or an installed exact
//! reference. This module cannot start a nonce transaction or contact TSS.
use super::{Error, J, PreparedStage, Result, Role, field, number, refuse, string, sysfw};
use crate::sysfw_stage::{
    MAX_TICKET_BYTES, VerifiedComponent, build_ean_inner_bundle, ordered_ean,
    parse_ean_inner_header, tag_name,
};

/// Neither the installed ticket nor the other IFW's ticket can stand in
/// for a fresh candidate. A different hash still says nothing about freshness.
pub(crate) fn refuse_installed_ticket(f: &sysfw::Facts, hash: &[u8; 48]) -> Result<()> {
    if f.sfr_ticket_sha384.as_ref() == Some(hash)
        || f.ifw_headers.iter().any(|h| &h.ticket_digest == hash)
    {
        refuse!("the supplied ticket is already present in SFR or IFW");
    }
    Ok(())
}

/// Rebuild either a ticket-bound exact reference or a candidate from
/// verified payload bytes. Independently decode the entire result to
/// verify each digest, the BMH, order, inner generation and padding.
pub(crate) fn rebuild_ean(
    components: &[VerifiedComponent],
    role: Role,
    ticket: &[u8],
    order: &[String],
    generation: u32,
) -> Result<Vec<u8>> {
    let digest = crate::hash::sha384(ticket);
    let mut images = Vec::new();
    for c in components.iter().filter(|c| c.role == role) {
        images.push((
            tag_name(c)?,
            crate::image4::stitch_img4(&c.raw_bytes, ticket)?,
        ));
    }
    let objects = ordered_ean(order, images.iter().map(|(k, b)| (*k, b.as_slice())))?;
    let bytes = build_ean_inner_bundle(generation, &digest, &objects)?;
    if bytes.len() > 32 << 20
        || sysfw::nor::decode_ean(&bytes, &digest)?.tags != order
        || parse_ean_inner_header(&bytes).is_none_or(|h| h.generation != generation)
    {
        refuse!("rebuilt EAN bundle failed readback");
    }
    Ok(bytes)
}

/// Construct both candidate EAN bundles from the calculated layout. The
/// projected order comes from the SFR match, never the archive dictionary.
pub(crate) fn assemble(prep: &mut PreparedStage, projection: &J) -> Result<()> {
    let Some(ticket) = prep.apticket_bytes.as_deref() else {
        refuse!("missing candidate ticket")
    };
    if !prep
        .checked_signer
        .as_ref()
        .is_some_and(crate::image4::signature::is_pinned)
        || prep.metadata.is_none()
        || prep
            .components
            .iter()
            .any(|c| !c.ticket_digest_checked || !c.manifest_digest_checked)
        || projection
            .get("ean_estimated_append_margin")
            .and_then(J::as_u64)
            .is_none()
        || projection
            .get("nor_estimated_margin")
            .and_then(J::as_u64)
            .is_none()
    {
        refuse!("unverified or oversized J313 ticket rehearsal");
    }
    let bundle = |name, role| -> Result<Vec<u8>> {
        let group = field(projection, name)?;
        let order = field(group, "payload_order")?
            .as_array()
            .and_then(|tags| {
                tags.iter()
                    .map(|t| t.as_str().map(String::from))
                    .collect::<Option<Vec<_>>>()
            })
            .ok_or_else(|| Error::Refused("missing EAN payload order".into()))?;
        let generation = number(group, "next_inner_generation")? as u32;
        let bytes = rebuild_ean(&prep.components, role, ticket, &order, generation)?;
        if bytes.len() as u64 != number(group, "estimated_bytes")? {
            refuse!("encoded {name} length differs from the storage projection");
        }
        Ok(bytes)
    };
    let ifw = bundle("ifw", Role::EanFirmware)?;
    let nefw = bundle("nefw", Role::EanNonEssential)?;
    prep.ean_ifw_bundle = Some(ifw);
    prep.ean_nefw_bundle = Some(nefw);
    Ok(())
}

pub(super) fn supplied_ticket(plan: &J) -> Result<Option<u64>> {
    let signed = field(plan, "ticket_digests_checked")?
        .as_bool()
        .ok_or_else(|| Error::Refused("invalid ticket status".into()))?;
    if !signed {
        if [
            "checked_signer_sha256",
            "supplied_ticket_sha256",
            "supplied_ticket_bytes",
            "nonce_freshness_verified",
        ]
        .iter()
        .any(|key| plan.get(key).is_some())
        {
            refuse!("unexpected J313 ticket information");
        }
        return Ok(None);
    }
    let len = number(plan, "supplied_ticket_bytes")?;
    if len > MAX_TICKET_BYTES
        || !string(plan, "checked_signer_sha256")
            .ok()
            .and_then(crate::hash::parse_hex::<32>)
            .as_ref()
            .is_some_and(crate::image4::signature::is_pinned)
        || crate::hash::parse_hex::<32>(string(plan, "supplied_ticket_sha256")?).is_none()
        || field(plan, "nonce_freshness_verified")? != &J::Bool(false)
        || plan.get("ipsw_metadata") != Some(&J::Bool(true))
        || !field(plan, "components")?.as_array().is_some_and(|items| {
            items
                .iter()
                .all(|c| c.get("ticket_digest_ok") == Some(&J::Bool(true)))
                && items
                    .iter()
                    .any(|c| c.str_field("role") == Some(Role::FirmwareUpdate.as_str()))
        })
    {
        refuse!("inconsistent J313 ticket evidence");
    }
    Ok(Some(len))
}

/// A signed receipt is still an untrusted file. Bind every reported
/// selected digest to the re-opened ticket even without the source archive.
pub(crate) fn check_ticket_receipt(plan: &J, ticket: &[u8]) -> Result<()> {
    if supplied_ticket(plan)? != Some(ticket.len() as u64)
        || string(plan, "supplied_ticket_sha256")? != crate::hash::hex(&crate::hash::sha256(ticket))
    {
        refuse!("supplied ticket differs from the measured receipt");
    }
    let signed = crate::sysfw_stage::verify_stage_ticket(ticket, 0x26, 0x8103, 1, None)?;
    if let Some(extra) = plan.get("additional_ota_objects") {
        let Some(items) = extra.as_object() else {
            refuse!("invalid OTA object receipt")
        };
        for (tag, item) in items {
            let Some(digest) = crate::hash::parse_hex::<48>(string(item, "sha384")?) else {
                refuse!("invalid {tag} OTA digest")
            };
            if signed.digest(tag) != Some(digest.as_slice()) {
                refuse!("OTA receipt disagrees with signed {tag}")
            }
        }
    }
    let Some(components) = field(plan, "components")?.as_array() else {
        refuse!("missing signed components")
    };
    for item in components {
        let tag = string(item, "im4p_tag")?;
        let Some(digest) = crate::hash::parse_hex::<48>(string(item, "sha384")?) else {
            refuse!("invalid {tag} receipt digest")
        };
        if signed.digest(tag) != Some(digest.as_slice()) {
            refuse!("receipt digest disagrees with signed {tag}")
        }
    }
    Ok(())
}
