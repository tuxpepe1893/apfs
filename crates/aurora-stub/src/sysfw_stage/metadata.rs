// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Keep the vendor's release metadata verbatim. The short synthetic fixtures
//! and SFR OTAs do not necessarily contain the root IPSW metadata set.
use super::{Archive, Result, VerifiedComponent, manifest_text, plist, refuse, unique_dict};
use crate::error::Error;
use crate::json::Value as J;
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct Metadata {
    pub files: BTreeMap<&'static str, Vec<u8>>,
    pub paths: BTreeMap<String, J>,
}

const MEMBERS: [&str; 3] = [
    "SystemVersion.plist",
    "RestoreVersion.plist",
    "usr/standalone/bootcaches.plist",
];

pub(super) fn load(
    zip: &Archive,
    prefix: &str,
    version: &str,
    build: &str,
    long: Option<&str>,
    components: &[VerifiedComponent],
) -> Result<Option<Metadata>> {
    if MEMBERS
        .iter()
        .all(|path| zip.entry(&format!("{prefix}{path}")).is_none())
    {
        return Ok(None);
    }
    let mut files = BTreeMap::new();
    let mut paths = BTreeMap::new();
    let mut destinations = BTreeSet::new();
    for path in MEMBERS {
        let Some(member) = zip.entry(&format!("{prefix}{path}")) else {
            refuse!("incomplete firmware metadata: missing {path}")
        };
        if member.is_symlink() || member.is_dir() || member.size == 0 || member.size > 1 << 20 {
            refuse!("invalid firmware metadata member {path}");
        }
        let raw = zip.read(member)?;
        let obj = plist::parse_any(&raw)?;
        unique_dict(&obj, path)?;
        match path {
            "SystemVersion.plist" => {
                if manifest_text(&obj, "ProductVersion")? != version
                    || manifest_text(&obj, "ProductBuildVersion")? != build
                {
                    refuse!("archive SystemVersion disagrees with Update identity");
                }
            }
            "RestoreVersion.plist" => {
                let restore = manifest_text(&obj, "RestoreVersion")?;
                let full = manifest_text(&obj, "RestoreLongVersion")?;
                if long.is_some_and(|v| v != full) || full.split(',').next() != Some(restore) {
                    refuse!("archive RestoreVersion disagrees with Update identity");
                }
            }
            _ => {
                let bless = obj
                    .get("bless2")
                    .ok_or_else(|| Error::Refused("missing bless2".into()))?;
                unique_dict(bless, "bless2")?;
                let objects = bless
                    .get("BootObjects")
                    .ok_or_else(|| Error::Refused("missing BootObjects".into()))?;
                unique_dict(objects, "BootObjects")?;
                for component in components {
                    let Some(spec) = objects.get(&component.manifest_key) else {
                        continue;
                    };
                    unique_dict(spec, "boot object")?;
                    let raw_path = manifest_text(spec, "DestinationPath")?;
                    let rel = crate::tss::clean_boot_rel_path(raw_path)?;
                    if rel.contains('\\')
                        || rel.chars().any(char::is_control)
                        || !destinations.insert(rel.to_ascii_lowercase())
                    {
                        refuse!("unsafe or duplicate boot object destination");
                    }
                    if let Some(tag) = component.tag {
                        paths.insert(String::from_utf8_lossy(&tag).into_owned(), J::Str(rel));
                    }
                }
            }
        }
        files.insert(path.rsplit('/').next().unwrap(), raw);
    }
    Ok(Some(Metadata { files, paths }))
}
