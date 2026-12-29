// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Apple's public Mac restore-image feed, also used by aurora-installer's
//! asahi_firmware/ipsw.py. A listing is evidence of availability only.
//! FirmwareSHA1 is a transfer checksum. Neither it nor a saved catalog
//! establishes that Apple is still signing this build for this Mac.

use crate::error::{Error, Result, refuse};
use crate::firmware::parse_version_parts;
use crate::plist::{self, Value};
use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};
use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::{Command, Stdio};

const MESU: &str =
    "https://mesu.apple.com/assets/macos/com_apple_macOSIPSW/com_apple_macOSIPSW.xml";
const MAX_FEED: u64 = 8 << 20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub product: String,
    pub version: String,
    pub build: String,
    pub url: String,
    pub sha1: String,
}

pub fn validate_url(url: &str) -> Result<()> {
    let valid = url
        .strip_prefix("https://updates.cdn-apple.com/")
        .is_some_and(|path| {
            path.ends_with(".ipsw")
                && path.split('/').all(|part| {
                    !matches!(part, "" | "." | "..")
                        && part.bytes().all(|b| {
                            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'~')
                        })
                })
        });
    if !valid || url.len() > 2048 {
        refuse!("expected a direct HTTPS IPSW URL on updates.cdn-apple.com");
    }
    Ok(())
}

fn fetch() -> Result<Vec<u8>> {
    // No curlrc, globbing or redirects. Independently limit stdout in case
    // the installed curl cannot enforce --max-filesize on chunked responses.
    let mut child = Command::new("curl")
        .args(["-q", "--silent", "--fail", "--globoff", "--proto", "=https"])
        .args(["--connect-timeout", "15", "--max-time", "45"])
        .arg("--max-filesize")
        .arg(MAX_FEED.to_string())
        .args(["--write-out", "%{http_code}", "--", MESU])
        .stdout(Stdio::piped())
        .spawn()?;
    let mut bytes = Vec::new();
    let read = child
        .stdout
        .take()
        .unwrap()
        .take(MAX_FEED + 4)
        .read_to_end(&mut bytes);
    let status = child.wait()?;
    read?;
    if !status.success() || !bytes.ends_with(b"200") || bytes.len() > MAX_FEED as usize + 3 {
        refuse!("could not retrieve Apple's Mac restore catalog over HTTPS (curl {status})");
    }
    bytes.truncate(bytes.len() - 3);
    Ok(bytes)
}

/// Reject duplicate keys before using Value::get, which returns the first match.
fn unique_keys(value: &Value) -> Result<()> {
    if let Some(entries) = value.as_dict() {
        let mut keys = BTreeSet::new();
        for (key, child) in entries {
            if !keys.insert(key) {
                refuse!("duplicate dictionary key in Mac restore catalog");
            }
            unique_keys(child)?;
        }
    }
    Ok(())
}

fn product_for(doc: &Value, board: u64, chip: u64) -> Result<&str> {
    if board > 0xff || chip > 0x00ff_ffff {
        refuse!("board or chip ID outside Mac restore catalog range");
    }
    // MobileDeviceProductTypes uses the decimal packed ID, for example
    // J715 (board 0x2e and chip 0x8132) is 771785010, Mac16,13.
    let key = ((board << 24) | chip).to_string();
    let types = doc
        .get("MobileDeviceProductTypes")
        .ok_or(Error::Plist("missing MobileDeviceProductTypes"))?;
    let product = types.string_at(&["DFU", &key]).ok_or_else(|| {
        Error::Refused(format!(
            "no catalog match for board {board:#x}, chip {chip:#x}"
        ))
    })?;
    if let Some(recovery) = types.get("Recovery")
        && recovery.string_at(&[&key]) != Some(product)
    {
        refuse!(
            "inconsistent DFU and Recovery model mappings for board {board:#x}, chip {chip:#x}"
        );
    }
    Ok(product)
}

fn version(s: &str) -> Result<[u32; 4]> {
    if s.len() <= 32
        && s.trim() == s
        && let Some(parts) = parse_version_parts(s)
        && (2..=4).contains(&parts.len())
        && parts[0] > 0
        && s.split('.').all(|p| p.len() == 1 || !p.starts_with('0'))
    {
        let mut key = [0; 4];
        key[..parts.len()].copy_from_slice(&parts);
        return Ok(key);
    }
    refuse!("expected a numeric macOS version such as 27.2 or 27.2.1");
}

fn parse(
    bytes: &[u8],
    requested: Option<&str>,
    identity: Option<(u64, u64)>,
) -> Result<Vec<Release>> {
    let doc = plist::parse(bytes)?;
    unique_keys(&doc)?;
    let product = if let Some((board, chip)) = identity {
        let mapped = product_for(&doc, board, chip)?;
        if requested.is_some_and(|p| p != mapped) {
            refuse!("requested product disagrees with catalog board and chip mapping");
        }
        mapped
    } else {
        requested.ok_or_else(|| {
            Error::Usage("a Mac product or board and chip IDs are required".into())
        })?
    };
    if product.len() > 64
        || !product.split_once(',').is_some_and(|(model, variant)| {
            model.contains("Mac")
                && model.bytes().all(|b| b.is_ascii_alphanumeric())
                && model.ends_with(|c: char| c.is_ascii_digit())
                && !variant.is_empty()
                && variant.bytes().all(|b| b.is_ascii_digit())
        })
    {
        refuse!("invalid Mac product identifier");
    }

    let groups = doc
        .get("MobileDeviceSoftwareVersionsByVersion")
        .and_then(Value::as_dict)
        .ok_or(Error::Plist(
            "missing MobileDeviceSoftwareVersionsByVersion",
        ))?;
    let mut releases = BTreeMap::<&str, ([u32; 4], Release)>::new();
    for (_, group) in groups {
        let models = group
            .get("MobileDeviceSoftwareVersions")
            .ok_or(Error::Plist("missing MobileDeviceSoftwareVersions"))?;
        let Some(builds) = models.get(product) else {
            continue;
        };
        for (build, entry) in builds
            .as_dict()
            .ok_or(Error::Plist("invalid restore catalog product"))?
        {
            // Unknown/Universal is a fallback alias, never an explicit build.
            if build == "Unknown" {
                continue;
            }
            let field = |name: &str| {
                entry
                    .string_at(&["Restore", name])
                    .ok_or_else(|| Error::Refused(format!("{product} restore entry lacks {name}")))
            };
            if build.is_empty()
                || build.len() > 32
                || !build.bytes().all(|b| b.is_ascii_alphanumeric())
                || field("BuildVersion")? != build
            {
                refuse!("invalid or inconsistent restore catalog build for {product}");
            }
            let v = field("ProductVersion")?;
            let key = version(v)?;
            let url = field("FirmwareURL")?;
            validate_url(url)?;
            let checksum = field("FirmwareSHA1")?;
            if checksum.len() != 40 || !checksum.bytes().all(|b| b.is_ascii_hexdigit()) {
                refuse!("invalid restore catalog FirmwareSHA1 for {product}");
            }
            let release = Release {
                product: product.into(),
                version: v.into(),
                build: build.clone(),
                url: url.into(),
                sha1: checksum.to_ascii_lowercase(),
            };
            match releases.entry(build) {
                Entry::Vacant(e) => {
                    e.insert((key, release));
                }
                Entry::Occupied(e) if e.get().1 == release => (),
                Entry::Occupied(_) => {
                    refuse!("conflicting restore catalog entries for {product} build {build}")
                }
            }
        }
    }
    if releases.is_empty() {
        refuse!("no explicit Mac restore image listed for {product}");
    }
    let mut sorted: Vec<_> = releases.into_values().collect();
    sorted.sort_by_key(|(key, _)| std::cmp::Reverse(*key));
    Ok(sorted.into_iter().map(|(_, r)| r).collect())
}

/// Return all explicit builds for a single model, newest version first.
/// A supplied XML catalog is strictly offline, including on parse failure.
pub fn releases(
    catalog: Option<&Path>,
    product: Option<&str>,
    identity: Option<(u64, u64)>,
) -> Result<Vec<Release>> {
    if product.is_none() && identity.is_none() {
        return Err(Error::Usage(
            "a Mac product or board and chip IDs are required".into(),
        ));
    }
    let bytes = if let Some(path) = catalog {
        if !path.symlink_metadata()?.is_file() {
            refuse!("expected a regular Mac restore catalog file");
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(path)?;
        if !file.metadata()?.is_file() {
            refuse!("expected a regular Mac restore catalog file");
        }
        let mut bytes = Vec::new();
        file.take(MAX_FEED + 1).read_to_end(&mut bytes)?;
        if bytes.len() > MAX_FEED as usize {
            refuse!("Mac restore catalog exceeds the 8 MiB size limit");
        }
        bytes
    } else {
        fetch()?
    };
    parse(&bytes, product, identity)
}

/// Select from the list returned by releases. A build number's lexical order
/// does not determine which of two builds of the same version is appropriate.
pub fn select<'a>(
    releases: &'a [Release],
    target: Option<&str>,
    build: Option<&str>,
) -> Result<&'a Release> {
    let mut choices = releases
        .iter()
        .filter(|r| target.is_none_or(|v| v == r.version) && build.is_none_or(|b| b == r.build));
    let chosen = choices
        .next()
        .ok_or_else(|| Error::Refused("no matching Mac restore release".into()))?;
    let key = version(&chosen.version)?;
    for other in choices {
        if version(&other.version)? == key {
            refuse!(
                "multiple builds of {} are listed, specify --build",
                chosen.version
            );
        }
    }
    Ok(chosen)
}

pub fn is_upgrade(release: &Release, current: &str) -> Result<bool> {
    Ok(version(&release.version)? > version(current)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRODUCT: &str = "Mac16,13";
    const ID: Option<(u64, u64)> = Some((0x2e, 0x8132));
    const HASH: &str = "0123456789ABCDEF0123456789ABCDEF01234567";

    fn entry(v: &str, b: &str) -> String {
        format!(
            r#"
            <key>{b}</key><dict><key>Restore</key><dict>
            <key>BuildVersion</key><string>{b}</string>
            <key>FirmwareURL</key><string>https://updates.cdn-apple.com/FCS/UniversalMac_{v}_{b}_Restore.ipsw</string>
            <key>FirmwareSHA1</key><string>{HASH}</string>
            <key>ProductVersion</key><string>{v}</string>
            </dict></dict>"#
        )
    }

    fn feed(entries: &str) -> String {
        format!(
            r#"
            <plist version="1.0"><dict>
            <key>MobileDeviceProductTypes</key><dict>
                <key>DFU</key><dict><key>771785010</key><string>{PRODUCT}</string></dict>
                <key>Recovery</key><dict><key>771785010</key><string>{PRODUCT}</string></dict>
            </dict>
            <key>MobileDeviceSoftwareVersionsByVersion</key><dict><key>1</key><dict>
            <key>MobileDeviceSoftwareVersions</key><dict>
            <key>{PRODUCT}</key><dict>{entries}
            <key>Unknown</key><dict><key>Universal</key><dict/></dict>
            </dict></dict></dict></dict></dict></plist>"#
        )
    }

    #[test]
    fn resolves_product_and_orders_versions_numerically() {
        let xml = feed(&(entry("27.2", "26B123") + &entry("27.10", "26J10")));
        let list = parse(xml.as_bytes(), None, ID).unwrap();
        assert_eq!(parse(xml.as_bytes(), Some(PRODUCT), None).unwrap(), list);
        assert_eq!(list.len(), 2);
        let newest = select(&list, None, None).unwrap();
        assert_eq!(newest.product, PRODUCT);
        assert_eq!(newest.build, "26J10");
        assert_eq!(newest.sha1, HASH.to_ascii_lowercase());
        assert!(is_upgrade(newest, "27.9.9").unwrap());
        assert!(!is_upgrade(newest, "27.10.0").unwrap());
        assert!(!is_upgrade(newest, "28.0").unwrap());
        for invalid in ["", "unknown", "0.0", "27", " 27.1", "27.01", "27.1b"] {
            assert!(is_upgrade(newest, invalid).is_err());
        }
        assert_eq!(select(&list, Some("27.2"), None).unwrap().build, "26B123");
        assert!(select(&list, Some("27.2"), Some("26J10")).is_err());
    }

    #[test]
    fn ambiguous_build_needs_explicit_choice() {
        let xml = feed(&(entry("27.2", "26B123") + &entry("27.2", "26B124")));
        let list = parse(xml.as_bytes(), Some(PRODUCT), ID).unwrap();
        assert!(select(&list, None, None).is_err());
        assert!(select(&list, Some("27.2"), None).is_err());
        assert_eq!(select(&list, None, Some("26B124")).unwrap().build, "26B124");
    }

    #[test]
    fn rejects_unknown_conflicting_and_truncated_identity() {
        let xml = feed(&entry("27.2", "26B123"));
        assert!(parse(xml.as_bytes(), Some("Mac16,12"), ID).is_err());
        assert!(parse(xml.as_bytes(), Some("Mac16,12"), None).is_err());
        for id in [(1, 2), (0x12e, 0x8132), (0x2e, 0x1008132)] {
            assert!(parse(xml.as_bytes(), None, Some(id)).is_err());
        }
        let conflict = xml.replacen(PRODUCT, "Mac16,12", 1);
        assert!(parse(conflict.as_bytes(), None, ID).is_err());
        assert!(parse(feed("").as_bytes(), None, ID).is_err());
    }

    #[test]
    fn refuses_incomplete_virtual_mac_feed() {
        let xml = feed(&entry("27.2", "26B123"))
            .replace(PRODUCT, "VirtualMac2,1")
            .replace(
                &format!("<key>FirmwareSHA1</key><string>{HASH}</string>"),
                "",
            );
        let err = parse(xml.as_bytes(), Some("VirtualMac2,1"), None).unwrap_err();
        assert!(
            err.to_string()
                .contains("VirtualMac2,1 restore entry lacks FirmwareSHA1")
        );
    }

    #[test]
    fn rejects_malformed_or_ambiguous_metadata() {
        let row = entry("27.2", "26B123");
        for xml in [
            feed(&row.replace(HASH, "abc")),
            feed(&row.replace(HASH, &"z".repeat(40))),
            feed(&row.replacen("26B123", "26B124", 1)),
            feed(&row.replace("27.2", "beta")),
            feed(&(row.clone() + &row)),
            feed(&row.replace("https:", "http:")),
        ] {
            assert!(parse(xml.as_bytes(), None, ID).is_err());
        }
    }

    #[test]
    fn explicit_catalog_is_bounded_and_never_needs_a_live_feed() {
        use std::fs;
        use std::io::Write;
        let path = std::env::temp_dir().join(format!("sysfw-catalog-{}.xml", std::process::id()));
        let mut file = fs::File::create_new(&path).unwrap();
        file.write_all(feed(&entry("27.2", "26B123")).as_bytes())
            .unwrap();
        assert_eq!(releases(Some(&path), None, ID).unwrap()[0].build, "26B123");
        file.set_len(MAX_FEED + 1).unwrap();
        let err = releases(Some(&path), None, ID).unwrap_err();
        assert!(err.to_string().contains("8 MiB size limit"));
        fs::remove_file(&path).unwrap();
        assert!(matches!(releases(Some(&path), None, ID), Err(Error::Io(_))));
    }

    #[test]
    fn only_allows_direct_apple_ipsw_paths() {
        for url in [
            "https://updates.cdn-apple.com.invalid/file.ipsw",
            "https://updates.cdn-apple.com@invalid/file.ipsw",
            "https://updates.cdn-apple.com/%2e%2e/file.ipsw",
            "https://updates.cdn-apple.com/../file.ipsw",
            "https://updates.cdn-apple.com//file.ipsw",
            "https://updates.cdn-apple.com/[1-9]/file.ipsw",
            "https://updates.cdn-apple.com/file.ipsw?token=foo",
            "https://updates.cdn-apple.com/file.dmg",
        ] {
            assert!(validate_url(url).is_err(), "{url}");
        }
    }
}
