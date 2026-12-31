// SPDX-License-Identifier: MIT OR GPL-2.0-only
mod lifecycle;
use super::*;
use crate::image4::tests::{boolean, im4m, im4p, int_u64};
use crate::zip::tests::archive as build_zip;

pub(super) fn test_archive(dir: &Path, entries: &[(&str, &[u8], u32)]) -> Archive {
    let path = dir.join("archive.zip");
    fs::write(&path, build_zip(entries)).unwrap();
    Archive::open(source::open(path.to_str().unwrap()).unwrap()).unwrap()
}

#[test]
fn manifest_location_and_identity_must_be_unambiguous() {
    let dir = tmp_dir("manifest-selection");
    let root = "BuildManifest.plist";
    let ota = "AssetData/boot/BuildManifest.plist";
    let empty = plist::to_xml(&PlistValue::Dict(vec![]));
    let both = test_archive(&dir, &[(root, &empty, 0), (ota, &empty, 0)]);
    assert!(open_manifest(&both).is_err());
    let link = test_archive(&dir, &[(root, &empty, 0o120777)]);
    assert!(open_manifest(&link).is_err());
    let id = PlistValue::Dict(vec![
        ("ApBoardID".into(), PlistValue::String("0x0a".into())),
        ("ApChipID".into(), PlistValue::String("0x8140".into())),
        (
            "Info".into(),
            PlistValue::Dict(vec![
                (
                    "RestoreBehavior".into(),
                    PlistValue::String("Update".into()),
                ),
                ("DeviceClass".into(), PlistValue::String("j700ap".into())),
            ]),
        ),
    ]);
    let manifest = |ids| PlistValue::Dict(vec![("BuildIdentities".into(), PlistValue::Array(ids))]);
    let one = manifest(vec![id.clone()]);
    let hw = Some((10, 0x8140));
    assert!(select_update_identity(&one, hw, Some("J700AP")).is_ok());
    assert!(select_update_identity(&one, hw, Some("j701ap")).is_err());
    assert!(select_update_identity(&one, Some((11, 0x8140)), Some("j700ap")).is_err());
    let two = manifest(vec![id.clone(), id.clone()]);
    assert!(select_update_identity(&two, hw, None).is_err());
    let PlistValue::Dict(mut duplicate) = id else {
        unreachable!()
    };
    duplicate.push(("ApBoardID".into(), PlistValue::String("0x0b".into())));
    let duplicate = manifest(vec![PlistValue::Dict(duplicate)]);
    assert!(select_update_identity(&duplicate, hw, None).is_err());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn stage_requires_explicit_ticket_identity_and_matching_isc_modes() {
    let fields: [(&[u8; 4], Vec<u8>); 6] = [
        (b"ECID", int_u64(42)),
        (b"BORD", int_u64(10)),
        (b"CHIP", int_u64(0x8140)),
        (b"SDOM", int_u64(1)),
        (b"CPRO", boolean(true)),
        (b"CSEC", boolean(true)),
    ];
    let full = im4m(&fields, &[]);
    let isc = tss::identity_from_apticket(&full).unwrap();
    assert!(verify_stage_ticket(&full, 10, 0x8140, 1, Some(&isc)).is_ok());
    assert!(verify_stage_ticket(&full, 10, 0x8140, 2, None).is_err());
    for index in 0..fields.len() {
        let mut missing = fields.to_vec();
        missing.remove(index);
        assert!(verify_stage_ticket(&im4m(&missing, &[]), 10, 0x8140, 1, None).is_err());
        let mut wrong = fields.clone();
        wrong[index].1 = if index >= 4 {
            boolean(false)
        } else {
            int_u64(0)
        };
        assert!(verify_stage_ticket(&im4m(&wrong, &[]), 10, 0x8140, 1, Some(&isc)).is_err());
    }
}

#[test]
fn ticket_and_aggregate_component_inputs_are_bounded() {
    let dir = tmp_dir("stage-bounds");
    let path = dir.join("ticket");
    File::create(&path)
        .unwrap()
        .set_len(MAX_TICKET_BYTES + 1)
        .unwrap();
    assert!(read_stage_ticket(&path).is_err());
    assert!(read_stage_ticket(&dir).is_err());
    let mut remaining = 100;
    charge_member(&mut remaining, 10, None).unwrap();
    charge_member(&mut remaining, 40, Some(10)).unwrap();
    assert_eq!(remaining, 0);
    assert!(charge_member(&mut remaining, 1, None).is_err());
    assert!(charge_member(&mut remaining, u64::MAX, Some(1)).is_err());
    fs::remove_dir_all(dir).unwrap();
}

fn component_entry(path: &str, digest: [u8; 48]) -> PlistValue {
    PlistValue::Dict(vec![
        ("Digest".into(), PlistValue::Data(digest.to_vec())),
        (
            "Info".into(),
            PlistValue::Dict(vec![("Path".into(), PlistValue::String(path.into()))]),
        ),
    ])
}

#[test]
fn stage_checks_normalized_digest_and_requires_coverage_for_every_payload() {
    let dir = tmp_dir("retag");
    let llb = im4p(b"illb", b"boot");
    let sep = im4p(b"sepi", b"sep");
    let dcpf = im4p(b"dcpf", b"display firmware");
    let dcp2 = im4p(b"dcp2", b"display firmware");
    let zip = test_archive(
        &dir,
        &[("llb", &llb, 0), ("sep", &sep, 0), ("dcp", &dcpf, 0)],
    );
    let mut display = component_entry("dcp", sha384(&dcp2));
    let PlistValue::Dict(info) = display.get_mut("Info").unwrap() else {
        unreachable!()
    };
    info.push(("IsiBootEANFirmware".into(), PlistValue::Bool(true)));
    info.push(("Img4PayloadType".into(), PlistValue::String("dcp2".into())));
    let mut entries = PlistValue::Dict(vec![
        ("LLB".into(), component_entry("llb", sha384(&llb))),
        ("SEP".into(), component_entry("sep", sha384(&sep))),
        ("DCP2".into(), display),
    ]);
    let mut objects = vec![(b"illb", sha384(&llb)), (b"sepi", sha384(&sep))];
    let verify = |objects: &[(&[u8; 4], [u8; 48])]| {
        let bytes = im4m(&[], objects);
        let parsed = Manifest::parse(&bytes).unwrap();
        verify_components(&zip, "", &entries, Some((&parsed, &bytes)), false)
    };
    let missing = verify(&objects).unwrap_err().to_string();
    assert!(missing.contains("lacks DGST") && missing.contains("dcp2"));
    objects.push((b"dcpf", sha384(&dcpf)));
    assert!(verify(&objects).is_err());
    objects.push((b"dcp2", sha384(&dcpf)));
    assert!(
        verify(&objects)
            .unwrap_err()
            .to_string()
            .contains("digest mismatch")
    );
    objects.last_mut().unwrap().1 = sha384(&dcp2);
    let components = verify(&objects).unwrap();
    assert!(
        components
            .iter()
            .all(|c| c.manifest_digest_checked && c.ticket_digest_checked)
    );
    let display = &components[2];
    assert_eq!(display.tag, Some(*b"dcp2"));
    assert_eq!(display.sha384_hex, hex(&sha384(&dcp2)));
    assert_eq!(display.raw_bytes, dcp2);
    let img4 = Img4::parse(display.stitched_img4.as_deref().unwrap()).unwrap();
    assert_eq!(img4.im4p.raw, dcp2.as_slice());
    assert_eq!(img4.im4m, im4m(&[], &objects).as_slice());
    let plain = verify_components(&zip, "", &entries, None, false).unwrap();
    assert!(plain.iter().all(|c| c.manifest_digest_checked
        && !c.ticket_digest_checked
        && c.stitched_img4.is_none()));
    assert_eq!(plain[2].raw_bytes, dcp2);
    let entry = entries.get_mut("DCP2").unwrap();
    *entry.get_mut("Digest").unwrap() = PlistValue::Data(sha384(&dcpf).to_vec());
    assert!(verify_components(&zip, "", &entries, None, false).is_err());
    for invalid in [
        PlistValue::Bool(true),
        PlistValue::String("dcp".into()),
        PlistValue::String("abé".into()),
    ] {
        let info = entries.get_mut("DCP2").unwrap().get_mut("Info").unwrap();
        *info.get_mut("Img4PayloadType").unwrap() = invalid;
        assert!(
            verify_components(&zip, "", &entries, None, false)
                .unwrap_err()
                .to_string()
                .contains("Img4PayloadType")
        );
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn stage_rejects_incomplete_ambiguous_and_unsafe_payloads() {
    let dir = tmp_dir("payload-info");
    let llb = im4p(b"illb", b"boot");
    let sep = im4p(b"sepi", b"sep");
    let zip = test_archive(
        &dir,
        &[
            ("llb", &llb, 0),
            ("sep", &sep, 0),
            ("link", &llb, 0o120777),
            ("../llb", &llb, 0),
        ],
    );
    let boot = component_entry("llb", sha384(&llb));
    let secure = component_entry("sep", sha384(&sep));
    let check = |items| verify_components(&zip, "", &PlistValue::Dict(items), None, false);
    let llb_entry = ("LLB".to_string(), boot.clone());
    let sep_entry = ("SEP".to_string(), secure);
    assert!(check(vec![llb_entry.clone(), sep_entry.clone()]).is_ok());
    // A restore-only variant must not win based on dictionary order.
    let with_restore = check(vec![
        ("RestoreSEP".into(), component_entry("restore", [0; 48])),
        llb_entry.clone(),
        sep_entry.clone(),
    ])
    .unwrap();
    assert_eq!(with_restore.len(), 2);
    assert_eq!(with_restore[1].manifest_key, "SEP");
    assert!(check(vec![llb_entry.clone()]).is_err());
    assert!(check(vec![sep_entry.clone()]).is_err());
    assert!(
        check(vec![
            llb_entry.clone(),
            llb_entry.clone(),
            sep_entry.clone()
        ])
        .is_err()
    );
    assert!(
        check(vec![
            llb_entry.clone(),
            ("iBoot".into(), boot.clone()),
            sep_entry.clone()
        ])
        .is_err()
    );
    let mut no_digest = boot.clone();
    let PlistValue::Dict(fields) = &mut no_digest else {
        unreachable!()
    };
    fields.retain(|(key, _)| key != "Digest");
    for bad in [
        no_digest,
        component_entry("link", sha384(&llb)),
        component_entry("../llb", sha384(&llb)),
    ] {
        assert!(check(vec![("LLB".into(), bad), sep_entry.clone()]).is_err());
    }
    fs::remove_dir_all(dir).unwrap();
}

pub(super) fn tmp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "aurora-stub-sysfw-stage-{tag}-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn build_adt_node(name: &str, props: &[(&str, &[u8])], children: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    let nprops = (props.len() + 1) as u32;
    out.extend_from_slice(&nprops.to_le_bytes());
    out.extend_from_slice(&(children.len() as u32).to_le_bytes());
    let push_prop = |buf: &mut Vec<u8>, k: &str, v: &[u8]| {
        let mut key = [0u8; 32];
        key[..k.len()].copy_from_slice(k.as_bytes());
        buf.extend_from_slice(&key);
        buf.extend_from_slice(&(v.len() as u32).to_le_bytes());
        buf.extend_from_slice(v);
        let pad = (4 - (v.len() & 3)) & 3;
        buf.extend_from_slice(&vec![0u8; pad]);
    };
    let mut nval = name.as_bytes().to_vec();
    nval.push(0);
    push_prop(&mut out, "name", &nval);
    for (k, v) in props {
        push_prop(&mut out, k, v);
    }
    for c in children {
        out.extend_from_slice(c);
    }
    out
}

fn ns_bytes(entries: &[(u32, u32, u32)]) -> Vec<u8> {
    entries
        .iter()
        .flat_map(|&(nsid, kind, blocks)| {
            nsid.to_le_bytes()
                .into_iter()
                .chain(kind.to_le_bytes())
                .chain(blocks.to_le_bytes())
        })
        .collect()
}

fn nor_regs(ranges: &[(u32, u32)]) -> Vec<u8> {
    ranges
        .iter()
        .flat_map(|&(s, n)| s.to_le_bytes().into_iter().chain(n.to_le_bytes()))
        .collect()
}

fn synthetic_nand_adt() -> Vec<u8> {
    let ns = ns_bytes(&[
        (1, 0x01, 0),
        (2, sysfw::ANS_NS_FW_BOOT, 0x800),
        (3, 0x08, 0x300),
        (4, sysfw::ANS_NS_EAN, 0x8000),
    ]);
    build_adt_node(
        "device-tree",
        &[],
        &[
            build_adt_node(
                "defaults",
                &[
                    ("pcie-nand-boot-supported", &[]),
                    ("snap-has-combined-images", &[]),
                    ("ean-storage-present", &[]),
                ],
                &[],
            ),
            build_adt_node(
                "arm-io",
                &[],
                &[build_adt_node("ans", &[("namespaces", &ns)], &[])],
            ),
        ],
    )
}

fn synthetic_nor_adt() -> Vec<u8> {
    synthetic_nor_profile(false)
}

fn synthetic_nor_profile(j313: bool) -> Vec<u8> {
    let ns = ns_bytes(&[
        (1, 0x01, 0),
        (2, 0x08, 0x300),
        (3, sysfw::ANS_NS_EAN, 0x8000),
    ]);
    let fw = if j313 {
        nor_regs(&[(0, 0x20000), (0x20000, 0x200000), (0x220000, 0x200000)])
    } else {
        nor_regs(&[(0, 0x20000), (0x20000, 0x2c0000), (0x2e0000, 0x2c0000)])
    };
    let syscfg = nor_regs(&[(0x5a0000, 0x40000)]);
    let anvram = nor_regs(&[(0x600000, 0x100000)]);
    build_adt_node(
        "device-tree",
        &[],
        &[
            build_adt_node("defaults", &[("ean-storage-present", &[])], &[]),
            build_adt_node(
                "arm-io",
                &[],
                &[
                    build_adt_node("ans", &[("namespaces", &ns)], &[]),
                    build_adt_node(
                        "spi0",
                        &[],
                        &[build_adt_node(
                            "spinor",
                            &[],
                            &[
                                build_adt_node("firmware", &[("reg", &fw)], &[]),
                                build_adt_node("syscfg", &[("reg", &syscfg)], &[]),
                                build_adt_node("anvram", &[("reg", &anvram)], &[]),
                            ],
                        )],
                    ),
                ],
            ),
        ],
    )
}

struct FixtureSet {
    ipsw_path: PathBuf,
    ticket_path: PathBuf,
    ticket_bytes: Vec<u8>,
    isc_path: PathBuf,
    ean_path: PathBuf,
    old_sfr_ticket_sha384: [u8; 48],
}

fn make_isc_fixture(path: &Path, version: &str, build: &str, ticket: &[u8]) {
    use apfuse_core::nx::NX_DEFAULT_BLOCK_SIZE;
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, create_volume, format_container};

    let size: u64 = 16 * 1024 * 1024;
    {
        let f = File::create(path).unwrap();
        f.set_len(size).unwrap();
    }
    let dev = stub::open_device(path, true).unwrap();
    let mut preboot = VolumeOptions::new("iSCPreboot");
    preboot.role = VolumeRole::PREBOOT;
    let cx = format_container(
        Arc::clone(&dev),
        FormatOptions {
            block_size: NX_DEFAULT_BLOCK_SIZE,
            block_count: None,
            uuid: None,
            max_file_systems: Some(4),
            initial_volume: Some(preboot),
        },
    )
    .unwrap();
    let mut xart = VolumeOptions::new("xART");
    xart.role = VolumeRole::XART;
    let (_, cx) = create_volume(&cx, xart).unwrap();
    let oid = cx.volume_slots()[0].1;
    let ops = vec![
        Op::Mkdir { path: "SFR".into() },
        Op::Mkdir {
            path: "SFR/current".into(),
        },
        Op::Write {
            path: "SFR/current/SystemVersion.plist".into(),
            content: Content::Bytes(build_system_version_plist(version, build)),
            mode: 0o644,
        },
        Op::Write {
            path: "SFR/current/apticket.der".into(),
            content: Content::Bytes(ticket.to_vec()),
            mode: 0o644,
        },
    ];
    edit::apply_volume_as(&dev, &cx, Role::Preboot, oid, &ops, ROOT_WHEEL).unwrap();
}

fn make_ean_fixture(path: &Path, ifw1_hash: &[u8], ifw1_gen: u32, ifw2_hash: &[u8], ifw2_gen: u32) {
    let total_bytes: u32 = 1024 * 1024; // 1 MiB fixture image
    let mut img = vec![0u8; total_bytes as usize];
    let b1 = build_ean_inner_bundle(ifw1_gen, ifw1_hash, &[b"OLD-IFW1-IMG4"]).unwrap();
    let b2 = build_ean_inner_bundle(ifw2_gen, ifw2_hash, &[b"OLD-IFW2-IMG4"]).unwrap();
    let off1 = EAN_HEADER_LEN as u32;
    let off2 = off1 + b1.len() as u32;
    img[off1 as usize..off1 as usize + b1.len()].copy_from_slice(&b1);
    img[off2 as usize..off2 as usize + b2.len()].copy_from_slice(&b2);
    let entries = vec![
        EanEntry {
            key: "ifw1".into(),
            offset: off1,
            size: b1.len() as u32,
            generation: 3,
            payload_crc: crc32(0, &b1),
        },
        EanEntry {
            key: "ifw2".into(),
            offset: off2,
            size: b2.len() as u32,
            generation: 2,
            payload_crc: crc32(0, &b2),
        },
    ];
    let hdr = encode_ean_header(total_bytes, off2 + b2.len() as u32, &entries).unwrap();
    img[..EAN_HEADER_LEN].copy_from_slice(&hdr);
    fs::write(path, img).unwrap();
}

fn build_full_fixture(dir: &Path, version: &str, build: &str, ota_layout: bool) -> FixtureSet {
    build_for_device(dir, version, build, ota_layout, (0x0a, 0x8140, "j700ap"))
}

fn build_for_device(
    dir: &Path,
    version: &str,
    build: &str,
    ota_layout: bool,
    (board, chip, class): (u64, u64, &str),
) -> FixtureSet {
    let mut items = vec![
        ("LLB", b"illb", "IsFirmwarePayload"),
        ("AppleLogo", b"logo", "IsiBootNonEssentialFirmware"),
        ("SEP", b"sepi", ""),
    ];
    if class == "j313ap" {
        items.extend([
            ("ANS", b"ansf", "IsFirmwarePayload"),
            ("iBoot", b"ibot", "IsFirmwarePayload"),
            ("iBootData", b"ibdt", "IsFirmwarePayload"),
            ("DeviceTree", b"dtre", "IsFirmwarePayload"),
            ("DCP", b"dcpf", "IsiBootEANFirmware"),
        ]);
    } else {
        items.push(("iBoot", b"ibot", "IsiBootEANFirmware"));
    }
    let pfx = if ota_layout { "AssetData/boot/" } else { "" };
    let mut files = vec![];
    let mut manifest = vec![];
    let mut digests = vec![];
    for (name, tag, flag) in items {
        let payload = im4p(tag, format!("new-{name}-payload").as_bytes());
        let digest = sha384(&payload);
        let path = format!("Firmware/all_flash/{name}.fixture.RELEASE.im4p");
        let mut info = vec![("Path".into(), PlistValue::String(path.clone()))];
        if !flag.is_empty() {
            info.push((flag.into(), PlistValue::Bool(true)));
        }
        manifest.push((
            name.into(),
            PlistValue::Dict(vec![
                ("Digest".into(), PlistValue::Data(digest.to_vec())),
                ("Trusted".into(), PlistValue::Bool(true)),
                ("Info".into(), PlistValue::Dict(info)),
            ]),
        ));
        files.push((format!("{pfx}{path}"), payload));
        digests.push((tag, digest));
    }

    let manifest_plist = PlistValue::Dict(vec![
        ("ProductVersion".into(), PlistValue::String(version.into())),
        (
            "SupportedProductTypes".into(),
            PlistValue::Array(vec![PlistValue::String(
                if class == "j313ap" {
                    "MacBookAir10,1"
                } else {
                    "TestMac1,1"
                }
                .into(),
            )]),
        ),
        (
            "ProductBuildVersion".into(),
            PlistValue::String(build.into()),
        ),
        (
            "BuildIdentities".into(),
            PlistValue::Array(vec![PlistValue::Dict(vec![
                (
                    "ApBoardID".into(),
                    PlistValue::String(format!("{board:#x}")),
                ),
                ("ApChipID".into(), PlistValue::String(format!("{chip:#x}"))),
                ("ApSecurityDomain".into(), PlistValue::String("0x01".into())),
                (
                    "Ap,OSLongVersion".into(),
                    PlistValue::String("27.2.1.0.0,0".into()),
                ),
                (
                    "Info".into(),
                    PlistValue::Dict(vec![
                        (
                            "RestoreBehavior".into(),
                            PlistValue::String("Update".into()),
                        ),
                        (
                            "Variant".into(),
                            PlistValue::String("Customer Upgrade Install (IPSW)".into()),
                        ),
                        ("DeviceClass".into(), PlistValue::String(class.into())),
                    ]),
                ),
                ("Manifest".into(), PlistValue::Dict(manifest)),
            ])]),
        ),
    ]);
    files.push((
        format!("{pfx}BuildManifest.plist"),
        plist::to_xml(&manifest_plist),
    ));
    let members: Vec<_> = files
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_slice(), 0))
        .collect();
    let zip_bytes = build_zip(&members);
    let ipsw_path = dir.join("test.ipsw");
    fs::write(&ipsw_path, zip_bytes).unwrap();

    let ecid = 0x0012_3456_789a_bcde_u64;
    let old_ticket = im4m(
        &[
            (b"ECID", int_u64(ecid)),
            (b"BORD", int_u64(board)),
            (b"CHIP", int_u64(chip)),
            (b"SDOM", int_u64(1)),
            (b"CPRO", boolean(true)),
            (b"CSEC", boolean(true)),
        ],
        &[],
    );
    let old_sfr_ticket_sha384 = sha384(&old_ticket);
    let isc_path = dir.join("isc.img");
    make_isc_fixture(&isc_path, "26.6.2", "25F50", &old_ticket);

    let new_ticket = im4m(
        &[
            (b"ECID", int_u64(ecid)),
            (b"BORD", int_u64(board)),
            (b"CHIP", int_u64(chip)),
            (b"SDOM", int_u64(1)),
            (b"CPRO", boolean(true)),
            (b"CSEC", boolean(true)),
        ],
        &digests,
    );
    let ticket_path = dir.join("new.im4m");
    fs::write(&ticket_path, &new_ticket).unwrap();

    let ean_path = dir.join("ean.img");
    make_ean_fixture(&ean_path, &old_sfr_ticket_sha384, 5, &[0x99; 48], 4);

    FixtureSet {
        ipsw_path,
        ticket_path,
        ticket_bytes: new_ticket,
        isc_path,
        ean_path,
        old_sfr_ticket_sha384,
    }
}

#[test]
fn ifw_inventory_compares_headers_without_inferring_an_active_slot() {
    let dir = tmp_dir("ifw-read-only");
    let fx = build_full_fixture(&dir, "27.2.1", "26B131", false);
    let read = || {
        sysfw::collect_facts(
            sysfw::Inputs::Offline,
            Some(&fx.isc_path),
            None,
            None,
            Some(&fx.ean_path),
        )
        .unwrap()
    };
    let image = fs::read(&fx.ean_path).unwrap();
    let f = read();
    assert!(f.ifw_error.is_none());
    assert_eq!(f.ifw_headers.len(), 2);
    assert_eq!(f.recorded_ifw().unwrap().key, "ifw1");
    assert_eq!(fs::read(&fx.ean_path).unwrap(), image);
    make_ean_fixture(
        &fx.ean_path,
        &fx.old_sfr_ticket_sha384,
        5,
        &fx.old_sfr_ticket_sha384,
        4,
    );
    let ambiguous = read();
    assert!(ambiguous.recorded_ifw().is_none());
    assert_eq!(
        ambiguous
            .ifw_headers
            .iter()
            .filter(|h| h.matches_sfr)
            .count(),
        2
    );
    let mut corrupt = image;
    corrupt[EAN_CRC_OFFSET] ^= 1;
    fs::write(&fx.ean_path, corrupt).unwrap();
    let corrupt = read();
    assert!(corrupt.recorded_ifw().is_none() && corrupt.ifw_error.is_some());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn nand_full_stage_bundle_isc_and_ean_swap_round_trip() {
    let dir = tmp_dir("nand-full");
    let fx = build_full_fixture(&dir, "27.2.1", "26B131", false);
    let adt_path = dir.join("neo.adt");
    fs::write(&adt_path, synthetic_nand_adt()).unwrap();
    let out_dir = dir.join("staged-bundle");

    let args = StageArgs {
        isc: Some(fx.isc_path.clone()),
        layout_from: None,
        disk: None,
        adt: Some(adt_path),
        ean: Some(fx.ean_path.clone()),
        current: None,
        target: Some("27.2".into()),
        ipsw: fx.ipsw_path.to_str().unwrap().into(),
        device_class: None,
        board_id: None,
        chip_id: None,
        apticket: Some(fx.ticket_path.clone()),
        allow_same_version: false,
        output: Some(out_dir.clone()),
        stage_isc_image: Some(fx.isc_path.clone()),
        stage_ean_image: Some(fx.ean_path.clone()),
        swap_ean: true,
        signer_sha256: None,
        selection: Selection::Core,
    };

    let source_ean = fs::read(&fx.ean_path).unwrap();
    let verdict = run(&args).unwrap();
    assert_eq!(verdict, Verdict::Below);

    // Verify stage-plan.json receipts and open gates.
    let plan_text = fs::read_to_string(out_dir.join("stage-plan.json")).unwrap();
    let parsed = crate::json::parse(&plan_text).unwrap();
    assert_eq!(
        parsed.get("live_commit_ready").and_then(JsonValue::as_bool),
        Some(false)
    );
    assert_eq!(parsed.str_field("boot_backend"), Some("pcie-nand"));
    assert_eq!(parsed.str_field("ipsw_version"), Some("27.2.1"));
    assert_eq!(
        parsed
            .get("ean_plan")
            .and_then(|v| v.str_field("stage_key")),
        Some("ifw2")
    );
    assert_eq!(
        parsed
            .get("ean_plan")
            .and_then(|v| v.get("next_ifw_generation"))
            .and_then(JsonValue::as_u64),
        Some(6)
    );
    // Verify NAND 0x0e snapshot descriptor wire layout.
    let desc = fs::read(out_dir.join("nand/snap-desc.bin")).unwrap();
    assert_eq!(desc.len(), NAND_DESC_LEN);
    assert_eq!(u32::from_le_bytes(desc[0..4].try_into().unwrap()), 1);
    assert_eq!(desc[8], 1); // 1 primary boot image (LLB)
    assert_eq!(u16::from_le_bytes(desc[4..6].try_into().unwrap()), 4); // 16 KiB = 4 * 4 KiB

    assert_eq!(bundle::verify(&out_dir).unwrap(), parsed);
    assert_eq!(
        bundle::against_ipsw(&out_dir, &parsed, &args.ipsw, Selection::Core).unwrap(),
        parsed.get("artifacts").unwrap().as_array().unwrap().len() - 2
    );
    let fixtures = parsed.get("fixtures").unwrap();
    for flag in ["isc_staged", "ean_staged", "ean_keys_swapped"] {
        assert_eq!(fixtures.get(flag).and_then(JsonValue::as_bool), Some(true));
    }
    fs::create_dir(out_dir.join("unexpected")).unwrap();
    assert!(bundle::verify(&out_dir).is_err());
    fs::remove_dir(out_dir.join("unexpected")).unwrap();
    let mut partial = parsed.clone();
    let JsonValue::Array(list) = partial
        .as_object_mut()
        .unwrap()
        .get_mut("artifacts")
        .unwrap()
    else {
        unreachable!()
    };
    list.retain(|v| v.str_field("path") != Some("nand/snap-desc.bin"));
    let write_plan = |data: &str| {
        fs::write(out_dir.join("stage-plan.json"), data).unwrap();
        fs::write(
            out_dir.join("stage-plan.sha256"),
            hex(&sha256(data.as_bytes())),
        )
        .unwrap();
    };
    write_plan(&partial.to_pretty_string());
    assert!(
        matches!(bundle::verify(&out_dir), Err(crate::Error::Refused(msg)) if msg.contains("incomplete staging receipts"))
    );
    write_plan(&plan_text);
    assert_eq!(bundle::verify(&out_dir).unwrap(), parsed);
    let mut original = Facts::default();
    sysfw::read_isc(&mut original, &fx.isc_path).unwrap();
    assert!(!original.has_pending_sfr_proposed());
    assert_eq!(fs::read(&fx.ean_path).unwrap(), source_ean);
    let staged_isc = out_dir.join("fixtures/isc.img");
    let staged_ean = out_dir.join("fixtures/ean.img");
    // Verify iSCPreboot fixture now reports pending SFR/proposed -> Inconsistent.
    let mut after_facts = Facts::default();
    sysfw::read_isc(&mut after_facts, &staged_isc).unwrap();
    assert_eq!(after_facts.sfr.as_ref().unwrap().version, "26.6.2");
    assert!(after_facts.has_pending_sfr_proposed());
    assert_eq!(after_facts.verdict("27.2"), Verdict::Inconsistent);
    assert!(
        after_facts
            .sfr_proposed
            .contains(&"sep-firmware.img4".to_string())
    );
    assert!(
        after_facts
            .sfr_proposed
            .contains(&"apticket.der".to_string())
    );

    // A second stage run against the same iSCPreboot must refuse the pending SFR/proposed.
    let mut pending = args.clone();
    pending.isc = Some(staged_isc.clone());
    pending.stage_isc_image = pending.isc.clone();
    assert!(prepare_stage(&pending).is_err());

    // Verify EAN A/B swap: new bundle is now in ifw1, original booted bundle preserved in ifw2.
    let ean_after = sysfw::read_ean_summary(&staged_ean).unwrap();
    assert_eq!(ean_after.header_crc_valid, Some(true));
    let e1 = ean_after.entries.iter().find(|e| e.key == "ifw1").unwrap();
    let e2 = ean_after.entries.iter().find(|e| e.key == "ifw2").unwrap();
    let ean_bytes = fs::read(&staged_ean).unwrap();
    let h1 = parse_ean_inner_header(&ean_bytes[e1.offset as usize..(e1.offset + e1.size) as usize])
        .unwrap();
    let h2 = parse_ean_inner_header(&ean_bytes[e2.offset as usize..(e2.offset + e2.size) as usize])
        .unwrap();
    assert_eq!(h1.generation, 6);
    assert_eq!(h1.boot_manifest_hash, sha384(&fx.ticket_bytes).to_vec());
    assert_eq!(h2.generation, 5);
    assert_eq!(h2.boot_manifest_hash, fx.old_sfr_ticket_sha384.to_vec());

    // A subsequent run must never replace a previous complete transaction.
    assert!(run(&args).is_err());
    fs::write(out_dir.join("nand/snap-desc.bin"), [0; NAND_DESC_LEN]).unwrap();
    assert!(bundle::verify(&out_dir).is_err());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn fallback_boot_targets_ifw1_instead_of_overwriting_booted_ifw2() {
    let dir = tmp_dir("ean-fallback");
    let fx = build_full_fixture(&dir, "27.2.1", "26B131", true); // Also exercises SFR OTA layout
    // Simulate a fallback boot: ifw2 holds the currently booted SFR hash!
    make_ean_fixture(&fx.ean_path, &[0x11; 48], 6, &fx.old_sfr_ticket_sha384, 5);
    let adt_path = dir.join("nor.adt");
    fs::write(&adt_path, synthetic_nor_adt()).unwrap();

    let args = StageArgs {
        isc: Some(fx.isc_path.clone()),
        layout_from: None,
        disk: None,
        adt: Some(adt_path),
        ean: Some(fx.ean_path.clone()),
        current: None,
        target: Some("27.2".into()),
        ipsw: fx.ipsw_path.to_str().unwrap().into(),
        device_class: None,
        board_id: None,
        chip_id: None,
        apticket: Some(fx.ticket_path.clone()),
        allow_same_version: false,
        output: None,
        stage_isc_image: None,
        stage_ean_image: Some(fx.ean_path.clone()),
        swap_ean: true,
        signer_sha256: None,
        selection: Selection::Core,
    };
    let prep = prepare_stage(&args).unwrap();
    let plan = prep.ean_slot_plan.as_ref().unwrap();
    assert_eq!(plan.stage_key, "ifw1");
    assert_eq!(plan.preserve_key, "ifw2");
    assert!(!plan.swap_to_activate);
    assert_eq!(plan.next_ifw_generation, 7);
    assert_eq!(prep.nor_regions.len(), 3);
    assert!(prep.nand_snapshot.is_none());

    // Staging preserves booted ifw2 intact and writes new generation 7 into ifw1.
    stage_ean_image_fixture(&fx.ean_path, &prep, true).unwrap();
    let after = sysfw::read_ean_summary(&fx.ean_path).unwrap();
    let e1 = after.entries.iter().find(|e| e.key == "ifw1").unwrap();
    let e2 = after.entries.iter().find(|e| e.key == "ifw2").unwrap();
    let bytes = fs::read(&fx.ean_path).unwrap();
    let h1 =
        parse_ean_inner_header(&bytes[e1.offset as usize..(e1.offset + e1.size) as usize]).unwrap();
    let h2 =
        parse_ean_inner_header(&bytes[e2.offset as usize..(e2.offset + e2.size) as usize]).unwrap();
    assert_eq!(h1.generation, 7);
    assert_eq!(h2.generation, 5);
    assert_eq!(h2.boot_manifest_hash, fx.old_sfr_ticket_sha384.to_vec());

    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn download_and_upgrade_use_the_same_hardware_and_release_checks() {
    let dir = tmp_dir("j313-candidate");
    let fx = build_for_device(&dir, "27.3.1", "26C91", false, (0x26, 0x8103, "j313ap"));
    let mut facts = Facts::default();
    sysfw::read_isc(&mut facts, &fx.isc_path).unwrap();
    facts.soc_board = Some(("t8103".into(), "j313".into()));
    let path = fx.ipsw_path.to_str().unwrap();
    let zip = Archive::open(source::open(path).unwrap()).unwrap();
    let (mut manifest, _) = open_manifest(&zip).unwrap();
    let pair = facts.identity.unwrap();
    let checked = check_download_payloads(&zip, &manifest, pair, &facts, Selection::Core).unwrap();
    let report = preview_upgrade(
        &facts,
        path,
        Some("27.3.1"),
        Some("26C91"),
        None,
        Selection::Core,
        None,
    )
    .unwrap();
    assert_eq!(
        report.get("components").unwrap().as_array().unwrap().len(),
        checked.0
    );
    for flag in [
        "live_commit_ready",
        "installation_authorized",
        "published",
        "hardware_writes",
        "ticket_digests_checked",
    ] {
        assert_eq!(report.get(flag).unwrap().as_bool(), Some(false));
    }
    assert!(
        preview_upgrade(
            &facts,
            path,
            Some("27.3"),
            None,
            None,
            Selection::Core,
            None
        )
        .is_err()
    );
    assert!(
        preview_upgrade(
            &facts,
            path,
            None,
            Some("26C92"),
            None,
            Selection::Core,
            None
        )
        .is_err()
    );
    facts.sfr_proposed_present = true;
    assert!(preview_upgrade(&facts, path, None, None, None, Selection::Core, None).is_err());
    facts.sfr_proposed_present = false;
    facts.soc_board.as_mut().unwrap().1 = "j314".into();
    assert!(check_download_payloads(&zip, &manifest, pair, &facts, Selection::Core).is_err());
    facts.soc_board = None;
    facts.isc_identity.as_mut().unwrap().security_domain += 1;
    assert!(check_download_payloads(&zip, &manifest, pair, &facts, Selection::Core).is_err());
    facts.isc_identity = None;
    // A mismatched per-identity build must not pass the cache validator.
    let PlistValue::Dict(root) = &mut manifest else {
        unreachable!()
    };
    let PlistValue::Array(ids) = &mut root
        .iter_mut()
        .find(|(k, _)| k == "BuildIdentities")
        .unwrap()
        .1
    else {
        unreachable!()
    };
    let PlistValue::Dict(id) = &mut ids[0] else {
        unreachable!()
    };
    let PlistValue::Dict(info) = &mut id.iter_mut().find(|(k, _)| k == "Info").unwrap().1 else {
        unreachable!()
    };
    info.push(("BuildNumber".into(), PlistValue::String("26C93".into())));
    assert!(
        matches!(check_download_payloads(&zip, &manifest, pair, &facts, Selection::Core), Err(crate::Error::Refused(msg)) if msg.contains("BuildNumber"))
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn refuses_downgrade_same_version_bad_digest_and_non_regular_files() {
    let dir = tmp_dir("refusals");
    let fx = build_full_fixture(&dir, "26.6.2", "25F50", false);
    let base = StageArgs {
        isc: Some(fx.isc_path.clone()),
        layout_from: None,
        disk: None,
        adt: None,
        ean: None,
        current: None,
        target: Some("26.6".into()),
        ipsw: fx.ipsw_path.to_str().unwrap().into(),
        device_class: None,
        board_id: None,
        chip_id: None,
        apticket: None,
        allow_same_version: false,
        output: None,
        stage_isc_image: None,
        stage_ean_image: None,
        swap_ean: false,
        signer_sha256: None,
        selection: Selection::Core,
    };
    // Same-version refused without --allow-same-version.
    assert!(prepare_stage(&base).is_err());
    let mut reapply = base.clone();
    reapply.allow_same_version = true;
    assert!(prepare_stage(&reapply).is_ok());

    // A manually declared baseline cannot overrule the SFR image and
    // cannot turn an offline dry run into a confirmed boot.
    let mut declared = reapply.clone();
    declared.current = Some("26.1".into());
    assert!(prepare_stage(&declared).is_err());
    declared.isc = None;
    declared.device_class = Some("j700ap".into());
    assert_eq!(prepare_stage(&declared).unwrap().verdict, Verdict::Unknown);
    declared.current = Some("27.0".into());
    assert!(prepare_stage(&declared).is_err());
    declared.current = Some("unknown".into());
    assert!(prepare_stage(&declared).is_err());

    // Downgrade refused even with --allow-same-version.
    let old_dir = dir.join("old");
    fs::create_dir_all(&old_dir).unwrap();
    let older = build_full_fixture(&old_dir, "26.2", "25C56", false);
    let mut downgrade = reapply.clone();
    downgrade.ipsw = older.ipsw_path.to_str().unwrap().into();
    downgrade.target = Some("26.0".into());
    assert!(prepare_stage(&downgrade).is_err());

    // Non-regular files (directories, symlinks, /dev/null) refused for fixture writers.
    assert!(require_regular_file(&dir, "--stage-ean-image").is_err());
    assert!(require_regular_file(Path::new("/dev/null"), "--stage-ean-image").is_err());
    let link = dir.join("ean.link");
    std::os::unix::fs::symlink(&fx.ean_path, &link).unwrap();
    assert!(require_regular_file(&link, "--stage-ean-image").is_err());

    // Tampered ticket ECID refused.
    let wrong_ecid = im4m(
        &[
            (b"ECID", int_u64(0xdead_beef)),
            (b"BORD", int_u64(0x0a)),
            (b"CHIP", int_u64(0x8140)),
            (b"SDOM", int_u64(1)),
            (b"CPRO", boolean(true)),
            (b"CSEC", boolean(true)),
        ],
        &[],
    );
    let bad_ticket = dir.join("wrong-ecid.im4m");
    fs::write(&bad_ticket, wrong_ecid).unwrap();
    let mut bad_t = reapply.clone();
    bad_t.apticket = Some(bad_ticket);
    assert!(prepare_stage(&bad_t).is_err());

    // Tampered ticket component DGST refused.
    let wrong_dgst = im4m(
        &[
            (b"ECID", int_u64(0x0012_3456_789a_bcde)),
            (b"BORD", int_u64(0x0a)),
            (b"CHIP", int_u64(0x8140)),
            (b"SDOM", int_u64(1)),
            (b"CPRO", boolean(true)),
            (b"CSEC", boolean(true)),
        ],
        &[(b"illb", [0xaa; 48])],
    );
    let bad_dgst_path = dir.join("wrong-dgst.im4m");
    fs::write(&bad_dgst_path, wrong_dgst).unwrap();
    let mut bad_d = reapply.clone();
    bad_d.apticket = Some(bad_dgst_path);
    assert!(prepare_stage(&bad_d).is_err());

    // Tampered archive member payload failing BuildManifest Digest refused.
    let bad_zip = build_zip(&[
        (
            "BuildManifest.plist",
            &plist::to_xml(&PlistValue::Dict(vec![
                ("ProductVersion".into(), PlistValue::String("27.2.1".into())),
                (
                    "ProductBuildVersion".into(),
                    PlistValue::String("26B131".into()),
                ),
                (
                    "BuildIdentities".into(),
                    PlistValue::Array(vec![PlistValue::Dict(vec![
                        ("ApBoardID".into(), PlistValue::String("0x0A".into())),
                        ("ApChipID".into(), PlistValue::String("0x8140".into())),
                        (
                            "Info".into(),
                            PlistValue::Dict(vec![
                                (
                                    "RestoreBehavior".into(),
                                    PlistValue::String("Update".into()),
                                ),
                                ("DeviceClass".into(), PlistValue::String("j700ap".into())),
                            ]),
                        ),
                        (
                            "Manifest".into(),
                            PlistValue::Dict(vec![(
                                "LLB".into(),
                                PlistValue::Dict(vec![
                                    ("Digest".into(), PlistValue::Data(vec![0x42; 48])),
                                    (
                                        "Info".into(),
                                        PlistValue::Dict(vec![
                                            ("Path".into(), PlistValue::String("LLB.im4p".into())),
                                            ("IsFirmwarePayload".into(), PlistValue::Bool(true)),
                                        ]),
                                    ),
                                ]),
                            )]),
                        ),
                    ])]),
                ),
            ])),
            0,
        ),
        ("LLB.im4p", &im4p(b"illb", b"tampered-llb"), 0),
    ]);
    let bad_ipsw = dir.join("tampered.ipsw");
    fs::write(&bad_ipsw, bad_zip).unwrap();
    let mut bad_m = reapply;
    bad_m.ipsw = bad_ipsw.to_str().unwrap().into();
    assert!(prepare_stage(&bad_m).is_err());

    // Corrupt EAN directory CRC-32 refused before staging.
    let mut corrupt_ean = fs::read(&fx.ean_path).unwrap();
    corrupt_ean[EAN_CRC_OFFSET] ^= 0xff;
    let corrupt_ean_path = dir.join("corrupt-ean.img");
    fs::write(&corrupt_ean_path, corrupt_ean).unwrap();
    let mut bad_e = base;
    bad_e.allow_same_version = true;
    bad_e.ean = Some(corrupt_ean_path);
    assert!(prepare_stage(&bad_e).is_err());

    fs::remove_dir_all(dir).unwrap();
}

fn write_test_ean(path: &Path, bytes: &mut [u8], summary: &EanSummary) -> EanSummary {
    let header =
        encode_ean_header(summary.total_bytes, summary.used_bytes, &summary.entries).unwrap();
    bytes[..EAN_HEADER_LEN].copy_from_slice(&header);
    fs::write(path, bytes).unwrap();
    sysfw::read_ean_summary(path).unwrap()
}

#[test]
fn ean_plan_reads_distant_hash_and_requires_unique_boot_evidence() {
    let dir = tmp_dir("ean-evidence");
    let path = dir.join("ean.img");
    let booted = [0x23; 48];
    make_ean_fixture(&path, &[0x31; 48], 7, &booted, 9);
    let mut summary = sysfw::read_ean_summary(&path).unwrap();
    let mut bytes = fs::read(&path).unwrap();

    // Both the hash and payload start beyond the old 256-byte preview.
    let entry = &mut summary.entries[1];
    let slot = &mut bytes[entry.offset as usize..(entry.offset + entry.size) as usize];
    slot.copy_within(80..96, 1024);
    slot.copy_within(32..80, 640);
    slot[32..96].fill(0);
    slot[8..12].copy_from_slice(&1024u32.to_le_bytes());
    slot[12..16].copy_from_slice(&640u32.to_le_bytes());
    entry.payload_crc = crc32(0, slot);
    let summary = write_test_ean(&path, &mut bytes, &summary);

    let plan = plan_ean_slots(Some(&path), Some(&summary), Some(&booted)).unwrap();
    assert_eq!(plan.stage_key, "ifw1");
    assert_eq!(plan.preserve_key, "ifw2");
    assert_eq!(plan.next_ifw_generation, 10);
    assert!(!plan.swap_to_activate);

    assert!(plan_ean_slots(None, Some(&summary), Some(&booted)).is_err());
    assert!(plan_ean_slots(Some(&path), None, Some(&booted)).is_err());
    assert!(plan_ean_slots(Some(&path), Some(&summary), None).is_err());
    assert!(plan_ean_slots(Some(&path), Some(&summary), Some(&[1; 48])).is_err());
    make_ean_fixture(&path, &booted, 7, &booted, 9);
    let ambiguous = sysfw::read_ean_summary(&path).unwrap();
    assert!(plan_ean_slots(Some(&path), Some(&ambiguous), Some(&booted)).is_err());

    // The only existing slot is usable as fallback if it matches exactly.
    let mut single = summary;
    single.entries.remove(0);
    let single = write_test_ean(&path, &mut bytes, &single);
    assert_eq!(
        plan_ean_slots(Some(&path), Some(&single), Some(&booted)).unwrap(),
        plan
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn ean_plan_rejects_invalid_directory_extents_generations_and_crcs() {
    let dir = tmp_dir("ean-extents");
    let path = dir.join("ean.img");
    let booted = [0x23; 48];
    make_ean_fixture(&path, &booted, 5, &[0x31; 48], 4);
    let valid = sysfw::read_ean_summary(&path).unwrap();
    let mut bytes = fs::read(&path).unwrap();
    let mut invalid = |change: fn(&mut EanSummary)| {
        let mut summary = valid.clone();
        change(&mut summary);
        let summary = write_test_ean(&path, &mut bytes, &summary);
        assert!(plan_ean_slots(Some(&path), Some(&summary), Some(&booted)).is_err());
    };
    invalid(|s| s.entries[1].key = "ifw1".into());
    invalid(|s| {
        s.entries[1] = s.entries[0].clone();
        s.entries[1].key = "meta".into();
    });
    invalid(|s| s.entries[0].offset = 0);
    invalid(|s| s.entries[0].size = 0);
    invalid(|s| s.entries[1].offset -= 1);
    invalid(|s| s.entries[0].generation = 0);
    invalid(|s| s.entries[1].generation = EAN_BUNDLE_GEN_MAX);
    invalid(|s| s.entries[1].generation = u32::MAX);
    invalid(|s| s.used_bytes -= 1);
    invalid(|s| s.total_bytes += EAN_HEADER_LEN as u32);
    invalid(|s| s.entries[0].payload_crc ^= 1);
    invalid(|s| s.entries[1].payload_crc ^= 1);

    // A changed byte past the header and hash must invalidate an old plan.
    bytes[valid.used_bytes as usize - 1] ^= 1;
    let summary = write_test_ean(&path, &mut bytes, &valid);
    assert!(plan_ean_slots(Some(&path), Some(&summary), Some(&booted)).is_err());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn ean_plan_never_treats_an_invalid_inner_header_as_an_absent_entry() {
    let dir = tmp_dir("ean-inner");
    let path = dir.join("ean.img");
    let booted = [0x23; 48];
    make_ean_fixture(&path, &booted, 5, &[0x31; 48], 4);
    let valid = sysfw::read_ean_summary(&path).unwrap();
    let original = fs::read(&path).unwrap();
    for key in ["ifw2", "nefw"] {
        for (offset, value) in [
            (0, 2u32),
            (4, 0),
            (4, EAN_BUNDLE_GEN_MAX),
            (4, u32::MAX),
            (8, EAN_HEADER_LEN as u32),
            (8, 79),
            (12, 0),
            (12, u32::MAX),
            (16, 0),
            (16, 47),
            (16, u32::MAX),
        ] {
            let mut summary = valid.clone();
            let mut bytes = original.clone();
            let entry = &mut summary.entries[1];
            entry.key = key.into();
            let slot = &mut bytes[entry.offset as usize..(entry.offset + entry.size) as usize];
            slot[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            entry.payload_crc = crc32(0, slot);
            let summary = write_test_ean(&path, &mut bytes, &summary);
            assert!(
                plan_ean_slots(Some(&path), Some(&summary), Some(&booted)).is_err(),
                "{key} accepted value {value} at {offset}"
            );
        }
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn refused_or_interrupted_staging_never_publishes_partial_copies() {
    let dir = tmp_dir("publish");
    let fx = build_full_fixture(&dir, "27.2.1", "26B131", false);
    let mut args = ean_stage_args(&fx);
    let out = dir.join("stage");
    args.output = Some(out.clone());
    args.stage_isc_image = args.isc.clone();
    let original_ean = fs::read(&fx.ean_path).unwrap();
    let mut absent = args.clone();
    absent.apticket = None;
    assert!(run(&absent).is_err());
    assert!(!out.exists());
    for field in ["isc", "adt", "disk", "ean"] {
        let mut bad = args.clone();
        let invalid = Some(fx.ticket_path.clone());
        match field {
            "isc" => {
                bad.isc = invalid;
                bad.stage_isc_image = bad.isc.clone();
            }
            "adt" => bad.adt = invalid,
            "disk" => bad.disk = invalid,
            _ => {
                bad.ean = invalid;
                bad.stage_ean_image = bad.ean.clone();
            }
        }
        assert!(prepare_stage(&bad).is_err(), "{field}");
    }
    let mut other = args.clone();
    other.stage_ean_image = Some(fx.isc_path.clone());
    assert!(prepare_stage(&other).is_err());
    other.ean = None;
    assert!(prepare_stage(&other).is_err());
    let mut prep = prepare_stage(&args).unwrap();
    // Even if an in-memory plan is modified, validation precedes publication.
    for key in [
        "",
        ".",
        "..",
        "../../escaped",
        "/abs",
        "a/b",
        "a\\b",
        "bad..name",
    ] {
        prep.components[0].manifest_key = key.into();
        assert!(bundle::publish(&out, &args, &prep).is_err());
        assert!(!out.exists());
    }
    assert!(!dir.join("escaped.img4").exists());
    let prep = prepare_stage(&args).unwrap();
    std::os::unix::fs::symlink(&dir, &out).unwrap();
    assert!(bundle::publish(&out, &args, &prep).is_err());
    fs::remove_file(&out).unwrap();
    // Simulate an iSC source replaced after EAN preparation.
    let mut changed = args.clone();
    changed.stage_isc_image = Some(fx.ticket_path.clone());
    assert!(bundle::publish(&out, &changed, &prep).is_err());
    assert!(!out.exists());
    assert!(!dir.read_dir().unwrap().any(|e| {
        e.unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".sysfw-")
    }));
    let mut facts = Facts::default();
    sysfw::read_isc(&mut facts, &fx.isc_path).unwrap();
    assert!(!facts.has_pending_sfr_proposed());
    assert_eq!(original_ean, fs::read(&fx.ean_path).unwrap());
    fs::remove_dir_all(dir).unwrap();
}

fn ean_stage_args(fx: &FixtureSet) -> StageArgs {
    let adt = fx.ean_path.with_extension("adt");
    fs::write(&adt, synthetic_nand_adt()).unwrap();
    StageArgs {
        isc: Some(fx.isc_path.clone()),
        layout_from: None,
        disk: None,
        adt: Some(adt),
        ean: Some(fx.ean_path.clone()),
        current: None,
        target: Some("27.2".into()),
        ipsw: fx.ipsw_path.to_str().unwrap().into(),
        device_class: None,
        board_id: None,
        chip_id: None,
        apticket: Some(fx.ticket_path.clone()),
        allow_same_version: false,
        output: None,
        stage_isc_image: None,
        stage_ean_image: Some(fx.ean_path.clone()),
        swap_ean: true,
        signer_sha256: None,
        selection: Selection::Core,
    }
}

#[test]
fn ean_stage_revalidates_inputs_and_preflights_all_writes() {
    let dir = tmp_dir("ean-stale");
    let fx = build_full_fixture(&dir, "27.2.1", "26B131", false);
    let path = &fx.ean_path;
    let mut prep = prepare_stage(&ean_stage_args(&fx)).unwrap();
    let unchanged_on_refusal = |prep: &PreparedStage| {
        let before = fs::read(path).unwrap();
        assert!(stage_ean_image_fixture(path, prep, true).is_err());
        assert_eq!(fs::read(path).unwrap(), before);
    };

    // A changed NEFW payload must be caught before the IFW payload is written.
    let payload_start = EAN_INNER_HEADER_LEN + 48;
    prep.ean_nefw_bundle.as_mut().unwrap()[payload_start] ^= 1;
    unchanged_on_refusal(&prep);
    prep.ean_nefw_bundle.as_mut().unwrap()[payload_start] ^= 1;
    prep.ean_ifw_bundle.as_mut().unwrap()[4] ^= 1;
    unchanged_on_refusal(&prep);
    prep.ean_ifw_bundle.as_mut().unwrap()[4] ^= 1;

    let mut bytes = fs::read(path).unwrap();
    let mut summary = sysfw::read_ean_summary(path).unwrap();
    // Room for only one replacement. The old directory and all free bytes
    // must still compare equal after a refusal.
    summary.used_bytes = summary.total_bytes - EAN_HEADER_LEN as u32;
    prep.facts.ean_summary = Some(write_test_ean(path, &mut bytes, &summary));
    unchanged_on_refusal(&prep);

    // Even a valid fixture can no longer match the original plan. Check
    // both stale directory evidence and a refreshed directory with the
    // opposite booted slot.
    make_ean_fixture(path, &[0x41; 48], 5, &fx.old_sfr_ticket_sha384, 4);
    unchanged_on_refusal(&prep);
    prep.facts.ean_summary = Some(sysfw::read_ean_summary(path).unwrap());
    unchanged_on_refusal(&prep);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn ean_stage_appends_and_verifies_both_bundles_without_touching_old_extents() {
    let dir = tmp_dir("ean-preserve");
    let fx = build_full_fixture(&dir, "27.2.1", "26B131", false);
    let path = &fx.ean_path;
    let mut original = fs::read(path).unwrap();
    let mut summary = sysfw::read_ean_summary(path).unwrap();
    let old_nefw = build_ean_inner_bundle(21, &[0x65; 48], &[&[0x33; 17000]]).unwrap();
    let offset = summary.used_bytes;
    summary.used_bytes += old_nefw.len() as u32;
    original[offset as usize..summary.used_bytes as usize].copy_from_slice(&old_nefw);
    summary.entries.push(EanEntry {
        key: "nefw".into(),
        offset,
        size: old_nefw.len() as u32,
        generation: 12,
        payload_crc: crc32(0, &old_nefw),
    });
    let header =
        encode_ean_header(summary.total_bytes, summary.used_bytes, &summary.entries).unwrap();
    original[..EAN_HEADER_LEN].copy_from_slice(&header);
    original[32] = 0xba;
    original[EAN_DIR_OFFSET + 20] = 0xad;
    let crc = crc32(0, &original[..EAN_CRC_OFFSET]);
    original[EAN_CRC_OFFSET..EAN_HEADER_LEN].copy_from_slice(&crc.to_le_bytes());
    fs::write(path, &original).unwrap();

    let prep = prepare_stage(&ean_stage_args(&fx)).unwrap();
    let after = stage_ean_image_fixture(path, &prep, true).unwrap();
    let bytes = fs::read(path).unwrap();
    assert_eq!(bytes[32], 0xba);
    assert_eq!(bytes[EAN_DIR_OFFSET + 20], 0xad);
    assert_eq!(
        bytes[EAN_HEADER_LEN..summary.used_bytes as usize],
        original[EAN_HEADER_LEN..summary.used_bytes as usize]
    );
    let mut old_slot = summary.entries[0].clone();
    old_slot.key = "ifw2".into();
    assert!(after.entries.contains(&old_slot));
    for (key, expected, outer, inner) in [
        ("ifw1", prep.ean_ifw_bundle.as_deref().unwrap(), 4, 6),
        ("nefw", prep.ean_nefw_bundle.as_deref().unwrap(), 13, 22),
    ] {
        let entry = after.entries.iter().find(|e| e.key == key).unwrap();
        assert!(entry.offset >= summary.used_bytes);
        assert_eq!(entry.generation, outer);
        let payload = &bytes[entry.offset as usize..(entry.offset + entry.size) as usize];
        assert_eq!(payload, expected);
        assert_eq!(crc32(0, payload), entry.payload_crc);
        assert_eq!(parse_ean_inner_header(payload).unwrap().generation, inner);
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn nand_snapshot_alignment_and_capacity_bounds() {
    let img1 = vec![0xa5u8; 5000]; // rounds up to 16 KiB = 4 blocks
    let img2 = vec![0x5au8; 20_000]; // rounds up to 32 KiB = 8 blocks
    let snap = build_nand_snapshot(&[(1, &img1), (2, &img2)], Some(8 * 1024 * 1024)).unwrap();
    assert_eq!(snap.total_blocks_4k, 12);
    assert_eq!(snap.payload.len(), 12 * 4096);
    assert_eq!(snap.entries.len(), 2);
    assert_eq!(
        snap.entries[0],
        NandSnapEntry {
            snapshot_id: 1,
            start_block_4k: 0,
            block_count_4k: 4,
        }
    );
    assert_eq!(
        snap.entries[1],
        NandSnapEntry {
            snapshot_id: 2,
            start_block_4k: 4,
            block_count_4k: 8,
        }
    );
    // Oversized payload vs namespace capacity refused.
    assert!(build_nand_snapshot(&[(1, &img1), (2, &img2)], Some(8 * 4096)).is_err());
    // Empty image list refused.
    assert!(build_nand_snapshot(&[], Some(8 * 1024 * 1024)).is_err());
    assert!(build_nand_snapshot(&[(0, &img1)], None).is_err());
    assert!(build_nand_snapshot(&[(1, &img1), (1, &img2)], None).is_err());
    assert!(build_nand_snapshot(&[(1, &[])], None).is_err());
}

#[test]
fn preserve_vendor_release_files_and_reject_partial_or_inconsistent_sets() {
    let dir = tmp_dir("vendor-plists");
    let fx = build_full_fixture(&dir, "27.2.1", "26B131", false);
    let mut args = ean_stage_args(&fx);
    let zip = Archive::open(source::open(&args.ipsw).unwrap()).unwrap();
    let originals: Vec<_> = zip
        .under("")
        .map(|e| (e.name.clone(), zip.read(e).unwrap()))
        .collect();
    drop(zip);
    let system = build_system_version_plist("27.2.1", "26B131");
    let restore = b"<plist><dict><key>RestoreVersion</key><string>27.2.1.0.0</string><key>RestoreLongVersion</key><string>27.2.1.0.0,0</string></dict></plist>";
    let paths = |dest: &str| {
        format!(
            "<plist><dict><key>bless2</key><dict><key>BootObjects</key><dict><key>iBoot</key><dict><key>DestinationPath</key><string>{dest}</string></dict></dict></dict></dict></plist>"
        )
    };
    let boot = paths("./usr/standalone/firmware/iBoot.img4");
    let rewrite = |system: &[u8], restore: &[u8], boot: Option<&str>| {
        let mut members: Vec<_> = originals
            .iter()
            .map(|(key, b)| (key.as_str(), b.as_slice(), 0))
            .collect();
        members.push(("SystemVersion.plist", system, 0));
        members.push(("RestoreVersion.plist", restore, 0));
        if let Some(text) = boot {
            members.push(("usr/standalone/bootcaches.plist", text.as_bytes(), 0));
        }
        fs::write(&fx.ipsw_path, build_zip(&members)).unwrap();
    };
    rewrite(&system, restore, None);
    assert!(prepare_stage(&args).is_err());
    rewrite(&system, restore, Some(&paths("../elsewhere")));
    assert!(prepare_stage(&args).is_err());
    rewrite(
        &build_system_version_plist("27.2.1", "26B132"),
        restore,
        Some(&boot),
    );
    assert!(prepare_stage(&args).is_err());
    rewrite(
        &system,
        &build_restore_version_plist("27.2.1", "26B131", None),
        Some(&boot),
    );
    assert!(prepare_stage(&args).is_err());
    rewrite(&system, restore, Some(&boot));
    let out = dir.join("vendor");
    args.output = Some(out.clone());
    args.stage_isc_image = Some(fx.isc_path.clone());
    run(&args).unwrap();
    let plan = bundle::verify(&out).unwrap();
    assert_eq!(
        plan.get("declared_boot_paths").unwrap().str_field("ibot"),
        Some("usr/standalone/firmware/iBoot.img4")
    );
    let sfr = out.join("sfr-proposed");
    assert_eq!(fs::read(sfr.join("RestoreVersion.plist")).unwrap(), restore);
    assert_eq!(
        fs::read(sfr.join("bootcaches.plist")).unwrap(),
        boot.as_bytes()
    );
    fs::remove_file(sfr.join("bootcaches.plist")).unwrap();
    assert!(bundle::verify(&out).is_err());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn expanded_firmware_checks_only_update_im4ps_and_verifies_shared_path_tags() {
    let dir = tmp_dir("expanded");
    let llb = im4p(b"illb", b"boot");
    let sep = im4p(b"sepi", b"sep");
    let display = im4p(b"dcpf", b"display");
    let alternate = im4p(b"dcp2", b"display");
    let path = "Firmware/dcp.im4p";
    let zip = test_archive(
        &dir,
        &[("llb", &llb, 0), ("sep", &sep, 0), (path, &display, 0)],
    );
    let fud = |path: &str, digest| {
        let mut entry = component_entry(path, digest);
        let PlistValue::Dict(info) = entry.get_mut("Info").unwrap() else {
            unreachable!()
        };
        info.push(("IsFUDFirmware".into(), PlistValue::Bool(true)));
        info.push(("Img4PayloadType".into(), PlistValue::String("dcp2".into())));
        entry
    };
    let entries = |d| {
        PlistValue::Dict(vec![
            ("LLB".into(), component_entry("llb", sha384(&llb))),
            ("SEP".into(), component_entry("sep", sha384(&sep))),
            ("Ap,DCP2".into(), fud(path, d)),
            (
                "Ap,RestoreTMU".into(),
                fud("Firmware/restore.im4p", [0; 48]),
            ),
            (
                "StaticTrustCache".into(),
                fud("Firmware/os.trustcache", [0; 48]),
            ),
        ])
    };
    let m = entries(sha384(&alternate));
    assert_eq!(
        verify_components(&zip, "", &m, None, false).unwrap().len(),
        2
    );
    let checked = verify_components(&zip, "", &m, None, true).unwrap();
    assert_eq!(checked.len(), 3);
    assert_eq!(checked[2].role, ComponentRole::FirmwareUpdate);
    assert_eq!(checked[2].raw_bytes, alternate);
    assert!(verify_components(&zip, "", &entries(sha384(&display)), None, true).is_err());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn ean_layout_is_independent_of_dictionary_order() {
    let order = ["logo".to_owned(), "dcpf".to_owned()];
    let a = ("dcpf", b"screen".as_slice());
    let b = ("logo", b"art".as_slice());
    assert_eq!(ordered_ean(&order, [a, b].into_iter()).unwrap(), [b.1, a.1]);
    assert!(ordered_ean(&order, [a].into_iter()).is_err());
    assert!(ordered_ean(&order, [a, a, b].into_iter()).is_err());
    assert!(ordered_ean(&order[..1], [a, b].into_iter()).is_err());
    assert!(ordered_ean(&["dcpf".into(), "dcpf".into()], [a, b].into_iter()).is_err());
}

#[test]
fn j313_primary_pair_uses_one_slot_and_preserves_boot_objects() {
    let dir = tmp_dir("j313-slot");
    let fx = build_for_device(&dir, "27.3.1", "26C91", false, (0x26, 0x8103, "j313ap"));
    let args = ean_stage_args(&fx);
    let adt = args.adt.as_ref().unwrap();
    fs::write(adt, synthetic_nor_adt()).unwrap();
    assert!(
        matches!(prepare_stage(&args), Err(crate::Error::Refused(msg)) if msg.contains("J313 NOR layout"))
    );
    fs::write(adt, synthetic_nor_profile(true)).unwrap();
    let mut prep = prepare_stage(&args).unwrap();
    let aggregate = 0x420000;
    let check = |items: &[VerifiedComponent]| nor::check_size(true, aggregate, items);
    check(&prep.components).unwrap();
    let component = |name: &str| {
        prep.components
            .iter()
            .position(|c| c.manifest_key == name)
            .unwrap()
    };
    let tree = component("DeviceTree");
    let ans = component("ANS");
    let llb = component("LLB");
    prep.components[tree].stitched_img4 = Some(vec![0; 0x300000]);
    check(&prep.components).unwrap();
    let occupied = prep.components[llb].stitched_img4.as_ref().unwrap().len();
    prep.components[ans].stitched_img4 = Some(vec![0; 0x200000 - occupied]);
    assert!(check(&prep.components).is_err());
    prep.components[ans].stitched_img4 = None;
    prep.components[ans].tag = Some(*b"illb");
    assert!(check(&prep.components).is_err());
    prep.components.remove(ans);
    assert!(check(&prep.components).is_err());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn source_reconstruction_rejects_rewritten_receipts_and_wrong_identity() {
    let dir = tmp_dir("rebuild");
    let fx = build_full_fixture(&dir, "27.2.1", "26B131", true);
    let out = dir.join("bundle");
    let args = StageArgs {
        ipsw: fx.ipsw_path.to_str().unwrap().into(),
        device_class: Some("j700ap".into()),
        output: Some(out.clone()),
        ..StageArgs::default()
    };
    run(&args).unwrap();
    let mut plan = bundle::verify(&out).unwrap();
    let compare = |plan: &JsonValue| bundle::against_ipsw(&out, plan, &args.ipsw, Selection::Core);
    assert_eq!(
        compare(&plan).unwrap(),
        plan.get("artifacts").unwrap().as_array().unwrap().len()
    );
    assert!(
        bundle::against_ipsw(&out, &plan, "https://invalid.example/a", Selection::Core).is_err()
    );
    for key in [
        "chip_id",
        "board_id",
        "ipsw_build",
        "security_domain",
        "variant",
    ] {
        let mut changed = plan.clone();
        changed
            .as_object_mut()
            .unwrap()
            .insert(key.into(), JsonValue::Str("0xdead".into()));
        assert!(compare(&changed).is_err(), "{key}");
    }
    let file = "payloads/LLB.im4p";
    let path = out.join(file);
    let mut bytes = fs::read(&path).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&path, &bytes).unwrap();
    let JsonValue::Array(rows) = plan.as_object_mut().unwrap().get_mut("artifacts").unwrap() else {
        unreachable!()
    };
    let row = rows
        .iter_mut()
        .find(|r| r.str_field("path") == Some(file))
        .unwrap();
    row.as_object_mut()
        .unwrap()
        .insert("sha256".into(), JsonValue::Str(hex(&sha256(&bytes))));
    let updated = plan.to_pretty_string();
    fs::write(out.join("stage-plan.json"), &updated).unwrap();
    fs::write(
        out.join("stage-plan.sha256"),
        hex(&sha256(updated.as_bytes())),
    )
    .unwrap();
    let reopened = bundle::verify(&out).unwrap();
    assert!(
        matches!(compare(&reopened), Err(crate::Error::Refused(msg)) if msg.contains("rebuilt payloads/LLB.im4p"))
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn distinguishes_software_update_identity_from_system_firmware() {
    use PlistValue as P;
    let id = |variant: &str, keys: &[&str], class: &str| {
        P::Dict(vec![
            ("ApBoardID".into(), P::String("0x26".into())),
            ("ApChipID".into(), P::String("0x8103".into())),
            (
                "Info".into(),
                P::Dict(vec![
                    ("RestoreBehavior".into(), P::String("Update".into())),
                    ("DeviceClass".into(), P::String(class.into())),
                    ("Variant".into(), P::String(variant.into())),
                ]),
            ),
            (
                "Manifest".into(),
                P::Dict(
                    keys.iter()
                        .map(|k| ((*k).into(), P::Dict(vec![])))
                        .collect(),
                ),
            ),
        ])
    };
    let manifest = |ids| P::Dict(vec![("BuildIdentities".into(), P::Array(ids))]);
    let os_variant = "macOS Customer Software Update";
    let sfr_variant = "Customer Software Update";
    let os = id(os_variant, &["SEP"], "j313ap");
    let keys = ["LLB", "ANS", "SEP"];
    let sfr = id(sfr_variant, &keys, "j313ap");
    for pair in [[os.clone(), sfr.clone()], [sfr.clone(), os.clone()]] {
        let input = manifest(pair.into());
        let selected = select_update_identity(&input, Some((38, 0x8103)), Some("J313AP")).unwrap();
        assert_eq!(selected.string_at(&["Info", "Variant"]), Some(sfr_variant));
    }
    for ids in [
        vec![os.clone()],
        vec![os.clone(), os.clone(), sfr.clone()],
        vec![os.clone(), sfr.clone(), sfr.clone()],
        vec![id(os_variant, &["ANS"], "j313ap"), sfr.clone()],
        vec![os.clone(), id(sfr_variant, &["ANS", "LLB"], "j313ap")],
        vec![os.clone(), id("unknown", &keys, "j313ap")],
        vec![os, id(sfr_variant, &keys, "j314ap")],
    ] {
        assert!(select_update_identity(&manifest(ids), None, None).is_err());
    }
}

#[test]
fn ota_additional_files_are_checked_by_normalized_type_and_digest() {
    let dir = tmp_dir("ota-extra");
    let path = "Firmware/DeviceTree.im4p";
    let dt = im4p(b"dtre", b"device tree");
    let digest = sha384(&im4p(b"rdtr", b"device tree"));
    let mut entry = component_entry(path, digest);
    let PlistValue::Dict(info) = entry.get_mut("Info").unwrap() else {
        unreachable!()
    };
    info.push(("Img4PayloadType".into(), PlistValue::String("rdtr".into())));
    let one = PlistValue::Dict(vec![("RestoreDeviceTree".into(), entry.clone())]);
    let both = PlistValue::Dict(vec![
        ("RestoreDeviceTree".into(), entry.clone()),
        ("Extra".into(), entry),
    ]);
    let name = "AssetData/boot/Firmware/DeviceTree.im4p";
    let zip = test_archive(&dir, &[(name, &dt, 0)]);
    let ticket = im4m(&[], &[(b"rdtr", digest)]);
    let parsed = Manifest::parse(&ticket).unwrap();
    let objects = archive::check_ota(&zip, &one, &[], Some(&parsed)).unwrap();
    assert_eq!(objects["rdtr"], ("RestoreDeviceTree".into(), digest));
    assert!(archive::check_ota(&zip, &both, &[], None).is_err());
    for pair in [(b"dtre", digest), (b"rdtr", sha384(&dt))] {
        let bad = im4m(&[], &[pair]);
        assert!(
            archive::check_ota(&zip, &one, &[], Some(&Manifest::parse(&bad).unwrap())).is_err()
        );
    }
    for (file, data, mode) in [
        (name, im4p(b"dtre", b"changed"), 0),
        (name, dt.clone(), 0o120777),
        ("Firmware/DeviceTree.im4p", dt, 0),
    ] {
        let zip = test_archive(&dir, &[(file, &data, mode)]);
        assert!(archive::check_ota(&zip, &one, &[], None).is_err());
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn ota_release_files_are_required_together_under_boot_prefix() {
    use PlistValue as P;
    let dir = tmp_dir("ota-metadata");
    let system = plist::to_xml(&P::Dict(vec![
        ("ProductVersion".into(), P::String("27.3.1".into())),
        ("ProductBuildVersion".into(), P::String("26C91".into())),
    ]));
    let restore = plist::to_xml(&P::Dict(vec![
        ("RestoreVersion".into(), P::String("1".into())),
        ("RestoreLongVersion".into(), P::String("1,0".into())),
    ]));
    let caches = plist::to_xml(&P::Dict(vec![(
        "bless2".into(),
        P::Dict(vec![("BootObjects".into(), P::Dict(vec![]))]),
    )]));
    let members: [(&str, &[u8], u32); 3] = [
        ("AssetData/boot/SystemVersion.plist", &system, 0),
        ("AssetData/boot/RestoreVersion.plist", &restore, 0),
        ("AssetData/boot/usr/standalone/bootcaches.plist", &caches, 0),
    ];
    let check = |zip: &Archive, build: &str| {
        metadata::load(zip, "AssetData/boot/", "27.3.1", build, Some("1,0"), &[])
    };
    assert!(check(&test_archive(&dir, &members[..2]), "26C91").is_err());
    let zip = test_archive(&dir, &members);
    assert!(check(&zip, "26B131").is_err());
    let loaded = check(&zip, "26C91").unwrap().unwrap();
    assert_eq!(loaded.files["bootcaches.plist"], caches);
    fs::remove_dir_all(dir).unwrap();
}
