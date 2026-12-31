# Inspecting and rehearsing Apple silicon system firmware updates from Linux

`aurora-stub sysfw` inventories a Mac, finds Apple Software Update and
restore images, verifies downloads and stages firmware in private files. **Live firmware
installation is disabled.** `sysfw upgrade` reports unmet requirements and
exits 6. No `sysfw` action writes to physical firmware, requests a signing
nonce, selects a startup disk, reboots, or initiates recovery.

System firmware includes the early boot chain shared by all OS installations.
The OS firmware used by a boot stub, Aura Stage 1 and Linux packages have
separate update paths. [Upgrading a stub](upgrade-stub.md) requires adequate
system firmware and its own hardware qualification.

## Single-machine checks on an M1 MacBook Air

On a J313AP running Linux, `aurora-stub sysfw prepare`
checks the installed firmware and stored recovery files, obtains an update,
compares its Update identity against the installed payloads and verifies a
private bundle of staged files. It uses no second computer or macOS.
**It stops before authorization, physical writes or activation.** Run as an
ordinary user with Bash, jq, util-linux, curl, OpenSSL and noninteractive
sudo for the read-only hardware checks. Use a trusted build. The Software
Update options also require Python 3.10 or later with the standard library.

```sh
cargo build --locked --release -p aurora-stub
target/release/aurora-stub sysfw prepare --reference-ota --json
```

The executable includes the [workflow](../crates/aurora-stub/tools/sysfw-preflight.sh)
and [download helper](../crates/aurora-stub/tools/sysfw_ota.py) at build
time. You can run it outside the source tree. It uses the current executable
for the device checks. The calling account handles downloads and publication.
Only read-only inspections run under `sudo -n`. Do not run the whole command
as root.

`prepare` discovers the system container and chooses the latest release.
It uses Software Update for the candidate. The optional `--reference-ota`
also checks the installed build if Apple still lists it or it is in the cache.
Add `--include-ramdisk` to check the update ramdisk and kernel. Add
`--inspect-archive` to include those files and also compare the complete
IPSW, which can exceed 25 GB. To repeat an earlier run entirely offline,
use a saved restore catalog and the same cache and OTA options.

```sh
aurora-stub sysfw prepare --reference-ota --include-ramdisk \
    --cache-dir "$CACHE" --offline --catalog "$CATALOG" --json
```

The private output directory contains `summary.json`. With `--json` the
command prints the same document. A result of `prepared` and exit code 6
mean that the bundle passed verification and installation remains blocked.
`already_current` and exit code 0 mean that the installed version and build
match the catalog. Neither result changes system firmware. A catalog that
is older or has a different build of the same version returns 4. When no
newer build exists, supplying a candidate ticket also returns 4. Use
`--output NEW_DIRECTORY` to select where the results go.

### Running the hardware harness directly

The equivalent developer invocation is
`harness/hw/sysfw-preflight.sh --latest --ota --reference-ota`. The
harness also supports a full IPSW candidate without using Software Update.

`--ota` fetches the firmware subset of a Mac Software Update for the
candidate. `--reference-ota` does the same for the installed release and
compares it to the running machine. Either option works independently.
Apple can remove old products from the catalog. If the installed release
is unavailable, omit the reference or supply `--reference-ipsw FILE`.
Without `--ota`, the candidate comes from the full UniversalMac restore
image, which can exceed 25 GB. The full archive check can also compare
both sources with `--ota --include-ramdisk --inspect-archive`.

`--latest` requires one Apple iBoot System Container by GPT type and checks
that its parent is an internal Apple NVMe disk. It selects the newest
unambiguous matching release in Apple's catalog. The default cache is
`$XDG_CACHE_HOME/aurora-stub/ipsw` (under `~/.cache` if unset). The reports
go into a new private directory in the working directory. Override these
with `--cache-dir` and `--output`. Use `--cli FILE` for another trusted
binary, `--reference-ipsw FILE` for an exact installed-release comparison
and `--offline-catalog FILE` for a saved catalog and complete cache.

With a newer release the expected exit code after rehearsal is 6. If
SFR/current already records the listed version **and build**, `--latest`
exits 0 without attempting an update. If a reference was supplied it is
verified in this case too. A different build at the same version or an
older catalog returns 4. Inspect the output directory even on failure.

To choose a release explicitly, identify the iBoot System Container and
internal disk with `lsblk -o NAME,SIZE,PARTTYPE,PARTLABEL`, then run

```sh
harness/hw/sysfw-preflight.sh target/release/aurora-stub "$ISC" "$DISK" \
    27.3.1 26C91 "$HOME/.cache/aurora-stub/ipsw" ./j313-preflight
```

Reusing the cache rechecks the image. Use a new output directory for each
attempt. The reports in `before.json` and `preview.json` must agree on
installed SFR, NOR, IFW and recovery releases. The script also compares the selected
build and components with the independently reopened bundle. A successful
rehearsal can still report inadequate power or incomplete SEP diagnostics.

### Firmware from Mac Software Update

The download helper runs unprivileged. It
uses the [Apple software update catalog used by Aurora](https://github.com/aurora-silicon/aurora-installer/blob/fa373389cf91b1846fe53fe4f4742e6ab2dede1b/tools/restore/aurora_restore.py#L66-L69)
and requires a J313AP asset that declares SFR content for the exact version
and build. The boot manifest must agree with the compressed preflight
manifest for the board. On the tested products the OS-only Update identity
lacks LLB and ANS. The SFR identity includes both and SEP. Duplicate or
contradictory identities are rejected.

The helper reads HTTPS ranges from Apple's content server, verifies each
used chunk against the package's SHA-256 integrity table and checks the XAR
table before following the SharedSupport.dmg entry. It reads the stored
UDIF sectors, [HFS+ catalog and data forks](https://developer.apple.com/library/archive/technotes/tn/tn1150.html)
and embedded asset ZIP directly. It does not mount a volume or execute
installer code. Unsupported compression, fragmentation requiring the HFS+
overflow tree, unknown layouts and incomplete transfers stop the download.
Only the selected chunks are checked. The integrity table's SHA-256 trailer
is a consistency check. HTTPS authenticates the source. Neither grants
device-specific installation authorization.

On one J313AP the two confirmed releases had these transfer costs.

| Release | Verified installer chunks | Total network bytes | Cached boot ZIP |
| --- | ---: | ---: | ---: |
| 27.2.1 (26B131) | 43 | 463,602,083 | 49 MiB |
| 27.3.1 (26C91) | 44 | 468,366,848 | 50 MiB |

Use `--include-ramdisk` with either or both OTA options to also fetch the
Apple update ramdisk, the kernel cache and system-volume metadata. The
kernel cache has two separately checked signed types (`krnl` and `rkrn`).
The reader streams the larger `rdsk` and `msys` Image4 objects, checks the
exact outer lengths, type and digest, and never boots the ramdisk. These
three files add four payload checks without changing the 37 staged files.
These extended downloads used 85 verified chunks per release. For 26B131
and 26C91 respectively, the total transfers were 904,004,003 and
898,283,008 bytes, with cached ZIPs of about 510 and 515 MiB.

Budget temporary disk space for the verified chunks during download.
The helper runs an offline `sysfw stage --dry-run` before publishing
`ota/j313ap-VERSION-BUILD/{firmware.zip,source.json}` in the cache.
The extended path appends `-ramdisk` to the release directory name.
Each reuse checks the local hash and revalidates the archive. A local
receipt is only meaningful in a trusted cache. For an offline repeat, give
`--offline-catalog FILE` the saved Apple **restore** catalog used to
select the version and supply the populated cache. That option forbids
new OTA downloads too. The OTA helper can also populate one release alone.

```sh
harness/hw/sysfw_ota.py --cache-dir "$CACHE" --version 27.3.1 --build 26C91
```

With `--include-fud` or `--include-peripherals`, additional boot and
restore objects are hashed and recorded in `additional_ota_objects`.
These checks never select a restore object for the update. On 26C91,
all 37 staged artifacts matched a separate full IPSW rehearsal by path,
size and digest. The subset excludes the operating system and cannot be
used as a complete restore image.

### Installed firmware checks

For the installed firmware alone, run

```sh
sudo aurora-stub sysfw status --isc "$ISC" --disk "$DISK" --inspect-nor --json
```

`--inspect-nor` also works with `verify` and `upgrade --dry-run`. It requires
live block devices. It rejects saved trees, image inputs and unknown layouts.
Ordinary inventory does not read SPI flash. The additional check validates
the read-only MTD character alias against sysfs and requires the observed
J313 firmware geometry in the Apple device tree. It reads only the 128 KiB
directory and two 2 MiB firmware regions. The rest of the 7 MiB Linux
partition includes unrelated data and is excluded.

The hardware script adds `--inspect-recovery` on its initial read. With
`--inspect-nor`, this also works for standalone `status`, `verify` and
`upgrade --dry-run`. On J313 it locates a unique System Recovery partition
on the same internal GPT as iSC and checks both against Linux partition
geometry. Each iSCPreboot SystemRecovery ticket must match a single boot
directory in Recovery, the device identity, the pinned T8103 profile and
18 boot objects in the local BuildManifest. The report lists the checked
objects under `recovery_inspection.records`.

This reads each entire arm64eBaseSystem.dmg (about 1.5 GB on the tested
releases) and checks SHA-384 against local metadata. Separately, it reads the
nested GPT and APFS volume without a kernel mount. The APFS root must match
the ticket-bound `csys` root and the sealed SystemVersion.plist must match
the release. The reader accepts the single-volume, stored-sector and
zero-gap UDIF layouts tested with 26.6.2 (25G83) and 26.3 (25D125).
It rejects unsupported layouts, missing records and changing checkpoints.
These checks cover selected files and the authenticated root. They do not
read every sealed file through the hash tree, establish which record would
boot or prove that a firmware rollback would work.

The J313 inspector verifies the checksum of both HUFA v1 headers before
using their offsets. It compares bytes 32–63 with the first 32 bytes of
SHA-384 over bytes 0–31, following the [published M1 header
description](https://rotcee.github.io/posts/secure-rom-m1-vs-m5/).
Both records on the inspected Mac passed. The inspector restricts the
directory to two distinct records in the first two 4 KiB pages, with
erased space in the remaining 30 pages. A checksum detects accidental
corruption. Firmware authentication and boot measurement are separate.

The inspector reports whether the record with the higher unsigned
generation matches the SFR ticket. On the inspected Mac, generation 51
matched and generation 50 did not. A discrepancy with the higher
generation leaves the records available for inspection but withholds the
layout used for staging. Measured staging requires room for a generation
increment. Obtain a fresh inventory for `--layout-from` if an older
report lacks these checks.

Each observed HUFA v1 record refers to one region containing two IMG4
objects, `illb` and `ansf`. Both include a restore record (IM4R) in addition
to the ticket. The reader checks its structure without exporting the value.
It checks the payload digests against the embedded ticket, matches the
ticket to a unique IFW record, checks the SFR-matching boot version against
iBoot1 and verifies the SFR SEP digest. It also checks the payload CRCs,
ticket bindings and byte-for-byte reconstruction of both IFW bundles and
NEFW. NOR and EAN generations can differ. Neither a matching ticket nor a
larger generation proves physical selection. Freshness and fallback boot
remain unverified.

The Linux inspector verifies both IM4M body signatures and the issuing
signature on the exact T8103 leaf certificate with `/usr/bin/openssl`. The
narrow profile uses the public key from Apple Secure Boot Root CA G2.
The same DER root was found in the J313 LLB and iBoot payloads of 26B131
and 26C91. Its SHA-256 is
`6428665d0b97c1ecb876d2d5a93257d467ffc188df66305dfd21f488e79c94ec`.
The SHA-256 of the public key in DER SubjectPublicKeyInfo form is
`c0c1b8013819f00aa080f2a8ffa6cd6bc3adf18452c09a0ab03fe2ec826c994c`.
Reproduce the latter from the checked-in public key with

```sh
openssl pkey -pubin -in crates/aurora-stub/src/image4/apple-secure-boot-g2.pub \
    -outform DER | sha256sum
```

The full signing certificate pin fixes its algorithm, key usage and critical
[Image4 constraints](https://support.apple.com/guide/security/sec1f90fbad1/web).
For that pin only, the inspector checks the common certificate validity
interval, nine manifest rules and four required properties on **every**
signed object, including unselected ones. A new certificate needs review.
The result is `pinned_t8103_profile_verified` per record. This check only
establishes the signature chain to the selected public key and the specified
constraints. It cannot establish ROM trust, revocation status, current signing
eligibility, nonce freshness, or installation authorization. The broader
`apple_signature_verified` field stays false.

For an additional certificate comparison, supply the expected SHA-256
of the DER signing certificate with `verify --inspect-nor --signer-sha256 HEX`.
This checks the SFR-matching signer. A fingerprint read from the same machine
only establishes continuity across checks.

An optional eighth script argument names a **local IPSW for the installed
release**. This runs `upgrade --dry-run --inspect-nor` with both
`--reference-ipsw "$REFERENCE"` and `--ipsw "$IPSW"` against one inventory.
Alternatively, compare a release independently with

```sh
sudo aurora-stub sysfw verify --inspect-nor --isc "$ISC" --disk "$DISK" \
    --target 27.2.1 --build 26B131 --include-fud --offline --ipsw "$REFERENCE" --json
```

The archive must include the exact installed Update identity, selected IM4Ps
and all three metadata files. The comparison requires each payload digest in
the installed ticket, matching iBoot1 and byte-identical SFR metadata. It
reconstructs the matching IFW, NEFW and SEP files in memory, using this
release's ticket and the installed object order and generations, and compares
their SHA-384 digests with those of the installed files. This does not export
the ticket or reuse it for an update. A successful comparison appears under
`reference`. When the live ADT's `/chosen/secure-boot-hashes/sfr-manifest-hash`
matches the SFR ticket, a verified reference can resolve an abbreviated
major and minor handoff. The original handoff remains visible. This proof
does not identify the physical flash slot. A mismatch blocks staging and
a missing measurement cannot resolve the abbreviation. Fixtures never supply
a live boot measurement. For a newer build, the preview instead
lists unchanged, different and unbound tags relative to the installed ticket.
The older ticket cannot authorize changed payloads.

`reference.manifest_coverage` accounts for the rest of the signed objects.
Only `verified_payloads` counts bytes checked from the archive. A
`manifest_only` entry has a unique digest match in the Update identity
without verification of the corresponding file. Ambiguous, unmatched and
missing manifest digests are separate. On one J313 running 26B131 the
installed ticket had 58 objects. The source affected the comparison.

| Reference | Bytes verified | Manifest only | No file or digest | Unmatched |
| --- | ---: | ---: | ---: | ---: |
| Restore IPSW | 32 | 20 | 4 | 2 |
| Mac Software Update | 49 | 5 | 4 | 0 |
| Mac Software Update with `--include-ramdisk` | 53 | 1 | 4 | 0 |

The two differing restore tags (`rdsk`, `rtsc`) agree with Software Update.
Its reference verified 32 selected payloads and 17 additional objects by
digest against the installed ticket. Only the manifest digests were matched
for `krnl`, `msys`, `rdsk`, `rkrn` and `rosi`. The four entries `ftap`,
`ftsp`, `rfta` and `rfts` lack a file and digest in that manifest.
With `--include-ramdisk` the only manifest-only match is the OS image
(`rosi`). A release match never certifies the complete archive or the restore path.

For the J313 Software Update profile, `ota_ticket_requirements` records
the full set of required objects across staged components, additional
boot objects and the remaining manifest entries. The reader checks the
production Update rules and both production and security mode flags for
each signed object. It includes `RestoreRamDisk` and `RestoreTrustCache`,
which the OS stub request builder omits. `InputDevice` is covered by a
signed digest even though its manifest marks `Trusted` false. A matching
ticket must include the four fileless entries with the expected digest
width. Their values cannot be verified against an absent file. The
reference check compares this profile with the installed ticket. A
candidate comparison requires a separate ticket. No signing request is
sent. A ticket comparison cannot establish freshness.

The optional `--include-fud` flag adds non-restore IM4Ps under `Firmware/` marked
`IsFUDFirmware`. These can include GPU, display, input and other coprocessor
firmware. An Update identity can reference the same ZIP member with
different effective tags. Each selected object must match its own manifest
digest after applying that tag.

The hardware script uses `--include-peripherals` for download, upgrade preview
and staging. It includes the FUD selection and reports additional J313
`peripheral_checks` separately from the IM4Ps. These packages have their own
ticket requirements. No peripheral is programmed.

* For Timer, the manifest SHA-384 covers the `rkos` subfile. Check the whole
  FTAB directory for overlaps, bounds and duplicate tags and keep only this
  subfile in `peripherals/`. A separate entry named `rrko` is for restore.
* For the display, compare the TCON descriptor against BuildManifest and
  verify the SHA-256 of each panel variant's configuration and image data
  against its package digest. The main TCON firmware remains unverified.
* For the Secure Element, check the encoded production and development UPLD
  headers against their distinct SHA-256 values. The following command
  streams remain unverified. Neither the display nor the Secure Element
  package is copied to the bundle.

`container_sha256` identifies the input bytes for comparing runs. It does
not authenticate the container. Inspect `unselected_manifest_keys` for
remaining OS images, restore items or other formats. The list is not a count
of pending updates.

The candidate comparison reports only observed destinations. On J313 the
27.3.1 Update staging plan also groups DeviceTree, iBoot and iBootData as
primary firmware. These three tags and additional FUD objects are absent from
the inspected NOR pair. They stay in the rehearsal and appear under
`unmapped_tags`. The separate
`declared_boot_paths` field lists relative paths from the IPSW's
`bless2.BootObjects` dictionary. A path is not evidence of an installed
object or a request to write it. The space comparison
uses one region and excludes ticket and restore overhead. A positive margin
does not establish personalized fit. When a J313 ADT supplies the observed map, staging requires both LLB and
ANS, in that order in the slot model. Only those two objects count against
the 2 MiB slot limit. With a supplied ticket the corresponding rehearsal
files go in `nor/`. DeviceTree, iBoot and iBootData go in `boot-objects/`.
Unknown primary objects or a different J313 SPI layout stop staging.
Reopening the bundle rechecks the model and file placement. Neither the
unpersonalized nor the ticket-bearing rehearsal includes fresh restore
records or a flashable NOR image.

## Using a measured layout without privileged staging

The hardware script saves a second read-only inventory in `after.json`
after publishing the bundle. The offline stage and verification commands
are equivalent to

```sh
aurora-stub sysfw stage --offline --board-id 38 --chip-id 33027 \
    --current 27.2.1 --target 27.3.1 --ipsw "$IPSW" --include-peripherals \
    --layout-from "$OUT/preview.json" --output "$OUT/bundle" --json
aurora-stub sysfw verify --offline --bundle "$OUT/bundle" --ipsw "$IPSW" \
    --include-peripherals --layout-from "$OUT/after.json" --json
```

Use a new output directory and the actual device and release values.
For staging, `--layout-from` takes the JSON output of an
`upgrade --dry-run --inspect-nor` with the same candidate, target and
component selection. Supply `--current` explicitly. The command rejects
fixture inputs and same-version overrides in this mode. For
unpersonalized verification, use a fresh `status --inspect-nor --json` or a matching
preview. The latter also compares the candidate. Both commands require
a local IPSW. Only device inspection requires elevated access.

The bundle records the reported SFR release, running iBoot1, NOR and EAN
generations, object order and lengths. The fixed J313 profile supplies
the region map. No file path or device address from the report is used
for I/O. The report supplies no raw ticket, boot nonce, ECID or attestation.
A report can be copied or edited. Comparing two reports establishes
agreement only. The offline verdict remains unknown (exit 4) even when
the hardware script obtained the report locally.

`storage_projection` uses the signed SFR-matching pair's measured overhead
to estimate the space occupied by LLB and ANS in one NOR slot. It calculates
the two EAN bundle sizes using the observed ticket length, DER wrappers,
inner headers and 4 KiB padding. The append calculation assumes both old
bundles remain allocated. The IFW payload order comes from the SFR match.
Each projected inner and directory generation advances independently past
the highest corresponding counter. Equal IFW directory counters are valid.
The estimates cannot select a physical slot or establish the size of a
new ticket. A negative margin indicates that the modeled sizes exceed
available space. Raw objects that already exhaust the modeled space or
counters that would require a reset stop the rehearsal.

## Checking a supplied SFR ticket

With a legitimate, separately obtained SFR IM4M for the candidate,
`harness/hw/sysfw-preflight.sh --latest --apticket FILE` also rehearses
the signed files. Keep the private output directory protected. It will
contain the supplied ticket and the resulting device-specific images.
The tool does not obtain a ticket or request an AP or SEP nonce.

For individual commands, add the same `--apticket FILE` to the live
`upgrade --dry-run --inspect-nor` and the unprivileged
`stage --layout-from preview.json`. Both require an expanded selection
(`--include-fud` or `--include-peripherals`). For the final
`verify --bundle --ipsw --layout-from`, supply a fresh upgrade preview
made with the same ticket. A status report alone is insufficient.

* The live preview requires a matching boot measurement. It rejects both
  installed IFW tickets, verifies the pinned T8103 profile, checks ECID,
  board, chip, domain and modes against the installed identity, and matches
  the ticket against every selected IM4P after tag normalization.
* Staging verifies the signature again and compares the hash and length
  of the supplied ticket with the preview. It builds both EAN bundles,
  reads their headers and payloads back, checks the order and generations
  and compares the encoded sizes with the projection. The device identity
  comparison only occurs during live inspection.
* Reopening the bundle checks the signer, the ticket hash and all selected
  digest claims in the receipt. With the source archive, the verifier
  reconstructs every firmware artifact, including the padding of both EAN
  bundles. No receipt can authorize a write.

A distinct, correctly signed ticket can still be stale. The checks on the
AP and SEP nonce fields cover their types and lengths. This path has no
trusted live transaction against which to compare their values.
`nonce_freshness_verified` and `installation_authorized` stay false.
The NOR files omit restore records. Accessory firmware has separate signing
requirements. The shared EAN encoder has been compared against a genuine
installed release. End-to-end testing with a newly issued update ticket
remains outstanding.

## Inspecting the full J313 Update identity

Use `harness/hw/sysfw-preflight.sh --latest --inspect-archive` for the
extended check. To repeat just that step with a local IPSW and an existing
bundle staged with `--include-peripherals`, run as an ordinary user

```sh
aurora-stub sysfw verify --bundle "$BUNDLE" --ipsw "$IPSW" \
    --include-peripherals --inspect-archive --json
```

To verify an expanded OTA bundle against both its original source and a
separate local IPSW for the same build, use the following command.

```sh
aurora-stub sysfw verify --bundle "$BUNDLE" --ipsw "$OTA" \
    --restore-ipsw "$IPSW" --include-peripherals --inspect-archive --json
```

The source reconstruction first checks the OTA artifacts. The reader
then checks the full restore identity, including the decoded OS disk
image, and compares all component fields outside the packaging-specific
`Info` dictionaries. Only the `RestoreRamDisk` and `RestoreTrustCache`
digests may differ. Each is independently checked in its own source.
The comparison also checks all three release metadata files, the four
peripheral reports, the effective Image4 types and the OS image digest
from the OTA manifest. It never substitutes one source's restore files
for the other's. The result appears under `archive_inspection.ota_comparison`.

The preparation command can obtain both sources and the installed OTA
reference in the same run. The extra IPSW is large even with a populated
OTA cache.

```sh
aurora-stub sysfw prepare --reference-ota --inspect-archive --json
```

On 26C91 the comparison covered all 65 Software Update entries and all
74 restore entries. The 54 objects with payload digests comprised 51
matching files, two separately verified restore variants and the decoded OS
image. The four fileless entries remain outside that payload count.
The 26B131 installed reference used its own OTA and ticket. Its OS digest
remained a metadata-only check.

This inspects the selected Update identity, including restore and OS assets
which are outside the firmware proposal. It may contact Apple's public key
service to read Apple Encrypted Archive (AEA) images. It sends no device
identity or signing request. With `--offline` the CLI refuses encrypted
images before contacting that service. The hardware script rejects
`--inspect-archive` together with `--offline-catalog`.

Allow several minutes for this check. The reader streams the decoded disk
images into SHA-384. The recovery image also needs space for a temporary
file on a Linux filesystem supporting `O_TMPFILE` under `$TMPDIR` or
`/tmp` (about 1.8 GB for 26C91). It has no directory entry and is released
when closed. The reader compares the APFS seal and SystemVersion with the
archive's BaseSystemVolume and release. The candidate root is verified
against local archive metadata. It has no fresh device ticket.

`archive_inspection` accounts for every entry by digest scope. Shared
IM4Ps use the effective type for each manifest entry. Timer restore
subfiles (`rrko`) have a separate check from update subfiles (`rkos`).
The report keeps partial display and Secure Element checks and entries
without a file or digest separate. No restore object or OS disk image is
added to the firmware bundle by this inspection.

## Inventory and release selection

Set `ISC` to the Mac's iSCPreboot partition and `DISK` to its entire internal
disk after identifying them. Do not assume that partition numbers are the same
across machines. These examples need permission to read the devices.

```sh
sudo aurora-stub sysfw status --isc "$ISC" --disk "$DISK" --json
sudo aurora-stub sysfw history --isc "$ISC"
sudo aurora-stub sysfw plan --isc "$ISC" --disk "$DISK" --target 27.3.1 --offline
```

* `SFR/current/SystemVersion.plist` records an installed version and build.
  `SFR/current/apticket.der` supplies the board and chip identifiers.
  `history` reports the available current, fallback, proposal and SystemRecovery
  records. These records do not provide a chronological log of every install.
* The boot loader publishes firmware versions under `/proc/device-tree/chosen`.
  Aurora, Asahi and unprefixed aliases must agree. A boot that reports `27.2`
  can meet a `27.2` minimum while the recorded release is `27.2.1`. That
  observation cannot confirm the running patch level.
* Even an empty `SFR/proposed` directory can indicate an interrupted update.
  A pending proposal or contradictory records block planning another update.
  A recovery container in the GPT only establishes its presence.
* `plan` defaults to `linux-native` on a single machine. It reports the
  remaining requirements for this boot backend and exits 6 if an upgrade
  is needed or the evidence is insufficient. A newer `--ipsw` raises
  `plan_target` above the requested minimum. This plan check reads the
  manifest. Use `upgrade --dry-run` to check the payloads. Other advisory
  routes require an explicit `--route` (`dfu-update`, `macos-update`,
  `recovery-install` or `installer-usb`). `stub-finish` stays disabled.
  No route runs a command or changes the boot configuration.

The following unprivileged example uses the 2020 M1 MacBook Air
(`MacBookAir10,1`, J313AP, T8103). Substitute the identifiers and installed
version from your own inventory. The release numbers are examples.

```sh
aurora-stub sysfw list --product MacBookAir10,1
aurora-stub sysfw check --board-id 0x26 --chip-id 0x8103 --current 27.2.1 --json
```

`list` and `check` also accept `--isc` or a saved `--adt`. The
[Apple Mac restore catalog](https://mesu.apple.com/assets/macos/com_apple_macOSIPSW/com_apple_macOSIPSW.xml)
maps board and chip IDs to the product. Only explicit restore records are
considered. Selection uses numeric version order. Use `--target` or `--build`
to select a particular release. When a version has multiple builds, specify
the build. A listing does not establish current signing eligibility, and a
saved catalog may be stale.

## Download and verify an IPSW

Use a private directory owned by the invoking user. A UniversalMac restore
image can require tens of gigabytes. The download uses `curl` and
`/usr/bin/openssl` on Linux.

```sh
cache="$HOME/.cache/aurora-stub/ipsw"
aurora-stub sysfw download --cache-dir "$cache" --board-id 0x26 --chip-id 0x8103 \
    --current 27.2.1 --target 27.3.1 --build 26C91 --json
```

Save the returned `path` as `IPSW` for the next steps. An existing cache
directory must be private (0700). A download needs the board and chip from
`--isc` or explicit IDs, and a known, strictly older installed version.
Reissue the same command after interruption. The cache resumes a partial file
only for the same length and strong ETag. It verifies the returned byte range
before appending. Publication uses a no-replace rename.

Both fresh files and cache hits must pass the catalog's SHA-1 transport
checksum, the optional caller-supplied `--sha256` pin, the release and product
checks, and the Update identity and payload checks below. The reported SHA-256
can be used to detect a later change. A digest obtained from the same download
does not independently authenticate the image.

Pass `--catalog FILE` for a saved Apple XML feed. Add `--offline` to exclude
network requests. In offline mode discovery requires a saved catalog and
download requires a complete cache entry.

## Check the candidate on the Mac

```sh
sudo aurora-stub sysfw upgrade --dry-run --isc "$ISC" --disk "$DISK" \
    --ipsw "$IPSW" --target 27.3.1 --build 26C91 --json
```

With a local candidate, the read-only preflight uses the current SFR identity
and checks the exact release if requested. Without a candidate it reports the
inventory and open gates. A matching candidate still returns 6. A malformed
or mismatched archive is refused.

```sh
sudo aurora-stub sysfw verify --isc "$ISC" --disk "$DISK" \
    --target 27.3.1 --build 26C91 --expected-iboot mBoot-20457.61.4 --json
```

Use `verify` to compare a requested release with the recorded build and this
boot's observations. `--expected-iboot` is optional. `health.release` reports
this exact comparison separately from `minimum_version_verdict`. A match
does not establish when an update happened, which slot booted, SEP commit,
policy renewal, successful encrypted-volume unlock or a working fallback.
Power and passive SEP diagnostics have separate results. Absent telemetry
stays unknown. `os_stub` evaluates the default stub release independently.

## Offline staging and receipts

```sh
aurora-stub sysfw stage --dry-run --offline --ipsw "$IPSW" \
    --board-id 0x26 --chip-id 0x8103 --device-class j313ap --current 27.2.1
aurora-stub sysfw stage --offline --ipsw "$IPSW" --device-class j313ap \
    --current 27.2.1 --output ./rehearsal --json
aurora-stub sysfw verify --bundle ./rehearsal --target 27.3.1 --build 26C91 \
    --offline --ipsw "$IPSW"
aurora-stub sysfw history --bundle ./rehearsal
aurora-stub sysfw recover --bundle ./rehearsal
```

Staging defaults to preview. Explicit `--dry-run` rejects all output and
fixture write flags. The archive may also be an HTTPS URL for range reads
without `--offline`. This checks selected members only. Staging accepts either
a restore IPSW or an SFR OTA with a single manifest at the expected location.

* Selection requires one matching SFR `RestoreBehavior=Update` identity. The
  board, chip, class, build and security domain must agree with supplied
  evidence. Staging's `--target` is a minimum, defaulting to 27.2. A declared
  `--current` adds a downgrade check and never counts as boot evidence.
  `--allow-same-version` permits an equal-version rehearsal only.
* The effective `Img4PayloadType` is applied before verifying each selected
  IM4P's SHA-384 digest. Primary boot and SEP firmware are required. Without
  a ticket, output contains unpersonalized files under `payloads/`.
* With a previously obtained `--apticket FILE`, every selected payload must
  also match a ticket digest. The reader checks identity fields and the
  resulting IMG4 structure. It does **not** validate Apple's signature chain,
  obtain fresh device nonces or establish installation authorization.
  On Linux, `stage --apticket FILE --signer-sha256 HEX` additionally checks
  the single embedded signer against the specified DER certificate pin and
  verifies the body signature. This requires the observed J313 format.
  Reopening a pinned bundle repeats the check. To require a particular pin,
  also give it to `verify --bundle DIR --signer-sha256 HEX`.
* For IPSWs and OTAs with release metadata, staging checks the two version
  plists against the selected identity and preserves their original bytes
  along with `usr/standalone/bootcaches.plist`. All three must be present
  together. Unpersonalized output keeps them in `metadata/`. A personalized
  fixture includes them in `sfr-proposed/`. Reduced fixtures without these
  files retain synthetic version files where needed.
  Check `ipsw_metadata` in the receipt to distinguish these cases.
* An explicit `--output` must be a new directory under an existing parent.
  A private sibling holds the working copies. Files are synchronized and
  checked against `stage-plan.json` before the final rename.
  `stage-plan.sha256` detects accidental changes to the receipt. Neither
  file authenticates a bundle supplied by someone else. Keep tickets,
  firmware, snapshots and the entire output directory private.

Use `verify --bundle DIR --ipsw FILE` with the original local archive and
the same `--include-fud` or `--include-peripherals` selection used for staging.
It reopens the archive, reselects the Update identity and rebuilds the
firmware files. The rebuilt lengths and SHA-256 values must match the
checked files. `source_artifacts_verified` counts these comparisons. For
ticket-bearing rehearsals this uses the bundle's ticket. It reuses the
reported generations and observed order for an EAN fixture. Copies under
`fixtures/` retain their separate receipt checks and are excluded from that
count. Supply a trusted archive independently. This comparison cannot prove
the archive's provenance, the device layout or authorization to install.

For a rehearsal using existing **regular-file images**, name each selected
image twice to identify both its input and the copy that may be edited.

```sh
aurora-stub sysfw stage --offline --ipsw "$IPSW" --apticket "$TICKET" \
    --adt "$ADT" --isc "$ISC_IMAGE" --ean "$EAN_IMAGE" \
    --stage-isc-image "$ISC_IMAGE" --stage-ean-image "$EAN_IMAGE" \
    --output ./image-rehearsal
```

Only the copies in `fixtures/` are edited. iSCPreboot staging creates
`SFR/proposed` in one APFS transaction and reads back the files. EAN staging
requires a valid directory and CRCs, one slot matching the recorded ticket,
valid generations and room for the replacements. For a multi-object
replacement the tool reads the existing bundle order from the copy. A list of
dictionary keys in BuildManifest does not reliably preserve that order.
Unknown positions or changed membership stop staging. It reads the new data back
before changing the copied header and rechecks the preserved slot.
`--swap-ean` exchanges slot keys on the copy when required by the plan.

`verify --bundle` rechecks the receipt, expected files, lengths and hashes.
`history --bundle` describes that rehearsal. `recover` requires a bundle
directory and provides read-only diagnostics for complete, altered or
interrupted copies. It never promotes or deletes files. Keep the original
images and retry into a new directory if needed.

## Storage discovery and isolation

Live inventory prefers Aurora's
[read-only sysfs ADT export](https://github.com/aurora-silicon/linux/blob/68bbf2afc50d83cce1a4edcc74c47e49a139ebd6/drivers/soc/apple/adt-sysfs.c).
If that file is absent, root can inspect the
[Aura reserved-memory ADT](https://github.com/aurora-silicon/aura/blob/92ffd525f23ceaca85fd1505dc7f3e64d79b5e5e/src/kboot.c#L15306-L15336)
through an already exposed, uniquely identified `phram` device. Only the
read-only MTD character alias is eligible. The parser reads headers and
selected storage, boot measurement and model properties, skipping unrelated
property values. It reports the SFR ticket comparison without exporting
the measurement.
It never loads a kernel module or copies the raw RAM tree to disk.

The populated ADT distinguishes SPI NOR firmware extents from ANS PCIe NAND
boot storage (type `0x0e`) and EAN (type `0x0d`). NVMe matching requires the
Apple driver, correct namespace ID and exact capacity. With the SFR ticket
present, the tool checks whether one IFW header matches its digest. It
reports only the key, generation and match result. `ean_ticket_match`
stays null if the comparison is unavailable or ambiguous. The physical
active slot remains unverified even with a unique match. A saved restore ADT
can contain empty NOR ranges. The Linux
[firmware partition can include factory data](https://github.com/aurora-silicon/linux/blob/67ccfe0d813c0ef840058ff01e3de6bc228f4f73/arch/arm64/boot/dts/apple/spi1-nvram.dtsi#L40-L54).
Do not infer a slot, an erase boundary or write permission from a partition
name, number of regions or total size. NAND descriptors are inspection
artifacts only.

Supplying an image, `--adt`, `--ean` or `--fixture-root` isolates the inventory
from live hardware. A snapshot reads `proc/device-tree` and `sys` relative to
that directory. Missing values stay unknown. See the
[offline ARM64 VM harness](../harness/vm/sysfw/README.md) for synthetic inputs,
fault checks and optional private restore fixtures.

## Exit codes and JSON

`--json` prints a single result. Check both the exit code and the relevant
fields. A successful rehearsal can return 3 or 4 because stage reports the
original inventory's version verdict, independently of `published`.

| Code | Meaning |
| --- | --- |
| 0 | Operation succeeded, requested comparison met, or bundle verified |
| 1 | Invalid input, failed integrity check, refusal or I/O error |
| 2 | Command usage or incompatible options |
| 3 | System below target or a newer catalog release is available |
| 4 | Insufficient evidence for the requested comparison |
| 5 | Conflicting evidence, pending proposal or inconsistent bundle during recovery inspection |
| 6 | Live installation disabled, with reasons in `open_live_commit_gates` |

## Linux interfaces checked on J313

For a J313AP running `linux-aurora 7.3.0.aurora24-1`, compare the installed
`include/uapi/linux/apple-sep.h` and `apple_sep_attest.h` under
`/usr/lib/modules/$(uname -r)/build` with the source commits below.
Both headers were byte-identical across these revisions and the
installed kernel at the time of this check.

| Kernel source | Revision inspected |
| --- | --- |
| [Omarchy package](https://github.com/omacom/omarchy-pkgs/blob/9b5f58f7bc3a5f524b4c1a98a42b6422ddc67cf4/pkgbuilds/linux-aurora/PKGBUILD#L45) | [851f20b4](https://github.com/omacom/linux-aurora/tree/851f20b4675bdf0f92da370c8677f3f823e43022/include/uapi/linux) |
| [Aurora Arch package](https://github.com/aurora-silicon/alarm-aurora/blob/3246b3ce65e691cc272bb3d3ff04124fc0fe6bfc/packages/linux-aurora/PKGBUILD) | [ec75a78e](https://github.com/aurora-silicon/linux/tree/ec75a78e48849ad98960676830301ac0a168686d/include/uapi/linux) |
| Omarchy integration | [c4e976e9](https://github.com/omacom/linux-aurora/blob/c4e976e9b98c7723307370ba1c06b31b85279383/include/uapi/linux/apple-sep.h) |
| Aurora main, initial comparison | [5a84cbb5](https://github.com/aurora-silicon/linux/blob/5a84cbb55949917838d2cb132d450c660f6b5e36/include/uapi/linux/apple-sep.h) |
| Aurora main, subsequent comparison | [3de40eb4](https://github.com/aurora-silicon/linux/tree/3de40eb4f0dacc8abe70c7a13f88267a069bbc6c/include/uapi/linux) |

Between the two Aurora main revisions, the SEP and PNON drivers, the Apple
NVMe driver, MTD and SPI paths, and the T8103 and SPI flash device tree
definitions were unchanged. The newer [Omarchy package definition](https://github.com/omacom/omarchy-pkgs/blob/c66be10253a88b4bb38da6786974f7fad014d0a3/pkgbuilds/linux-aurora/PKGBUILD)
still pinned the same Linux revision.

Aurora's [PNON driver](https://github.com/aurora-silicon/linux/blob/3de40eb4f0dacc8abe70c7a13f88267a069bbc6c/drivers/soc/apple/pnon.rs#L197-L225)
handles LocalPolicy transactions. The [Omarchy package interface](https://github.com/omacom/linux-aurora/blob/851f20b4675bdf0f92da370c8677f3f823e43022/drivers/soc/apple/pnon_dev.rs)
also exposes boot policy operations. Neither supplies fresh AP and SEP
nonces for an SFR transaction. On the inspected boot the driver was in
keystore-only mode with `/dev/sep-attest` present and no `/dev/sep-pnon`.
Changing that mode would still leave the SFR interface unaccounted for.
The firmware MTD partition is marked read-only. No atomic transaction
covering the SPI flash and ANS firmware namespace was found in these
drivers. Raw writable storage alone would not establish a safe update.

[Omarchy's firmware command](https://github.com/omacom/omarchy/blob/3ea055a040c9dc3ebec37f5dd8cba709b38cd486/bin/omarchy-update-firmware)
calls fwupd. No Apple SFR update provider or EFI system resource table
was found on this host. [Aurora's J313 qualification](https://github.com/aurora-silicon/aurora-installer/pull/332)
concerns the OS boot stub. The [whole-disk guide](https://github.com/aurora-silicon/aurora-installer/blob/fa373389cf91b1846fe53fe4f4742e6ab2dede1b/macOS/docs/whole-disk.md#L85)
separates startup firmware from system firmware after removing macOS.
These observations apply to the listed revisions. Check newer kernel
interfaces and device support before relying on them for another build.

## Safety boundary and open gates before live writes

[Apple's software update requirements](https://support.apple.com/guide/security/secf683e0b36/web)
include device-specific authorization and freshness. The
[original Aurora staging proposal](https://github.com/aurora-silicon/apfs/pull/166)
also identifies five outstanding requirements.

1. **M2a.** Establish the real storage transaction and rollback semantics for
   SPI NOR candidate headers and ANS boot snapshots.
2. **M2b.** Obtain and verify fresh AP and SEP authorization through a
   supported Linux interface.
3. **M2c.** Establish SFR promotion, SEP commit, policy renewal, peripheral
   updates and preservation of the existing startup and recovery paths.
4. **M3.** Review and validate narrowly scoped kernel interfaces for these
   operations.
5. **M5.** Prove physical fallback and recovery for each supported Mac before
   enabling a live write.

A VM can exercise failure handling and synthetic transitions. Physical boot
and fallback evidence remain independent requirements.
