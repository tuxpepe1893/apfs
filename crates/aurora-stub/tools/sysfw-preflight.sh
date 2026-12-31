#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# One Linux machine. No device writes, credentials, reboot or DFU. Exit 6
# after a complete rehearsal so callers cannot count this as installation.
set -euo pipefail
umask 077
usage() {
    echo "Run as an ordinary user with one of these forms" >&2
    echo "  $0 --latest [--ota] [--inspect-archive] [--reference-ota] [--include-ramdisk] [--apticket FILE] [--cli FILE] [--cache-dir DIR] [--output NEW_DIR] [--reference-ipsw FILE] [--offline-catalog FILE]" >&2
    echo "  $0 CLI ISC DISK VERSION BUILD CACHE NEW_DIRECTORY [INSTALLED_IPSW]" >&2
    exit 2
}
(( EUID != 0 )) || usage
latest=false
ota=false
reference_ota=false
include_ramdisk=false
archive=(--offline)
catalog=()
ticket=()
reference=
target=()
if [[ ${1:-} == --latest ]]; then
    shift
    latest=true
    cli=$(dirname "$(realpath -e -- "$0")")/../../../target/release/aurora-stub
    cache=${XDG_CACHE_HOME:-"$HOME/.cache"}/aurora-stub/ipsw
    out=$PWD/sysfw-preflight-$(date -u +%Y%m%dT%H%M%SZ)-$$
    declare -A seen=()
    while (( $# )); do
        case $1 in
            --inspect-archive|--ota|--reference-ota|--include-ramdisk)
                [[ ! ${seen[$1]+set} ]] || usage
                seen[$1]=1
                case $1 in
                    --inspect-archive) archive=("$1") ;;
                    --ota) ota=true ;;
                    --include-ramdisk) include_ramdisk=true ;;
                    --reference-ota) reference_ota=true ;;
                esac
                shift
                continue
                ;;
        esac
        (( $# >= 2 )) || usage
        [[ -n $1 && -n $2 ]] || usage
        case $1 in
            --cli) cli=$2 ;;
            --cache-dir) cache=$2 ;;
            --output) out=$2 ;;
            --reference-ipsw) reference=$2 ;;
            --apticket)
                [[ -f $2 && -r $2 && ! -L $2 ]] || usage
                ticket=(--apticket "$(realpath -e -- "$2")")
                ;;
            --offline-catalog) catalog=(--offline --catalog "$(realpath -e -- "$2")") ;;
            *) usage ;;
        esac
        [[ ! ${seen[$1]+set} ]] || usage
        seen[$1]=1
        shift 2
    done
    if $include_ramdisk && ! $ota && ! $reference_ota; then usage; fi
    if $reference_ota && [[ -n $reference ]]; then usage; fi
    if $ota && [[ ${archive[0]} == --inspect-archive ]] && ! $include_ramdisk; then usage; fi
    # A saved catalog forbids any public archive key-service requests.
    if (( ${#catalog[@]} )) && [[ ${archive[0]} == --inspect-archive ]]; then
        echo "--inspect-archive cannot fetch Apple archive keys with --offline-catalog" >&2
        usage
    fi
    # Match by Apple_APFS_ISC type, then verify the kernel parent and
    # controller. Never guess based on partition number or disk order.
    pair=$(lsblk --json --list -o KNAME,TYPE,PKNAME,PARTTYPE | jq -er '
        [.blockdevices[] | select(.type == "part" and .parttype == "69646961-6700-11aa-aa11-00306543ecac")] |
        if length == 1 then .[0] | [.kname,.pkname] | @tsv
        else error("Expected exactly one Apple iBoot System Container") end')
    read -r part parent <<<"$pair"
    [[ $parent =~ ^nvme[0-9]+n[0-9]+$ && $part =~ ^${parent}p[0-9]+$ ]] || usage
    [[ $(readlink -e "/sys/class/block/$parent/device/device/driver") == /sys/bus/platform/drivers/nvme-apple ]] ||
        { echo "The iBoot System Container is not on an Apple NVMe controller" >&2; exit 1; }
    isc=/dev/$part
    disk=/dev/$parent
else
    (( $# == 7 || $# == 8 )) || usage
    cli=$1
    isc=$2
    disk=$3
    version=$4
    build=$5
    cache=$6
    out=$7
    reference=${8:-}
    [[ $version =~ ^[0-9]+([.][0-9]+)+$ && $build =~ ^[0-9]+[A-Z][0-9A-Za-z]+$ ]] || usage
    target=(--target "$version")
fi
cli=$(realpath -e -- "$cli")
isc=$(realpath -e -- "$isc")
disk=$(realpath -e -- "$disk")
cache=$(realpath -m -- "$cache")
out=$(realpath -m -- "$out")
[[ -f $cli && -x $cli && -b $isc && -b $disk ]] || usage
[[ $(lsblk -ndo PKNAME "$isc") == "${disk##*/}" ]] || { echo "iSC does not belong to disk" >&2; exit 1; }
baseline=()
if [[ -n $reference ]]; then
    reference=$(realpath -e -- "$reference")
    [[ -f $reference ]] || usage
    baseline=(--reference-ipsw "$reference")
fi
mkdir -m 700 -- "$out"
trap 'echo "Preflight stopped. Inspect the partial results in $out" >&2' ERR

# Use sudo for the read-only device inspections only. Keep the network
# transfer, cache and rehearsal under the calling account.
live=(sudo -n -- "$cli" sysfw)
inputs=(--isc "$isc" --disk "$disk" --inspect-nor --json)
expect() {
    local wanted=$1 file=$2 rc=0
    shift 2
    "$@" >"$file" || rc=$?
    if [[ $rc != "$wanted" && ! ( $wanted == 0-or-3 && ( $rc == 0 || $rc == 3 ) ) ]] ||
        ! jq -e --argjson code "$rc" \
        '.exit_code == $code and .installation_authorized == false and .live_commit_ready == false' "$file" >/dev/null
    then
        jq -r '.error // .verdict // .action' "$file" >&2 || true
        echo "Unexpected result in $file (exit $rc, expected $wanted)" >&2
        return 1
    fi
}
expect 0-or-3 "$out/before.json" "${live[@]}" status "${inputs[@]}" --inspect-recovery "${target[@]}"
jq -e '.health.source == "live" and .recovery_container == true and .pending == false and
    .boot_sfr_ticket_match == true and .ean_crc_valid == true and .nor_inspection.sfr_sep_digest_checked == true and
    .nor_inspection.header_integrity_verified == true and .nor_inspection.highest_generation_matches_sfr == true and
    (.nor_inspection.records | length == 2 and all(.[]; .embedded_signature_checked == true and .pinned_t8103_profile_verified == true)) and
    (.recovery_inspection.records | map({version,build})) == .system_recovery and
    (.recovery_inspection.records | length > 0 and all(.[];
        .pinned_t8103_profile_verified == true and (.verified_objects|length) == 18 and
        .base_system_manifest_digest_checked == true and .base_system_root_matched == true and
        .base_system_release_matched == true)) and
    (.input_errors == {}) and .health.release != "fail"' "$out/before.json" >/dev/null
jq -r '.recovery_inspection.records[] | "Verified stored recovery files and sealed BaseSystem for \(.version) (\(.build))"' "$out/before.json"
board=$(jq -er '.board_id' "$out/before.json")
chip=$(jq -er '.chip_id' "$out/before.json")
current=$(jq -er '.sfr_current.version' "$out/before.json")
if $ota || $reference_ota; then
    jq -e '.board_id==38 and .chip_id==33027 and .product=="MacBookAir10,1" and
           .device_class=="j313ap"' "$out/before.json" >/dev/null
    if declare -F aurora_prepare_ota >/dev/null; then
        getter=(aurora_prepare_ota)
    else
        getter=("$(dirname "$(realpath -e -- "$0")")/sysfw_ota.py")
    fi
    getter+=(--cache-dir "$cache" --cli "$cli")
    if (( ${#catalog[@]} )); then getter+=(--offline); fi
    if $include_ramdisk; then getter+=(--include-ramdisk); fi
fi
if $reference_ota; then
    installed_build=$(jq -er '.sfr_current.build' "$out/before.json")
    echo "Checking Apple firmware update metadata for the installed $current ($installed_build)"
    expect 0 "$out/installed-source.json" "${getter[@]}" --version "$current" --build "$installed_build"
    reference=$(jq -er '.path' "$out/installed-source.json")
    baseline=(--reference-ipsw "$reference")
fi
# Summaries include only release identifiers, counts, public archive
# checks and unresolved issues. They contain no device ticket or nonce.
catalog_result() {
    local code=$1 state=$2
    jq -es --arg path "$out" --arg state "$state" --argjson code "$code" '
        {schema_version:1, action:"prepare", exit_code:$code, result:$state,
         output:$path, installed:.[0].sfr_current, catalog:(.[1].release|{version,build}),
         hardware_writes:false, live_commit_ready:false, installation_authorized:false,
         bundle_verified:false, open_live_commit_gates:[]}
    ' "$out"/{before,check}.json >"$out/summary.json"
}

if $latest; then
    expect 0-or-3 "$out/check.json" "$cli" sysfw check --current "$current" \
        --chip-id "$chip" --board-id "$board" "${catalog[@]}" --json
    version=$(jq -er '.release.version' "$out/check.json")
    build=$(jq -er '.release.build' "$out/check.json")
    if jq -e '.newer_available == false' "$out/check.json" >/dev/null; then
        if [[ $current != "$version" || $(jq -er '.sfr_current.build' "$out/before.json") != "$build" ]]; then
            catalog_result 4 catalog_mismatch
            echo "No newer release in the catalog and the listed build differs from SFR/current" >&2
            exit 4
        fi
        if [[ -n $reference ]]; then
            expect 0 "$out/installed.json" "${live[@]}" verify "${inputs[@]}" --include-fud \
                --offline --ipsw "$reference" --target "$version" --build "$build"
        fi
        if (( ${#ticket[@]} )); then
            catalog_result 4 ticket_not_checked
            echo "No newer candidate. The supplied ticket was not checked." >&2
            exit 4
        fi
        catalog_result 0 already_current
        echo "SFR/current already records the listed release $version ($build). No update performed. Results in $out."
        exit 0
    fi
    jq -e '.newer_available == true and .exit_code == 3' "$out/check.json" >/dev/null
else
    jq -e '.exit_code == 3' "$out/before.json" >/dev/null
fi
inputs+=(--target "$version")
expect 6 "$out/plan.json" "${live[@]}" plan --offline --isc "$isc" --disk "$disk" --target "$version" --json
jq -es '.[1].route == "linux-native" and .[1].plan_target_verdict == "below" and
    .[1].hardware_writes == false and .[1].sfr_current == .[0].sfr_current and
    .[1].boot_sfr_ticket_match == true' "$out"/{before,plan}.json >/dev/null
identity=(--include-peripherals --board-id "$board" --chip-id "$chip" --current "$current" --target "$version")
if $ota; then
    echo "Checking Apple firmware update for $version ($build) from $current"
    expect 0 "$out/download.json" "${getter[@]}" --version "$version" --build "$build"
    jq -es '.[1].source == "apple-ota-boot" and .[0].product == .[1].product and
        (.[0].release | {version,build}) == .[1].release' "$out"/{check,download}.json >/dev/null
else
    echo "Checking Apple restore image for $version ($build) from $current"
    expect 0 "$out/download.json" "$cli" sysfw download "${identity[@]}" "${catalog[@]}" --build "$build" --cache-dir "$cache" --json
fi
if $latest && ! $ota; then
    jq -es '.[0].release == .[1].release and .[0].product == .[1].product' "$out"/{check,download}.json >/dev/null
fi
if $ota && [[ ${archive[0]} == --inspect-archive ]]; then
    echo "Checking an independent full restore image of $version ($build) against Software Update"
    expect 0 "$out/restore-source.json" "$cli" sysfw download "${identity[@]}" --build "$build" --cache-dir "$cache" --json
    jq -es '.[0].release == .[1].release and .[0].product == .[1].product and
            .[1].manifest_checked == true' "$out"/{check,restore-source}.json >/dev/null
    restore=$(jq -er '.path' "$out/restore-source.json")
    archive+=(--restore-ipsw "$restore")
fi
image=$(jq -er '.path' "$out/download.json")
preview=("${live[@]}" upgrade --include-peripherals --dry-run --offline "${inputs[@]}"
         "${baseline[@]}" "${ticket[@]}" --build "$build" --ipsw "$image")
expect 6 "$out/preview.json" "${preview[@]}"
if [[ -n $reference ]]; then
    jq -e '
        .health.checks.booted_reference.status == "pass" and .health.release == "pass" and
        (.reference.reconstructed|length) == 3 and
        (.reference.identical_sfr_metadata|length) == 3 and
        all(.reference.identical_sfr_metadata[]; . == true) and
        .reference.differs_from_current_ticket == [] and .reference.missing_current_digest == [] and
        .reference.manifest_coverage.verified_payloads ==
            ((.reference.matches_current_ticket | length) + (.reference.manifest_coverage.additional_ota_objects | length)) and
        (.reference.manifest_coverage |
            .signed_objects == (.verified_payloads + (.manifest_only|length) + (.ambiguous|length) +
                                (.unmatched|length) + (.entries_without_digest|length)))
    ' "$out/preview.json" >/dev/null
    if $reference_ota; then
        jq -e '.reference |
            .ota_ticket_requirements.object_count == .manifest_coverage.signed_objects and
            .ota_ticket_requirements.without_payload == .manifest_coverage.entries_without_digest and
            (.ota_ticket_requirements.manifest_sha384|keys) == (.manifest_coverage.manifest_only|keys) and
            .manifest_coverage.unmatched == [] and .manifest_coverage.ambiguous == []' "$out/preview.json" >/dev/null
    fi
    echo "Verified the live boot manifest, IFW, NEFW, SEP and SFR metadata against $current"
    jq '.reference.manifest_coverage | .manifest_only |= length' "$out/preview.json"
fi
expect 4 "$out/stage.json" "$cli" sysfw stage --offline "${identity[@]}" --ipsw "$image" \
    --layout-from "$out/preview.json" "${ticket[@]}" --output "$out/bundle" --json
# Re-read hardware after publishing the unprivileged bundle. The report
# contains no raw ticket or restore data. Do not open the bundle under sudo.
if (( ${#ticket[@]} )); then
    expect 6 "$out/after.json" "${preview[@]}"
    jq -es '
        . as [$first,$stage,$last] |
        ($stage.artifacts|map(.path)) as $paths |
        $first.candidate == $last.candidate and
        $last.candidate.supplied_ticket_matches_device == true and
        $last.candidate.nonce_freshness_verified == false and
        $stage.ticket_digests_checked == true and
        $last.candidate.supplied_ticket_sha256 == $stage.supplied_ticket_sha256 and
        (($paths | index("ean/ifw-bundle.bin")) != null) and
        (($paths | index("ean/nefw-bundle.bin")) != null)
    ' "$out"/{preview,stage,after}.json >/dev/null
else
    expect 3 "$out/after.json" "${live[@]}" status "${inputs[@]}"
fi
expect 0 "$out/verify.json" "$cli" sysfw verify --bundle "$out/bundle" \
    --layout-from "$out/after.json" --ipsw "$image" "${archive[@]}" --include-peripherals --target "$version" --build "$build" --json
jq -es '
    . as [$before,$download,$preview,$stage,$verify,$after] |
    $before.reported_layout != null and $before.reported_layout == $preview.reported_layout and
    $preview.reported_layout == $stage.reported_layout and $stage.reported_layout == $after.reported_layout and
    $after.nor_inspection == $before.nor_inspection and $after.system_recovery == $before.system_recovery and
    $stage.storage_projection == $preview.candidate.storage_projection and
    $stage.storage_projection.personalized_fit == null and $stage.storage_projection.active_slot == null and
    $stage.boot_backend == "spi-nor" and $stage.nor_regions == $preview.candidate.nor_regions and
    $stage.nor_slot_model == $preview.candidate.nor_slot_model and $verify.layout_report_matched == true and
    $preview.boot_sfr_ticket_match == true and
    $before.sfr_current == $preview.sfr_current and $before.nor_inspection == $preview.nor_inspection and
    $before.system_recovery == $preview.system_recovery and
    $before.ifw_headers == $preview.ifw_headers and $before.product == $download.product and
    $download.manifest_checked == true and
    $download.payload_digests_checked == (($stage.components|length)+($stage.additional_ota_objects|length)) and
    $download.release.build == $stage.ipsw_build and $download.release.version == $stage.ipsw_version and
    $preview.candidate.components == $stage.components and $stage == $verify.plan and
    $preview.candidate.additional_ota_objects == $stage.additional_ota_objects and
    $preview.candidate.ota_ticket_requirements == $stage.ota_ticket_requirements and
    (if $download.source == "apple-ota-boot" then
        $stage.ota_ticket_requirements.object_count == $download.required_ticket_objects
    else $stage.ota_ticket_requirements == null end) and
    $stage.ipsw_metadata == true and $preview.candidate.declared_boot_paths == $stage.declared_boot_paths and
    $stage.peripheral_checks == $preview.candidate.peripheral_checks and
    $stage.peripheral_checks == $download.peripheral_checks and
    $stage.unselected_manifest_keys == $preview.candidate.unselected_manifest_keys and
    (($preview.candidate.storage_comparison.unmapped_tags - ($stage.declared_boot_paths|keys))|length) == 0 and
    $preview.candidate.nor_slot_model.payload_order == ["illb","ansf"] and
    $preview.candidate.nor_slot_model.slot_bytes == $before.nor_inspection.slot_bytes and
    $preview.candidate.nor_slot_model.restore_records_included == false and
    $preview.candidate.storage_comparison != null and $verify.artifacts_verified == true and
    $verify.source_artifacts_verified == ($stage.artifacts|length) and
    $stage.published == true and $stage.hardware_writes == false and $preview.hardware_writes == false
' "$out"/{before,download,preview,stage,verify,after}.json >/dev/null
if [[ ${archive[0]} == --inspect-archive ]]; then
    jq -e '.archive_inspection |
        .installation_authorized == false and .base_system_root_matched == true and
        .base_system_release_matched == true and
        (.decoded_image_bytes_sha384_checked|length) == 6 and
        .manifest_entries == ((.im4p_sha384|length) + (.timer_subfiles_sha384|length) +
                              (.decoded_image_bytes_sha384_checked|length) +
                              (.partial_package_checks|length) + (.no_file_or_digest|length))' "$out/verify.json" >/dev/null
    if $ota; then
        jq -e '.archive_inspection.ota_comparison as $cross |
            $cross.os_image_sha384_matched == true and $cross.installation_authorized == false and
            ($cross.different_restore_payloads - ["rdsk","rtsc"] | length) == 0 and
            $cross.shared_payloads + ($cross.different_restore_payloads | length) + 1 == $cross.checked_payloads and
            $cross.checked_payloads + (.plan.ota_ticket_requirements.without_payload|length) ==
              .plan.ota_ticket_requirements.object_count and
            $cross.manifest_entries_compared == .plan.ota_ticket_requirements.object_count + 7' "$out/verify.json" >/dev/null
    fi
    jq '.archive_inspection | .im4p_sha384 |= length' "$out/verify.json"
fi
jq -es --arg path "$out" '
    . as [$before,$preview,$verify,$download] |
    {schema_version:1, action:"prepare", exit_code:6, result:"prepared",
     output:$path, installed:$before.sfr_current, catalog:($download.release|{version,build}),
     hardware_writes:false, live_commit_ready:false, installation_authorized:false,
     bundle_verified:$verify.artifacts_verified, artifacts:$verify.source_artifacts_verified,
     bundle:($path+"/bundle"), expected_iboot:$preview.candidate.expected_iboot,
     checked_payloads:$download.payload_digests_checked,
     reference_coverage:($preview.reference.manifest_coverage |
       if . then {signed_objects,verified_payloads,manifest_only,
                  entries_without_digest,ambiguous,unmatched} else null end),
     ticket_matches_device:($preview.candidate.supplied_ticket_matches_device//false),
     nonce_freshness_verified:false,
     archive_comparison:($verify.archive_inspection.ota_comparison//null),
     open_live_commit_gates:$preview.open_live_commit_gates}
' "$out"/{before,preview,verify,download}.json >"$out/summary.json"
trap - ERR
jq '{installed, candidate: .candidate.ipsw_version, build: .candidate.ipsw_build,
    expected_iboot: .candidate.expected_iboot, checked: (.candidate.components|length),
    peripheral_checks: (.candidate.peripheral_checks|keys),
    unselected: (.candidate.unselected_manifest_keys|length),
    storage: .candidate.storage_comparison, projection: .candidate.storage_projection,
    paths: .candidate.declared_boot_paths,
    hardware_writes, open_live_commit_gates}' "$out/preview.json"
echo "Rehearsal verified in $out. Live installation is blocked."
exit 6
