#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# One Linux machine. No device writes, credentials, reboot or DFU. Exit 6
# after a complete rehearsal so callers cannot count this as installation.
set -euo pipefail
umask 077
if [[ ( $# != 7 && $# != 8 ) || $EUID == 0 ]]; then
    echo "Run as an ordinary user: $0 CLI ISC DISK VERSION BUILD CACHE NEW_DIRECTORY [INSTALLED_IPSW]" >&2
    exit 2
fi
cli=$(realpath -e -- "$1")
isc=$(realpath -e -- "$2")
disk=$(realpath -e -- "$3")
version=$4
build=$5
cache=$(realpath -m -- "$6")
out=$(realpath -m -- "$7")
[[ -x $cli && -b $isc && -b $disk && $version =~ ^[0-9]+([.][0-9]+)+$ && $build =~ ^[0-9]+[A-Z][0-9A-Za-z]+$ ]] || exit 2
[[ $(lsblk -ndo PKNAME "$isc") == "${disk##*/}" ]] || { echo "iSC does not belong to disk" >&2; exit 1; }
mkdir -m 700 -- "$out"
trap 'echo "Preflight stopped. Inspect the partial results in $out" >&2' ERR

# Use sudo for the read-only device inspections only. Keep the network
# transfer, cache and rehearsal under the calling account.
live=(sudo -n -- "$cli" sysfw)
inputs=(--isc "$isc" --disk "$disk" --inspect-nor --target "$version" --json)
expect() {
    local wanted=$1 file=$2 rc=0
    shift 2
    "$@" >"$file" || rc=$?
    if [[ $rc != "$wanted" ]] || ! jq -e --argjson code "$wanted" \
        '.exit_code == $code and .installation_authorized == false and .live_commit_ready == false' "$file" >/dev/null
    then
        jq -r '.error // .verdict // .action' "$file" >&2 || true
        echo "Unexpected result in $file (exit $rc, expected $wanted)" >&2
        return 1
    fi
}
expect 3 "$out/before.json" "${live[@]}" status "${inputs[@]}"
jq -e '.health.source == "live" and .recovery_container == true and .pending == false and
    .ean_crc_valid == true and .nor_inspection.sfr_sep_digest_checked == true and
    (.nor_inspection.records | length == 2 and all(.[]; .embedded_signature_checked == true)) and
    (.input_errors == {}) and .health.release != "fail"' "$out/before.json" >/dev/null
board=$(jq -er '.board_id' "$out/before.json")
chip=$(jq -er '.chip_id' "$out/before.json")
current=$(jq -er '.sfr_current.version' "$out/before.json")
if (( $# == 8 )); then
    reference=$(realpath -e -- "$8")
    installed_build=$(jq -er '.sfr_current.build' "$out/before.json")
    [[ -f $reference ]]
    rc=0
    "${live[@]}" verify --isc "$isc" --disk "$disk" --inspect-nor --offline --include-fud \
        --target "$current" --build "$installed_build" --ipsw "$reference" --json \
        >"$out/reference.json" || rc=$?
    [[ $rc == 0 || $rc == 4 ]]
    jq -es --argjson code "$rc" '
        . as [$before,$ref] | $ref.exit_code == $code and
        $ref.sfr_current == $before.sfr_current and $ref.nor_inspection == $before.nor_inspection and
        $ref.installation_authorized == false and $ref.live_commit_ready == false and
        ($ref.reference.reconstructed|length) == 3 and
        ($ref.reference.identical_sfr_metadata|length) == 3 and
        all($ref.reference.identical_sfr_metadata[]; . == true) and
        $ref.reference.differs_from_current_ticket == [] and $ref.reference.missing_current_digest == []
    ' "$out/before.json" "$out/reference.json" >/dev/null
    echo "Verified installed IFW, NEFW, SEP and SFR metadata against $current ($installed_build)"
fi
identity=(--include-peripherals --board-id "$board" --chip-id "$chip" --current "$current" --target "$version")
echo "Checking Apple restore image for $version ($build) from $current"
expect 0 "$out/download.json" "$cli" sysfw download "${identity[@]}" --build "$build" --cache-dir "$cache" --json
image=$(jq -er '.path' "$out/download.json")
expect 6 "$out/preview.json" "${live[@]}" upgrade --include-peripherals --dry-run --offline "${inputs[@]}" --build "$build" --ipsw "$image"
expect 4 "$out/stage.json" "$cli" sysfw stage --offline "${identity[@]}" --ipsw "$image" --output "$out/bundle" --json
expect 0 "$out/verify.json" "$cli" sysfw verify --bundle "$out/bundle" --json
jq -es '
    . as [$before,$download,$preview,$stage,$verify] |
    $before.sfr_current == $preview.sfr_current and $before.nor_inspection == $preview.nor_inspection and
    $before.ifw_headers == $preview.ifw_headers and $before.product == $download.product and
    $download.manifest_checked == true and $download.payload_digests_checked == ($stage.components|length) and
    $download.release.build == $stage.ipsw_build and $download.release.version == $stage.ipsw_version and
    $preview.candidate.components == $stage.components and $stage == $verify.plan and
    $stage.ipsw_metadata == true and $preview.candidate.declared_boot_paths == $stage.declared_boot_paths and
    $stage.peripheral_checks == $preview.candidate.peripheral_checks and
    $stage.peripheral_checks == $download.peripheral_checks and
    $stage.unselected_manifest_keys == $preview.candidate.unselected_manifest_keys and
    (($preview.candidate.storage_comparison.unmapped_tags - ($stage.declared_boot_paths|keys))|length) == 0 and
    $preview.candidate.storage_comparison != null and $verify.artifacts_verified == true and
    $stage.published == true and $stage.hardware_writes == false and $preview.hardware_writes == false
' "$out"/{before,download,preview,stage,verify}.json >/dev/null
trap - ERR
jq '{installed, candidate: .candidate.ipsw_version, build: .candidate.ipsw_build,
    expected_iboot: .candidate.expected_iboot, checked: (.candidate.components|length),
    peripheral_checks: (.candidate.peripheral_checks|keys),
    unselected: (.candidate.unselected_manifest_keys|length),
    storage: .candidate.storage_comparison, paths: .candidate.declared_boot_paths,
    hardware_writes, open_live_commit_gates}' "$out/preview.json"
echo "Rehearsal verified in $out. Live installation is blocked."
exit 6
