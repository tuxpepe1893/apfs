#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# PID 1 in the private QEMU initramfs. Never run on the host.
set -euo pipefail
[[ $$ == 1 && -x /bin/sysfw-tests ]] || exit 1
export PATH=/bin HOME=/tmp LC_ALL=C
mount -t devtmpfs dev /dev
exec </dev/console >/dev/console 2>&1
mount -t proc proc /proc
mount -t sysfs sys /sys
read -r -d '' board </sys/firmware/devicetree/base/compatible
[[ $board == linux,dummy-virt ]]
# Give the guest serial console time to drain on failures as well as success.
trap 'sleep 0.25; echo o >/proc/sysrq-trigger; sleep 5' EXIT
trap 'echo "Guest check failed at line $LINENO"' ERR
arch=$(uname -m)
page=$(getconf PAGESIZE)
echo "Guest Linux $(uname -r) board=$board arch=$arch page_size=$page"
[[ $arch == aarch64 && $page == 16384 ]]
[[ -f /phram.sha256 || ! -e /sys/firmware/apple/adt ]]
for link in /sys/class/net/*; do [[ $link == /sys/class/net/lo ]]; done

# The stub preflight test makes several dense copies of 272 MiB files.
# Back tmpfs with compressed guest RAM and start reclaim before a copy stalls.
shopt -s nullglob
for module in /modules/*.ko*; do insmod "$module"; done
[[ $(</sys/block/zram0/disksize) == 0 ]]
echo 1536M >/sys/block/zram0/disksize
mkswap /dev/zram0
swapon /dev/zram0
echo 65536 >/proc/sys/vm/min_free_kbytes
echo 180 >/proc/sys/vm/swappiness
mount -t tmpfs -o size=1450M tmp /tmp
cd /tmp

filters=(sysfw plist:: image4:: upgrade_sfr pending_sfr os_qualification)
if ! sysfw-tests "${filters[@]}" --test-threads=1 >results 2>&1; then
    cat results
    exit 1
fi
grep -E '^test result: ok\. [1-9][0-9]* passed; 0 failed;' results
grep -q '^test sysfw::tests::' results
grep -q '^test sysfw::nor::tests::' results
grep -q '^test sysfw_stage::tests::' results
for filter in "${filters[@]}"; do grep -q "^test .*$filter" results; done

# Validate both the exit status and exactly one JSON document.
check_json() {
    local expected=$1 query=$2 rc=0
    shift 2
    aurora-stub sysfw "$@" --json >result.json || rc=$?
    echo "sysfw $* (exit $rc)"
    if [[ $rc != "$expected" ]] ||
        ! jq -es "length == 1 and (.[0] | ($query))" result.json >/dev/null; then
        cat result.json
        exit 1
    fi
}

chmod 0700 /cache
cache=(/cache/*.ipsw)
[[ ${#cache[@]} == 1 ]]
ipsw=${cache[0]}
sha256sum /fixtures/* "$ipsw" /snapshot/proc/device-tree/{compatible,chosen/*} \
    /snapshot/sys/class/mtd/mtd1/* >fixtures.sha256
status_query='.verdict == "unknown" and .live_commit_ready == false'
if [[ -f /phram.sha256 ]]; then
    # Identify the synthetic MTD by its kernel properties, never by a fixed
    # index. Read only the dedicated read-only character device.
    adt_ro=
    for mtd in /sys/class/mtd/mtd[0-9]*; do
        [[ $mtd =~ /mtd[0-9]+$ && $(<"$mtd/name") == adt ]] || continue
        read -r -d '' compatible <"$mtd/of_node/compatible"
        read -r -d '' label <"$mtd/of_node/label"
        [[ -z $adt_ro && $(<"$mtd/type") == ram && $compatible == phram && $label == adt ]]
        adt_ro="/dev/${mtd##*/}ro"
    done
    [[ -c $adt_ro ]]
    printf '%s  %s\n' "$(</phram.sha256)" "$adt_ro" >phram.sha256
    sha256sum --check phram.sha256
    cat phram.sha256 >>fixtures.sha256
    status_query+=' and .product == "MacBookAir10,1" and .device_class == "j313ap" and
        .boot_backend == "spi-nor" and .boot_region_bytes == 4325376 and
        .ean_nsid == 3 and .ean_bytes == 134217728'
    if [[ -e /sys/firmware/apple/adt ]]; then
        echo "Checking guest sysfs ADT precedence"
        check_json 4 "$status_query and .adt_source == \"sysfs\"" status
        # Model kernels that expose this same RAM page through MTD only.
        mount -t tmpfs -o ro,size=16k,mode=0555 empty /sys/firmware/apple
        [[ ! -e /sys/firmware/apple/adt ]]
    fi
    echo "Checking guest phram-ro ADT fallback"
    status_query+=' and .adt_source == "phram-ro"'
fi
check_json 4 "$status_query" status
check_json 6 '.live_commit_ready == false and (.open_live_commit_gates |
    type == "array" and length > 0)' upgrade

echo "M1 MacBook Air test inputs (J313AP, T8103)"
device=(--board-id 0x26 --chip-id 0x8103)
catalog=(--offline --catalog /fixtures/catalog.plist)
check_json 0 '.product == "MacBookAir10,1" and .releases[0].build == "26C91"' \
    list "${catalog[@]}" "${device[@]}"
for path in /fixtures/*.adt; do
    backend=unknown
    if [[ $path == /fixtures/synthetic-nor.adt ]]; then backend=spi-nor; fi
    check_json 4 ".product == \"MacBookAir10,1\" and .device_class == \"j313ap\" and
        .verdict == \"unknown\" and .live_commit_ready == false and
        .boot_backend == \"$backend\" and .ean_nsid == 3 and .ean_bytes == 134217728" \
        status --adt "$path"
done
snapshot=(--fixture-root /snapshot --adt /fixtures/synthetic-nor.adt)
check_json 2 '.action == "error" and (.error | contains("--inspect-nor"))' \
    status --fixture-root /snapshot --inspect-nor --isc /fixtures/j313.adt --disk /fixtures/j313.adt
check_json 2 '.action == "error" and (.error | contains("--inspect-recovery"))' \
    status --inspect-recovery --isc /fixtures/j313.adt --disk /fixtures/j313.adt
check_json 2 '.action == "error" and (.error | contains("--inspect-nor"))' \
    status --inspect-nor --inspect-recovery --fixture-root /snapshot --isc /fixtures/j313.adt --disk /fixtures/j313.adt
check_json 3 '.soc == "t8103" and .board == "j313" and .verdict == "below" and
    .installed == "27.2" and .boot_region_bytes == 4325376 and .nor_writable == false' \
    status "${snapshot[@]}" --target 27.3.1
check_json 6 '.route == "linux-native" and .hardware_writes == false and
    .plan_target == "27.3.1" and .plan_target_verdict == "below" and
    (.open_live_commit_gates[0] | contains("SPI NOR is read-only")) and
    all(.steps[]; (contains("DFU") or contains("macOS")) | not)' \
    plan "${snapshot[@]}" --target 27.3.1 --offline
check_json 0 '.route == "linux-native" and .steps == [] and .hardware_writes == false' \
    plan "${snapshot[@]}" --target 27.2 --route linux-native --offline
check_json 6 '.route == "linux-native" and .minimum_version_verdict == "meets" and
    .plan_target == "27.3.1" and .plan_target_verdict == "below"' \
    plan "${snapshot[@]}" --target 27.2 --ipsw "$ipsw" --offline
check_json 3 '.route == "dfu-update" and .verdict == "below"' \
    plan "${snapshot[@]}" --route dfu-update --target 27.3.1 --offline
check_json 3 '.route == "macos-update" and .verdict == "below" and (.steps | length > 0)' \
    plan "${snapshot[@]}" --route macos-update --target 27.3.1 --offline
# A matching iBoot and /chosen cannot establish an exact build without SFR.
observed=(verify "${snapshot[@]}" --target 27.2 --build 26B123)
check_json 2 '.action == "error" and (.error | contains("--inspect-nor"))' \
    "${observed[@]}" --ipsw "$ipsw" --offline
check_json 4 '.verdict == "unknown" and .health.source == "fixture" and
    .health.checks.iboot1.status == "pass" and .health.checks.sfr_build.status == "unknown"' \
    "${observed[@]}" --expected-iboot mBoot-20457.41.3
check_json 5 '.verdict == "inconsistent" and .health.checks.iboot1.status == "fail"' \
    "${observed[@]}" --expected-iboot mBoot-20457.61.4
check_json 3 '.newer_available == true and .installation_authorized == false' \
    check "${catalog[@]}" "${snapshot[@]}"
check_json 0 '.newer_available == false and .installation_authorized == false' \
    check "${catalog[@]}" "${device[@]}" --current 27.3.1

# This exercises download's full cache validation without network access.
pin=$(sha256sum "$ipsw")
pin=${pin%% *}
printf -v wrong_pin '%064d' 0
download=(download "${catalog[@]}" "${device[@]}" --cache-dir /cache)
check_json 0 '.reused == true and .manifest_checked == true and .payload_digests_checked == 3 and
    .sha256_pin_matched == true and .apple_signature_verified == false and
    .installation_authorized == false' "${download[@]}" --current 27.2.1 --sha256 "$pin"
[[ $(jq -r .path result.json) == "$ipsw" && $(jq -r .sha256 result.json) == "$pin" ]]
check_json 0 '.reused == true and .payload_digests_checked == 4' \
    "${download[@]}" --include-fud --current 27.2.1 --sha256 "$pin"
check_json 1 '.action == "error" and (.error | contains("SHA-256"))' \
    "${download[@]}" --current 27.2.1 --sha256 "$wrong_pin"
check_json 1 '.action == "error" and (.error | contains("strictly newer"))' \
    "${download[@]}" --current 27.3.1 --sha256 "$pin"

candidate=(upgrade --dry-run --offline --ipsw "$ipsw" "${snapshot[@]}" --target 27.3.1)
check_json 2 '.action == "error" and (.error | contains("--reference-ipsw"))' \
    "${candidate[@]}" --reference-ipsw "$ipsw"
check_json 6 '.hardware_writes == false and .candidate.published == false and
    .candidate.nor_slot_model.payload_order == ["illb","ansf"] and
    .candidate.nor_slot_model.slot_bytes == 2097152 and
    .candidate.ipsw_build == "26C91" and .candidate.device_class == "j313ap" and
    (.candidate.components | length == 3) and .live_commit_ready == false' "${candidate[@]}" --build 26C91
check_json 6 '.hardware_writes == false and .candidate.unselected_manifest_keys == ["Timer,RTKitOS,1"] and
    (.candidate.components | length == 4) and
    any(.candidate.components[]; .key == "ANE" and .role == "fud-im4p")' "${candidate[@]}" --include-fud
check_json 1 '.action == "error" and (.error | contains("requested release"))' "${candidate[@]}" --build 26C92

stage=(stage --offline --ipsw "$ipsw" --device-class j313ap "${device[@]}" --adt /fixtures/synthetic-nor.adt)
check_json 2 '.action == "error" and .exit_code == 2' "${stage[@]}" --dry-run --output /tmp/preview
[[ ! -e /tmp/preview && ! -L /tmp/preview ]]
bundle=/tmp/rehearsal
check_json 4 '.published == true and .live_commit_ready == false and
    .installation_authorized == false and (.components | length == 3) and
    .unselected_manifest_keys == ["ANE","Timer,RTKitOS,1"] and
    all(.components[]; .manifest_digest_ok == true and .ticket_digest_ok == false)' \
    "${stage[@]}" --output "$bundle"
check_json 0 '.artifacts_verified == true and .plan.ipsw_build == "26C91"' \
    verify --bundle "$bundle" --target 27.3.1 --build 26C91
check_json 0 '.source_artifacts_verified == (.plan.artifacts | length)' \
    verify --bundle "$bundle" --offline --ipsw "$ipsw"
check_json 2 '.action == "error"' verify --bundle "$bundle" --include-fud
check_json 2 '.action == "error"' verify --bundle "$bundle" --layout-from /dev/null
check_json 2 '.action == "error"' upgrade --dry-run --apticket /dev/null --ipsw "$ipsw" --include-fud
check_json 2 '.action == "error"' upgrade --dry-run --apticket /dev/null --ipsw "$ipsw" --inspect-nor --isc /dev/null --disk /dev/null
check_json 1 '.action == "error"' stage --layout-from /dev/null --current 27.2 --apticket /dev/null --ipsw "$ipsw" --include-fud "${device[@]}"
check_json 2 '.action == "error"' verify --layout-from /dev/null --ipsw "$ipsw"
check_json 2 '.action == "error"' "${stage[@]}" --layout-from /dev/null --current 27.2
check_json 1 '.action == "error"' verify --bundle "$bundle" --ipsw "$ipsw" --layout-from /dev/null
check_json 2 '.action == "error"' verify --bundle "$bundle" --ipsw https://invalid.example/image.ipsw
check_json 1 '.action == "error"' verify --bundle "$bundle" --include-fud --ipsw "$ipsw"
check_json 2 '.action == "error"' "${stage[@]}" --signer-sha256 "$wrong_pin"
check_json 1 '.action == "error" and (.error|contains("--signer-sha256"))' \
    verify --bundle "$bundle" --signer-sha256 "$wrong_pin"
check_json 0 '.artifacts_verified == true and .plan.device_class == "j313ap"' history --bundle "$bundle"
check_json 0 '.artifacts_verified == true and .recovery_performed == false' recover --bundle "$bundle"

check_json 4 '.published == true and (.components | length == 4)' \
    "${stage[@]}" --include-fud --output /tmp/expanded
check_json 0 '.artifacts_verified == true and (.plan.artifacts | length == 4)' \
    verify --bundle /tmp/expanded --ipsw "$ipsw" --include-fud
cat /tmp/expanded/payloads/SEP.im4p >/tmp/expanded/payloads/ANE.im4p
check_json 1 '.action == "error" and (.error | contains("checksum mismatch"))' verify --bundle /tmp/expanded

# Check the separate Timer subfile and refuse a same-size restore image.
check_json 0 '.peripheral_checks["Timer,RTKitOS,1"].checked == "rkos" and
    .peripheral_checks["Timer,RTKitOS,1"].whole_container_verified == false' \
    "${download[@]}" --include-peripherals --current 27.2.1 --sha256 "$pin"
check_json 6 '.candidate.unselected_manifest_keys == [] and .hardware_writes == false' \
    "${candidate[@]}" --include-peripherals
check_json 2 '.action == "error"' "${stage[@]}" --include-fud --include-peripherals
check_json 4 '.published == true and (.artifacts | length == 5)' \
    "${stage[@]}" --include-peripherals --output /tmp/peripherals
check_json 0 '.artifacts_verified == true and .source_artifacts_verified == 5' \
    verify --bundle /tmp/peripherals --offline --ipsw "$ipsw" --include-peripherals
check_json 2 '.action == "error" and (.error | contains("--inspect-archive"))' \
    verify --inspect-archive --ipsw "$ipsw" --bundle "$bundle"
check_json 1 '.action == "error" and (.error | contains("BaseSystem"))' \
    verify --inspect-archive --offline --ipsw "$ipsw" --include-peripherals --bundle /tmp/peripherals
timer=/tmp/peripherals/peripherals/Timer,RTKitOS,1.rkos
[[ $(<"$timer") == new! ]]
printf 'old!' >"$timer"
check_json 1 '.action == "error" and (.error | contains("checksum mismatch"))' verify --bundle /tmp/peripherals

# A same-size substitution must fail checksum validation. Recovery advice
# leaves the damaged copy intact for inspection.
cat "$bundle/payloads/SEP.im4p" >"$bundle/payloads/LLB.im4p"
sha256sum "$bundle"/payloads/* "$bundle"/stage-plan.* >damaged.sha256
check_json 1 '.action == "error" and (.error | contains("checksum mismatch"))' verify --bundle "$bundle"
check_json 5 '.artifacts_verified == false and .recovery_performed == false' recover --bundle "$bundle"
sha256sum --check damaged.sha256

if [[ -f /fixtures/restore.ipsw ]]; then
    adt=()
    if [[ -f /fixtures/restore.adt ]]; then adt=(--adt /fixtures/restore.adt); fi
    check_json 4 '.device_class == "j313ap" and .boot_backend == "unknown" and
        .board_id == "0x26" and .chip_id == "0x8103" and .live_commit_ready == false and
        .installation_authorized == false and .apple_signature_verified == false and
        (.ipsw_version | type == "string" and length > 0) and
        (.ipsw_build | type == "string" and length > 0) and
        (.components | type == "array" and length > 0)' \
        stage --dry-run --ipsw /fixtures/restore.ipsw --device-class j313ap "${device[@]}" "${adt[@]}"
    jq -Mc '{ipsw_version,ipsw_build,components:(.components | length)}' result.json
    check_json 4 '.nor_slot_model.payload_order == ["illb","ansf"] and
        .nor_slot_model.restore_records_included == false and .nor_slot_model.personalized_fit == null' \
        stage --dry-run --ipsw /fixtures/restore.ipsw --device-class j313ap "${device[@]}" --adt /fixtures/synthetic-nor.adt
fi
if [[ -f /fixtures/ota.zip ]]; then
    # Optional real J313 boot subset. Check in guest RAM, with no network
    # and no Apple signing service or hardware attached.
    ota=/tmp/software-update
    from_ota=(--offline --ipsw /fixtures/ota.zip --include-peripherals)
    check_json 4 '.published == true and .hardware_writes == false and
        .installation_authorized == false and .ipsw_metadata == true and
        .variant == "Customer Software Update" and
        .ota_ticket_requirements.production_mode == true and
        .ota_ticket_requirements.security_mode == true and
        .ota_ticket_requirements.without_payload == ["ftap","ftsp","rfta","rfts"] and
        (.ota_ticket_requirements.manifest_sha384 | keys) == ["krnl","msys","rdsk","rkrn","rosi"] and
        .additional_ota_objects.rtsc.key == "RestoreTrustCache" and
        .ota_ticket_requirements.object_count ==
          ((.components|length) + (.additional_ota_objects|length) + 9)' \
        stage "${from_ota[@]}" --device-class j313ap "${device[@]}" --output "$ota"
    jq -Mc '{ipsw_version,ipsw_build,objects:.ota_ticket_requirements.object_count}' result.json
    check_json 0 '.artifacts_verified == true and .source_artifacts_verified == (.plan.artifacts|length)' \
        verify --bundle "$ota" "${from_ota[@]}"
    # A locally regenerated checksum cannot establish the vendor's digest.
    plan=$ota/stage-plan.json
    jq -c '.ota_ticket_requirements.manifest_sha384.rdsk = ("00" * 48)' "$plan" >altered.json
    cat altered.json >"$plan"
    read -r digest _ <<<"$(sha256sum "$plan")"
    printf '%s' "$digest" >"$ota/stage-plan.sha256"
    check_json 1 '.action == "error" and (.error | contains("ota_ticket_requirements"))' \
        verify --bundle "$ota" "${from_ota[@]}"
fi
sha256sum --check fixtures.sha256
echo SYSFW_VM_PASS
