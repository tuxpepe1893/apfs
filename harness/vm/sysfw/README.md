# Offline system firmware checks in an ARM64 VM

This opt-in Linux harness boots one disposable [QEMU virt](https://www.qemu.org/docs/master/system/arm/virt.html)
guest with one CPU, 640 MiB of RAM (1 GiB with `--ota`) and 16 KiB pages.
It passes no disks, host
devices, host directories or network interfaces. The guest uses compressed RAM
for temporary files. All test state disappears on poweroff.

The machine is a generic ARM board. KVM uses the host CPU and `--tcg` uses
QEMU's `max` CPU. The **M1 MacBook Air** identity lives in test inputs.
[Aurora's J313 device tree](https://github.com/aurora-silicon/linux/blob/67ccfe0d813c0ef840058ff01e3de6bc228f4f73/arch/arm64/boot/dts/apple/t8103-j313.dts#L10-L20)
identifies the T8103 platform. Apple's [restore catalog](https://mesu.apple.com/assets/macos/com_apple_macOSIPSW/com_apple_macOSIPSW.xml)
maps board `0x26` and chip `0x8103` to `MacBookAir10,1`. A compact restore device tree represents
empty flash ranges and a 128 MiB EAN namespace. A second synthetic tree models the observed J313
128 KiB directory and two 2 MiB firmware regions. It includes no flash contents.
The synthetic boot snapshot pairs Aura's 27.2 handoff with a read-only
[firmware partition containing factory data](https://github.com/aurora-silicon/linux/blob/67ccfe0d813c0ef840058ff01e3de6bc228f4f73/arch/arm64/boot/dts/apple/spi1-nvram.dtsi#L44-L52).

## What the guest checks

The guest runs the Rust tests matching `sysfw`, `image4::`, `upgrade_sfr`,
`pending_sfr` and `os_qualification` serially. It also checks the JSON output
and exit codes of all ten `sysfw` actions.

- A boot snapshot can identify a newer release and show a macOS update plan.
  Matching iBoot alone leaves the exact build unknown. Conflicting iBoot
  evidence must produce an inconsistent verdict. Live upgrade stays disabled.
- The harness generates an unsigned ZIP with a J313 Update manifest and four
  inert IM4P test payloads and a two-entry Timer FTAB. A saved catalog
  points at this private cache
  entry. Offline download must check the catalog checksum, SHA-256 pin and
  three core SHA-384 component digests. With `--include-fud` it must check
  the additional ANE payload. A wrong pin or same-version request fails.
  With `--include-peripherals` the guest also verifies selection of the
  Timer update object and rejects substitution of the restore object.
  Live NOR inspection rejects fixture inputs.
- A dry run with an output path must fail without creating the path.
  A separate rehearsal creates a bundle, checks its history and inspects
  recovery advice. Replacing a payload with different bytes of equal length
  must fail verification. Recovery advice must leave the damaged copy intact.

## Running the checks

Use an ARM64 Linux host with Python 3.9 or later, QEMU, KVM access, Bash, grep, jq,
getconf, coreutils, OpenSSL, util-linux, kmod and ldd. The readable ARM64
kernel Image must match the installed zram modules and support a 16 KiB
page size, PL011, initramfs, devtmpfs, tmpfs, swap and SysRq. The script
defaults to `/boot/vmlinuz-$(uname -r)`. Set `--kernel PATH` for another
location or `--tcg` to run without KVM.

From the repository root, use matching trusted build outputs. Ask Cargo for
the test executable path, which can vary with the toolchain and build profile.

```sh
cargo build --locked -p aurora-stub
tests=$(cargo test --locked -p aurora-stub --no-run --message-format=json |
    jq -r 'select(.reason == "compiler-artifact" and .profile.test and
        .target.name == "aurora-stub" and .executable != null) | .executable')
harness/vm/sysfw/run.py target/debug/aurora-stub "$tests"
```

Add `--phram` to exercise automatic ADT discovery. This option needs `fdtput`
from the Device Tree Compiler package and a guest kernel with MTD and
[`phram`](https://github.com/aurora-silicon/linux/blob/67ccfe0d813c0ef840058ff01e3de6bc228f4f73/Documentation/devicetree/bindings/reserved-memory/phram.yaml)
built in or available as matching modules. The harness reserves one 16 KiB
page in the guest device tree. [QEMU's loader](https://www.qemu.org/docs/master/system/generic-loader.html)
fills it exclusively with the synthetic J313 tree containing the modeled NOR
ranges. The guest checks that `sysfw status` prefers `/sys/firmware/apple/adt`
when present, then mounts an empty read-only tmpfs over that guest directory
to simulate a kernel that exposes only `/dev/mtdNro`. Both paths must identify
the 4,325,376 bytes of firmware extents and 128 MiB EAN namespace while leaving the installed
version unknown. The guest hashes the RAM device before and after the CLI checks.

Pass `--adt PATH` to check a raw J313 restore ADT up to 16 MiB. Pass
`--ipsw PATH` to preview a reduced J313 archive up to 48 MiB containing its
BuildManifest and required Update components. Pass `--ota PATH` to stage and
reopen a [J313 Software Update boot subset](../../../docs/sysfw-upgrade.md#firmware-from-mac-software-update)
up to 64 MiB. The guest also changes a recorded restore disk digest, updates
the local plan checksum and requires the independent source check to reject
the modified receipt. All three inputs are optional.
Keep vendor files outside the repository and omit device-specific tickets
and keys. The harness copies these files into the private initramfs.

Success requires unchanged input hashes, a guest completion marker, a clean
QEMU exit and no kernel fault in the console log. This verifies userspace
behavior. Apple personalization, Secure Enclave communication, physical flash,
boot activation and recovery remain outside the scope of this VM.
