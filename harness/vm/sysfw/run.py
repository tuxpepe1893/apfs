#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Run the sysfw tests in a diskless, offline ARM64 Linux VM with 16 KiB pages."""

import argparse
import fcntl
import gzip
import hashlib
import io
import os
from pathlib import Path
import plistlib
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import zipfile

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE.parents[1] / "kvm"))
from guest import Archive, KERNEL_TROUBLE, libraries


def cached_update(archive):
    """Pair a saved J313 catalog with a tiny synthetic, unsigned cache entry."""
    product = "MacBookAir10,1"
    version, build = "27.3.1", "26C91"
    url = f"https://updates.cdn-apple.com/fixture/UniversalMac_{version}_{build}_Restore.ipsw"
    components = {}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as image:
        for name, tag in (("LLB", "illb"), ("ANS", "ansf"), ("SEP", "sepi"), ("ANE", "anef")):
            # Short DER sequence with three IA5 strings and a three-byte octet
            # string. The test payloads have the same size but different hashes.
            body = b"\x16\x04IM4P\x16\x04" + tag.encode() + b"\x16\x04test\x04\x03" + name.encode()
            payload = b"\x30" + bytes([len(body)]) + body
            path = f"Firmware/{name}.im4p"
            image.writestr(zipfile.ZipInfo(path), payload)
            components[name] = {
                "Info": {"Path": path, "Img4PayloadType": tag},
                "Digest": hashlib.sha384(payload).digest(),
            }
        components["ANS"]["Info"]["IsFirmwarePayload"] = True
        components["ANE"]["Info"]["IsFUDFirmware"] = True
        # The Timer digest covers rkos only. The restore entry goes first
        # and uses other bytes to catch selection by directory position.
        path = "Firmware/rt13m0/Release/ftab.bin"
        table = (bytes(32) + b"rkosftab" + struct.pack("<II", 2, 0)
                 + struct.pack("<4sIII", b"rrko", 80, 4, 0)
                 + struct.pack("<4sIII", b"rkos", 84, 4, 0) + b"old!new!")
        image.writestr(zipfile.ZipInfo(path), table)
        components["Timer,RTKitOS,1"] = {
            "Info": {"Path": path, "IsFTAB": True},
            "Digest": hashlib.sha384(b"new!").digest(),
        }
        identity = {
            "ApBoardID": "0x26", "ApChipID": "0x8103", "ApSecurityDomain": "0x1",
            "Info": {"DeviceClass": "j313ap", "RestoreBehavior": "Update",
                     "Variant": "Customer Upgrade Install (IPSW)", "BuildNumber": build},
            "Manifest": components,
        }
        image.writestr(zipfile.ZipInfo("BuildManifest.plist"), plistlib.dumps({
            "ProductVersion": version, "ProductBuildVersion": build,
            "SupportedProductTypes": [product], "BuildIdentities": [identity],
        }))
    data = buf.getvalue()
    # The catalog uses SHA-1 as a transport checksum. The guest also checks a
    # separate SHA-256 pin and the component digests in the manifest.
    checksum = hashlib.sha1(data, usedforsecurity=False).hexdigest()
    key = hashlib.sha256(f"{url}\n{checksum}".encode()).hexdigest()
    archive.file(f"cache/{key}.ipsw", data, 0o600)
    ids = {"637567235": product}  # Packed board/chip ID 0x26008103.
    release = {
        "ProductVersion": version, "BuildVersion": build,
        "FirmwareSHA1": checksum, "FirmwareURL": url,
    }
    models = {product: {build: {"Restore": release}}}
    archive.file("fixtures/catalog.plist", plistlib.dumps({
        "MobileDeviceProductTypes": {"DFU": ids, "Recovery": ids},
        "MobileDeviceSoftwareVersionsByVersion": {"1": {"MobileDeviceSoftwareVersions": models}},
    }))


def j313_adt(populated):
    """Recreate the storage-related fields of a J313 restore tree."""
    def node(name, children=(), **properties):
        props = {"name": name.encode() + b"\0", **properties}
        data = struct.pack("<II", len(props), len(children))
        for key, value in props.items():
            data += struct.pack("<32sI", key.encode(), len(value))
            data += value + bytes(-len(value) % 4)
        return data + b"".join(children)

    # The synthetic tree models the J313 firmware map without any chip
    # contents. Restore trees can have empty reg properties instead.
    parts = [node("firmware", reg=struct.pack("<6I", 0, 0x20000, 0x20000, 0x200000,
                                              0x220000, 0x200000) if populated else b"")]
    parts += [node(name, reg=struct.pack("<II", start, size) if populated else b"")
              for name, start, size in [("syscfg", 0x600000, 0x100000),
                                        ("anvram", 0x700000, 0x100000)]]
    spi = node("spi1", [node("spinor", parts)])
    ans = node("ans", namespaces=struct.pack("<9I", 1, 1, 0, 2, 8, 0x300, 3, 0xd, 0x8000))
    defaults = node("defaults", **{"ean-storage-present": b""})
    return node("device-tree", [defaults, node("arm-io", [spi, ans])],
                compatible=b"J313AP\0MacBookAir10,1\0AppleARM\0", **{"target-type": b"J313\0"})


def boot_snapshot(archive):
    """A synthetic Aura handoff, kept separate from QEMU's real /proc and /sys."""
    dt = "snapshot/proc/device-tree/"
    archive.file(dt + "compatible", b"apple,j313\0apple,t8103\0apple,arm-platform\0")
    for name in ("system-fw-version", "os-fw-version"):
        archive.file(dt + "chosen/aurora," + name, b"27.2\0")
    for name in ("iboot1-version", "iboot2-version"):
        archive.file(dt + "chosen/aurora," + name, b"mBoot-20457.41.3\0")
    # The Linux read-only partition includes factory data. The synthetic
    # firmware-only range in the populated ADT is intentionally smaller.
    for name, value in {"name": "firmware", "type": "nor", "size": "0x700000", "flags": "0"}.items():
        archive.file("snapshot/sys/class/mtd/mtd1/" + name, (value + "\n").encode())


def fixture(path, mib):
    limit = mib << 20
    if not stat.S_ISREG(path.lstat().st_mode):
        sys.exit(f"{path} must be a regular file")
    with open(path, "rb", opener=lambda p, f: os.open(p, f | os.O_NOFOLLOW | os.O_NONBLOCK)) as src:
        if not stat.S_ISREG(os.fstat(src.fileno()).st_mode):
            sys.exit(f"{path} changed before reading")
        data = src.read(limit + 1)
    if not 0 < len(data) <= limit:
        sys.exit(f"expected a nonempty fixture up to {mib} MiB at {path}")
    return data


def tool(name):
    path = shutil.which(name, path="/usr/bin:/usr/sbin:/bin:/sbin")
    if not path:
        sys.exit(f"missing required tool {name}")
    return path


def add_phram(command, work, memory_mib):
    """Expose one RAM page via the guest kernel's reserved-memory phram driver."""
    # QEMU virt RAM begins at 0x40000000. Reserve a page 128 MiB
    # below the end of RAM, above the kernel and initramfs.
    addr = f"{0x40000000 + ((memory_mib - 128) << 20):x}"
    dtb = work / "virt.dtb"
    phram = work / "phram.bin"
    # Dump the DTB for the exact same machine, accelerator and CPU.
    dump = command + ["-machine", "dumpdtb=" + str(dtb).replace(",", ",,")]
    subprocess.run(dump, stdin=subprocess.DEVNULL, check=True, timeout=30)
    parent = "/reserved-memory"
    node = f"{parent}/flash@{addr}"

    def put(path, name, kind, *values):
        subprocess.run([tool("fdtput"), "-p", "-t", kind, dtb, path, name, *values], check=True)

    put(parent, "#address-cells", "x", "2")
    put(parent, "#size-cells", "x", "2")
    put(parent, "ranges", "x")
    put(node, "compatible", "s", "phram")
    put(node, "label", "s", "adt")
    put(node, "reg", "x", "0", addr, "0", "4000")
    loader = f"loader,file={str(phram).replace(',', ',,')},addr=0x{addr},force-raw=on"
    command.extend(["-dtb", dtb, "-device", loader])


def build_initrd(path, args):
    # No host config, credentials, persistent storage or repository mount.
    tools = "bash cat chmod getconf grep jq mount openssl insmod swapon mkswap sleep sha256sum uname"
    programs = {name: tool(name) for name in tools.split()}
    programs.update({"aurora-stub": args.cli, "sysfw-tests": args.tests})
    archive = Archive()
    for name in ("dev", "proc", "sys", "tmp"):
        archive.directory(name)
    archive.symlink("bin", "usr/bin")
    archive.symlink("usr/bin/sh", "bash")
    for name, source in programs.items():
        archive.host(source, "usr/bin/" + name)
    for lib in libraries(programs.values()):
        archive.host(lib)
    # Query dependency paths only. The guest loads these modules into its own kernel.
    modules = []
    for driver in (["zram", "phram"] if args.phram else ["zram"]):
        deps = subprocess.check_output([tool("modprobe"), "--show-depends", driver], text=True)
        modules.extend(line.split()[1] for line in deps.splitlines() if line.startswith("insmod "))
    for i, source in enumerate(dict.fromkeys(modules)):
        archive.host(source, f"modules/{i:02d}-{Path(source).name}")
    cached_update(archive)
    archive.file("fixtures/j313.adt", j313_adt(False))
    populated = j313_adt(True)
    archive.file("fixtures/synthetic-nor.adt", populated)
    if args.phram:
        if len(populated) > 16384:
            sys.exit("synthetic ADT exceeds the reserved guest page")
        page = populated.ljust(16384, b"\0")
        (path.parent / "phram.bin").write_bytes(page)
        archive.file("phram.sha256", hashlib.sha256(page).hexdigest().encode())
    boot_snapshot(archive)
    if args.adt:
        archive.file("fixtures/restore.adt", fixture(args.adt, 16))
    if args.ipsw:
        archive.file("fixtures/restore.ipsw", fixture(args.ipsw, 48))
    if args.ota:
        archive.file("fixtures/ota.zip", fixture(args.ota, 64))
    archive.file("init", (HERE / "guest.sh").read_bytes(), 0o755)
    with gzip.open(path, "wb", compresslevel=1) as out:
        out.write(archive.finish())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", help="trusted ARM64 aurora-stub binary")
    parser.add_argument("tests", help="matching Rust test executable")
    parser.add_argument("--kernel", default="/boot/vmlinuz-" + os.uname().release,
                        help="16 KiB ARM64 Image matching the installed zram modules")
    parser.add_argument("--adt", type=Path, help="raw J313 restore ADT, up to 16 MiB")
    parser.add_argument("--ipsw", type=Path, help="reduced J313 Update archive, up to 48 MiB")
    parser.add_argument("--ota", type=Path, help="J313 Software Update boot ZIP, up to 64 MiB")
    parser.add_argument("--phram", action="store_true", help="expose the synthetic ADT in guest RAM")
    parser.add_argument("--tcg", action="store_true", help="use software emulation")
    args = parser.parse_args()
    if sys.platform != "linux" or os.uname().machine != "aarch64":
        parser.error("the initramfs requires an ARM64 Linux userspace")
    for path in (args.cli, args.tests, args.kernel):
        if not Path(path).is_file():
            parser.error(f"expected a regular file at {path}")
    accel, cpu = ("tcg", "max") if args.tcg else ("kvm", "host")
    with open(__file__, "rb") as lock, tempfile.TemporaryDirectory() as work:
        # One small guest at a time, including concurrent local invocations.
        fcntl.flock(lock, fcntl.LOCK_EX)
        image = Path(work) / "initrd.gz"
        build_initrd(image, args)
        # Preserve room for the initial rootfs and compressed initramfs
        # when a real OTA subset is present alongside the IPSW fixture.
        memory_mib = 1024 if args.ota else 640
        command = [
            "qemu-system-aarch64", "-machine", "virt,gic-version=3,highmem=off",
            "-accel", accel, "-cpu", cpu, "-m", f"{memory_mib}M", "-smp", "1",
            "-no-user-config", "-nodefaults", "-display", "none", "-monitor", "none",
            "-serial", "stdio", "-nic", "none", "-no-reboot",
            "-kernel", args.kernel, "-initrd", image,
            "-append", "console=ttyAMA0 rdinit=/init panic=-1 oops=panic loglevel=5",
        ]
        if args.phram:
            add_phram(command, image.parent, memory_mib)
        print(f"Booting QEMU virt ({accel}, cpu={cpu}) with {args.kernel}", flush=True)
        try:
            proc = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, timeout=600 if args.tcg else 180)
        except subprocess.TimeoutExpired as exc:
            print((exc.stdout or b"").decode(errors="replace"))
            sys.exit("sysfw VM timed out")
        log = proc.stdout.decode(errors="replace")
        print(log, end="")
        if proc.returncode or KERNEL_TROUBLE.search(log):
            sys.exit("QEMU or the guest kernel reported a failure")
        if log.splitlines().count("SYSFW_VM_PASS") != 1:
            sys.exit("sysfw VM did not complete all checks")


if __name__ == "__main__":
    main()
