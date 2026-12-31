#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Fetch the SFR boot files from a public Apple Mac software update.

Runs as the calling user. No installer code is executed and no disk image
is mounted. Only signed-object comparisons on the Mac can bind an update
to a device. The catalog, chunk tables and selected payloads are public.
"""

import argparse
import base64
import bisect
import contextlib
import fcntl
import hashlib
import http.client
import io
import json
import lzma
import os
from pathlib import Path
import plistlib
import re
import shutil
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET
import zipfile
import zlib

MIB = 1 << 20
CATALOG = ("https://swscan.apple.com/content/catalogs/others/index-"
           "27-26-15-14-13-12-10.16-10.15-10.14-10.13-10.12-10.11-10.10-"
           "10.9-mountainlion-lion-snowleopard-leopard.merged-1.sucatalog")
ASSET = "com_apple_MobileAsset_MacSoftwareUpdate"
PREFIX = "AssetData/boot/"
PRODUCT = "MacBookAir10,1"
CLASS = "j313ap"
SFR = "Customer Software Update"
METADATA = ["BuildManifest.plist", "SystemVersion.plist", "RestoreVersion.plist",
            "usr/standalone/bootcaches.plist"]


def require(condition, message):
    if not condition:
        raise ValueError(message)


class UniqueDict(dict):
    def __setitem__(self, key, value):
        require(key not in self, "duplicate plist key")
        super().__setitem__(key, value)


def plist(data):
    return plistlib.loads(data, dict_type=UniqueDict)


def bounded(start, length, total):
    require(0 <= start <= total and 0 <= length <= total - start, "extent outside container")


class Network:
    """No cookies, credentials, redirects, HTTP fallback or partial ranges."""
    def __init__(self):
        self.context = ssl.create_default_context()
        self.received = 0
        self.connection = None
        self.host = None

    def close(self):
        if self.connection:
            self.connection.close()
        self.connection = None

    def get(self, url, limit, span=None):
        parsed = urlsplit(url)
        require(url == CATALOG or
                (parsed.scheme == "https" and parsed.netloc == "swcdn.apple.com"
                 and re.fullmatch(r"/content/downloads/[A-Za-z0-9._/-]+", parsed.path)
                 and ".." not in parsed.path and not parsed.fragment and not parsed.query),
                "unsupported Apple software-update URL")
        require(0 < limit <= 32 * MIB, "download size exceeds limit")
        headers = {"User-Agent": "aurora-sysfw/1", "Accept-Encoding": "identity"}
        if span:
            start, size = span
            bounded(start, limit, size)
            end = start + limit - 1
            headers["Range"] = f"bytes={start}-{end}"
        for attempt in range(3):
            try:
                if not self.connection or self.host != parsed.hostname:
                    self.close()
                    self.host = parsed.hostname
                    self.connection = http.client.HTTPSConnection(
                        self.host, timeout=45, context=self.context)
                self.connection.request("GET", parsed.path, headers=headers)
                with self.connection.getresponse() as response:
                    if response.status in (429, 500, 502, 503, 504):
                        raise OSError(f"temporary HTTP status {response.status}")
                    require(response.status == (206 if span else 200),
                            f"unexpected HTTP status {response.status} from {self.host}")
                    require(response.getheader("Content-Encoding", "identity") == "identity",
                            "HTTP response was transformed")
                    if span:
                        require(response.getheader("Content-Range") ==
                                f"bytes {start}-{end}/{size}", "wrong HTTP byte range")
                    advertised = response.getheader("Content-Length")
                    if advertised is not None:
                        require(advertised.isdecimal() and 0 < int(advertised) <= limit
                                and (not span or int(advertised) == limit),
                                "wrong HTTP response length")
                    data = response.read(limit + 1)
                    self.received += len(data)
                    require(self.received <= 2048 * MIB, "transfer budget exceeded")
                    require(0 < len(data) <= limit, "empty or oversized HTTP response")
                    if ((span and len(data) != limit)
                            or (advertised is not None and len(data) != int(advertised))):
                        raise OSError("short HTTP response")
                    return data
            except (OSError, http.client.HTTPException):
                self.close()
                if attempt == 2:
                    raise
                time.sleep(1 << attempt)


def chunk_table(raw, total):
    # CNKL v1, SHA-256 chunk digests and a SHA-256 trailer. The trailer
    # checks consistency. HTTPS supplies origin authentication.
    require(len(raw) >= 68, "short integrity table")
    magic, n, version, method, trailer, reserved, count, start, end = struct.unpack_from(
        "<4sIBBBBQQQ", raw)
    require((magic, n, version, method, trailer, reserved, start) == (b"CNKL", 36, 1, 1, 2, 0, 36)
            and 1 <= count <= 8192 and end == start + 36 * count
            and len(raw) == end + 32 and hashlib.sha256(raw[:end]).digest() == raw[end:],
            "invalid software-update integrity table")
    offsets, pos = [], 0
    for length, digest in struct.iter_unpack("<I32s", raw[start:end]):
        require(0 < length <= 16 * MIB, "invalid integrity chunk size")
        offsets.append((pos, length, digest))
        pos += length
    require(pos == total, "integrity table does not cover the advertised package")
    return offsets


class CheckedPackage:
    """Cache only verified chunks in an anonymous temporary file."""
    def __init__(self, net, entry, scratch):
        self.net, self.scratch = net, scratch
        self.size, self.url = entry["Size"], entry["URL"]
        n = entry["IntegrityDataSize"]
        require(0 < self.size <= 64 << 30 and 0 < n <= MIB, "invalid package or table size")
        raw = net.get(entry["IntegrityDataURL"], n)
        require(len(raw) == n, "short integrity table")
        self.table = chunk_table(raw, self.size)
        self.starts = [v[0] for v in self.table]
        self.stored = {}
        self.table_hash = hashlib.sha256(raw).hexdigest()

    def read(self, pos, length):
        bounded(pos, length, self.size)
        require(length <= 32 * MIB, "oversized package read")
        result = bytearray()
        while length:
            i = bisect.bisect_right(self.starts, pos) - 1
            off, size, digest = self.table[i]
            if i not in self.stored:
                data = self.net.get(self.url, size, (off, self.size))
                require(hashlib.sha256(data).digest() == digest, "package chunk checksum mismatch")
                at = self.scratch.seek(0, 2)
                require(self.scratch.write(data) == size, "short chunk cache write")
                self.stored[i] = at
            count = min(length, off + size - pos)
            self.scratch.seek(self.stored[i] + pos - off)
            data = self.scratch.read(count)
            require(len(data) == count, "short chunk cache read")
            result.extend(data)
            length -= count
            pos += count
        return bytes(result)


def shared_support(pkg):
    magic, header, version, compressed, length, method = struct.unpack(
        ">4sHHQQI", pkg.read(0, 28))
    require((magic, header, version, method) == (b"xar!", 28, 1, 1)
            and 0 < compressed <= 4 * MIB and 0 < length <= 8 * MIB,
            "unsupported InstallAssistant XAR")
    table = pkg.read(header, compressed)
    heap = header + compressed
    decoder = zlib.decompressobj()
    xml = decoder.decompress(table, length + 1)
    require(len(xml) == length and decoder.eof and not decoder.unused_data
            and b"<!ENTITY" not in xml and b"<!DOCTYPE" not in xml,
            "invalid XAR table")
    toc = ET.fromstring(xml).find("toc")
    checksum = toc.find("checksum")
    require(checksum.get("style") == "sha1" and checksum.findtext("size") == "20"
            and pkg.read(heap + int(checksum.findtext("offset")), 20) ==
            hashlib.sha1(table).digest(), "invalid XAR table checksum")
    matches = [f for f in toc.findall("file") if f.findtext("name") == "SharedSupport.dmg"]
    require(len(matches) == 1, "missing or ambiguous SharedSupport.dmg")
    image = matches[0]
    start, size = int(image.findtext("data/offset")), int(image.findtext("data/size"))
    require(image.findtext("type") == "file" and start >= 20 and size >= 512
            and int(image.findtext("data/length")) == size
            and image.find("data/encoding").get("style") == "application/octet-stream",
            "unsupported SharedSupport encoding")
    bounded(heap + start, size, pkg.size)
    return heap + start, size


def mapped_read(read, extents, size, pos, length):
    """Read a logical run spanning stored and zero-filled extents."""
    bounded(pos, length, size)
    require(length <= 32 * MIB, "oversized image read")
    result = bytearray()
    for logical, offset, n in extents:
        a, b = max(pos, logical), min(pos + length, logical + n)
        if a < b:
            require(a == pos + len(result), "gap or overlap in image mapping")
            part = bytes(b - a) if offset is None else read(offset + a - logical, b - a)
            require(len(part) == b - a, "short image extent")
            result.extend(part)
    require(len(result) == length, "unmapped or overlapping image range")
    return bytes(result)


def hfs_partition(pkg):
    start, size = shared_support(pkg)
    trailer = pkg.read(start + size - 512, 512)
    require(struct.unpack_from(">4sII", trailer) == (b"koly", 4, 512), "unknown UDIF version")
    offset, length = struct.unpack_from(">QQ", trailer, 216)
    require(0 < length <= 4 * MIB and offset + length == size - 512,
            "unexpected UDIF resource layout")
    resources = plist(pkg.read(start + offset, length))
    tables = [r["Data"] for r in resources["resource-fork"]["blkx"]
              if "(Apple_HFS : " in r["Name"]]
    require(len(tables) == 1, "expected one HFS+ partition")
    table = tables[0]
    magic, version, _, sectors, base = struct.unpack_from(">4sIQQQ", table)
    count = struct.unpack_from(">I", table, 200)[0]
    require(magic == b"mish" and version == 1 and 1 < count <= 8192
            and len(table) == 204 + 40 * count and 0 < sectors <= (128 << 21),
            "invalid HFS+ block table")
    runs, cursor = [], 0
    for i, (kind, _, sector, n, source, stored) in enumerate(
            struct.iter_unpack(">IIQQQQ", table[204:])):
        require(sector == cursor, "noncontiguous HFS+ sector map")
        if i == count - 1:
            require(kind == 0xffffffff and n == 0 and cursor == sectors,
                    "unterminated HFS+ sector map")
            break
        require(kind in (0, 1, 2) and n and stored == (512 * n if kind == 1 else 0),
                "unsupported HFS+ sector encoding")
        if kind == 1:
            bounded(base + source, stored, offset)
        runs.append((512 * sector, start + base + source if kind == 1 else None, 512 * n))
        cursor += n
    return lambda pos, length: mapped_read(pkg.read, runs, sectors * 512, pos, length)


def hfs_fork(record, at, block, blocks):
    bounded(at, 80, len(record))
    size, _, allocated = struct.unpack_from(">QII", record, at)
    runs, pos, ended = [], 0, False
    for start, n in struct.iter_unpack(">II", record[at + 16:at + 80]):
        if not n:
            require(not start, "invalid empty HFS+ extent")
            ended = True
        else:
            require(not ended, "gaps in HFS+ extent list")
            bounded(start, n, blocks)
            require(not any(start * block < p + length and p < (start + n) * block
                            for _, p, length in runs), "overlapping HFS+ extents")
            runs.append((pos, start * block, n * block))
            pos += n * block
    require(0 < size <= pos == allocated * block,
            "invalid HFS+ fork or unsupported overflow tree")
    return size, runs


def ota_file(read, relative):
    # HFS+ volume header, catalog B-tree leaf records, and inline data
    # fork extents only. See Apple Technical Note TN1150. Never extract
    # HFS+ names into the host filesystem or follow links.
    require(re.fullmatch(ASSET + r"/[a-f0-9]{40}\.zip", relative), "unexpected asset name")
    header = read(1024, 512)
    block, blocks = struct.unpack_from(">II", header, 40)
    require(header[:4] == b"H+\x00\x04" and block == 4096 and blocks, "unsupported HFS+ volume")
    cat_size, runs = hfs_fork(header, 272, block, blocks)
    cat = lambda pos, n: mapped_read(read, runs, cat_size, pos, n)
    h = cat(0, 64)
    records, first, last, node_size = struct.unpack_from(">IIIH", h, 20)
    require(h[8] == 1 and node_size in (4096, 8192, 16384, 32768)
            and 0 < records <= 50000 and first and last, "invalid HFS+ catalog header")
    seen, folder_ids, assets = set(), [], []
    current, previous, remaining = first, 0, records
    while current:
        require(current not in seen and len(seen) < 1024, "invalid catalog leaf chain")
        seen.add(current)
        node = cat(node_size * current, node_size)
        nxt, back, kind, height, count = struct.unpack_from(">IIbbH", node)
        require(back == previous and kind == -1 and height == 1
                and 0 < count <= min(remaining, node_size // 12), "invalid catalog leaf")
        offsets = struct.unpack_from(f">{count+1}H", node, node_size - 2 * (count + 1))[::-1]
        require(14 <= offsets[0] and offsets[-1] <= node_size - 2 * (count + 1)
                and all(b - a >= 10 for a, b in zip(offsets, offsets[1:])),
                "invalid leaf offsets")
        for a, b in zip(offsets, offsets[1:]):
            rec = node[a:b]
            key_size, parent, name_len = struct.unpack_from(">HIH", rec)
            require(key_size == 6 + 2 * name_len and name_len <= 255 and key_size + 4 <= len(rec),
                    "invalid catalog key")
            name = rec[8:8 + 2 * name_len].decode("utf-16-be")
            body = rec[key_size + 2:]
            typ = struct.unpack_from(">H", body)[0]
            if typ == 1 and parent == 2 and name == ASSET:
                folder_ids.append(struct.unpack_from(">I", body, 8)[0])
            if typ == 2 and name == relative.split("/")[1]:
                mode = struct.unpack_from(">H", body, 42)[0]
                require(stat.S_ISREG(mode), "OTA asset is not a regular file")
                assets.append((parent, hfs_fork(body, 88, block, blocks)))
        previous, current, remaining = current, nxt, remaining - count
    require(previous == last and remaining == 0 and len(folder_ids) == len(assets) == 1
            and assets[0][0] == folder_ids[0], "missing or ambiguous Mac software update")
    size, extents = assets[0][1]
    return size, lambda pos, n: mapped_read(read, extents, size, pos, n)


class ZipSource(io.RawIOBase):
    def __init__(self, size, read):
        super().__init__()
        self.pos, self.size, self.fetch = 0, size, read

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=0):
        require(whence in (0, 1, 2), "unknown ZIP seek mode")
        pos = (0, self.pos, self.size)[whence] + offset
        bounded(pos, 0, self.size)
        self.pos = pos
        return pos

    def read(self, n=-1):
        remain = self.size - self.pos
        n = remain if n < 0 else min(n, remain)
        require(n <= 32 * MIB, "oversized ZIP range")
        data = self.fetch(self.pos, n)
        require(len(data) == n, "short ZIP range")
        self.pos += n
        return data


def release_matches(manifest, version, build):
    require((manifest["ProductVersion"], manifest["ProductBuildVersion"]) == (version, build)
            and PRODUCT in manifest["SupportedProductTypes"], "firmware release mismatch")
    matches = {}
    for identity in manifest["BuildIdentities"]:
        info = identity["Info"]
        if info["DeviceClass"] != CLASS or info.get("RestoreBehavior") != "Update":
            continue
        variant = info["Variant"]
        require(variant in (SFR, "macOS Customer Software Update") and variant not in matches,
                "unexpected or duplicate J313 update identity")
        require((int(identity["ApBoardID"], 0), int(identity["ApChipID"], 0),
                 int(identity["ApSecurityDomain"], 0)) == (0x26, 0x8103, 1)
                and identity["Ap,ProductType"] == PRODUCT and info["BuildNumber"] == build,
                "wrong J313 identity")
        entries = identity["Manifest"]
        if variant == SFR:
            require({"LLB", "ANS", "SEP"} <= entries.keys(), "missing SFR boot pair or SEP")
        else:
            require(not {"LLB", "ANS"} & entries.keys(), "ambiguous OS Update identity")
        matches[variant] = identity
    require(SFR in matches, "no matching J313 system firmware")
    return matches


def preflight(asset, version, build):
    require(asset["ContainsSFRContent"] is True and asset["SupportedDeviceModels"] == ["J313AP"],
            "wrong update class or missing SFR content")
    require(len(asset["PreflightBuildManifest"]) <= 8 * MIB, "oversize preflight manifest")
    compressed = base64.b64decode(asset["PreflightBuildManifest"], validate=True)
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=64 * MIB)
    raw = decoder.decompress(compressed, max_length=8 * MIB + 1)
    require(decoder.eof and not decoder.unused_data and len(raw) <= 8 * MIB,
            "invalid preflight manifest compression")
    return release_matches(plist(raw), version, build)


def choose_package(net, version, build):
    catalog = plist(net.get(CATALOG, 24 * MIB))
    # The merged catalog also lists Intel updates and older installers.
    # Only a board-specific preflight manifest determines eligibility.
    products = sorted(catalog["Products"].items(), key=lambda item: str(item[1].get("PostDate")),
                      reverse=True)
    for key, product in products:
        packages = product.get("Packages", [])
        info = [q for q in packages if q["URL"].endswith("/" + ASSET + ".plist")]
        installers = [q for q in packages if q["URL"].endswith("/InstallAssistant.pkg")]
        if not info or not installers or "IntegrityDataURL" not in info[0]:
            continue
        require(len(info) == len(installers) == 1, "ambiguous software update product")
        with tempfile.TemporaryFile() as cache:
            source = CheckedPackage(net, info[0], cache)
            require(source.size <= 16 * MIB, "oversized software update metadata")
            meta = plist(source.read(0, source.size))
        require(meta.get("AssetType") == ASSET.replace("_", "."), "unexpected MobileAsset type")
        assets = [a for a in meta["Assets"] if a.get("OSVersion") == version
                  and a.get("Build") == build and "J313AP" in a.get("SupportedDeviceModels", [])]
        if assets:
            require(len(assets) == 1, "ambiguous J313 preflight asset")
            asset = assets[0]
            return key, installers[0], asset["__RelativePath"], preflight(asset, version, build)
    raise ValueError(f"no J313 software update for {version} ({build}) in Apple's catalog")


def regular_member(z, name, limit):
    info = z.getinfo(name)
    require(not info.flag_bits & 1 and not info.is_dir()
            and stat.S_IFMT(info.external_attr >> 16) in (0, stat.S_IFREG)
            and info.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
            and 0 < info.file_size <= limit and 0 < info.compress_size <= limit + MIB,
            f"unsupported member {name}")
    return info


def read_member(z, name, limit):
    info = regular_member(z, name, limit)
    data = z.read(info)
    require(len(data) == info.file_size, "short update member")
    return data


def firmware_paths(entries):
    # Copy the complete set of available IM4P files including restore
    # variants. aurora-stub makes the final update role and tag selection.
    paths = set()
    for key, item in entries.items():
        name = item["Info"].get("Path")
        if not name or not (name.endswith((".im4p", ".trustcache", ".root_hash"))
                            or key in ("Baobab,TCON", "SE,UpdatePayload")
                            or key.startswith(("Timer,RTKitOS,", "Timer,RestoreRTKitOS,"))):
            continue
        require(name.startswith("Firmware/") and len(name) <= 512 and "\\" not in name
                and not any(ord(c) < 32 for c in name)
                and not set(name.split("/")) & {"", ".", ".."}, "unsafe firmware member")
        paths.add(name)
    require(0 < len(paths) <= 256 and len({s.casefold() for s in paths}) == len(paths),
            "invalid or conflicting firmware members")
    return paths


def restore_files(entries):
    # Only one fixed, explicitly named sibling of boot is allowed. Never
    # interpret the manifest's relative paths as host filesystem paths.
    ramdisk = "usr/standalone/update/ramdisk/arm64eSURamDisk.dmg"
    kernel = "kernelcache.release.mac13g"
    tree = entries["Ap,SystemVolumeCanonicalMetadata"]["Info"]["Path"]
    require(entries["RestoreRamDisk"]["Info"]["Path"] == "../" + ramdisk
            and entries["KernelCache"]["Info"]["Path"] == kernel
            and entries["RestoreKernelCache"]["Info"]["Path"] == kernel
            and re.fullmatch(r"Firmware/[0-9-]{1,64}\.dmg\.aea\.mtree", tree),
            "unsupported OTA restore layout")
    return [(PREFIX + kernel, 64 * MIB), (PREFIX + tree, 128 * MIB),
            ("AssetData/" + ramdisk, 512 * MIB)]


def copy_restore_file(source, target, name, limit):
    info = regular_member(source, name, limit)
    # A real ramdisk exceeds 350 MiB. Stream both inputs and outputs and
    # store these three members uncompressed for bounded ZIP range checks.
    with source.open(info) as reader, target.open(zipfile.ZipInfo(name), "w") as writer:
        count = 0
        while data := reader.read(MIB):
            count += len(data)
            require(count <= info.file_size, "oversized restore member")
            require(writer.write(data) == len(data), "short restore write")
        require(count == info.file_size, "short restore member")


def write_boot_archive(source, out, expected, version, build, include_ramdisk=False):
    with zipfile.ZipFile(source) as z, zipfile.ZipFile(
            out, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=1) as target:
        names = z.namelist()
        require(0 < len(names) <= 16384 and len(names) == len(set(names))
                and all(m.orig_filename == m.filename for m in z.infolist()),
                "empty or ambiguous update ZIP")
        raw = read_member(z, PREFIX + METADATA[0], 16 * MIB)
        actual = release_matches(plist(raw), version, build)
        require(actual == expected, "boot identities disagree with the Apple preflight manifest")
        # Sorting by member offset avoids unnecessary switching between ranges.
        selected = firmware_paths(actual[SFR]["Manifest"])
        names = sorted(selected.union(METADATA), key=lambda n: z.getinfo(PREFIX + n).header_offset)
        total = 0
        for name in names:
            full = PREFIX + name
            data = raw if name == METADATA[0] else read_member(
                z, full, MIB if name in METADATA else 32 * MIB)
            total += len(data)
            require(total <= 256 * MIB, "firmware subset too large")
            # Use stable timestamps and attributes. No installer paths,
            # executable permissions or symlinks are extracted to disk.
            target.writestr(zipfile.ZipInfo(full), data, compress_type=zipfile.ZIP_DEFLATED,
                            compresslevel=1)
        count = len(names)
        if include_ramdisk:
            for name, limit in restore_files(actual[SFR]["Manifest"]):
                copy_restore_file(z, target, name, limit)
                count += 1
        return count, hashlib.sha256(raw).hexdigest()


def download(path, version, build, include_ramdisk=False):
    with contextlib.closing(Network()) as net, tempfile.TemporaryFile(dir=path.parent) as scratch:
        product, entry, name, expected = choose_package(net, version, build)
        pkg = CheckedPackage(net, entry, scratch)
        file = ZipSource(*ota_file(hfs_partition(pkg), name))
        count, manifest = write_boot_archive(file, path, expected, version, build, include_ramdisk)
        return dict(apple_product_id=product, installer_bytes=pkg.size, network_bytes=net.received,
                    verified_chunks=len(pkg.stored), chunk_table_sha256=pkg.table_hash,
                    boot_manifest_sha256=manifest, members=count)


def regular(path, limit):
    st = path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and st.st_nlink == 1
            and 0 < st.st_size <= limit, "expected a private cache file")


def fingerprint(path):
    regular(path, 1024 * MIB)
    digest = hashlib.sha256()
    with path.open("rb") as f:
        while data := f.read(MIB):
            digest.update(data)
    return digest.hexdigest()


def validate(cli, path, version, build):
    # No supplied status, tickets, host devices or privileges. The unknown
    # installed-state verdict (4) is expected for an offline archive by itself.
    result = subprocess.run([str(cli), "sysfw", "stage", "--offline", "--dry-run", "--ipsw",
                             str(path), "--board-id", "38", "--chip-id", "33027",
                             "--device-class", CLASS, "--include-peripherals",
                             "--target", version, "--json"], capture_output=True, timeout=180)
    plan = json.loads(result.stdout)
    require(result.returncode == plan.get("exit_code") == 4
            and plan.get("ipsw_metadata") is True and plan.get("published") is False
            and plan.get("hardware_writes") is False and plan.get("installation_authorized") is False
            and plan.get("ipsw_version") == version and plan.get("ipsw_build") == build
            and plan.get("variant") == SFR and plan.get("device_class") == CLASS
            and plan["components"] and all(c["manifest_digest_ok"] for c in plan["components"]),
            plan.get("error", "aurora-stub refused the OTA firmware archive"))
    req = plan.get("ota_ticket_requirements", {})
    require(req.get("production_mode") is True and req.get("security_mode") is True
            and req.get("object_count") == len(plan["components"]) + len(plan["additional_ota_objects"])
            + len(req["manifest_sha384"]) + len(req["without_payload"]),
            "missing or inconsistent J313 OTA ticket requirements")
    return plan


def validate_scope(plan, include_ramdisk):
    checked = {"krnl", "rkrn", "rdsk", "msys"} & plan["additional_ota_objects"].keys()
    require(checked == ({"krnl", "rkrn", "rdsk", "msys"} if include_ramdisk else set()),
            "wrong OTA restore coverage")


def cache_entry(args):
    root = args.cache_dir.resolve() / "ota"
    require(re.fullmatch(r"[0-9]{1,3}(?:\.[0-9]{1,3}){1,3}", args.version)
            and re.fullmatch(r"[0-9]{1,3}[A-Z][0-9A-Za-z]{1,16}", args.build),
            "invalid requested firmware release")
    cli = args.cli.resolve(strict=True)
    suffix = "-ramdisk" if args.include_ramdisk else ""
    dest = root / f"j313ap-{args.version}-{args.build}{suffix}"
    if not args.offline:
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = root.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid() and not st.st_mode & 0o077,
            "OTA cache directory must be private")
    with contextlib.ExitStack() as stack:
        fd = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
        stack.callback(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX)
        hit = os.path.lexists(dest)
        if hit:
            st = dest.lstat()
            require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid()
                    and not st.st_mode & 0o077, "invalid release cache")
            path = dest / "firmware.zip"
            receipt = dest / "source.json"
            regular(receipt, 65536)
            info = json.loads(receipt.read_bytes())
            require(info["version"] == args.version and info["build"] == args.build
                    and info["sha256"] == fingerprint(path), "cached OTA release or hash differs")
            plan = validate(cli, path, args.version, args.build)
            validate_scope(plan, args.include_ramdisk)
        else:
            require(not args.offline, "no verified local OTA cache for this release")
            tmp = Path(tempfile.mkdtemp(prefix=".incoming-", dir=root))
            try:
                path = tmp / "firmware.zip"
                info = download(path, args.version, args.build, args.include_ramdisk)
                info.update(version=args.version, build=args.build, sha256=fingerprint(path))
                plan = validate(cli, path, args.version, args.build)
                validate_scope(plan, args.include_ramdisk)
                (tmp / "source.json").write_text(json.dumps(info, sort_keys=True) + "\n")
                os.rename(tmp, dest)
            finally:
                if tmp.exists():
                    shutil.rmtree(tmp)
    return dict(action="download", source="apple-ota-boot", product=PRODUCT,
                path=str(dest / "firmware.zip"), sha256=info["sha256"], cache_hit=hit,
                release=dict(version=args.version, build=args.build), provenance=info,
                manifest_checked=True, ramdisk_checked=args.include_ramdisk,
                required_ticket_objects=plan["ota_ticket_requirements"]["object_count"],
                payload_digests_checked=len(plan["components"]) + len(plan["additional_ota_objects"]),
                peripheral_checks=plan["peripheral_checks"], hardware_writes=False,
                installation_authorized=False, live_commit_ready=False, exit_code=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--build", required=True)
    parser.add_argument("--cache-dir", required=True, type=Path)
    parser.add_argument("--cli", type=Path)
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--include-ramdisk", action="store_true",
                        help="also verify the update ramdisk, kernel and system volume metadata")
    args = parser.parse_args()
    if args.cli is None:
        args.cli = Path(__file__).resolve().parents[3] / "target/release/aurora-stub"
    os.umask(0o077)
    try:
        require(os.geteuid() != 0, "run the download as an ordinary user")
        print(json.dumps(cache_entry(args), sort_keys=True, indent=2))
    except (ValueError, OSError, TypeError, KeyError, AttributeError, IndexError, RuntimeError,
            struct.error, plistlib.InvalidFileException, lzma.LZMAError, ET.ParseError,
            zipfile.BadZipFile, http.client.HTTPException, subprocess.SubprocessError,
            zlib.error, OverflowError, EOFError) as error:
        print(json.dumps(dict(action="error", exit_code=1, error=str(error), hardware_writes=False,
                              installation_authorized=False, live_commit_ready=False)))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
