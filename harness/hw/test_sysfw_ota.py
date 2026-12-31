#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Offline tests for the Linux Mac software-update reader."""

import base64
import copy
import hashlib
import io
import json
import lzma
from pathlib import Path
import plistlib
import stat
import struct
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import warnings
import zipfile

import sysfw_ota as ota


def table(*chunks):
    header = struct.pack("<4sIBBBBQQQ", b"CNKL", 36, 1, 1, 2, 0, len(chunks),
                         36, 36 + 36 * len(chunks))
    body = b"".join(struct.pack("<I32s", len(c), hashlib.sha256(c).digest()) for c in chunks)
    return header + body + hashlib.sha256(header + body).digest()


class Integrity(unittest.TestCase):
    def test_table_structure_and_complete_coverage(self):
        raw = table(b"abc", b"xyz0")
        self.assertEqual([t[:2] for t in ota.chunk_table(raw, 7)], [(0, 3), (3, 4)])
        for data, size in [(raw, 6), (raw, 8), (raw[:-1], 7), (raw + b"0", 7),
                           (bytes(12) + raw[12:], 7), (table(b""), 0), (table(), 0),
                           (raw[:-32] + bytes(32), 7)]:
            with self.assertRaises(ValueError):
                ota.chunk_table(data, size)

    def test_chunk_authentication_before_reuse(self):
        raw = table(b"abc", b"xyz0")
        net = Mock()
        net.get.side_effect = [raw, b"abc", b"xyz!", b"xyz0"]
        scratch = io.BytesIO()
        pkg = ota.CheckedPackage(net, dict(Size=7, URL="pkg", IntegrityDataSize=len(raw),
                                           IntegrityDataURL="table"), scratch)
        with self.assertRaisesRegex(ValueError, "checksum"):
            pkg.read(2, 5)
        self.assertEqual(scratch.getvalue(), b"abc")
        self.assertEqual(pkg.read(2, 4), b"cxyz")
        self.assertEqual(pkg.read(0, 7), b"abcxyz0")
        self.assertEqual(net.get.call_count, 4)
        self.assertEqual(pkg.read(7, 0), b"")
        for offset, n in [(5, 3), (-1, 1), (0, -1), (8, 0)]:
            with self.assertRaises(ValueError):
                pkg.read(offset, n)

    @patch("sysfw_ota.http.client.HTTPSConnection")
    def test_restricts_origin_status_length_and_content_range(self, connect):
        net = ota.Network()
        self.addCleanup(net.close)
        url = "https://swcdn.apple.com/content/downloads/test.pkg"
        for invalid in (url.replace("https:", "http:"), url + "?redirect=1",
                        url.replace("swcdn.", "other."), url + "/../other",
                        url.replace("swcdn.", "user@swcdn.")):
            with self.assertRaises(ValueError):
                net.get(invalid, 4)
        connect.assert_not_called()
        resp = connect.return_value.getresponse.return_value.__enter__.return_value
        resp.read.return_value = b"abcd"
        headers = {"Content-Range": "bytes 2-5/9", "Content-Length": "4"}
        for status, change in [(200, {}), (302, {}), (206, {"Content-Range": "bytes 0-3/9"}),
                               (206, {"Content-Length": "12"}), (206, {"Content-Encoding": "gzip"})]:
            resp.status, resp.getheader.side_effect = status, {**headers, **change}.get
            with self.assertRaises(ValueError):
                net.get(url, 4, (2, 9))
        resp.getheader.side_effect = headers.get
        self.assertEqual(net.get(url, 4, (2, 9)), b"abcd")
        request = connect.return_value.request.call_args
        self.assertEqual(request.kwargs["headers"]["Range"], "bytes=2-5")

    def test_rejects_ambiguous_metadata(self):
        xml = b"<plist><dict><key>k</key><true/><key>k</key><false/></dict></plist>"
        with self.assertRaisesRegex(ValueError, "duplicate"):
            ota.plist(xml)


class Filesystem(unittest.TestCase):
    def test_extent_contiguity_and_short_reads(self):
        read = lambda p, n: b"abcxyz"[p:p+n]
        runs = [(0, 1, 2), (2, None, 3), (5, 3, 2)]
        self.assertEqual(ota.mapped_read(read, runs, 7, 1, 5), b"c\0\0\0x")
        for bad in [[(0, 1, 3), (2, 3, 2), (5, None, 2)], [(0, 0, 7)], [(1, 0, 6)]]:
            with self.assertRaises(ValueError):
                ota.mapped_read(read, bad, 7, 0, 7)

    def test_fork_capacity_and_inline_extents(self):
        def fork(runs, size=17, count=3):
            header = struct.pack(">QII", size, 0, count)
            return (header + b"".join(struct.pack(">II", *r) for r in runs)).ljust(80, b"\0")
        ok = fork([(10, 1), (4, 2)])
        self.assertEqual(ota.hfs_fork(ok, 0, 8, 12), (17, [(0, 80, 8), (8, 32, 16)]))
        for bad in (ok[:-8], fork([(10, 3)]), fork([(4, 1), (4, 2)]),
                    fork([(2, 2), (0, 0), (9, 1)]), fork([(4, 3)], 25), fork([(4, 3)], 7, 4)):
            with self.assertRaises(ValueError):
                ota.hfs_fork(bad, 0, 8, 12)

    def test_unsupported_catalog_and_unexpected_names(self):
        read = Mock(return_value=bytes(512))
        for name in ("../update.zip", ota.ASSET + "/" + "x" * 40 + ".zip"):
            with self.assertRaisesRegex(ValueError, "asset name"):
                ota.ota_file(read, name)
        read.assert_not_called()
        with self.assertRaisesRegex(ValueError, "unsupported HFS"):
            ota.ota_file(read, ota.ASSET + "/" + "a" * 40 + ".zip")
        with self.assertRaises(ValueError):
            ota.shared_support(SimpleNamespace(read=lambda p, n: bytes(n)))

    def test_zip_source_bounds(self):
        src = ota.ZipSource(5, lambda p, n: b"abcde"[p:p+n])
        self.assertEqual(src.seek(-2, 2), 3)
        self.assertEqual(src.read(200), b"de")
        self.assertEqual(src.read(), b"")
        with self.assertRaises(ValueError):
            src.seek(-6, 1)
        with self.assertRaises(ValueError):
            src.seek(0, -1)
        with self.assertRaises(ValueError):
            ota.ZipSource(5, lambda p, n: b"").read()


class BootArchive(unittest.TestCase):
    def setUp(self):
        self.version, self.build = "27.3.1", "26C91"
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.out = Path(self.tmp.name) / "firmware.zip"
        self.identity = {
            "Info": dict(Variant=ota.SFR, RestoreBehavior="Update", DeviceClass=ota.CLASS,
                         BuildNumber=self.build),
            "Ap,ProductType": ota.PRODUCT, "ApBoardID": "0x26", "ApChipID": "0x8103",
            "ApSecurityDomain": "1",
            "Manifest": {k: {"Info": {"Path": f"Firmware/{k}.im4p"}}
                         for k in ("LLB", "ANS", "SEP")},
        }
        self.manifest = dict(ProductVersion=self.version, ProductBuildVersion=self.build,
                             SupportedProductTypes=[ota.PRODUCT], BuildIdentities=[self.identity])
        self.asset = dict(ContainsSFRContent=True, SupportedDeviceModels=["J313AP"],
                          PreflightBuildManifest=base64.b64encode(
                              lzma.compress(plistlib.dumps(self.manifest))).decode())
        self.expected = ota.preflight(self.asset, self.version, self.build)

    def source(self, symlink=False, duplicate=False):
        source = io.BytesIO()
        with zipfile.ZipFile(source, "w") as z:
            z.writestr(ota.PREFIX + ota.METADATA[0], plistlib.dumps(self.manifest))
            for name in ota.METADATA[1:]:
                z.writestr(ota.PREFIX + name, b"meta")
            for key in ("ANS", "LLB", "SEP"):
                info = zipfile.ZipInfo(ota.PREFIX + f"Firmware/{key}.im4p")
                if symlink:
                    info.external_attr = (stat.S_IFLNK | 0o777) << 16
                z.writestr(info, key.encode())
            z.writestr("AssetData/other", b"ignored")
            if duplicate:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", UserWarning)
                    z.writestr("AssetData/other", b"x")
        source.seek(0)
        return source

    def extract(self, **options):
        return ota.write_boot_archive(self.source(**options), self.out, self.expected,
                                      self.version, self.build)

    def test_only_exact_boot_prefix_and_firmware_members(self):
        count, digest = self.extract()
        self.assertEqual(count, 7)
        self.assertEqual(digest, hashlib.sha256(plistlib.dumps(self.manifest)).hexdigest())
        with zipfile.ZipFile(self.out) as z:
            self.assertTrue(all(n.startswith(ota.PREFIX) for n in z.namelist()))
            self.assertEqual(z.read(ota.PREFIX + "Firmware/ANS.im4p"), b"ANS")
        before = self.out.read_bytes()
        self.out.unlink()
        self.extract()
        self.assertEqual(before, self.out.read_bytes())

    def test_preflight_release_and_sfr_must_be_exact(self):
        for changes in [dict(ContainsSFRContent=False), dict(SupportedDeviceModels=["J314AP"]),
                        dict(PreflightBuildManifest="not base64"),
                        dict(PreflightBuildManifest=self.asset["PreflightBuildManifest"][:-4])]:
            with self.assertRaises((ValueError, lzma.LZMAError)):
                ota.preflight({**self.asset, **changes}, self.version, self.build)
        with self.assertRaises(ValueError):
            ota.preflight(self.asset, self.version, "26B131")
        identities = self.manifest["BuildIdentities"]
        os_only = copy.deepcopy(self.identity)
        os_only["Info"]["Variant"] = "macOS Customer Software Update"
        os_only["Manifest"] = {}
        identities.insert(0, os_only)
        self.assertIn(ota.SFR, ota.release_matches(self.manifest, self.version, self.build))
        for invalid in ([os_only], [self.identity] * 2, [os_only] * 2 + [self.identity],
                        [dict(self.identity, ApBoardID="0x27")], [dict(self.identity, Manifest={})]):
            with self.assertRaises(ValueError):
                ota.release_matches(dict(self.manifest, BuildIdentities=invalid),
                                    self.version, self.build)

    def test_manifest_disagreement_symlink_and_duplicates(self):
        for changes in [dict(symlink=True), dict(duplicate=True)]:
            with self.assertRaises(ValueError):
                self.extract(**changes)
            self.out.unlink(missing_ok=True)
        self.identity["Manifest"]["ANS"]["Digest"] = bytes(48)
        with self.assertRaisesRegex(ValueError, "disagree"):
            self.extract()

    def test_paths_do_not_escape_the_boot_directory(self):
        for name in ["Firmware/../x.im4p", "Firmware//sep.im4p", "/Firmware/x.im4p",
                     "Firmware/a\\b.im4p", "Firmware/./x.im4p", "Firmware/\0a.im4p"]:
            with self.assertRaises(ValueError):
                ota.firmware_paths({"LLB": {"Info": {"Path": name}}})
        with self.assertRaises(ValueError):
            ota.firmware_paths({k: {"Info": {"Path": f"Firmware/{k}.im4p"}}
                                for k in ("foo", "FOO")})


    def test_restore_layout_is_exact_and_literal(self):
        ramdisk = "usr/standalone/update/ramdisk/arm64eSURamDisk.dmg"
        kernel = "kernelcache.release.mac13g"
        tree = "Firmware/141-123-1.dmg.aea.mtree"
        names = {"KernelCache": kernel, "RestoreKernelCache": kernel,
                 "RestoreRamDisk": "../" + ramdisk, "Ap,SystemVolumeCanonicalMetadata": tree}
        entries = {key: {"Info": {"Path": path}} for key, path in names.items()}
        self.assertEqual([n for n, _ in ota.restore_files(entries)],
                         [ota.PREFIX + kernel, ota.PREFIX + tree, "AssetData/" + ramdisk])
        for key, path in names.items():
            bad = copy.deepcopy(entries)
            bad[key]["Info"]["Path"] = "../" + path
            with self.assertRaisesRegex(ValueError, "restore layout"):
                ota.restore_files(bad)
        plan = {"additional_ota_objects": dict.fromkeys(["rdsk", "krnl", "rkrn", "msys"])}
        ota.validate_scope(plan, True)
        with self.assertRaises(ValueError):
            ota.validate_scope(plan, False)
        del plan["additional_ota_objects"]["rdsk"]
        for scope in [True, False]:
            with self.assertRaises(ValueError):
                ota.validate_scope(plan, scope)

    def test_large_member_copied_in_bounded_reads(self):
        data = bytes(2 * ota.MIB + 1)
        source = io.BytesIO()
        with zipfile.ZipFile(source, "w") as z:
            z.writestr("restore", data, compress_type=zipfile.ZIP_DEFLATED)
        with zipfile.ZipFile(source) as z, zipfile.ZipFile(self.out, "x") as target:
            with self.assertRaisesRegex(ValueError, "unsupported member"):
                ota.copy_restore_file(z, target, "restore", len(data) - 1)
            ota.copy_restore_file(z, target, "restore", len(data))
        with zipfile.ZipFile(self.out) as z:
            self.assertEqual(z.getinfo("restore").compress_type, zipfile.ZIP_STORED)
            self.assertEqual(z.read("restore"), data)


class Cache(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.args = SimpleNamespace(cache_dir=self.root, cli=Path(__file__),
                                    offline=False, version="27.3.1", build="26C91", include_ramdisk=False)
        self.plan = dict(components=[dict(manifest_digest_ok=True)], peripheral_checks=[],
                         additional_ota_objects={"rtsc": {}},
                         ota_ticket_requirements=dict(object_count=2, production_mode=True,
                                                      security_mode=True, manifest_sha384={},
                                                      without_payload=[]))
        self.dest = self.root / "ota/j313ap-27.3.1-26C91"

    @staticmethod
    def download(path, version, build, include_ramdisk):
        path.write_bytes(b"firmware")
        return {"members": 1}

    def test_offline_miss_does_not_contact_network(self):
        with patch.object(ota, "download") as dl:
            self.args.offline = True
            with self.assertRaises((OSError, ValueError)):
                ota.cache_entry(self.args)
            dl.assert_not_called()
            self.assertFalse((self.root / "ota").exists())

    def test_validate_before_publish_and_revalidate_offline(self):
        with patch.object(ota, "download", side_effect=self.download) as dl, \
                patch.object(ota, "validate", return_value=self.plan) as check:
            self.assertFalse(ota.cache_entry(self.args)["cache_hit"])
            self.args.offline = True
            self.assertTrue(ota.cache_entry(self.args)["cache_hit"])
            self.assertEqual(check.call_count, 2)
            path = self.dest / "firmware.zip"
            path.write_bytes(b"tampered")
            with self.assertRaisesRegex(ValueError, "hash differs"):
                ota.cache_entry(self.args)
            path.unlink()
            path.symlink_to(self.dest / "source.json")
            with self.assertRaisesRegex(ValueError, "cache file"):
                ota.cache_entry(self.args)
            self.assertEqual(check.call_count, 2)
            self.assertEqual(dl.call_count, 1)

    def test_incomplete_download_and_refused_input_are_never_published(self):
        for error in [OSError("interrupted"), None]:
            dl = error or self.download
            with patch.object(ota, "download", side_effect=dl), \
                    patch.object(ota, "validate", side_effect=ValueError("invalid")):
                with self.assertRaises((OSError, ValueError)):
                    ota.cache_entry(self.args)
            self.assertFalse(self.dest.exists())
            self.assertEqual(list((self.root / "ota").iterdir()), [])

    @patch("sysfw_ota.subprocess.run")
    def test_requires_exact_offline_dry_run_verdict(self, run):
        ok = dict(exit_code=4, ipsw_metadata=True, published=False, hardware_writes=False,
                  installation_authorized=False, ipsw_version=self.args.version,
                  ipsw_build=self.args.build, variant=ota.SFR, device_class=ota.CLASS,
                  **self.plan)
        for change in [{}, dict(published=True), dict(hardware_writes=True), dict(components=[]),
                       dict(ota_ticket_requirements={}), dict(additional_ota_objects={}),
                       dict(ipsw_build="27A1"), dict(exit_code=0), dict(installation_authorized=True)]:
            run.return_value = SimpleNamespace(returncode=4, stdout=json.dumps({**ok, **change}))
            args = self.args.cli, self.dest, self.args.version, self.args.build
            if change:
                with self.assertRaises(ValueError):
                    ota.validate(*args)
            else:
                self.assertEqual(ota.validate(*args), ok)
                self.assertEqual(run.call_args.args[0][1:5], ["sysfw", "stage", "--offline", "--dry-run"])


if __name__ == "__main__":
    unittest.main()
