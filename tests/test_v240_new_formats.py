"""Unit & E2E tests for NSM Recovery Hub v2.4.0 engines (ISO, APK v1+v2, PyInstaller EXE, HEIC, 7z EOF header, WMV/AVI/MKV)."""

from __future__ import annotations

import io
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest
import zipfile
import zlib

from PIL import Image

from app.config import should_skip_nas_dir
from app.engines import recover_and_verify_file
from app.engines.apk_signer import verify_apk_v2_signature
from app.engines.exe_engine import probe_exe_salvage_kind
from app.harr import (
    UnrecoverableFormatError,
    classify_extension,
    parse_harr_footer_file,
)


def _make_harr_nsm(raw_payload: bytes, ext: str, enc_len: int = 4096) -> bytes:
    """Wrap raw_payload into a valid HARR v0x15 .nsm binary with first enc_len bytes scrambled."""
    orig_size = len(raw_payload)
    buf = bytearray(raw_payload)
    n_scr = min(enc_len, orig_size)
    for i in range(n_scr):
        buf[i] = (buf[i] ^ 0xA5 ^ (i & 0xFF)) & 0xFF
    ext_b = ext.encode("ascii")
    footer = (
        ext_b
        + bytes([len(ext_b)])
        + b"HARR"
        + bytes([0x15])
        + bytes(range(24))
        + struct.pack(">QII", orig_size, enc_len, 0)
        + b"HARR"
    )
    return bytes(buf) + footer


class TestV240NewFormats(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="nsm_v240_test_")
        self.tmp = Path(self._td.name)

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_config_skips_immich_encoded_video(self) -> None:
        self.assertTrue(should_skip_nas_dir("encoded-video", "/nas/volume1/immich_data/library/encoded-video"))
        self.assertTrue(should_skip_nas_dir("thumbs", "/nas/volume1/immich_data/library/thumbs"))
        self.assertFalse(should_skip_nas_dir("MOVIE", "/nas/volume1/MOVIE"))

    def test_harr_v240_classifications(self) -> None:
        self.assertEqual(classify_extension(".iso"), "iso")
        self.assertEqual(classify_extension(".apk"), "archive")
        self.assertEqual(classify_extension(".heic"), "heic")
        self.assertEqual(classify_extension(".heif"), "heic")
        self.assertEqual(classify_extension(".exe"), "exe")

    def test_apk_v1_v2_resign_and_critical_guard(self) -> None:
        # Case 1: Only non-essential metadata sits in <4KB; AndroidManifest.xml & classes.dex sit past 4KB
        good_apk_raw = io.BytesIO()
        with zipfile.ZipFile(good_apk_raw, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr("META-INF/com/android/build/gradle/app-metadata.properties", b"x" * 4500)
            zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + b"MANIFEST_DATA" * 100)
            zf.writestr("classes.dex", b"dex\n035\x00" + b"DEX_BYTECODE" * 200)
            zf.writestr("resources.arsc", b"\x02\x00\x0c\x00" + b"RES_TABLE" * 50)
            zf.writestr("lib/arm64-v8a/libdemo.so", b"\x7fELF" + b"\x00" * 1024)

        nsm_good = self.tmp / "good_app.nsm"
        nsm_good.write_bytes(_make_harr_nsm(good_apk_raw.getvalue(), ".apk", enc_len=4096))
        harr_good = parse_harr_footer_file(nsm_good)
        self.assertTrue(harr_good.recoverable)

        out_good = self.tmp / "good_app.apk"
        method, ver = recover_and_verify_file(str(nsm_good), str(out_good), harr_good)
        self.assertTrue(method.startswith("apk_resigned_v1v2"))
        self.assertTrue(ver["ok"])
        self.assertTrue(out_good.is_file())
        v2_check = verify_apk_v2_signature(str(out_good))
        self.assertTrue(v2_check["ok"], v2_check)
        with zipfile.ZipFile(out_good, "r") as zchk:
            self.assertIsNone(zchk.testzip())
            names = set(zchk.namelist())
            self.assertIn("AndroidManifest.xml", names)
            self.assertIn("classes.dex", names)
            self.assertIn("META-INF/CERT.RSA", names)

        # Case 2: AndroidManifest.xml sits at offset 0 (<4KB) -> MUST fail cleanly with UnrecoverableFormatError
        bad_apk_raw = io.BytesIO()
        with zipfile.ZipFile(bad_apk_raw, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + b"M" * 5000)
            zf.writestr("classes.dex", b"dex\n035\x00" + b"D" * 5000)

        nsm_bad = self.tmp / "bad_app.nsm"
        nsm_bad.write_bytes(_make_harr_nsm(bad_apk_raw.getvalue(), ".apk", enc_len=4096))
        harr_bad = parse_harr_footer_file(nsm_bad)
        with self.assertRaises(UnrecoverableFormatError):
            recover_and_verify_file(str(nsm_bad), str(self.tmp / "bad_app.apk"), harr_bad)

    def test_exe_pyinstaller_carchive_and_pure_pe_rejection(self) -> None:
        # Build synthetic PyInstaller EXE: 8KB PE stub + CArchive payload + TOC + 88B MEI cookie
        stub = b"MZ" + b"\x90" * 8190
        script_src = b"print('hello weekly dashboard')\n"
        nb_src = b'{"cells": [], "nbformat": 4}\n'
        c1 = zlib.compress(script_src)
        c2 = zlib.compress(nb_src)

        pkg = bytearray()
        pos1 = len(pkg)
        pkg.extend(c1)
        pos2 = len(pkg)
        pkg.extend(c2)

        toc_off = len(pkg)
        toc = bytearray()
        for epos, comp, uncomp, tcode, name in [
            (pos1, c1, script_src, ord("s"), b"weekly_launcher"),
            (pos2, c2, nb_src, ord("b"), b"analysis.ipynb"),
        ]:
            # Pad name to 4-byte boundary with trailing nulls
            raw_ent = struct.pack("!IIIIBB", 0, epos, len(comp), len(uncomp), 1, tcode) + name + b"\x00"
            while len(raw_ent) % 4 != 0:
                raw_ent += b"\x00"
            raw_ent = struct.pack("!I", len(raw_ent)) + raw_ent[4:]
            toc.extend(raw_ent)

        pkg.extend(toc)
        pkg_len = len(pkg) + 88
        cookie = (
            b"MEI\x0c\x0b\x0a\x0b\x0e"
            + struct.pack("!IIII", pkg_len, toc_off, len(toc), 313)
            + b"python313.dll".ljust(64, b"\x00")
        )
        full_exe = stub + bytes(pkg) + cookie

        nsm_pyi = self.tmp / "WeeklyExcelDashboard.nsm"
        nsm_pyi.write_bytes(_make_harr_nsm(full_exe, ".exe", enc_len=4096))
        self.assertEqual(probe_exe_salvage_kind(str(nsm_pyi), len(full_exe), 4096), "pyinstaller")
        harr_pyi = parse_harr_footer_file(nsm_pyi)
        self.assertTrue(harr_pyi.recoverable)

        out_pyi = self.tmp / "WeeklyExcelDashboard.zip"
        method, ver = recover_and_verify_file(str(nsm_pyi), str(out_pyi), harr_pyi)
        self.assertTrue(method.startswith("exe_pyinstaller_carchive"))
        self.assertEqual(ver.get("promoted_ext"), ".zip")
        with zipfile.ZipFile(out_pyi, "r") as zf:
            self.assertEqual(zf.read("weekly_launcher.pyc"), script_src)
            self.assertEqual(zf.read("analysis.ipynb"), nb_src)

        # Pure PE .exe without embedded archive -> recoverable=False & UnrecoverableFormatError
        pure_pe = b"MZ" + os.urandom(16384)
        nsm_pe = self.tmp / "rufus.nsm"
        nsm_pe.write_bytes(_make_harr_nsm(pure_pe, ".exe", enc_len=4096))
        harr_pe = parse_harr_footer_file(nsm_pe)
        self.assertFalse(harr_pe.recoverable)
        with self.assertRaises(UnrecoverableFormatError):
            recover_and_verify_file(str(nsm_pe), str(self.tmp / "rufus.exe"), harr_pe)

    def test_heic_embedded_jpeg_preview_recovery(self) -> None:
        # Build synthetic HEIC with encrypted first 4KB + real JPEG preview at offset 8192
        img = Image.new("RGB", (320, 240), color=(40, 120, 200))
        jpg_buf = io.BytesIO()
        img.save(jpg_buf, format="JPEG", quality=92)
        jpg_bytes = jpg_buf.getvalue()

        raw_heic = (b"\x00\x00\x00\x18ftypheic" + b"\x00" * 8180) + jpg_bytes + b"\x00" * 1024
        nsm_heic = self.tmp / "20240115_142628.nsm"
        nsm_heic.write_bytes(_make_harr_nsm(raw_heic, ".heic", enc_len=4096))
        harr_heic = parse_harr_footer_file(nsm_heic)
        self.assertTrue(harr_heic.recoverable)

        out_jpg = self.tmp / "20240115_142628.jpg"
        method, ver = recover_and_verify_file(str(nsm_heic), str(out_jpg), harr_heic)
        self.assertEqual(method, "heic_embedded_jpeg")
        self.assertEqual(ver.get("promoted_ext"), ".jpg")
        self.assertEqual((ver["width"], ver["height"]), (320, 240))

    def test_iso9660_zero_sysarea_recovery(self) -> None:
        # Build a minimal valid ISO9660 volume if xorriso/mkisofs exists, else verify CD001 zero-padding directly
        if shutil.which("xorriso") or shutil.which("mkisofs") or shutil.which("hdiutil"):
            src_dir = self.tmp / "iso_src"
            src_dir.mkdir()
            (src_dir / "hello.txt").write_text("NSM ISO9660 Recovery Test\n", encoding="utf-8")
            raw_iso = self.tmp / "orig.iso"
            if shutil.which("xorriso"):
                subprocess.run(["xorriso", "-as", "mkisofs", "-o", str(raw_iso), str(src_dir)], check=True, capture_output=True)
            elif shutil.which("mkisofs"):
                subprocess.run(["mkisofs", "-o", str(raw_iso), str(src_dir)], check=True, capture_output=True)
            else:
                subprocess.run(["hdiutil", "makehybrid", "-iso", "-o", str(raw_iso), str(src_dir)], check=True, capture_output=True)
            iso_bytes = raw_iso.read_bytes()
        else:
            iso_bytes = b"\x00" * 0x8000 + b"\x01CD001\x01\x00" + b"\x00" * 4096

        nsm_iso = self.tmp / "test_disc.nsm"
        nsm_iso.write_bytes(_make_harr_nsm(iso_bytes, ".iso", enc_len=4096))
        harr_iso = parse_harr_footer_file(nsm_iso)
        self.assertTrue(harr_iso.recoverable)

        out_iso = self.tmp / "test_disc.iso"
        method, ver = recover_and_verify_file(str(nsm_iso), str(out_iso), harr_iso)
        self.assertEqual(method, "iso9660_zero_sysarea")
        self.assertTrue(ver["ok"])
        rebuilt = out_iso.read_bytes()
        self.assertEqual(rebuilt[:4096], b"\x00" * 4096)
        self.assertEqual(rebuilt[0x8001:0x8006], b"CD001")

    def test_7z_eof_header_partial_nonsolid_recovery(self) -> None:
        seven_z = shutil.which("7z")
        if not seven_z:
            self.skipTest("7z binary not installed on host")
        src_dir = self.tmp / "z7_src"
        src_dir.mkdir()
        (src_dir / "a_first.bin").write_bytes(os.urandom(8192))
        (src_dir / "b_second.txt").write_text("INTACT SECOND NON-SOLID MEMBER!\n" * 200, encoding="utf-8")
        raw_7z = self.tmp / "orig.7z"
        subprocess.run([seven_z, "a", "-y", "-ms=off", str(raw_7z), "a_first.bin", "b_second.txt"], cwd=src_dir, check=True, capture_output=True)

        nsm_7z = self.tmp / "orig_7z.nsm"
        nsm_7z.write_bytes(_make_harr_nsm(raw_7z.read_bytes(), ".7z", enc_len=4096))
        harr_7z = parse_harr_footer_file(nsm_7z)
        self.assertTrue(harr_7z.recoverable)

        out_7z = self.tmp / "recovered.7z"
        method, ver = recover_and_verify_file(str(nsm_7z), str(out_7z), harr_7z)
        self.assertTrue(method.startswith("7z_eof_header_partial"))
        self.assertTrue(ver["ok"])
        rl = subprocess.run([seven_z, "l", str(out_7z)], check=True, capture_output=True, text=True)
        self.assertIn("b_second.txt", rl.stdout)

    def test_v241_gdrive_shared_root_expiry_and_max_items(self) -> None:
        from datetime import datetime, timedelta, timezone
        import json
        from unittest.mock import MagicMock, patch
        from app.db import Database
        from app.gdrive_client import GoogleDriveClient
        from app.main import GdriveScanRequest

        # 1) max_items=50000 accepted (matches UI dropdown)
        req = GdriveScanRequest(drive_id="0ACXZlocPxUjoUk9PVA", max_items=50000)
        self.assertEqual(req.max_items, 50000)

        # 2) Valid expiry in rclone.conf skips rclone subprocess even on cold start (_last_refresh_ts == 0)
        future_exp = (datetime.now(timezone.utc) + timedelta(minutes=30)).isoformat()
        conf_p = self.tmp / "rclone.conf"
        conf_p.write_text(
            "[gdrive_personal]\n"
            "type = drive\n"
            f"token = {json.dumps({'access_token': 'fresh_tok_123', 'expiry': future_exp})}\n",
            encoding="utf-8",
        )
        db = Database(self.tmp / "test.db")
        gd = GoogleDriveClient(db, conf_path=conf_p)
        with patch("app.gdrive_client.subprocess.run") as mock_sub:
            tok = gd._get_access_token()
            self.assertEqual(tok, "fresh_tok_123")
            mock_sub.assert_not_called()

        # 3) Shared Drive root folder query maps parent_id='root' -> drive_id
        captured_params: dict = {}
        def fake_req(method, url, **kwargs):
            captured_params.update(kwargs.get("params") or {})
            m = MagicMock()
            m.json.return_value = {"files": [{"id": "f1", "name": "공유폴더A"}]}
            return m
        gd._request = fake_req  # type: ignore[method-assign]
        res = gd.list_folders(drive_id="0ACXZlocPxUjoUk9PVA", parent_id="root")
        self.assertEqual(len(res), 1)
        self.assertIn("'0ACXZlocPxUjoUk9PVA' in parents", captured_params["q"])
        self.assertNotIn("'root' in parents", captured_params["q"])

    def test_v242_gdrive_fast_scan_parallel_peek_tps_boost_and_cancel(self):
        import json
        from datetime import datetime, timedelta, timezone
        from unittest.mock import MagicMock, patch
        from app.db import Database
        from app.gdrive_client import GoogleDriveClient, JobCancelledError
        from app.harr import parse_harr_footer_bytes
        from app.worker import RecoveryWorker

        future_exp = (datetime.now(timezone.utc) + timedelta(minutes=30)).isoformat()
        conf_p = self.tmp / "rclone_v242.conf"
        conf_p.write_text(
            "[gdrive_personal]\n"
            "type = drive\n"
            "client_id = 1234567890-custom.apps.googleusercontent.com\n"
            "client_secret = dummy-secret-value\n"
            f"token = {json.dumps({'access_token': 'tok_custom', 'expiry': future_exp})}\n",
            encoding="utf-8",
        )
        db = Database(self.tmp / "test_v242.db")
        gd = GoogleDriveClient(db, conf_path=conf_p)

        # 1) Custom OAuth client auto-boosts TPS from 1.2 -> 8.0
        self.assertAlmostEqual(gd._effective_tps_limit(), 8.0, places=1)
        db.update_settings({"gdrive_tps_limit": 12.0})
        self.assertAlmostEqual(gd._effective_tps_limit(), 12.0, places=1)

        # 2) Fast scan (peek_harr=False) performs 0 peek_harr_footer calls & resolves folder paths
        def fake_req(method, url, **kwargs):
            q = (kwargs.get("params") or {}).get("q", "")
            m = MagicMock()
            if "mimeType = 'application/vnd.google-apps.folder'" in q:
                m.json.return_value = {"files": [{"id": "dir1", "name": "Movies", "parents": ["root"]}]}
            else:
                m.json.return_value = {
                    "files": [
                        {"id": "f_mp4", "name": "clip.mp4.nsm", "size": "10485760", "parents": ["dir1"]},
                        {"id": "f_png", "name": "pic.png.nsm", "size": "50000", "parents": ["dir1"]},
                        {"id": "f_tiny", "name": "tiny.pdf.nsm", "size": "1024", "parents": ["dir1"]},
                    ]
                }
            return m

        gd._request = fake_req  # type: ignore[method-assign]
        stages: list[tuple[int, int, str]] = []
        with patch.object(gd, "peek_harr_footer", side_effect=AssertionError("should not call peek in fast mode")):
            rows = gd.scan_nsm_files(
                drive_id="",
                peek_harr=False,
                max_items=100,
                status_cb=lambda d, t, msg: stages.append((d, t, msg)),
            )
        self.assertEqual(len(rows), 3)
        by_id = {r["file_id"]: r for r in rows}
        self.assertEqual(by_id["f_mp4"]["path"], "Movies/clip.mp4.nsm")
        self.assertTrue(by_id["f_mp4"]["harr"]["recoverable"])
        self.assertFalse(by_id["f_mp4"]["harr"]["harr_valid"])
        self.assertFalse(by_id["f_png"]["harr"]["recoverable"])
        self.assertFalse(by_id["f_tiny"]["harr"]["recoverable"])
        self.assertTrue(any("고속 스캔 완료" in s[2] for s in stages))

        # 3) Deep scan (peek_harr=True) runs parallel peek_harr_footer and invokes status_cb
        peek_calls: list[str] = []
        def fake_peek(file_id: str, file_size: int, filename: str):
            peek_calls.append(file_id)
            return parse_harr_footer_bytes(b"", file_size, filename)

        deep_stages: list[tuple[int, int, str]] = []
        with patch.object(gd, "peek_harr_footer", side_effect=fake_peek):
            deep_rows = gd.scan_nsm_files(
                drive_id="",
                peek_harr=True,
                max_items=100,
                status_cb=lambda d, t, msg: deep_stages.append((d, t, msg)),
            )
        self.assertEqual(len(deep_rows), 3)
        self.assertEqual(set(peek_calls), {"f_mp4", "f_png", "f_tiny"})
        self.assertTrue(any("병렬 푸터 분석" in s[2] for s in deep_stages))

        # 4) Cancel check stops scan cleanly
        with self.assertRaises(JobCancelledError):
            gd.scan_nsm_files(drive_id="", peek_harr=False, cancel_check=lambda: True)

        # 5) Worker cancel_scan marks running/queued scan as cancelled
        worker = RecoveryWorker(db, gd)
        db.create_scan("scan_gd_cancel_test", "gdrive", "내 드라이브", "")
        worker.cancel_scan("scan_gd_cancel_test")
        sc = db.get_scan("scan_gd_cancel_test")
        self.assertEqual(sc["status"], "cancelled")


if __name__ == "__main__":
    unittest.main()
