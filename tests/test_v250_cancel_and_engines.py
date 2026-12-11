"""Comprehensive unit & integration tests for NSM Recovery Hub v2.5.0 (Cancel/Resume + 10 Tracks)."""

from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import zipfile
import zlib

from PIL import Image
from pypdf import PdfReader, PdfWriter

from app.db import Database
from app.engines import recover_and_verify_file
from app.engines.apk_manifest import (
    parse_dex_metadata,
    parse_resources_arsc,
    reconstruct_android_manifest_axml,
    verify_binary_axml,
)
from app.engines.iso_engine import _has_udf_avdp, _write_clean_zeroed_image
from app.engines.subproc import run_cancellable_subproc
from app.engines.video_engine import (
    _extract_sibling_mkv_track_configs,
    _mkv_elem,
    _mkv_str,
    _mkv_uint,
    _parse_aac_asc_info,
)
from app.gdrive_client import GoogleDriveClient
from app.harr import (
    HarrInfo,
    JobCancelledError,
    UnrecoverableFormatError,
    classify_extension,
    normalize_ext,
    parse_harr_footer_file,
)
from app.worker import RecoveryWorker
from tests.test_harr_and_engines import make_harr_nsm


def _make_minimal_arsc(pkg_name: str, app_name_key: str = "app_name", icon_key: str = "ic_launcher") -> bytes:
    """Build a spec-compliant Android resources.arsc with RES_TABLE_PACKAGE_TYPE + string/mipmap keys."""
    def _build_sp(strings: list[str]) -> bytes:
        offs = bytearray()
        data = bytearray()
        for s in strings:
            offs.extend(struct.pack("<I", len(data)))
            u16 = s.encode("utf-16le")
            data.extend(struct.pack("<H", len(u16) // 2) + u16 + b"\x00\x00")
        while len(data) % 4 != 0:
            data.append(0)
        hdr_sz = 28
        s_start = hdr_sz + len(offs)
        return struct.pack("<HHIIIIII", 0x0001, hdr_sz, s_start + len(data), len(strings), 0, 0, s_start, 0) + bytes(offs) + bytes(data)

    global_sp = _build_sp(["Test App"])
    type_sp = _build_sp(["string", "mipmap"])
    key_sp = _build_sp([app_name_key, icon_key])

    def _build_type_chunk(type_id: int, key_idx: int) -> bytes:
        # headerSize=84 (standard ResTable_type), 1 entry at offset 0
        hdr_sz = 84
        entry_offs = struct.pack("<I", 0)
        # ResTable_entry (8B): size=8, flags=0, key=key_idx + Res_value (8B)
        entry_body = struct.pack("<HHIHBBI", 8, 0, key_idx, 8, 0, 0x03, 0)
        entries_start = hdr_sz + len(entry_offs)
        chunk_sz = entries_start + len(entry_body)
        hdr = bytearray(hdr_sz)
        struct.pack_into("<HHI", hdr, 0, 0x0201, hdr_sz, chunk_sz)
        hdr[8] = type_id
        struct.pack_into("<II", hdr, 12, 1, entries_start)
        return bytes(hdr) + entry_offs + entry_body

    t_string = _build_type_chunk(1, 0)
    t_mipmap = _build_type_chunk(2, 1)

    pkg_hdr_sz = 288
    type_str_off = pkg_hdr_sz
    key_str_off = type_str_off + len(type_sp)
    pkg_body = type_sp + key_sp + t_string + t_mipmap
    pkg_hdr = bytearray(pkg_hdr_sz)
    struct.pack_into("<HHII", pkg_hdr, 0, 0x0200, pkg_hdr_sz, pkg_hdr_sz + len(pkg_body), 0x7F)
    name_u16 = pkg_name.encode("utf-16le")[:254]
    pkg_hdr[12 : 12 + len(name_u16)] = name_u16
    struct.pack_into("<IIII", pkg_hdr, 268, type_str_off, 2, key_str_off, 2)
    pkg_chunk = bytes(pkg_hdr) + pkg_body

    table_body = global_sp + pkg_chunk
    return struct.pack("<HHII", 0x0002, 12, 12 + len(table_body), 1) + table_body


def _make_minimal_dex(pkg_name: str, activity_cls: str = "MainActivity", app_cls: str = "MyApp") -> bytes:
    """Build a minimal spec-compliant DEX file declaring an Activity, Application, and INTERNET permission."""
    pkg_slash = pkg_name.replace(".", "/")
    strings = [
        "Landroid/app/Activity;",
        "Landroid/app/Application;",
        f"L{pkg_slash}/{activity_cls};",
        f"L{pkg_slash}/{app_cls};",
        "android.permission.INTERNET",
    ]
    # Header = 112B; string_ids = 5*4=20B; type_ids = 4*4=16B; class_defs = 2*32=64B
    str_ids_off = 112
    type_ids_off = str_ids_off + len(strings) * 4
    cls_defs_off = type_ids_off + 4 * 4
    data_off = cls_defs_off + 2 * 32

    str_data = bytearray()
    str_offs: list[int] = []
    for s in strings:
        str_offs.append(data_off + len(str_data))
        b = s.encode("utf-8")
        str_data.append(len(s))
        str_data.extend(b + b"\x00")

    hdr = bytearray(112)
    hdr[0:8] = b"dex\n035\x00"
    total_sz = data_off + len(str_data)
    struct.pack_into("<II", hdr, 32, total_sz, 112)
    struct.pack_into("<I", hdr, 40, 0x12345678)
    struct.pack_into("<II", hdr, 56, len(strings), str_ids_off)
    struct.pack_into("<II", hdr, 64, 4, type_ids_off)
    struct.pack_into("<II", hdr, 96, 2, cls_defs_off)

    str_ids = b"".join(struct.pack("<I", o) for o in str_offs)
    type_ids = b"".join(struct.pack("<I", i) for i in range(4))
    # class_defs: [0] MainActivity extends Activity; [1] MyApp extends Application
    cls0 = struct.pack("<IIIIIIII", 2, 1, 0, 0, 0xFFFFFFFF, 0, 0, 0)
    cls1 = struct.pack("<IIIIIIII", 3, 1, 1, 0, 0xFFFFFFFF, 0, 0, 0)
    return bytes(hdr) + str_ids + type_ids + cls0 + cls1 + bytes(str_data)


class TestV250CancelAndEngines(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="nsm_v250_test_")
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    # --- Task 1: Immediate Cancel (<0.2s Process Group Preemption) & Resume ---
    def test_subproc_immediate_cancel_kills_process_group(self):
        cancelled = False

        def _flip():
            nonlocal cancelled
            time.sleep(0.2)
            cancelled = True

        t = threading.Thread(target=_flip, daemon=True)
        t.start()
        t0 = time.monotonic()
        with self.assertRaises(JobCancelledError):
            run_cancellable_subproc(
                [sys.executable, "-c", "import time; time.sleep(30)"],
                timeout=30,
                cancel_check=lambda: cancelled,
                poll_interval=0.05,
            )
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 1.5, f"Cancel took too long: {elapsed:.2f}s")

    def test_worker_cancel_all_and_resume_remaining_items(self):
        db = Database(self.root / "hub.db")
        gd = GoogleDriveClient(db, conf_path=self.root / "missing.conf")
        worker = RecoveryWorker(db, gd)

        # Create real temp .nsm files so resume_job's live-file existence check retains them
        f_a = self.root / "a.nsm"
        f_b = self.root / "b.nsm"
        f_a.write_bytes(b"A" * 5000)
        f_b.write_bytes(b"B" * 6000)
        rem_items = [
            {"source_type": "nas", "path": str(f_a), "size": 5000, "harr": {"orig_ext": ".txt", "category": "text"}},
            {"source_type": "nas", "path": str(f_b), "size": 6000, "harr": {"orig_ext": ".txt", "category": "text"}},
        ]
        db.create_job("job_prev_1", "nas", str(self.root), "", "recover_only", "keep", total_items=5)
        db.update_job("job_prev_1", status="cancelled", processed_items=3)
        db.save_job_remaining_items("job_prev_1", rem_items)

        j = db.get_job("job_prev_1")
        self.assertEqual(j["remaining_count"], 2)
        self.assertNotIn("remaining_items_json", j)

        # Resume should enqueue a fresh job with the exact 2 remaining items
        with patch("app.worker.resolve_nas_path", side_effect=lambda p: Path(p)):
            res_info = worker.resume_job("job_prev_1")
        new_id = res_info["job_id"]
        self.assertTrue(new_id.startswith("job_nas_"))
        self.assertEqual(res_info["queued_items"], 2)
        res_j = db.get_job(new_id)
        self.assertEqual(res_j["total_items"], 2)

        # Cancel-all should mark queued job cancelled immediately
        cancelled_res = worker.cancel_all_jobs()
        self.assertIn(new_id, cancelled_res["cancelled_ids"])
        self.assertEqual(db.get_job(new_id)["status"], "cancelled")

    # --- Track 1: GDrive Silent Truncation Auto-Resume & Crash Isolation ---
    def test_gdrive_download_auto_resumes_truncated_stream(self):
        db = Database(self.root / "hub2.db")
        gd = GoogleDriveClient(db, conf_path=self.root / "missing.conf")
        full_payload = b"A" * 10000 + b"B" * 10000
        calls = []

        class _FakeResp:
            def __init__(self, status_code: int, chunks: list[bytes]):
                self.status_code = status_code
                self._chunks = chunks

            def iter_content(self, chunk_size=1048576):
                for c in self._chunks:
                    yield c

            def close(self):
                pass

        def fake_request(method, url, **kwargs):
            hdrs = kwargs.get("headers") or {}
            calls.append(hdrs.get("Range", ""))
            if not hdrs.get("Range"):
                # Silently drop after first 10,000 bytes!
                return _FakeResp(200, [full_payload[:10000]])
            self.assertEqual(hdrs["Range"], "bytes=10000-")
            return _FakeResp(206, [full_payload[10000:]])

        dest = self.root / "dl.nsm"
        with patch.object(gd, "_request", side_effect=fake_request):
            gd.download_file("fid_1", dest, expected_size=len(full_payload))

        self.assertEqual(dest.read_bytes(), full_payload)
        self.assertEqual(len(calls), 2)

        # Verify persistent truncation raises RuntimeError instead of passing corrupt file
        dest2 = self.root / "dl_short.nsm"
        with patch.object(gd, "_request", side_effect=lambda *a, **kw: _FakeResp(200, [b"short"])):
            with patch.object(gd, "_sleep_cancelable", return_value=None):
                with self.assertRaises(RuntimeError):
                    gd.download_file("fid_2", dest2, expected_size=50000)

    def test_worker_isolates_peek_harr_footer_503_per_item(self):
        db = Database(self.root / "hub3.db")
        gd = GoogleDriveClient(db, conf_path=self.root / "missing.conf")
        worker = RecoveryWorker(db, gd)
        db.create_job("job_iso_503", "gdrive", "plex001", "", "recover_only", "keep", total_items=1)
        item = {
            "source_type": "gdrive",
            "file_id": "fid_503",
            "name": "doc.nsm",
            "path": "doc.nsm",
            "size": 99999,
            "harr": {"harr_valid": False},
        }
        with patch.object(gd, "peek_harr_footer", side_effect=RuntimeError("503 Service Unavailable")):
            res = worker._process_single_gdrive_item("job_iso_503", item, "recover_only", "keep")
        self.assertEqual(res["status"], "failed")
        self.assertIn("503", res["error"])

    # --- Track 2: UDF AVDP Normalization + VRS Synthesis ---
    def test_udf_avdp_detection_and_vrs_normalization(self):
        orig_sz = 600 * 1024
        raw = bytearray(orig_sz)
        # Write valid ECMA-167 AVDP (TagId=2, Ver=2) at Sector 256 (524288)
        avdp = bytearray(512)
        struct.pack_into("<HH", avdp, 0, 2, 2)
        avdp[4] = (sum(avdp[0:4]) + sum(avdp[5:16])) & 0xFF
        raw[524288 : 524288 + 512] = avdp
        nsm_path = self.root / "win11_udf.nsm"
        nsm_path.write_bytes(make_harr_nsm(bytes(raw), ".iso", enc_len=262144))

        found, ver = _has_udf_avdp(str(nsm_path), orig_sz)
        self.assertTrue(found)
        self.assertEqual(ver, 2)

        norm_path = self.root / "norm.iso"
        _write_clean_zeroed_image(str(nsm_path), str(norm_path), orig_sz, 262144, udf_vrs_ver=2)
        self.assertEqual(norm_path.stat().st_size, orig_sz)
        nb = norm_path.read_bytes()
        self.assertEqual(nb[:0x8000], b"\x00" * 0x8000)
        self.assertEqual(nb[0x8000:0x8008], b"\x00BEA01\x01\x00")
        self.assertEqual(nb[0x8800:0x8808], b"\x00NSR02\x01\x00")
        self.assertEqual(nb[0x9000:0x9008], b"\x00TEA01\x01\x00")

    # --- Track 3: Nintendo Switch .xci -> .nsp & .nsp .cnmt.xml Reassembly ---
    def test_nintendo_xci_hfs0_to_nsp_sha256_verified(self):
        nca1 = b"NCA3_PROGRAM_DATA_" * 400
        nca2 = b"NCA3_CONTROL_DATA_" * 200
        sec_str = b"prog.nca\x00ctrl.nca\x00"
        sec_str += b"\x00" * ((-len(sec_str)) % 16)
        sec_hdr = bytearray(b"HFS0" + struct.pack("<III", 2, len(sec_str), 0))
        sec_hdr += struct.pack("<QQIIQ", 0, len(nca1), 0, len(nca1), 0) + hashlib.sha256(nca1).digest()
        sec_hdr += struct.pack("<QQIIQ", len(nca1), len(nca2), 9, len(nca2), 0) + hashlib.sha256(nca2).digest()
        sec_hdr += sec_str
        sec_part = bytes(sec_hdr) + nca1 + nca2

        # Place Root HFS0 at 0xF000 pointing to 'secure' at 0x10000
        root_str = b"secure\x00"
        root_str += b"\x00" * (0x1000 - 16 - 64 - len(root_str))
        root_hdr = (
            b"HFS0"
            + struct.pack("<III", 1, len(root_str), 0)
            + struct.pack("<QQIIQ", 0, len(sec_part), 0, min(512, len(sec_part)), 0)
            + hashlib.sha256(sec_part[: min(512, len(sec_part))]).digest()
            + root_str
        )
        raw_xci = b"\xAA" * 0xF000 + root_hdr + sec_part
        nsm_path = self.root / "Suikage-mu.nsm"
        nsm_path.write_bytes(make_harr_nsm(raw_xci, ".xci", enc_len=4096))

        harr = parse_harr_footer_file(nsm_path)
        self.assertEqual(harr.category, "nintendo")
        self.assertTrue(harr.recoverable)
        out_path = self.root / "out.xci"
        method, ver = recover_and_verify_file(str(nsm_path), str(out_path), harr)
        self.assertIn("xci_hfs0_to_nsp", method)
        self.assertEqual(ver["promoted_ext"], ".nsp")
        out_bytes = out_path.read_bytes()
        self.assertTrue(out_bytes.startswith(b"PFS0"))
        self.assertIn(nca1, out_bytes)
        self.assertIn(nca2, out_bytes)

    def test_nintendo_nsp_metadata_first_cnmt_reassembly(self):
        nca1 = b"SWITCH_PROG_PAYLOAD_" * 500
        nca2 = b"SWITCH_META_PAYLOAD_" * 200
        h1 = hashlib.sha256(nca1).hexdigest()
        h2 = hashlib.sha256(nca2).hexdigest()
        cnmt_xml = (
            f'<?xml version="1.0" encoding="utf-8"?><ContentMeta>'
            f'<Content><Type>Program</Type><Id>11111111111111111111111111111111</Id><Size>{len(nca1)}</Size><Hash>{h1}</Hash></Content>'
            f'<Content><Type>Control</Type><Id>22222222222222222222222222222222</Id><Size>{len(nca2)}</Size><Hash>{h2}</Hash></Content>'
            f"</ContentMeta>"
        ).encode("utf-8")
        tik = b"\x00" * 0x140 + b"Root-CA00000003-XS00000020" + b"\x00" * (0x2C0 - 0x140 - 26)
        raw_nsp = b"PFS0" + b"\x00" * 5000 + tik + cnmt_xml + nca1 + nca2
        nsm_path = self.root / "Thronefall.nsm"
        nsm_path.write_bytes(make_harr_nsm(raw_nsp, ".nsp", enc_len=4096))

        harr = parse_harr_footer_file(nsm_path)
        out_path = self.root / "Thronefall.nsp"
        method, ver = recover_and_verify_file(str(nsm_path), str(out_path), harr)
        self.assertIn("nsp_cnmt_reassembled", method)
        self.assertTrue(out_path.read_bytes().startswith(b"PFS0"))

    # --- Track 4: Android APK Binary AXML Reconstruction + XAPK Bundle ---
    def test_apk_axml_manifest_reconstruction_and_xapk_bundle(self):
        arsc = _make_minimal_arsc("com.danmin.testapp")
        dex = _make_minimal_dex("com.danmin.testapp", "MainActivity", "TestApp")

        # 1) Build APK with AndroidManifest.xml at offset 0 (<4096B) and intact classes.dex + resources.arsc past 4096B
        apk_buf = io.BytesIO()
        with zipfile.ZipFile(apk_buf, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr("AndroidManifest.xml", b"LOCKED_MANIFEST_" * 300)  # ~4800B pushes next entries > 4096B
            zf.writestr("classes.dex", dex)
            zf.writestr("resources.arsc", arsc)
            zf.writestr("res/drawable/bg.txt", b"ok")
        apk_nsm = self.root / "TestApp_v2.5.nsm"
        apk_nsm.write_bytes(make_harr_nsm(apk_buf.getvalue(), ".apk", enc_len=4096))

        harr = parse_harr_footer_file(apk_nsm)
        out_apk = self.root / "TestApp_v2.5.apk"
        method, ver = recover_and_verify_file(str(apk_nsm), str(out_apk), harr)
        self.assertIn("apk_axml_rebuilt_v1v2", method)
        with zipfile.ZipFile(out_apk, "r") as zchk:
            self.assertIsNone(zchk.testzip())
            axml = zchk.read("AndroidManifest.xml")
            axml_info = verify_binary_axml(axml)
            self.assertEqual(axml_info["package"], "com.danmin.testapp")
        self.assertIn(b"APK Sig Block 42", out_apk.read_bytes())

        # 2) Build XAPK with manifest.json at offset 0 (<4096B) and intact inner signed APK past 4096B
        inner_apk_bytes = out_apk.read_bytes()
        xapk_buf = io.BytesIO()
        with zipfile.ZipFile(xapk_buf, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr("manifest.json", b'{"dummy": "' + b"X" * 4500 + b'"}')
            zf.writestr("base.apk", inner_apk_bytes)
        xapk_nsm = self.root / "Earth.nsm"
        xapk_nsm.write_bytes(make_harr_nsm(xapk_buf.getvalue(), ".xapk", enc_len=4096))
        harr_x = parse_harr_footer_file(xapk_nsm)
        out_xapk = self.root / "Earth.xapk"
        m_x, v_x = recover_and_verify_file(str(xapk_nsm), str(out_xapk), harr_x)
        self.assertIn("xapk_bundle_salvage", m_x)
        with zipfile.ZipFile(out_xapk, "r") as zx:
            self.assertEqual(zx.read("base.apk"), inner_apk_bytes)
            mj = json.loads(zx.read("manifest.json").decode("utf-8"))
            self.assertEqual(mj["package_name"], "com.danmin.testapp")

    # --- Track 5: PDF Stream-Aware Carving, Office XLSM/ODT, RTF, TIFF Tail-IFD ---
    def test_pdf_stream_with_literal_endobj_and_forced_pages_synth(self):
        # Construct a PDF where:
        #  - Header + broken Pages(2) live in <4096B
        #  - Obj 10 is a binary stream containing literal b"endobj" inside its /Length
        #  - Obj 11 has /Type\n/Page (newline!) and dangling /Annots [999 0 R]
        fake_stream = b"HELLO_STREAM_endobj_INSIDE_STREAM_DATA"
        obj10 = f"10 0 obj\n<< /Length {len(fake_stream)} >>\nstream\n".encode() + fake_stream + b"\nendstream\nendobj\n"
        obj11 = b"11 0 obj\n<< /Type\n/Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots [999 0 R] >>\nendobj\n"
        # Also include a broken Pages(2) whose /Kids [998 0 R] points to dead <4096B page + Catalog(1)
        obj1 = b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
        obj2 = b"2 0 obj\n<< /Type /Pages /Kids [998 0 R] /Count 1 >>\nendobj\n"
        raw_pdf = b"%PDF-1.5\n" + b"X" * 4200 + b"\n" + obj1 + obj2 + obj10 + obj11 + b"%%EOF\n"
        nsm_path = self.root / "drawing.nsm"
        nsm_path.write_bytes(make_harr_nsm(raw_pdf, ".pdf", enc_len=4096))

        harr = parse_harr_footer_file(nsm_path)
        out_pdf = self.root / "drawing.pdf"
        method, ver = recover_and_verify_file(str(nsm_path), str(out_pdf), harr)
        self.assertTrue(ver["ok"])
        self.assertEqual(ver["pages"], 1)
        self.assertEqual(len(PdfReader(str(out_pdf)).pages), 1)

    def test_xlsm_odt_rtf_and_tiff_tail_ifd(self):
        # 1) XLSM
        xlsm_buf = io.BytesIO()
        with zipfile.ZipFile(xlsm_buf, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr("[Content_Types].xml", b"A" * 4500)
            zf.writestr("xl/workbook.xml", b"<workbook/>")
            zf.writestr("xl/vbaProject.bin", b"MACRO_BYTES")
        xlsm_nsm = self.root / "cost.nsm"
        xlsm_nsm.write_bytes(make_harr_nsm(xlsm_buf.getvalue(), ".xlsm", enc_len=4096))
        h = parse_harr_footer_file(xlsm_nsm)
        self.assertEqual(h.category, "office")
        out_xlsm = self.root / "cost.xlsm"
        _, ver = recover_and_verify_file(str(xlsm_nsm), str(out_xlsm), h)
        self.assertTrue(ver["ok"])
        with zipfile.ZipFile(out_xlsm, "r") as zc:
            self.assertIn("macroEnabled", zc.read("[Content_Types].xml").decode("utf-8"))

        # 2) RTF brace balancing + header repair
        raw_rtf = b"{\\rtf1" + b"Z" * 4200 + b"\\pard Hello Korean \\'b0\\'a1\\'b3\\'aa \\par }"
        rtf_nsm = self.root / "cv.nsm"
        rtf_nsm.write_bytes(make_harr_nsm(raw_rtf, ".rtf", enc_len=4096))
        h_rtf = parse_harr_footer_file(rtf_nsm)
        out_rtf = self.root / "cv.rtf"
        _, ver_r = recover_and_verify_file(str(rtf_nsm), str(out_rtf), h_rtf)
        self.assertTrue(ver_r["ok"])
        txt_r = out_rtf.read_text(encoding="utf-8")
        self.assertTrue(txt_r.startswith("{\\rtf1"))

        # 3) TIFF with tail IFD (uncompressed RGB image where pixel strip starts > 4096B and IFD is at EOF!)
        w, h_px = 64, 64
        pixels = bytes([(i * 3) & 255 for i in range(w * h_px * 3)])  # 12,288B
        strip_off = 4096 + 1024
        ifd_off = strip_off + len(pixels)
        tags = [
            (256, 4, 1, w),
            (257, 4, 1, h_px),
            (258, 3, 3, ifd_off + 2 + 8 * 12 + 4),  # BitsPerSample = 8,8,8 stored after IFD
            (259, 3, 1, 1),  # Uncompressed
            (262, 3, 1, 2),  # RGB
            (273, 4, 1, strip_off),
            (277, 3, 1, 3),  # SamplesPerPixel
            (278, 4, 1, h_px),
        ]
        tiff = bytearray(b"II\x2a\x00" + struct.pack("<I", ifd_off))
        tiff.extend(b"\x00" * (strip_off - len(tiff)))
        tiff.extend(pixels)
        tiff.extend(struct.pack("<H", len(tags)))
        for t, ft, fc, fv in tags:
            tiff.extend(struct.pack("<HHII", t, ft, fc, fv))
        tiff.extend(struct.pack("<I", 0))
        tiff.extend(struct.pack("<HHH", 8, 8, 8))
        tiff_nsm = self.root / "cert.nsm"
        tiff_nsm.write_bytes(make_harr_nsm(bytes(tiff), ".tif", enc_len=4096))
        h_tif = parse_harr_footer_file(tiff_nsm)
        self.assertTrue(h_tif.recoverable)
        out_tif = self.root / "cert.tif"
        m_tif, v_tif = recover_and_verify_file(str(tiff_nsm), str(out_tif), h_tif)
        self.assertIn("tiff_tail_ifd", m_tif)
        self.assertEqual((v_tif["width"], v_tif["height"]), (64, 64))

    # --- Track 6: ALZip .egg -> .zip & Data-Descriptor Forward ZIP Carving ---
    def test_alzip_egg_to_zip_and_data_descriptor_zip(self):
        # 1) ALZip EGG past 4096B
        payload = b"Hello from ALZip EGG archive! " * 80
        co = zlib.compressobj(6, zlib.DEFLATED, -zlib.MAX_WBITS)
        comp = co.compress(payload) + co.flush()
        crc = zlib.crc32(payload) & 0xFFFFFFFF
        fn_bytes = "문서/hello.txt".encode("utf-8")
        egg_entry = (
            b"\xe3\x90\x85\x0a" + struct.pack("<IQ", 1, len(payload))
            + b"\xac\x91\x85\x0a" + bytes([0x10]) + struct.pack("<H", len(fn_bytes)) + fn_bytes
            + b"\x22\x82\xe2\x08"
            + b"\x13\x0c\xb5\x02" + bytes([1, 0]) + struct.pack("<III", len(payload), len(comp), crc)
            + b"\x22\x82\xe2\x08" + comp
        )
        raw_egg = b"EGGA" + b"\x00" * 4200 + egg_entry
        egg_nsm = self.root / "backup.nsm"
        egg_nsm.write_bytes(make_harr_nsm(raw_egg, ".egg", enc_len=4096))
        h_egg = parse_harr_footer_file(egg_nsm)
        out_egg = self.root / "backup.egg"
        m_egg, v_egg = recover_and_verify_file(str(egg_nsm), str(out_egg), h_egg)
        self.assertIn("egg_to_zip_carve", m_egg)
        self.assertEqual(v_egg["promoted_ext"], ".zip")
        with zipfile.ZipFile(out_egg, "r") as zc:
            self.assertEqual(zc.read("문서/hello.txt"), payload)

        # 2) EOCD-less ZIP with bit-3 Data Descriptor (header sizes == 0)
        dd_payload = b"Streaming deflate data descriptor content " * 60
        co2 = zlib.compressobj(6, zlib.DEFLATED, -zlib.MAX_WBITS)
        dd_comp = co2.compress(dd_payload) + co2.flush()
        dd_crc = zlib.crc32(dd_payload) & 0xFFFFFFFF
        fn2 = b"streamed.txt"
        lfh = struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0x0808, 8, 0, 0, 0, 0, 0, len(fn2), 0)
        dd = struct.pack("<IIII", 0x08074B50, dd_crc, len(dd_comp), len(dd_payload))
        raw_dd_zip = b"Z" * 4500 + lfh + fn2 + dd_comp + dd
        dd_nsm = self.root / "streamed.nsm"
        dd_nsm.write_bytes(make_harr_nsm(raw_dd_zip, ".zip", enc_len=4096))
        h_dd = parse_harr_footer_file(dd_nsm)
        out_dd = self.root / "streamed.zip"
        _, v_dd = recover_and_verify_file(str(dd_nsm), str(out_dd), h_dd)
        self.assertTrue(v_dd["ok"])
        with zipfile.ZipFile(out_dd, "r") as zc:
            self.assertEqual(zc.read("streamed.txt"), dd_payload)

    # --- Track 7, 9 & 10: MKV Sibling 5-tuple Fix, 7.1ch AAC, Korean Suffix, Footerless .nsm ---
    def test_mkv_sibling_5tuple_fix_aac_71ch_and_footerless(self):
        # 1) MKV sibling Tracks EBML parsing (verifies 5-tuple unpack fix!)
        fake_hvcc = b"\x01\x02\x60\x00\x00\x00\x90\x00\x00\x00\x00\x00\x99" + b"\x00" * 20
        v_entry = _mkv_elem(
            "ae",
            _mkv_uint("d7", 1) + _mkv_str("86", "V_MPEGH/ISO/HEVC")
            + _mkv_elem("63a2", fake_hvcc)
            + _mkv_elem("e0", _mkv_uint("b0", 3840) + _mkv_uint("ba", 2160)),
        )
        a_entry = _mkv_elem(
            "ae",
            _mkv_uint("d7", 2) + _mkv_str("86", "A_AAC") + _mkv_elem("63a2", b"\x11\xb8"),
        )
        sib_mkv = self.root / "ep01.mkv"
        sib_mkv.write_bytes(b"\x1a\x45\xdf\xa3" + _mkv_elem("1654ae6b", v_entry + a_entry) + b"\x00" * 70000)
        target_nsm = self.root / "ep02.nsm"
        res = _extract_sibling_mkv_track_configs(str(target_nsm))
        self.assertEqual(len(res["video"]), 1)
        self.assertEqual((res["video"][0][1], res["video"][0][2], res["video"][0][3]), (3840, 2160, True))
        self.assertEqual(res["aac"], [b"\x11\xb8"])

        # 2) 7.1ch AAC ASC (0x11 0xB8 -> 48kHz, 8ch)
        self.assertEqual(_parse_aac_asc_info(b"\x11\xb8"), (48000, 8))

        # 3) Korean copy suffix normalization
        self.assertEqual(normalize_ext("jpg의사본"), ".jpg")
        self.assertEqual(classify_extension("jpg의사본"), "image")

        # 4) Footerless .nsm: byte-0 intact PDF -> lossless copy!
        w_pdf = PdfWriter()
        w_pdf.add_blank_page(width=200, height=200)
        pdf_io = io.BytesIO()
        w_pdf.write(pdf_io)
        fl_pdf = self.root / "no_footer_intact.nsm"
        fl_pdf.write_bytes(pdf_io.getvalue())
        h_fl = parse_harr_footer_file(fl_pdf)
        self.assertFalse(h_fl.harr_valid)
        out_fl = self.root / "no_footer_intact.bin"
        m_fl, v_fl = recover_and_verify_file(str(fl_pdf), str(out_fl), h_fl)
        self.assertIn("footerless_intact_copy(.pdf)", m_fl)
        self.assertEqual(v_fl["promoted_ext"], ".pdf")
        self.assertEqual(v_fl["inferred_category"], "pdf")


if __name__ == "__main__":
    unittest.main()
