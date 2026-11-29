"""Unit and integration tests for HARR parser and Gemini Carbon multi-format recovery engines."""

from __future__ import annotations

import os
import shutil
import struct
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path

from app.config import DATA_DIR
from app.db import Database
from app.engines import recover_and_verify_file
from app.gdrive_client import GoogleDriveClient
from app.harr import parse_harr_footer_file, resolve_recovered_name
from app.worker import RecoveryWorker


def make_harr_nsm(plain_bytes: bytes, orig_ext: str, enc_len: int = 4096) -> bytes:
    """Create a realistic NSM (HARR) encrypted payload by corrupting first enc_len bytes + appending footer."""
    buf = bytearray(plain_bytes)
    corrupt_n = min(len(buf), enc_len)
    for i in range(corrupt_n):
        buf[i] = (i * 73 + 19) & 0xFF
    ext_b = orig_ext.lstrip(".").encode("ascii")
    nonce = b"\xAA" * 24
    footer = (
        ext_b
        + bytes([len(ext_b)])
        + b"HARR"
        + b"\x15"
        + nonce
        + struct.pack(">Q", len(plain_bytes))
        + struct.pack(">II", enc_len, 0)
        + b"HARR"
    )
    return bytes(buf) + footer


class TestHarrAndEngines(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="nsm_test_"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_harr_filename_and_bounds(self):
        self.assertEqual(resolve_recovered_name("2025_11_07 20_14..nsm", "mp4"), ("2025_11_07 20_14.mp4", ".mp4"))
        self.assertEqual(resolve_recovered_name("Movie.720p-HANRel.nsm", ".mkv"), ("Movie.720p-HANRel.mkv", ".mkv"))
        self.assertEqual(resolve_recovered_name("03M00S.mp4.nsm", ".tmp"), ("03M00S.mp4", ".mp4"))

        small_pdf = self.tmp / "lecture.nsm"
        small_pdf.write_bytes(make_harr_nsm(b"%PDF-1.5 small", ".pdf", enc_len=262144))
        info = parse_harr_footer_file(small_pdf)
        self.assertTrue(info.harr_valid)
        self.assertEqual(info.orig_ext, ".pdf")
        self.assertEqual(info.category, "pdf")
        self.assertFalse(info.recoverable)

    def test_xlsx_office_carving_and_verification(self):
        xlsx_orig = self.tmp / "report.xlsx"
        with zipfile.ZipFile(xlsx_orig, "w", compression=zipfile.ZIP_DEFLATED) as z:
            z.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>')
            z.writestr("_rels/.rels", '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>')
            # Push workbook content past byte 4096 using stored padding member inside [0..4096] zone
            z.writestr("docProps/padding.txt", "P" * 6000, compress_type=zipfile.ZIP_STORED)
            z.writestr("xl/workbook.xml", '<?xml version="1.0" encoding="UTF-8"?><workbook><sheets><sheet name="Sheet1" sheetId="1"/></sheets></workbook>')
            z.writestr("xl/worksheets/sheet1.xml", '<?xml version="1.0" encoding="UTF-8"?><worksheet><sheetData><row r="1"><c r="A1"><v>42</v></c></row></sheetData></worksheet>')

        nsm_path = self.tmp / "report.nsm"
        nsm_path.write_bytes(make_harr_nsm(xlsx_orig.read_bytes(), "xlsx", enc_len=4096))
        harr = parse_harr_footer_file(nsm_path)
        self.assertTrue(harr.recoverable)
        self.assertEqual(harr.category, "office")

        out_path = self.tmp / "recovered.xlsx"
        method, verify = recover_and_verify_file(str(nsm_path), str(out_path), harr)
        self.assertIn("zip_cd_carving", method)
        self.assertTrue(verify["ok"])
        with zipfile.ZipFile(out_path, "r") as zout:
            self.assertIsNone(zout.testzip())
            self.assertIn("xl/workbook.xml", zout.namelist())
            self.assertIn("[Content_Types].xml", zout.namelist())
            self.assertIn("Sheet1", zout.read("xl/workbook.xml").decode("utf-8"))

    def test_mp3_frame_resync(self):
        if shutil.which("ffmpeg") and shutil.which("ffprobe"):
            orig_mp3 = self.tmp / "orig_song.mp3"
            subprocess.run(
                [
                    "ffmpeg", "-y", "-v", "error",
                    "-f", "lavfi", "-i", "sine=frequency=440:sample_rate=44100",
                    "-t", "3.0", "-b:a", "128k", str(orig_mp3),
                ],
                check=True,
            )
            nsm_path = self.tmp / "song.nsm"
            nsm_path.write_bytes(make_harr_nsm(orig_mp3.read_bytes(), "mp3", enc_len=4096))
            harr = parse_harr_footer_file(nsm_path)
            self.assertTrue(harr.recoverable)
            out_mp3 = self.tmp / "song.mp3"
            method, verify = recover_and_verify_file(str(nsm_path), str(out_mp3), harr)
            self.assertIn("mp3_frame_resync", method)
            self.assertTrue(verify["ok"])
            self.assertGreater(verify["duration"], 1.5)
        else:
            # Construct valid MPEG-1 Layer III 128kbps 44100Hz frame headers past 4096 bytes
            from app.engines.audio_engine import _recover_mp3
            frame = b"\xff\xfb\x90\x00" + (b"\x11" * 413)
            raw_mp3 = (b"\x00" * 4500) + (frame * 30)
            nsm_path = self.tmp / "song.nsm"
            nsm_path.write_bytes(make_harr_nsm(raw_mp3, "mp3", enc_len=4096))
            harr = parse_harr_footer_file(nsm_path)
            self.assertTrue(harr.recoverable)
            out_mp3 = self.tmp / "song.mp3"
            method = _recover_mp3(str(nsm_path), str(out_mp3), harr.orig_size, harr.enc_len)
            self.assertIn("mp3_frame_resync", method)
            self.assertTrue(out_mp3.exists() and out_mp3.stat().st_size >= 417 * 20)

    def test_pdf_carving_and_pypdf(self):
        try:
            from pypdf import PdfWriter
        except ImportError:
            self.skipTest("pypdf not installed in this Python runtime")

        from app.engines.pdf_engine import recover_and_verify_pdf
        # Create valid 3-page PDF, prepend padding inside first 4KB, append HARR footer
        w = PdfWriter()
        for _ in range(3):
            w.add_blank_page(width=200, height=200)
        raw_pdf_p = self.tmp / "doc.pdf"
        with open(raw_pdf_p, "wb") as f:
            w.write(f)

        # Ensure objects start past 4096 bytes by adding harmless comment block at head before encrypting first 4KB
        orig = raw_pdf_p.read_bytes()
        padded = b"%PDF-1.5\n%" + (b"X" * 4500) + b"\n" + orig[orig.find(b"obj") - 8:]
        nsm_path = self.tmp / "doc.nsm"
        nsm_path.write_bytes(make_harr_nsm(padded, "pdf", enc_len=4096))
        harr = parse_harr_footer_file(nsm_path)
        out_pdf = self.tmp / "doc_rec.pdf"
        method, ver = recover_and_verify_pdf(str(nsm_path), str(out_pdf), harr.orig_size, harr.enc_len)
        self.assertIn("pdf_obj_carving", method)
        self.assertGreaterEqual(ver["pages"], 1)

    def test_jpeg_sibling_transplant_and_eadir_fallback(self):
        try:
            from PIL import Image
        except ImportError:
            self.skipTest("Pillow not installed in this Python runtime")

        # 1) Small photo <= enc_len rescued via @eaDir
        photo_dir = self.tmp / "photos"
        eadir = photo_dir / "@eaDir" / "small.jpg"
        eadir.mkdir(parents=True, exist_ok=True)
        thumb = eadir / "SYNOPHOTO_THUMB_XL.jpg"
        Image.new("RGB", (640, 480), color=(40, 120, 220)).save(thumb, format="JPEG")

        small_nsm = photo_dir / "small.nsm"
        small_nsm.write_bytes(make_harr_nsm(b"TINY" * 100, "jpg", enc_len=4096))
        harr = parse_harr_footer_file(small_nsm)
        out_img = self.tmp / "out_small.jpg"
        method, ver = recover_and_verify_file(str(small_nsm), str(out_img), harr)
        self.assertIn("synology_eadir_thumb", method)
        self.assertEqual((ver["width"], ver["height"]), (640, 480))

        # 2) Large sibling JPEG transplant (>4KB real image scan)
        from PIL import ImageDraw
        sib = photo_dir / "IMG_001.jpg"
        target = self.tmp / "IMG_002.jpg"
        for p_out, seed in ((sib, 5), (target, 11)):
            im = Image.new("RGB", (800, 600))
            d = ImageDraw.Draw(im)
            for y in range(0, 600, 8):
                d.rectangle([0, y, 800, y + 8], fill=((y * seed) % 255, (y * 7) % 255, (y * 3) % 255))
            im.save(p_out, format="JPEG", quality=92)

        nsm_jpg = photo_dir / "IMG_002.nsm"
        nsm_jpg.write_bytes(make_harr_nsm(target.read_bytes(), "jpg", enc_len=4096))
        harr2 = parse_harr_footer_file(nsm_jpg)
        out_img2 = self.tmp / "out_img2.jpg"
        method2, ver2 = recover_and_verify_file(str(nsm_jpg), str(out_img2), harr2)
        self.assertTrue(ver2["ok"])
        self.assertIn("jpeg_header_transplant", method2)
        self.assertEqual((ver2["width"], ver2["height"]), (800, 600))

    def test_video_tail_moov_end_to_end(self):
        if not (shutil.which("ffmpeg") and shutil.which("ffprobe")):
            self.skipTest("ffmpeg/ffprobe not installed")
        vid_orig = self.tmp / "sample.mp4"
        subprocess.run(
            [
                "ffmpeg", "-y", "-v", "error",
                "-f", "lavfi", "-i", "testsrc=size=320x240:rate=24",
                "-f", "lavfi", "-i", "sine=frequency=440:sample_rate=44100",
                "-t", "4.0", "-c:v", "libx264", "-g", "24", "-keyint_min", "24",
                "-pix_fmt", "yuv420p", "-c:a", "aac",
                str(vid_orig),
            ],
            check=True,
        )
        nsm_vid = self.tmp / "sample.nsm"
        nsm_vid.write_bytes(make_harr_nsm(vid_orig.read_bytes(), "mp4", enc_len=4096))
        harr = parse_harr_footer_file(nsm_vid)
        self.assertTrue(harr.recoverable)

        out_vid = self.tmp / "recovered.mp4"
        method, ver = recover_and_verify_file(str(nsm_vid), str(out_vid), harr)
        self.assertIn("tail_moov", method)
        self.assertTrue(ver["ok"])
        self.assertGreater(ver["duration"], 2.0)

    def test_co64_promotion_past_4gb(self):
        from app.engines.video_engine import _box, _make_stco, _shift_stco_box, _parse_trak_timing_and_stco
        near_4gb = 0xFFFFFF00
        stbl = _box(b"stbl", _make_stco([1024, near_4gb]))
        trak = _box(b"trak", _box(b"mdia", _box(b"minf", stbl)))
        shifted = _shift_stco_box(trak, 512)
        self.assertIn(b"co64", shifted)
        parsed = _parse_trak_timing_and_stco(shifted)
        self.assertEqual(parsed["stco"], [1536, near_4gb + 512])

    def test_non_jpeg_harr_and_case_insensitive_eadir(self):
        try:
            from PIL import Image
        except ImportError:
            self.skipTest("Pillow not installed in this Python runtime")

        # 1) Non-JPEG (.png) > enc_len should NOT be marked recoverable without @eaDir
        png_nsm = self.tmp / "screen.nsm"
        png_nsm.write_bytes(make_harr_nsm(b"\x89PNG" + (b"X" * 8000), "png", enc_len=4096))
        harr_png = parse_harr_footer_file(png_nsm)
        self.assertEqual(harr_png.category, "image")
        self.assertFalse(harr_png.recoverable)

        # 2) Uppercase .JPG inside @eaDir matched case-insensitively on Linux filesystems
        photo_dir = self.tmp / "upper_photos"
        eadir = photo_dir / "@eaDir" / "CAM_001.JPG"
        eadir.mkdir(parents=True, exist_ok=True)
        Image.new("RGB", (320, 240), color=(20, 180, 90)).save(eadir / "SYNOPHOTO_THUMB_XL.jpg", format="JPEG")

        small_nsm = photo_dir / "CAM_001.nsm"
        small_nsm.write_bytes(make_harr_nsm(b"SMALL" * 100, "JPG", enc_len=4096))
        harr_small = parse_harr_footer_file(small_nsm)
        out_jpg = self.tmp / "out_cam.jpg"
        method, ver = recover_and_verify_file(str(small_nsm), str(out_jpg), harr_small)
        self.assertIn("synology_eadir_thumb", method)
        self.assertTrue(ver["ok"])
        self.assertEqual((ver["width"], ver["height"]), (320, 240))


if __name__ == "__main__":
    unittest.main()
