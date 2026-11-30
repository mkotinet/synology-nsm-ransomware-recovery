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

    def test_mkv_4byte_hvcc_hevc_and_dts_blockgroup_helpers(self):
        from app.engines.video_engine import (
            _build_hvcc,
            _build_mkv_aux_track_entry,
            _detect_video_codec_from_nals,
        )

        # Synthetic 4-byte length-prefixed HVCC NAL chain (VPS=32, SPS=33, PPS=34, IDR=19)
        vps = b"\x40\x01\x0c\x01\xff\xff\x01\x60\x00\x00\x03\x00\x90\x00\x00\x03\x00\x00\x03\x00\x78\x99\x98\x09"
        # Simple 8-bit 1920x1080-like SPS + PPS header bytes
        sps = b"\x42\x01\x01\x01\x60\x00\x00\x03\x00\x90\x00\x00\x03\x00\x00\x03\x00\x78\xa0\x03\xc0\x80\x10\xe5\x96\x56\x69"
        pps = b"\x44\x01\xc1\x73\xd1\x89"
        idr = b"\x26\x01\xaf\x00\x11\x22"
        len4_sample = b"".join(struct.pack(">I", len(n)) + n for n in (vps, sps, pps, idr))

        kind, priv, _, _ = _detect_video_codec_from_nals(len4_sample, filename_hint="Movie.1080p.x265.mkv")
        self.assertEqual(kind, "hevc")
        self.assertIsNotNone(priv)
        hvcc_8 = _build_hvcc(vps, sps, pps, chroma_format_idc=1, bit_depth_luma_m8=0, bit_depth_chroma_m8=0)
        hvcc_10 = _build_hvcc(vps, sps, pps, chroma_format_idc=1, bit_depth_luma_m8=2, bit_depth_chroma_m8=2)
        self.assertEqual(hvcc_8[17:19], b"\xf8\xf8")
        self.assertEqual(hvcc_10[17:19], b"\xfa\xfa")

        dts_entry = _build_mkv_aux_track_entry(2, [b"\x7f\xfe\x80\x01\x00\x00"], had_block_group=False)
        truehd_entry = _build_mkv_aux_track_entry(3, [b"\x00\x00\x00\x00\xf8\x72\x6f\xba\x00"], had_block_group=False)
        ass_entry = _build_mkv_aux_track_entry(4, ["1,0,Default,,0,0,0,,안녕하세요, 자막 테스트".encode("utf-8")], had_block_group=True)
        self.assertIn(b"A_DTS", dts_entry)
        self.assertIn(b"A_TRUEHD", truehd_entry)
        self.assertIn(b"S_TEXT/ASS", ass_entry)

        if shutil.which("ffmpeg") and shutil.which("ffprobe"):
            mkv_orig = self.tmp / "hevc_sample.mkv"
            subprocess.run(
                [
                    "ffmpeg", "-y", "-v", "error",
                    "-f", "lavfi", "-i", "testsrc=size=640x360:rate=24",
                    "-f", "lavfi", "-i", "sine=frequency=440:sample_rate=48000",
                    "-t", "4.0", "-c:v", "libx265", "-pix_fmt", "yuv420p",
                    "-x265-params", "log-level=error:keyint=24",
                    "-cluster_time_limit", "1000", "-c:a", "ac3",
                    str(mkv_orig),
                ],
                check=True,
            )
            nsm_mkv = self.tmp / "hevc_sample.mkv.nsm"
            nsm_mkv.write_bytes(make_harr_nsm(mkv_orig.read_bytes(), "mkv", enc_len=4096))
            harr_mkv = parse_harr_footer_file(nsm_mkv)
            out_mkv = self.tmp / "recovered_hevc.mkv"
            method_m, ver_m = recover_and_verify_file(str(nsm_mkv), str(out_mkv), harr_mkv)
            self.assertIn("mkv_", method_m)
            self.assertTrue(ver_m["ok"])

    def test_faststart_large_mdat_probe_and_cctv_annexb(self):
        if not (shutil.which("ffmpeg") and shutil.which("ffprobe")):
            self.skipTest("ffmpeg/ffprobe not installed")

        # 1) Faststart BluRay-crop MP4 (1280x536) where free padding puts mdat > 4.5MB past enc_len & avcC is encrypted
        mp4_orig = self.tmp / "fast_big.mp4"
        subprocess.run(
            [
                "ffmpeg", "-y", "-v", "error",
                "-f", "lavfi", "-i", "testsrc=size=1280x536:rate=24",
                "-f", "lavfi", "-i", "sine=frequency=440:sample_rate=44100",
                "-t", "2.0", "-c:v", "libx264", "-g", "24", "-movflags", "+faststart",
                "-pix_fmt", "yuv420p", "-c:a", "aac",
                str(mp4_orig),
            ],
            check=True,
        )
        raw_mp4 = bytearray(mp4_orig.read_bytes())
        from app.engines.video_engine import _shift_stco_box, _box, _iter_mp4_boxes
        mdat_pos = raw_mp4.find(b"mdat") - 4
        ftyp_end = raw_mp4.find(b"moov") - 4
        ftyp_b = bytes(raw_mp4[:ftyp_end])
        moov_b = bytes(raw_mp4[ftyp_end:mdat_pos])
        free_pre = _box(b"free", b"\x00" * 4000)
        free_post = _box(b"free", b"\x00" * (4 * 1024 * 1024 + 512 * 1024))
        total_shift = len(free_pre) + len(free_post)
        new_moov_inner = bytearray()
        for btp, p, p_in, b_end in _iter_mp4_boxes(moov_b, 8, len(moov_b)):
            if btp == b"trak":
                new_moov_inner.extend(_shift_stco_box(moov_b[p:b_end], total_shift))
            else:
                new_moov_inner.extend(moov_b[p:b_end])
        new_moov = _box(b"moov", bytes(new_moov_inner))
        head_before_mdat = ftyp_b + free_pre + new_moov
        avcc_idx = head_before_mdat.find(b"avcC")
        enc_cut = max(4096, avcc_idx + 16)
        shifted_mp4 = head_before_mdat + free_post + bytes(raw_mp4[mdat_pos:])
        nsm_fs = self.tmp / "big_faststart_720p.nsm"
        nsm_fs.write_bytes(make_harr_nsm(shifted_mp4, "mp4", enc_len=enc_cut))
        harr_fs = parse_harr_footer_file(nsm_fs)
        out_fs = self.tmp / "out_fast.mp4"
        m_fs, v_fs = recover_and_verify_file(str(nsm_fs), str(out_fs), harr_fs)
        self.assertTrue(v_fs["ok"])
        self.assertIn("faststart", m_fs)

        # 2) CCTV Raw Annex-B stream past enc_len inside .mp4.nsm (.tmp extension)
        raw_h264 = self.tmp / "cctv.h264"
        subprocess.run(
            [
                "ffmpeg", "-y", "-v", "error",
                "-f", "lavfi", "-i", "testsrc=size=320x240:rate=15",
                "-t", "2.0", "-c:v", "libx264", "-g", "15", "-pix_fmt", "yuv420p", "-f", "h264",
                str(raw_h264),
            ],
            check=True,
        )
        cctv_blob = (b"\xAB" * 12000) + raw_h264.read_bytes()
        nsm_cctv = self.tmp / "26M00S.mp4.nsm"
        nsm_cctv.write_bytes(make_harr_nsm(cctv_blob, "tmp", enc_len=4096))
        harr_cctv = parse_harr_footer_file(nsm_cctv)
        out_cctv = self.tmp / "26M00S.mp4"
        m_c, v_c = recover_and_verify_file(str(nsm_cctv), str(out_cctv), harr_cctv)
        self.assertIn("annexb", m_c)
        self.assertTrue(v_c["ok"])

    def test_zip64_winzip_aes_sparse_hole_and_unrecoverable(self):
        import zlib as _z
        from app.harr import UnrecoverableFormatError
        from app.engines.archive_engine import _find_eocd_and_cd, _parse_cd_entries

        # 1) ZIP64 EOCD + 0x0001 Extra Field unit check
        z64_extra = struct.pack("<HHQQQ", 0x0001, 24, 5_000_000_000, 4_500_000_000, 4_300_000_000)
        fname_b = b"huge.iso"
        cd_rec_64 = (
            struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 45, 45, 0x800, 0, 0, 0, 0, 0xFFFFFFFF, 0xFFFFFFFF, len(fname_b), len(z64_extra), 0, 0, 0, 0, 0xFFFFFFFF)
            + fname_b
            + z64_extra
        )
        eocd64 = struct.pack("<IQHHIIQQQQ", 0x06064B50, 44, 45, 45, 0, 0, 1, 1, len(cd_rec_64), 4_300_000_000 + 100)
        loc64 = struct.pack("<IIQI", 0x07064B50, 0, 5_000_000_100, 1)
        eocd32 = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0)
        tail = eocd64 + loc64 + eocd32
        t_cnt, c_sz, c_off = _find_eocd_and_cd(tail, 5_000_000_100 + len(tail), 262144)
        self.assertEqual((t_cnt, c_sz, c_off), (1, len(cd_rec_64), 4_300_000_100))
        parsed_64 = _parse_cd_entries(cd_rec_64)
        self.assertEqual(parsed_64[0]["file_size"], 5_000_000_000)
        self.assertEqual(parsed_64[0]["compress_size"], 4_500_000_000)

        # 2) Build real multi-entry ZIP: [enc head entry] + [stored ok] + [WinZip AES method=99] + [sparse 00 hole]
        buf = bytearray()
        cd_all = bytearray()

        def add_raw_member(name: bytes, comp_method: int, flags: int, extra: bytes, payload: bytes, crc: int, uncomp_sz: int, zero_lfh: bool = False):
            loff = len(buf)
            lfh = struct.pack("<IHHHHHIIIHH", 0x04034B50, 51, flags, comp_method, 0, 0, crc, len(payload), uncomp_sz, len(name), len(extra))
            buf.extend((b"\x00" * (len(lfh) + len(name) + len(extra))) if zero_lfh else (lfh + name + extra))
            buf.extend(payload)
            cd_all.extend(
                struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 51, 51, flags, comp_method, 0, 0, crc, len(payload), uncomp_sz, len(name), len(extra), 0, 0, 0, 0, loff)
                + name + extra
            )

        add_raw_member(b"00_early_pad.bin", 0, 0, b"", b"P" * 5000, _z.crc32(b"P" * 5000), 5000)
        plain_txt = b"Hello surviving song metadata!\n"
        add_raw_member(b"01_readme.txt", 0, 0x800, b"", plain_txt, _z.crc32(plain_txt) & 0xFFFFFFFF, len(plain_txt))
        aes_extra = struct.pack("<HHHHBB", 0x9901, 7, 2, 0x4541, 3, 0)  # AE-2 AES-256 Stored
        aes_blob = bytes((i * 37 + 11) & 0xFF for i in range(128))
        add_raw_member(b"02_track_aes.mp3", 99, 0x09 | 0x800, aes_extra, aes_blob, 0, 100)
        add_raw_member(b"03_sparse_hole.mp3", 99, 0x09, aes_extra, b"\x00" * 128, 0, 100, zero_lfh=True)

        cd_off = len(buf)
        buf.extend(cd_all)
        buf.extend(struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 4, 4, len(cd_all), cd_off, 0))

        nsm_aes = self.tmp / "songs_aes.nsm"
        nsm_aes.write_bytes(make_harr_nsm(bytes(buf), "zip", enc_len=4096))
        h_aes = parse_harr_footer_file(nsm_aes)
        out_aes = self.tmp / "songs_aes.zip"
        m_aes, v_aes = recover_and_verify_file(str(nsm_aes), str(out_aes), h_aes)
        self.assertIn("zip64_aes_raw", m_aes)
        self.assertTrue(v_aes["ok"])
        self.assertEqual(v_aes["kept"], 2)
        with zipfile.ZipFile(out_aes, "r") as zver:
            names = zver.namelist()
            self.assertEqual(set(names), {"01_readme.txt", "02_track_aes.mp3"})
            info_aes = zver.getinfo("02_track_aes.mp3")
            self.assertEqual(info_aes.compress_type, 99)
            self.assertFalse(info_aes.flag_bits & 0x08)

        # 3) Unrecoverable ZIP whose single file sits at loff=0 < enc_len -> UnrecoverableFormatError
        iso_cd_pad = bytearray(b"\x11" * 6000)
        add_single_cd = bytearray(
            struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 0, 0, 0, 0, 0, 4000, 4000, 8, 0, 0, 0, 0, 0, 0) + b"disk.iso"
        )
        cd2_off = len(iso_cd_pad)
        iso_blob = bytes(iso_cd_pad) + bytes(add_single_cd) + struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(add_single_cd), cd2_off, 0)
        nsm_unrec_zip = self.tmp / "iso.nsm"
        nsm_unrec_zip.write_bytes(make_harr_nsm(iso_blob, "zip", enc_len=4096))
        with self.assertRaises(UnrecoverableFormatError):
            recover_and_verify_file(str(nsm_unrec_zip), str(self.tmp / "iso.zip"), parse_harr_footer_file(nsm_unrec_zip))

    def test_self_contained_exif_jpeg_pdf_objstm_and_cancel(self):
        try:
            from PIL import Image
            from pypdf import PdfReader
        except ImportError:
            self.skipTest("Pillow/pypdf not installed in this Python runtime")
        import zlib as _z
        from app.harr import JobCancelledError, UnrecoverableFormatError

        # 1) Isolated large-EXIF JPEG (>6KB before DQT/SOF/DHT/SOS), ZERO siblings & NO @eaDir
        solo_dir = self.tmp / "solo_jpg"
        solo_dir.mkdir(parents=True, exist_ok=True)
        raw_jpg_p = self.tmp / "base.jpg"
        Image.new("RGB", (160, 120), color=(40, 120, 220)).save(raw_jpg_p, format="JPEG", quality=90)
        raw_jpg = raw_jpg_p.read_bytes()
        app1_payload = b"Exif\x00\x00" + (b"X" * 6000)
        app1_seg = b"\xff\xe1" + struct.pack(">H", len(app1_payload) + 2) + app1_payload
        large_exif_jpg = raw_jpg[:2] + app1_seg + raw_jpg[2:]

        nsm_solo = solo_dir / "cover.nsm"
        nsm_solo.write_bytes(make_harr_nsm(large_exif_jpg, "jpg", enc_len=4096))
        out_solo = self.tmp / "cover_out.jpg"
        m_img, v_img = recover_and_verify_file(str(nsm_solo), str(out_solo), parse_harr_footer_file(nsm_solo))
        self.assertEqual(m_img, "jpeg_self_contained_carve")
        self.assertEqual((v_img["width"], v_img["height"]), (160, 120))

        # 2) Cancel check raises JobCancelledError cleanly
        with self.assertRaises(JobCancelledError):
            recover_and_verify_file(str(nsm_solo), str(self.tmp / "cancel.jpg"), parse_harr_footer_file(nsm_solo), cancel_check=lambda: True)

        # 3) PDF with /Type /Page hidden inside compressed /ObjStm stream past enc_len
        inner_page = b"<< /Type /Page /MediaBox [0 0 200 200] >>"
        hdr_map = b"10 0 "
        dec_stm = hdr_map + inner_page
        comp_stm = _z.compress(dec_stm)
        objstm_obj = (
            f"5 0 obj\n<< /Type /ObjStm /N 1 /First {len(hdr_map)} /Filter /FlateDecode /Length {len(comp_stm)} >>\nstream\n".encode()
            + comp_stm
            + b"\nendstream\nendobj\n"
        )
        pdf_payload = (b"%PDF-1.6\n" + (b"%" * 5000) + b"\n" + objstm_obj)
        nsm_pdf = self.tmp / "objstm.nsm"
        nsm_pdf.write_bytes(make_harr_nsm(pdf_payload, "pdf", enc_len=4096))
        out_pdf = self.tmp / "objstm_out.pdf"
        m_pdf, v_pdf = recover_and_verify_file(str(nsm_pdf), str(out_pdf), parse_harr_footer_file(nsm_pdf))
        self.assertTrue(v_pdf["ok"])
        self.assertGreaterEqual(v_pdf["pages"], 1)
        self.assertEqual(len(PdfReader(str(out_pdf)).pages), 1)

        # 4) PDF with 0 recoverable page objects past enc_len -> UnrecoverableFormatError
        empty_pdf = b"%PDF-1.5\n" + (b"A" * 6000)
        nsm_bad_pdf = self.tmp / "nopages.nsm"
        nsm_bad_pdf.write_bytes(make_harr_nsm(empty_pdf, "pdf", enc_len=4096))
        with self.assertRaises(UnrecoverableFormatError):
            recover_and_verify_file(str(nsm_bad_pdf), str(self.tmp / "bad.pdf"), parse_harr_footer_file(nsm_bad_pdf))

    def test_h264_binary_sps_builder_slice_solver_and_salvage_precheck(self):
        from app.harr import UnrecoverableFormatError
        from app.engines.video_engine import (
            _build_h264_sps_pps,
            _parse_sps_wh,
            _solve_h264_idr_slice_params,
            _synthesize_codec_candidates,
        )

        # 1) Pure-Python SPS/PPS builder produces accurate cropped dimensions via _parse_sps_wh
        sps_808, pps_808 = _build_h264_sps_pps(1920, 808, prof=100, fn_m4=0, poc_type=0, poc_m4=2, init_qp=-5, t8x8=1)
        self.assertEqual(sps_808[0], 0x67)
        self.assertEqual(pps_808[0], 0x68)
        self.assertEqual(_parse_sps_wh(sps_808), (1920, 808))

        sps_534, _ = _build_h264_sps_pps(1280, 534, prof=100, fn_m4=0, poc_type=0, poc_m4=2, init_qp=-6, t8x8=1)
        self.assertEqual(_parse_sps_wh(sps_534), (1280, 534))

        # 2) Pure-Python slice header solver recovers real observed IDR header alignments
        # Face Reader pattern (fn=0, pt=0, pm=2, bf=0, db=1 with deblock=1:-1:-1)
        idr_face = bytes.fromhex("658884003b6ffef781bf32cb643faac9")
        hdrs_face = _solve_h264_idr_slice_params(idr_face, {"cabac": "1", "deblock": "1:-1:-1"})
        self.assertIn((0, 0, 2, 0, 1), hdrs_face[:3])

        # Hulk mid-stream pattern (fn_m4=4, poc_m4=5, db=1, bf=0 — impossible at fn_m4=0)
        idr_hulk = bytes.fromhex("65888018000f95ffe75e4f9aab15bac2")
        hdrs_hulk = _solve_h264_idr_slice_params(idr_hulk, None)
        self.assertTrue(all(h[0] >= 3 for h in hdrs_hulk))
        self.assertIn((4, 0, 5, 0, 1), hdrs_hulk[:6])

        # 3) End-to-end FFmpeg pipe solver + spurious Annex-B 4MB precheck when FFmpeg is present
        if shutil.which("ffmpeg") and shutil.which("ffprobe"):
            raw_mp4 = self.tmp / "crop_src.mp4"
            subprocess.run(
                [
                    "ffmpeg", "-y", "-v", "error",
                    "-f", "lavfi", "-i", "testsrc=size=1280x536:rate=24:d=0.5",
                    "-c:v", "libx264", "-profile:v", "high", "-movflags", "+faststart",
                    "-x264-params", "ref=4:bframes=2:deblock=-1,-1",
                    "-pix_fmt", "yuv420p", str(raw_mp4),
                ],
                check=True,
            )
            # Strip moov head into mdat-only 4B AVCC sample so _synthesize_codec_candidates must solve SPS/PPS
            raw_b = raw_mp4.read_bytes()
            mdat_idx = raw_b.find(b"mdat")
            stsz_idx = raw_b.find(b"stsz")
            stco_idx = raw_b.find(b"stco")
            avcc_idx = raw_b.find(b"avcC")
            self.assertNotEqual(mdat_idx, -1)
            self.assertNotEqual(avcc_idx, -1)
            c0 = struct.unpack(">I", raw_b[stco_idx + 12:stco_idx + 16])[0]
            s0_sz = struct.unpack(">I", raw_b[stsz_idx + 20:stsz_idx + 24])[0]
            s0_bytes = raw_b[c0:c0 + s0_sz]
            cands = _synthesize_codec_candidates(
                raw_b[mdat_idx - 4:mdat_idx + 4 + 65536],
                is_hevc=False,
                filename_hint="Sample.Movie.1080p.WEB-DL.mp4",
                tmp_dir=str(self.tmp),
                raw_samples=[s0_bytes],
            )
            self.assertTrue(any(w == 1280 and 528 <= h <= 560 for _, w, h, _ in cands), f"Unexpected cands: {[(w, h) for _, w, h, _ in cands]}")

            # Isolated no-sibling Faststart MP4 recovery with encrypted avcC exercises stsc_entries + synthesis end-to-end
            no_sib_dir = self.tmp / "isolated_faststart"
            no_sib_dir.mkdir(parents=True, exist_ok=True)
            enc_cut = avcc_idx + 16
            self.assertLess(enc_cut, stsz_idx)
            nsm_iso = no_sib_dir / "Movie.1080p.WEB-DL.nsm"
            nsm_iso.write_bytes(make_harr_nsm(raw_b, "mp4", enc_len=enc_cut))
            out_iso = no_sib_dir / "out_iso.mp4"
            m_iso, v_iso = recover_and_verify_file(str(nsm_iso), str(out_iso), parse_harr_footer_file(nsm_iso))
            self.assertTrue(v_iso["ok"], v_iso)
            self.assertIn("faststart", m_iso)

            # Spurious 00 00 01 65 bytes inside unrecoverable .tmp must fail 4MB precheck fast
            fake_tmp = (b"\x00" * 5000) + b"\x00\x00\x01\x65\x88\x84\x00\x00\x00\x01\x41" + (b"\x55" * 16000)
            nsm_fake = self.tmp / "spurious_26M00S.mp4.nsm"
            nsm_fake.write_bytes(make_harr_nsm(fake_tmp, "tmp", enc_len=4096))
            with self.assertRaises(UnrecoverableFormatError):
                recover_and_verify_file(str(nsm_fake), str(self.tmp / "spurious.mp4"), parse_harr_footer_file(nsm_fake))

    @unittest.skipUnless(shutil.which("ffmpeg"), "ffmpeg required")
    def test_mkv_open_gop_idr_selection_and_noaccurate_seek(self):
        from unittest.mock import patch
        from app.engines import video_engine as ve
        from app.harr import UnrecoverableFormatError

        src_mkv = self.tmp / "src_open_gop.mkv"
        proc = subprocess.run(
            [
                "ffmpeg", "-y", "-v", "error",
                "-f", "lavfi", "-i", "testsrc=size=1280x720:rate=12",
                "-t", "6.5", "-c:v", "libx264", "-preset", "ultrafast",
                "-pix_fmt", "yuv420p", "-g", "12", "-bf", "0",
                "-f", "matroska", str(src_mkv),
            ],
            capture_output=True, text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        raw = src_mkv.read_bytes()
        c0_off = raw.find(b"\x1F\x43\xB6\x75")
        self.assertGreater(c0_off, 0)

        # Extract genuine IDR and non-IDR P-frame payloads from generated clusters
        idr_pay = p_pay = None
        tail_clusters = b""
        cur = c0_off
        while cur + 8 < len(raw):
            el = ve._parse_ebml_elem(raw, cur, len(raw))
            if not el or el[0] != 0x1F43B675:
                break
            if tail_clusters == b"" and p_pay is not None and idr_pay is not None:
                tail_clusters = raw[cur:]
            cp = el[3]
            while cp + 4 < el[4]:
                cel = ve._parse_ebml_elem(raw, cp, el[4])
                if not cel:
                    break
                if cel[0] in (0xA3, 0xA0):
                    blk = None
                    if cel[0] == 0xA3:
                        blk = (cel[3], cel[4])
                    else:
                        gp = cel[3]
                        while gp + 2 < cel[4]:
                            ge = ve._parse_ebml_elem(raw, gp, cel[4])
                            if not ge:
                                break
                            if ge[0] == 0xA1:
                                blk = (ge[3], ge[4])
                                break
                            gp = ge[4]
                    if blk:
                        trk, tw = ve._read_vint(raw, blk[0])
                        if trk == 1 and blk[0] + tw + 3 <= blk[1]:
                            pay = ve._unwrap_mkv_first_frame(raw[blk[0] + tw + 3:blk[1]], raw[blk[0] + tw + 2])
                            if ve._is_vcl_idr_payload(pay):
                                if idr_pay is None:
                                    idr_pay = pay
                            elif p_pay is None:
                                p_pay = pay
                cp = cel[4]
            cur = el[4]

        self.assertIsNotNone(idr_pay)
        self.assertIsNotNone(p_pay)
        self.assertGreater(len(tail_clusters), 0)
        self.assertTrue(ve._is_vcl_idr_payload(idr_pay))
        self.assertFalse(ve._is_vcl_idr_payload(p_pay))

        # Construct open-GOP Cluster 0 starting with unreferenced P-frame BlockGroup before IDR SimpleBlock
        pre_bg = ve._mkv_elem(
            "a0",
            ve._mkv_elem("a1", b"\x81\x00\x00\x00" + p_pay) + ve._mkv_elem("fb", b"\xd6"),
        )
        idr_sb = ve._mkv_elem("a3", b"\x81\x00\x54\x80" + idr_pay)
        open_gop_c0 = ve._mkv_elem("1f43b675", ve._mkv_uint("e7", 0) + pre_bg + idr_sb)

        enc_len = 4096
        nsm_open = self.tmp / "OpenGop.720p.BluRay.x264.nsm"
        nsm_open.write_bytes(make_harr_nsm((b"\x00" * enc_len) + open_gop_c0 + tail_clusters, "mkv", enc_len=enc_len))
        out_open = self.tmp / "out_open_gop.mkv"

        real_run_ffmpeg = ve._run_ffmpeg
        seen_cmds: list[list[str]] = []

        def spy_run_ffmpeg(cmd, *args, **kwargs):
            seen_cmds.append(list(cmd))
            return real_run_ffmpeg(cmd, *args, **kwargs)

        with patch.object(ve, "_run_ffmpeg", side_effect=spy_run_ffmpeg):
            method, info = recover_and_verify_file(str(nsm_open), str(out_open), parse_harr_footer_file(nsm_open))

        self.assertTrue(info["ok"], info)
        self.assertIn("mkv_dynamic_remux", method)

        seek_cmds = [c for c in seen_cmds if "-ss" in c and any(str(out_open) in a for a in c)]
        self.assertGreaterEqual(len(seek_cmds), 2, seen_cmds)
        for cmd in seek_cmds:
            ss_idx = cmd.index("-ss")
            self.assertGreater(ss_idx, 0)
            self.assertEqual(cmd[ss_idx - 1], "-noaccurate_seek", cmd)

        # Unrecoverable MKV (no IDR / unsynthesizable CodecPrivate) must fail fast with UnrecoverableFormatError
        bad_pay = b"\x00\x00\x00\x08\x41\x9a\x22\x33\x44\x55\x66\x77"
        bad_c0 = ve._mkv_elem("1f43b675", ve._mkv_uint("e7", 0) + ve._mkv_elem("a3", b"\x81\x00\x00\x00" + bad_pay))
        nsm_bad = self.tmp / "BadMkv.1080p.x264.nsm"
        nsm_bad.write_bytes(make_harr_nsm((b"\x00" * enc_len) + bad_c0, "mkv", enc_len=enc_len))
        with self.assertRaises(UnrecoverableFormatError):
            recover_and_verify_file(str(nsm_bad), str(self.tmp / "bad.mkv"), parse_harr_footer_file(nsm_bad))

    def test_run_ffmpeg_large_pipe_and_devnull(self):
        import sys
        from app.engines.video_engine import _detect_video_codec_from_nals, _parse_sps_wh, _run_ffmpeg

        res = _run_ffmpeg(
            [
                sys.executable, "-c",
                "import sys; sys.stdout.write('A'*160000); sys.stderr.write('B'*160000); "
                "assert sys.stdin.read() == ''",
            ],
            timeout=10,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(len(res.stdout), 160000)
        self.assertEqual(len(res.stderr), 160000)

        # Truncated SPS and spurious 00 00 01 67 inside length-prefixed AVCC slice must not crash
        with self.assertRaises(ValueError):
            _parse_sps_wh(b"\x67\x64\x00\x29")
        fake_slice = b"\x65\x88\x84" + (b"\x00\x00\x01\x67\x64\x00\x01\x68\xef\x80") + (b"\x11" * 40)
        avcc_sample = struct.pack(">I", len(fake_slice)) + fake_slice
        kind, priv, w, h = _detect_video_codec_from_nals([avcc_sample], filename_hint="Scarface.1080p.BluRay.x264.mkv")
        self.assertEqual(kind, "avc")
        self.assertIsNone(priv)
        self.assertEqual((w, h), (1920, 1080))


if __name__ == "__main__":
    unittest.main()
