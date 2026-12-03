"""TDD verification suite for NSM Recovery Hub v2.3.0 forensic RCAs and new engines."""

from __future__ import annotations

import os
import random
import shutil
import struct
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from app.config import DATA_DIR
from app.db import Database
from app.engines import recover_and_verify_file
from app.gdrive_client import GoogleDriveClient
from app.harr import classify_extension, parse_harr_footer_file, resolve_recovered_name
from app.worker import RecoveryWorker
from tests.test_harr_and_engines import make_harr_nsm


class TestV230ForensicsAndEngines(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="nsm_v230_test_"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_harr_42b_stub_and_v17_full_cipher_and_filename_guard(self):
        # 1) 42B HARR v1 empty-file stub must NOT extract Korean sentence after dot as extension
        stub = bytes.fromhex("48415252019a2e04d61695ea9869a6547dfb8031") + (b"\x00" * 18) + b"HARR"
        self.assertEqual(len(stub), 42)
        p42 = self.tmp / "Lecture 03. 동명사의 발생 배경.nsm"
        p42.write_bytes(stub)
        info42 = parse_harr_footer_file(p42)
        self.assertTrue(info42.harr_valid)
        self.assertEqual(info42.orig_size, 0)
        self.assertFalse(info42.recoverable)
        self.assertEqual(info42.orig_ext, "")

        # Also resolve_recovered_name on non-extension dot sentences
        r_name, r_ext = resolve_recovered_name("Lecture 03. 동명사의 발생 배경.nsm", "")
        self.assertEqual(r_ext, ".bin")
        self.assertEqual(r_name, "Lecture 03. 동명사의 발생 배경.bin")

        # 2) HARR v0x17 with enc_len=262144, enc_param=4 on 300KB full-random ciphertext -> recoverable=False
        rng = random.Random(42)
        cipher_300k = rng.randbytes(300_000)
        footer_v17 = b"pdf\x03HARR\x17" + (b"\xAA" * 24) + struct.pack(">QII", 300_000, 262144, 4) + b"HARR"
        p_v17 = self.tmp / "exam.nsm"
        p_v17.write_bytes(cipher_300k + footer_v17)
        info_v17 = parse_harr_footer_file(p_v17)
        self.assertFalse(info_v17.recoverable)
        self.assertIn("전구간 암호화", info_v17.recover_reason)

        # 3) HARR v0x17 on >= 1MB file with plaintext past 262144 -> recoverable=True
        big_plain = rng.randbytes(262144) + (b"%PDF-1.5\n1 0 obj\n<< /Type /Catalog >>\nendobj\n" * 25000)
        footer_big = b"pdf\x03HARR\x17" + (b"\xBB" * 24) + struct.pack(">QII", len(big_plain), 262144, 4) + b"HARR"
        p_big = self.tmp / "big_exam.nsm"
        p_big.write_bytes(big_plain + footer_big)
        info_big = parse_harr_footer_file(p_big)
        self.assertTrue(info_big.recoverable)

    def test_new_extension_categories_and_scanner_skips(self):
        self.assertEqual(classify_extension(".hwp"), "hwp")
        self.assertEqual(classify_extension(".doc"), "hwp")
        self.assertEqual(classify_extension(".srt"), "subtitle")
        self.assertEqual(classify_extension(".smi"), "subtitle")
        self.assertEqual(classify_extension(".txt"), "text")
        self.assertEqual(classify_extension(".m3u"), "text")
        self.assertEqual(classify_extension(".vob"), "video")
        self.assertEqual(classify_extension(".7z"), "archive")
        self.assertEqual(classify_extension(".rar"), "archive")

        import app.config as cfg
        import app.worker as wk

        vol1 = self.tmp / "volume1"
        vol2 = self.tmp / "volume2"
        ddir = self.tmp / "data"
        (vol1 / "Download").mkdir(parents=True, exist_ok=True)
        (vol1 / "rclone_cache").mkdir(parents=True, exist_ok=True)
        (vol1 / "PlexMediaServer").mkdir(parents=True, exist_ok=True)
        (vol1 / "homes" / "user" / "backup.hbk").mkdir(parents=True, exist_ok=True)
        (vol1 / "cloud" / "remote_mount").mkdir(parents=True, exist_ok=True)
        vol2.mkdir(parents=True, exist_ok=True)
        ddir.mkdir(parents=True, exist_ok=True)

        # Put valid .nsm in Download, and decoys in skipped dirs
        (vol1 / "Download" / "keep.nsm").write_bytes(make_harr_nsm(b"A" * 5000 + b"hello\n", "txt", enc_len=4096))
        (vol1 / "rclone_cache" / "skip1.nsm").write_bytes(make_harr_nsm(b"B" * 6000, "txt", enc_len=4096))
        (vol1 / "PlexMediaServer" / "skip2.nsm").write_bytes(make_harr_nsm(b"C" * 6000, "txt", enc_len=4096))
        (vol1 / "homes" / "user" / "backup.hbk" / "skip3.nsm").write_bytes(make_harr_nsm(b"D" * 6000, "txt", enc_len=4096))
        (vol1 / "cloud" / "remote_mount" / "fuse.nsm").write_bytes(make_harr_nsm(b"E" * 6000, "txt", enc_len=4096))

        orig = (cfg.NAS_VOLUME1, cfg.NAS_VOLUME2, cfg.DATA_DIR)
        try:
            cfg.NAS_VOLUME1, cfg.NAS_VOLUME2, cfg.DATA_DIR = vol1, vol2, ddir
            wk.NAS_VOLUME1, wk.NAS_VOLUME2, wk.DATA_DIR = vol1, vol2, ddir
            db = Database(ddir / "scan.db")
            worker = wk.RecoveryWorker(db, GoogleDriveClient(db, conf_path=self.tmp / "none.conf"))

            sc = worker.scan_nas_sync("/volume1", decode_harr=True, max_items=100)
            paths = {it["path"] for it in sc["items"]}
            self.assertIn("/volume1/Download/keep.nsm", paths)
            self.assertNotIn("/volume1/rclone_cache/skip1.nsm", paths)
            self.assertNotIn("/volume1/PlexMediaServer/skip2.nsm", paths)
            self.assertNotIn("/volume1/homes/user/backup.hbk/skip3.nsm", paths)

            # Simulate st_dev mount boundary for remote_mount
            real_stat = os.stat
            mount_path = str((vol1 / "cloud" / "remote_mount").resolve())

            def fake_stat(p, *a, **kw):
                st = real_stat(p, *a, **kw)
                if os.path.realpath(str(p)) == mount_path:
                    class _FakeSt:
                        st_dev = st.st_dev + 999
                        st_mode = st.st_mode
                        st_size = st.st_size
                    return _FakeSt()
                return st

            with patch("app.worker.os.stat", side_effect=fake_stat):
                sc_cloud = worker.scan_nas_sync("/volume1/cloud", decode_harr=True, max_items=100)
            self.assertEqual(sc_cloud["total_nsm"], 0)
            self.assertIn("/volume1/cloud/remote_mount", sc_cloud["summary"].get("skipped_mounts", []))
        finally:
            cfg.NAS_VOLUME1, cfg.NAS_VOLUME2, cfg.DATA_DIR = orig
            wk.NAS_VOLUME1, wk.NAS_VOLUME2, wk.DATA_DIR = orig

    def test_mp4_tail_moov_sep_trailer_and_sibling_tail_and_audio_complement(self):
        from app.engines.video_engine import (
            _box,
            _build_h264_sps_pps,
            _extract_faststart_layout,
            _find_tail_moov,
            _fullbox,
            _make_avcc_from_sps_pps,
            _make_hdlr,
            _make_mdhd,
            _make_mvhd,
            _make_stco,
            _make_stsc,
            _make_stsd_avc1,
            _make_stss,
            _make_stsz,
            _make_stts,
            _make_tkhd,
            _make_vmhd,
            _make_dinf,
            _parse_trak_timing_and_stco,
            _recover_tail_moov,
            find_sibling_codec_config,
        )

        # 1) Tail-moov MP4 with soun BEFORE vide and trailing b"===SEP===..." garbage after moov
        sps, pps = _build_h264_sps_pps(640, 360)
        avcc = _make_avcc_from_sps_pps(sps, pps)
        ftyp = _box(b"ftyp", b"isom\x00\x00\x02\x00isommp41")
        idr_s = struct.pack(">I", 64) + b"\x65" + (b"\x22" * 63)
        p_s = struct.pack(">I", 40) + b"\x41" + (b"\x33" * 39)
        aud_s = b"\xAA" * 64
        mdat_payload = idr_s + aud_s + idr_s + p_s
        mdat_off = len(ftyp)
        mdat = _box(b"mdat", mdat_payload)
        v_off0 = mdat_off + 8
        a_off0 = v_off0 + len(idr_s)
        v_off1 = a_off0 + len(aud_s)

        smhd = _fullbox(b"smhd", 0, 0, b"\x00" * 4)
        mp4a_sd = _fullbox(b"stsd", 0, 0, struct.pack(">I", 1) + _box(b"mp4a", b"\x00" * 28))
        trak_soun = _box(
            b"trak",
            _make_tkhd(1, 1000, 0, 0)
            + _box(b"mdia", _make_mdhd(44100, 44100) + _make_hdlr(b"soun", b"SoundHandler\x00")
                   + _box(b"minf", smhd + _make_dinf() + _box(b"stbl", mp4a_sd + _make_stts([(1, 1024)]) + _make_stsc([(1, 1, 1)]) + _make_stsz([len(aud_s)]) + _make_stco([a_off0])))),
        )
        # Put a long audio stts/padding so mdat_data_off > 4096 if needed; here enc_len=100 for synthetic unit check
        trak_vide = _box(
            b"trak",
            _make_tkhd(2, 1000, 640, 360)
            + _box(b"mdia", _make_mdhd(24000, 3000) + _make_hdlr(b"vide")
                   + _box(b"minf", _make_vmhd() + _make_dinf() + _box(b"stbl", _make_stsd_avc1(640, 360, avcc) + _make_stts([(3, 1000)]) + _make_stss([1, 2]) + _make_stsc([(1, 1, 1), (2, 2, 1)]) + _make_stsz([len(idr_s), len(idr_s), len(p_s)]) + _make_stco([v_off0, v_off1])))),
        )
        moov = _box(b"moov", _make_mvhd(1000, 1000, 3) + trak_soun + trak_vide)
        sep_trailer = b"===SEP===subtitle_metadata_block"
        raw_sep_mp4 = ftyp + mdat + moov + sep_trailer
        # Pad mdat? Wait: enc_len=96 (< a_off0=100) so only first video sample is encrypted
        nsm_sep = self.tmp / "fairy_sep.nsm"
        nsm_sep.write_bytes(make_harr_nsm(raw_sep_mp4, "mp4", enc_len=96))
        harr_sep = parse_harr_footer_file(nsm_sep)
        with open(nsm_sep, "rb") as f:
            m_off, m_bytes, _ = _find_tail_moov(f, harr_sep.orig_size, harr_sep.enc_len)
        self.assertEqual(m_bytes, moov)
        out_sep = self.tmp / "fairy_sep.mp4"
        mode_sep = _recover_tail_moov(str(nsm_sep), str(out_sep), harr_sep.orig_size, harr_sep.enc_len)
        self.assertIn("tail_moov_clean_idr", mode_sep)
        # Ensure ===SEP=== was cleanly stripped from end of recovered tail-moov MP4
        self.assertFalse(out_sep.read_bytes().endswith(sep_trailer))

        # 2) Sibling MP4 with Tail-moov (>4MB offset) must be found by find_sibling_codec_config
        sib_dir = self.tmp / "choi_dir"
        sib_dir.mkdir(parents=True, exist_ok=True)
        big_mdat = _box(b"mdat", b"\x00" * (4 * 1024 * 1024 + 50_000))
        (sib_dir / "lecture_01.mp4").write_bytes(ftyp + big_mdat + moov)
        target_nsm = sib_dir / "lecture_06.nsm"
        target_nsm.write_bytes(make_harr_nsm(b"\x00" * 8192, "mp4", enc_len=4096))
        sib_res = find_sibling_codec_config(str(target_nsm))
        self.assertIsNotNone(sib_res)
        self.assertEqual(sib_res[0], b"avc1")
        self.assertEqual((sib_res[2], sib_res[3]), (640, 360))

        # 3) Faststart MP4 where Track 1 (vide) is encrypted inside [0..4096], leaving ONLY Track 2 (soun) intact!
        v_s1 = struct.pack(">I", 90) + b"\x65\x88" + (b"\x11" * 88)
        v_s2 = struct.pack(">I", 70) + b"\x41\x9a" + (b"\x22" * 68)
        v_s3 = struct.pack(">I", 80) + b"\x65\x88" + (b"\x33" * 78)
        a_c1 = b"\xDE\xAD\xBE\xEF" * 16  # 64B
        a_c2 = b"\xCA\xFE\xBA\xBE" * 16  # 64B
        fs_mdat_payload = v_s1 + v_s2 + a_c1 + v_s3 + a_c2
        # Build header big enough (> 5KB) so trak_soun sits completely past enc_len=4096
        pad_box = _box(b"free", b"\x00" * 4500)
        hdr_prefix_len = len(ftyp) + len(pad_box) + 8 + 20  # mvhd+trak_vide placeholder
        # Construct audio trak with exact mdat offsets!
        # Let's compute exact mdat_off dynamically
        def build_fs(mdat_start_off: int) -> bytes:
            a1_off = mdat_start_off + 8 + len(v_s1) + len(v_s2)
            a2_off = a1_off + len(a_c1) + len(v_s3)
            t_soun = _box(
                b"trak",
                _make_tkhd(2, 2000, 0, 0)
                + _box(b"mdia", _make_mdhd(44100, 88200) + _make_hdlr(b"soun", b"SoundHandler\x00")
                       + _box(b"minf", smhd + _make_dinf() + _box(b"stbl", mp4a_sd + _make_stts([(2, 1024)]) + _make_stsc([(1, 1, 1)]) + _make_stsz([len(a_c1), len(a_c2)]) + _make_stco([a1_off, a2_off])))),
            )
            fake_moov = _box(b"moov", _make_mvhd(1000, 2000, 3) + pad_box + t_soun)
            return ftyp + fake_moov + _box(b"mdat", fs_mdat_payload)

        trial = build_fs(0)
        mdat_pos = trial.find(b"mdat") - 4
        fs_bytes = build_fs(mdat_pos)
        fs_nsm = self.tmp / "audio_only_surviving_faststart.nsm"
        # Encrypt first 4096 bytes (destroys ftyp + moov head + free padding, leaving t_soun intact past 4096)
        fs_nsm.write_bytes(make_harr_nsm(fs_bytes, "mp4", enc_len=4096))
        layout = _extract_faststart_layout(str(fs_nsm), len(fs_bytes), 4096)
        self.assertEqual(layout["vsamp"], 3)
        self.assertEqual(layout["stsz_list"], [len(v_s1), len(v_s2), len(v_s3)])
        self.assertEqual(len(layout["v_stco"]), 2)
        self.assertEqual(layout["stsc_entries"], [(1, 2, 1), (2, 1, 1)])

    @unittest.skipUnless(shutil.which("ffmpeg") and shutil.which("ffprobe"), "ffmpeg required")
    def test_mp4_e2e_sep_trailer_and_audio_complement_recovery(self):
        src_mp4 = self.tmp / "e2e_src.mp4"
        subprocess.run(
            [
                "ffmpeg", "-y", "-v", "error",
                "-f", "lavfi", "-i", "testsrc=size=320x240:rate=24",
                "-f", "lavfi", "-i", "sine=frequency=440:sample_rate=44100",
                "-t", "3.0", "-c:v", "libx264", "-g", "24", "-keyint_min", "24",
                "-pix_fmt", "yuv420p", "-c:a", "aac",
                str(src_mp4),
            ],
            check=True,
        )
        # 1) Tail-moov with ===SEP=== trailer
        sep_nsm = self.tmp / "e2e_sep.nsm"
        sep_nsm.write_bytes(make_harr_nsm(src_mp4.read_bytes() + b"===SEP===dummy_tail", "mp4", enc_len=4096))
        out_sep = self.tmp / "e2e_sep.mp4"
        m1, v1 = recover_and_verify_file(str(sep_nsm), str(out_sep), parse_harr_footer_file(sep_nsm))
        self.assertTrue(v1["ok"], v1)
        self.assertIn("tail_moov", m1)

        # 2) Faststart MP4 where video trak is completely encrypted (enc_cut right before soun trak)
        fs_mp4 = self.tmp / "e2e_fs.mp4"
        subprocess.run(
            [
                "ffmpeg", "-y", "-v", "error",
                "-f", "lavfi", "-i", "testsrc=size=640x360:rate=24",
                "-f", "lavfi", "-i", "sine=frequency=440:sample_rate=44100",
                "-t", "3.0", "-c:v", "libx264", "-g", "24", "-movflags", "+faststart",
                "-pix_fmt", "yuv420p", "-c:a", "aac",
                str(fs_mp4),
            ],
            check=True,
        )
        raw_fs = fs_mp4.read_bytes()
        # Find second 'trak' (audio trak) and encrypt right before its 8B box header so vide trak is wiped while soun trak survives
        t1 = raw_fs.find(b"trak")
        t2 = raw_fs.find(b"trak", t1 + 4)
        self.assertGreater(t2, t1)
        enc_cut = t2 - 4
        fs_nsm = self.tmp / "e2e_audio_only_640.nsm"
        fs_nsm.write_bytes(make_harr_nsm(raw_fs, "mp4", enc_len=enc_cut))
        out_fs = self.tmp / "e2e_fs_out.mp4"
        m2, v2 = recover_and_verify_file(str(fs_nsm), str(out_fs), parse_harr_footer_file(fs_nsm))
        self.assertTrue(v2["ok"], v2)
        self.assertIn("faststart", m2)

    def test_avi_vol_parser_and_chunk_chain_and_riff_rebuild(self):
        from app.engines.avi_engine import (
            _find_avi_chunk_sync_and_streams,
            _parse_ac3_frame_header,
            _parse_mpeg4_vol_dimensions,
        )

        # 1) Construct valid MPEG-4 ASP VOL header (640x480, time_inc_res=24000, fixed_vop_inc=1001)
        # Bits: start(32)=00000120, random(1)=0, type_ind(8)=1, is_ol_id(1)=0, aspect(4)=1,
        #       control_params(1)=0, shape(2)=0, marker(1)=1, vop_time_inc_res(16)=24000,
        #       marker(1)=1, fixed_vop_rate(1)=1, fixed_vop_time_inc(15)=1001, marker(1)=1,
        #       width(13)=640, marker(1)=1, height(13)=480, marker(1)=1
        bits = []
        def wb(val, n):
            for i in range(n - 1, -1, -1):
                bits.append((val >> i) & 1)
        wb(0, 1)    # random_accessible_vol
        wb(1, 8)    # video_object_type_indication
        wb(0, 1)    # is_object_layer_identifier
        wb(1, 4)    # aspect_ratio_info
        wb(0, 1)    # vol_control_parameters
        wb(0, 2)    # vol_shape (rectangular)
        wb(1, 1)    # marker
        wb(24000, 16)  # vop_time_increment_resolution (15 bits needed for fixed_vop_time_inc)
        wb(1, 1)    # marker
        wb(1, 1)    # fixed_vop_rate
        wb(1001, 15)   # fixed_vop_time_increment
        wb(1, 1)    # marker
        wb(640, 13) # width
        wb(1, 1)    # marker
        wb(480, 13) # height
        wb(1, 1)    # marker
        while len(bits) % 8:
            bits.append(0)
        vol_body = bytes(int("".join(str(b) for b in bits[i:i + 8]), 2) for i in range(0, len(bits), 8))
        vol_pkt = b"\x00\x00\x01\x00\x00\x00\x01\x20" + vol_body + b"\x00\x00\x01\xb6\x10\x00"

        parsed_vol = _parse_mpeg4_vol_dimensions(vol_pkt)
        self.assertIsNotNone(parsed_vol)
        self.assertEqual(parsed_vol[:2], (640, 480))
        self.assertEqual(parsed_vol[2:], (24000, 1001))

        # 2) Valid AC-3 header (0x0b77 + crc + fscod=0 (48kHz) + frmsizecod=20 (192kbps -> 768B) + bsid=8 + acmod=2 (stereo))
        ac3_hdr = b"\x0b\x77\x12\x34\x14\x40\x40\x00" + (b"\x55" * 760)
        ac3_info = _parse_ac3_frame_header(ac3_hdr)
        self.assertIsNotNone(ac3_info)
        self.assertEqual(ac3_info["sample_rate"], 48000)
        self.assertEqual(ac3_info["channels"], 2)

        # 3) Synthetic encrypted AVI (>4096B encrypted header + 00dc/01wb chunk chain + idx1)
        movi = bytearray()
        def add_chk(tag: bytes, data: bytes):
            movi.extend(tag + struct.pack("<I", len(data)) + data)
            if len(data) & 1:
                movi.append(0)
        add_chk(b"00dc", vol_pkt)
        add_chk(b"01wb", ac3_hdr)
        add_chk(b"00dc", b"\x00\x00\x01\xb6\x50" + (b"\x11" * 50))
        add_chk(b"01wb", ac3_hdr)
        add_chk(b"00dc", b"\x00\x00\x01\xb6\x50" + (b"\x22" * 50))
        idx1 = b"idx1" + struct.pack("<I", 16) + b"00dc" + struct.pack("<III", 0x10, 4, len(vol_pkt))
        raw_avi = (b"\x00" * 4500) + b"LIST" + struct.pack("<I", 4 + len(movi)) + b"movi" + bytes(movi) + idx1
        nsm_avi = self.tmp / "cartoon.nsm"
        nsm_avi.write_bytes(make_harr_nsm(raw_avi, "avi", enc_len=4096))
        with open(nsm_avi, "rb") as f:
            sync = _find_avi_chunk_sync_and_streams(f, len(raw_avi), 4096)
        self.assertEqual(sync["width"], 640)
        self.assertEqual(sync["height"], 480)
        self.assertEqual(sync["video_fourcc"], b"XVID")
        self.assertIn(1, sync["audio_tracks"])
        self.assertEqual(sync["audio_tracks"][1]["format_tag"], 0x2000)

    @unittest.skipUnless(shutil.which("ffmpeg") and shutil.which("ffprobe"), "ffmpeg required")
    def test_avi_e2e_mpeg4_ac3_recovery(self):
        src_avi = self.tmp / "sample_xvid.avi"
        subprocess.run(
            [
                "ffmpeg", "-y", "-v", "error",
                "-f", "lavfi", "-i", "testsrc=size=320x240:rate=24",
                "-f", "lavfi", "-i", "sine=frequency=440:sample_rate=48000",
                "-t", "3.0", "-c:v", "mpeg4", "-vtag", "XVID", "-g", "24",
                "-c:a", "ac3", "-b:a", "192k",
                str(src_avi),
            ],
            check=True,
        )
        nsm_avi = self.tmp / "sample_xvid.nsm"
        nsm_avi.write_bytes(make_harr_nsm(src_avi.read_bytes(), "avi", enc_len=4096))
        out_avi = self.tmp / "sample_xvid_out.avi"
        m, v = recover_and_verify_file(str(nsm_avi), str(out_avi), parse_harr_footer_file(nsm_avi))
        self.assertTrue(v["ok"], v)
        self.assertIn("avi_", m)

    def test_mkv_header_stripping_and_multi_offset_hevc_inband_detection(self):
        from app.engines.video_engine import (
            _build_mkv_aux_track_entry,
            _detect_mkv_header_stripping,
            _mkv_elem,
            _mkv_uint,
            _scan_mkv_multi_offset_inband_codec,
        )

        # 1) Video 4-byte length with 1 leading 0x00 stripped (original 00 00 00 10 + 16B IDR -> 00 00 10 + 16B)
        idr_nal = b"\x65\x88" + (b"\xaa" * 14)
        unstripped_v = struct.pack(">I", len(idr_nal)) + idr_nal
        stripped_v = unstripped_v[1:]
        self.assertIsNone(_detect_mkv_header_stripping([unstripped_v, unstripped_v], is_video=True))
        self.assertEqual(_detect_mkv_header_stripping([stripped_v, stripped_v], is_video=True), b"\x00")

        # 2) AC-3 audio with 2-byte 0x0B77 syncword stripped (48kHz, 192kbps -> 768B frame -> 766B stripped)
        ac3_full = b"\x0b\x77\x12\x34\x14\x40\x40\x00" + (b"\x55" * 760)
        ac3_stripped = ac3_full[2:]
        self.assertEqual(_detect_mkv_header_stripping([ac3_stripped, ac3_stripped], is_video=False), b"\x0b\x77")
        aux_entry = _build_mkv_aux_track_entry(2, [ac3_stripped, ac3_stripped], False)
        self.assertIsNotNone(aux_entry)
        self.assertIn(b"A_AC3", aux_entry)
        self.assertIn(b"\x42\x54\x81\x03", aux_entry)  # ContentCompAlgo = 3 (header stripping)
        self.assertIn(b"\x0b\x77", aux_entry)

        # 3) HEVC VPS/SPS/PPS present only at a later cluster offset (e.g. cluster 5)
        vps = b"\x40\x01\x0c\x01\xff\xff\x01\x60\x00\x00\x03\x00\x90\x00\x00\x03\x00\x00\x03\x00\x5d\x95\x98\x09"
        sps = (
            b"\x42\x01\x01\x01\x60\x00\x00\x03\x00\x90\x00\x00\x03\x00\x00\x03\x00\x5d\xa0\x02\x80\x80\x2d\x16"
            b"\x59\x59\xa4\x93\x2b\xc0\x40\x40\x00\x00\x03\x00\x40\x00\x00\x07\x82"
        )
        pps = b"\x44\x01\xc1\x72\xb4\x62\x40"
        hevc_idr_no_hdr = struct.pack(">I", 12) + b"\x26\x01\xaf" + (b"\x11" * 9)
        hevc_idr_with_hdr = (
            struct.pack(">I", len(vps)) + vps
            + struct.pack(">I", len(sps)) + sps
            + struct.pack(">I", len(pps)) + pps
            + hevc_idr_no_hdr
        )
        clusters = bytearray()
        ranges: list[tuple[int, int]] = []
        for idx in range(6):
            payload = hevc_idr_with_hdr if idx == 4 else hevc_idr_no_hdr
            cl = _mkv_elem("1f43b675", _mkv_uint("e7", idx * 1000) + _mkv_elem("a3", b"\x81\x00\x00\x80" + payload))
            ranges.append((len(clusters), len(clusters) + len(cl)))
            clusters.extend(cl)

        kind, priv, w, h = _scan_mkv_multi_offset_inband_codec(bytes(clusters), 1, ranges, filename_hint="movie.mkv")
        self.assertEqual(kind, "hevc")
        self.assertIsNotNone(priv)
        self.assertGreater(w, 0)
        self.assertGreater(h, 0)

    @unittest.skipUnless(shutil.which("ffmpeg") and shutil.which("ffprobe"), "ffmpeg required")
    def test_mkv_e2e_header_stripping_and_aac_probe_partial_fallback(self):
        from app.engines.video_engine import _parse_ebml_elem, _probe_mkv_aac_config, _read_vint, _unwrap_mkv_first_frame

        # 1) Probe real AAC packets extracted from an MKV Cluster (44.1kHz mono)
        src_aac = self.tmp / "aac_mono.mkv"
        subprocess.run(
            [
                "ffmpeg", "-y", "-v", "error",
                "-f", "lavfi", "-i", "sine=frequency=440:sample_rate=44100",
                "-t", "1.5", "-ac", "1", "-c:a", "aac",
                str(src_aac),
            ],
            check=True,
        )
        aac_raw = src_aac.read_bytes()
        cl_off = aac_raw.find(b"\x1f\x43\xb6\x75")
        self.assertNotEqual(cl_off, -1)
        el = _parse_ebml_elem(aac_raw, cl_off, len(aac_raw))
        aac_samples = []
        cp = el[3]
        while cp + 4 < el[4] and len(aac_samples) < 6:
            cel = _parse_ebml_elem(aac_raw, cp, el[4])
            if not cel or cel[4] <= cp:
                break
            if cel[0] == 0xA3 and cel[3] + 4 < cel[4]:
                _, tw = _read_vint(aac_raw, cel[3])
                flags = aac_raw[cel[3] + tw + 2]
                aac_samples.append(_unwrap_mkv_first_frame(aac_raw[cel[3] + tw + 3:cel[4]], flags))
            cp = cel[4]
        self.assertGreaterEqual(len(aac_samples), 2)
        probed_cfg = _probe_mkv_aac_config(1, aac_samples, str(self.tmp))
        self.assertGreaterEqual(len(probed_cfg), 2)

        # 2) Recover 1280x720 MKV with destroyed EBML header & first cluster (past 4096B)
        src_strip = self.tmp / "strip_av_720p_x264.mkv"
        subprocess.run(
            [
                "ffmpeg", "-y", "-v", "error",
                "-f", "lavfi", "-i", "testsrc=size=1280x720:rate=12",
                "-f", "lavfi", "-i", "sine=frequency=440:sample_rate=48000",
                "-t", "5.0", "-c:v", "libx264", "-preset", "ultrafast", "-pix_fmt", "yuv420p",
                "-g", "12", "-bf", "0", "-c:a", "ac3", "-b:a", "192k",
                str(src_strip),
            ],
            check=True,
        )
        raw = src_strip.read_bytes()
        c0_off = raw.find(b"\x1f\x43\xb6\x75")
        self.assertGreater(c0_off, 0)
        nsm = self.tmp / "strip_av_720p_x264.nsm"
        nsm.write_bytes(make_harr_nsm((b"\x00" * 4096) + raw[c0_off:], "mkv", enc_len=4096))
        out = self.tmp / "strip_av_720p_out.mkv"
        m, v = recover_and_verify_file(str(nsm), str(out), parse_harr_footer_file(nsm))
        self.assertTrue(v["ok"], v)

    def test_wmv_asf_packet_stride_and_stream_properties_recovery(self):
        from app.engines.wmv_engine import (
            ASF_HEADER_OBJECT_GUID,
            ASF_STREAM_PROPERTIES_GUID,
            ASF_VIDEO_MEDIA_GUID,
            _build_asf_header_and_data_prefix,
            _detect_asf_packet_stride_and_start,
            _scan_surviving_asf_stream_properties,
        )

        # Construct synthetic surviving Video Stream Properties at offset 4200 (after enc_len=4096)
        video_type_data = (
            struct.pack("<IIHB", 320, 240, 0, 40)
            + struct.pack("<IiiHH4sIiiii", 40, 320, 240, 1, 24, b"WMV3", 0, 0, 0, 0, 0)
        )
        sp_body = (
            ASF_VIDEO_MEDIA_GUID
            + bytes.fromhex("0057fb20555bcf11a8fd00805f5c442b")
            + struct.pack("<QIIHI", 0, len(video_type_data), 0, 2, 0)
            + video_type_data
        )
        sp_obj = ASF_STREAM_PROPERTIES_GUID + struct.pack("<Q", 24 + len(sp_body)) + sp_body

        stride = 1444
        pkt_start = 4600
        prefix = bytearray(pkt_start)
        prefix[4200:4200 + len(sp_obj)] = sp_obj
        pkts = b"".join(b"\x82\x00\x00" + bytes([i]) + (b"\x22" * (stride - 4)) for i in range(6))
        blob = bytes(prefix) + pkts

        det_stride, det_start = _detect_asf_packet_stride_and_start(blob[4096:], base_off=4096)
        self.assertEqual(det_stride, stride)
        self.assertEqual(det_start, pkt_start)

        streams = _scan_surviving_asf_stream_properties(blob[4096:det_start])
        self.assertEqual(len(streams), 1)
        self.assertEqual(streams[0]["stream_num"], 2)
        self.assertTrue(streams[0]["is_video"])

        hdr = _build_asf_header_and_data_prefix(streams, pkt_size=det_stride, pkt_count=6)
        self.assertEqual(hdr[:16], ASF_HEADER_OBJECT_GUID)
        hdr_sz = struct.unpack("<Q", hdr[16:24])[0]
        self.assertIn(b"WMV3", hdr[:hdr_sz])
        self.assertEqual(hdr[hdr_sz:hdr_sz + 16], bytes.fromhex("3626b2758e66cf11a6d900aa0062ce6c"))

    @unittest.skipUnless(shutil.which("ffmpeg") and shutil.which("ffprobe"), "ffmpeg required")
    def test_wmv_e2e_survival_stream_properties_recovery(self):
        src_wmv = self.tmp / "lecture.wmv"
        subprocess.run(
            [
                "ffmpeg", "-y", "-v", "error",
                "-f", "lavfi", "-i", "testsrc=size=320x240:rate=24",
                "-f", "lavfi", "-i", "sine=frequency=440:sample_rate=44100",
                "-t", "2.0", "-c:v", "wmv2", "-c:a", "wmav2",
                "-metadata", "comment=" + ("X" * 5000),
                str(src_wmv),
            ],
            check=True,
        )
        raw = src_wmv.read_bytes()
        nsm_wmv = self.tmp / "lecture.nsm"
        nsm_wmv.write_bytes(make_harr_nsm(raw, "wmv", enc_len=4096))
        out_wmv = self.tmp / "lecture_out.wmv"
        m, v = recover_and_verify_file(str(nsm_wmv), str(out_wmv), parse_harr_footer_file(nsm_wmv))
        self.assertTrue(v["ok"], v)
        self.assertIn("wmv_asf_", m)

    def test_hwp5_ole2_section0_to_hwpx_and_worker_promoted_ext(self):
        import xml.etree.ElementTree as ET
        import zipfile
        import zlib

        # Build authentic HWP5 BodyText/Section0 records:
        # 1) HWPTAG_PARA_HEADER (tag=66, level=0, size=22)
        def hwp_rec(tag: int, level: int, payload: bytes) -> bytes:
            if len(payload) >= 0xFFF:
                hdr = tag | (level << 10) | (0xFFF << 20)
                return struct.pack("<II", hdr, len(payload)) + payload
            hdr = tag | (level << 10) | (len(payload) << 20)
            return struct.pack("<I", hdr) + payload

        # PARA_TEXT with: 16B SectionDef ctrl (code 2), Korean text, Tab ctrl (code 9), Para break (code 13)
        ctrl_secdef = struct.pack("<H", 2) + (b"\xaa" * 12) + struct.pack("<H", 2)
        ctrl_tab = struct.pack("<H", 9) + (b"\x00" * 12) + struct.pack("<H", 9)
        p1_text = ctrl_secdef + "전기기사 필기 요약 정리".encode("utf-16-le") + ctrl_tab + "1장 회로이론".encode("utf-16-le") + struct.pack("<H", 13)
        p2_text = "오옴의 법칙 V = I * R 과 키르히호프 법칙".encode("utf-16-le") + struct.pack("<H", 13)

        sec_raw = (
            hwp_rec(66, 0, b"\x00" * 22)
            + hwp_rec(67, 1, p1_text)
            + hwp_rec(66, 0, b"\x00" * 22)
            + hwp_rec(67, 1, p2_text)
        )
        co = zlib.compressobj(level=6, wbits=-15)
        sec_comp = co.compress(sec_raw) + co.flush()

        # Place encrypted 4096B prefix + 512B aligned OLE2 sector containing sec_comp
        ole_payload = bytearray(4608)
        ole_payload[4096:4096 + len(sec_comp)] = sec_comp
        nsm_hwp = self.tmp / "전기기사_요약.hwp.nsm"
        nsm_hwp.write_bytes(make_harr_nsm(bytes(ole_payload), "hwp", enc_len=4096))

        out_path = self.tmp / "전기기사_요약.hwp"
        m, v = recover_and_verify_file(str(nsm_hwp), str(out_path), parse_harr_footer_file(nsm_hwp))
        self.assertTrue(v["ok"], v)
        self.assertEqual(v.get("promoted_ext"), ".hwpx")
        self.assertIn("hwp", m)

        with zipfile.ZipFile(out_path, "r") as zf:
            self.assertIsNone(zf.testzip())
            self.assertEqual(zf.read("mimetype"), b"application/hwp+zip")
            ET.fromstring(zf.read("META-INF/container.xml"))
            ET.fromstring(zf.read("Contents/content.hpf"))
            sec_xml = zf.read("Contents/section0.xml").decode("utf-8")
            ET.fromstring(sec_xml)
            self.assertIn("전기기사 필기 요약 정리", sec_xml)
            self.assertIn("오옴의 법칙 V = I * R 과 키르히호프 법칙", sec_xml)

    def test_text_and_subtitle_engines_cp949_smi_utf8_srt_and_cipher_reject(self):
        # 1) CP949 Korean .smi encrypted first 4096B -> recovers wrapped <SAMI><BODY> UTF-8
        smi_head = ("<SAMI><HEAD><TITLE>테스트</TITLE></HEAD><BODY>\n" + ("<!-- pad -->\n" * 350)).encode("cp949")
        smi_tail = "\n<SYNC Start=1000><P Class=KRCC>안녕하세요 반갑습니다\n<SYNC Start=3000><P Class=KRCC>테스트 자막\n".encode("cp949")
        raw_smi = smi_head[:4096] + smi_tail
        nsm_smi = self.tmp / "movie.smi.nsm"
        nsm_smi.write_bytes(make_harr_nsm(raw_smi, "smi", enc_len=4096))
        out_smi = self.tmp / "movie.smi"
        m, v = recover_and_verify_file(str(nsm_smi), str(out_smi), parse_harr_footer_file(nsm_smi))
        self.assertTrue(v["ok"], v)
        txt_smi = out_smi.read_text(encoding="utf-8")
        self.assertIn("<SAMI>", txt_smi)
        self.assertIn("안녕하세요 반갑습니다", txt_smi)
        self.assertIn("</SAMI>", txt_smi)

        # 2) UTF-8 .srt aligned to intact cue block
        srt_raw = (b"broken partial line\n00:00:01,000 --> 00:00:02,000\npartial\n\n" * 120)
        srt_tail = "15\n00:01:10,500 --> 00:01:13,200\n두 번째 자막 테스트\n\n".encode("utf-8")
        raw_srt = srt_raw[:4096] + b"trash_fragment\n" + srt_tail
        nsm_srt = self.tmp / "sub.srt.nsm"
        nsm_srt.write_bytes(make_harr_nsm(raw_srt, "srt", enc_len=4096))
        out_srt = self.tmp / "sub.srt"
        m2, v2 = recover_and_verify_file(str(nsm_srt), str(out_srt), parse_harr_footer_file(nsm_srt))
        self.assertTrue(v2["ok"], v2)
        txt_srt = out_srt.read_text(encoding="utf-8")
        self.assertTrue(txt_srt.startswith("15\n00:01:10,500 -->"))

        # 3) High-entropy random cipher bytes rejected for .txt
        import random
        from app.harr import UnrecoverableFormatError
        rng = random.Random(42)
        cipher_txt = bytes(rng.randrange(256) for _ in range(8192))
        nsm_bad = self.tmp / "bad.txt.nsm"
        nsm_bad.write_bytes(make_harr_nsm(cipher_txt, "txt", enc_len=4096))
        with self.assertRaises(UnrecoverableFormatError):
            recover_and_verify_file(str(nsm_bad), str(self.tmp / "bad.txt"), parse_harr_footer_file(nsm_bad))

    def test_pdf_objstm_png_predictor_and_jpeg_scan_fallback(self):
        import zlib
        from io import BytesIO
        from PIL import Image
        from pypdf import PdfReader
        from app.engines.pdf_engine import _extract_objstm_inner_objects

        # 1) /ObjStm compressed with /Predictor 12 (PNG Up) + /Columns
        plain_inner = b"10 0\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>"
        cols = len(plain_inner)
        # Split into 2 rows for non-trivial Up filter: wait exact multiple of cols, e.g. padded 2-row
        row_w = 16
        padded = plain_inner + b" " * ((row_w - (len(plain_inner) % row_w)) % row_w)
        encoded = bytearray()
        prev_row = bytes(row_w)
        for r in range(0, len(padded), row_w):
            cur = padded[r:r + row_w]
            encoded.append(2)  # PNG Up filter
            encoded.extend(((cur[j] - prev_row[j]) & 0xFF) for j in range(row_w))
            prev_row = cur
        comp = zlib.compress(bytes(encoded))
        objstm = (
            f"99 0 obj\n<< /Type /ObjStm /N 1 /First 5 /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns {row_w} >> /Length {len(comp)} >>\nstream\n".encode()
            + comp
            + b"\nendstream\nendobj"
        )
        inner_map = _extract_objstm_inner_objects(objstm)
        self.assertIn(10, inner_map)
        self.assertIn(b"/Type /Page", inner_map[10])

        # 2) Scan PDF missing /Page indirect objects but containing valid embedded JPEG past enc_len=4096
        img_buf = BytesIO()
        Image.new("RGB", (64, 64), color=(20, 120, 220)).save(img_buf, format="JPEG", quality=85)
        jpg_bytes = img_buf.getvalue()
        raw_pdf = (b"%PDF-1.4\n" + (b"\x00" * 4200)) + jpg_bytes + b"\n%%EOF\n"
        nsm_pdf = self.tmp / "scanned.pdf.nsm"
        nsm_pdf.write_bytes(make_harr_nsm(raw_pdf, "pdf", enc_len=4096))
        out_pdf = self.tmp / "scanned.pdf"
        m, v = recover_and_verify_file(str(nsm_pdf), str(out_pdf), parse_harr_footer_file(nsm_pdf))
        self.assertTrue(v["ok"], v)
        self.assertEqual(len(PdfReader(str(out_pdf)).pages), 1)

    def test_flac_streaminfo_crc8_synthesis_mp3_16mb_and_cousin_jpeg_and_rar_7z(self):
        from io import BytesIO
        from PIL import Image
        from app.engines.audio_engine import _build_flac_streaminfo_header, _parse_flac_frame_header
        from app.engines.image_engine import _find_sibling_jpeg_headers
        from app.harr import UnrecoverableFormatError

        # 1) FLAC CRC-8 header parser & 42B STREAMINFO synthesis (24-bit 96kHz 2ch, bs=4096 -> code 0xC)
        # b0=0xFF, b1=0xF8 (fixed bs), b2=0xCB (bs_code=12 -> 4096, sr_code=11 -> 96kHz), b3=0x1C (ch=2 -> code 1, bps=24 -> code 6 -> (1<<4)|(6<<1)=0x1C)
        # frame_no=0 (0x00)
        hdr_wo_crc = bytes([0xFF, 0xF8, 0xCB, 0x1C, 0x00])
        crc = 0
        for byte in hdr_wo_crc:
            crc ^= byte
            for _ in range(8):
                crc = ((crc << 1) ^ 0x07) & 0xFF if (crc & 0x80) else ((crc << 1) & 0xFF)
        flac_hdr = hdr_wo_crc + bytes([crc])
        parsed = _parse_flac_frame_header(flac_hdr, 0)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["sample_rate"], 96000)
        self.assertEqual(parsed["channels"], 2)
        self.assertEqual(parsed["bits_per_sample"], 24)
        self.assertEqual(parsed["block_size"], 4096)

        si_hdr = _build_flac_streaminfo_header(4096, 96000, 2, 24)
        self.assertEqual(len(si_hdr), 42)
        self.assertEqual(si_hdr[:8], b"fLaC\x80\x00\x00\x22")

        # 2) MP3 with 2MB ID3v2 cover padding past enc_len=4096 (> previous 1MB cap)
        # 44.1kHz 128kbps MPEG1 Layer3 frame: FF FB 90 00 -> 417 bytes
        mp3_frame = b"\xff\xfb\x90\x00" + (b"\x55" * 413)
        raw_mp3 = (b"ID3" + (b"\x00" * (2 * 1024 * 1024))) + (mp3_frame * 6)
        nsm_mp3 = self.tmp / "bigcover.mp3.nsm"
        nsm_mp3.write_bytes(make_harr_nsm(raw_mp3, "mp3", enc_len=4096))
        out_mp3 = self.tmp / "bigcover.mp3"
        from app.engines.audio_engine import _recover_mp3
        m_mp3 = _recover_mp3(str(nsm_mp3), str(out_mp3), len(raw_mp3), 4096)
        self.assertIn("mp3_frame_resync", m_mp3)
        self.assertTrue(out_mp3.read_bytes().startswith(mp3_frame))

        # 3) Cousin JPEG search: target folder has NO clean .jpg, but parent->cousin folder has one
        series_root = self.tmp / "toki" / "seriesA"
        ep1 = series_root / "ep1"
        ep2 = series_root / "ep2"
        ep1.mkdir(parents=True)
        ep2.mkdir(parents=True)
        cousin_jpg = ep1 / "001.jpg"
        buf = BytesIO()
        im_c = Image.new("RGB", (256, 256))
        im_c.putdata([((x * 13) & 255, (y * 29) & 255, ((x ^ y) * 7) & 255) for y in range(256) for x in range(256)])
        im_c.save(buf, format="JPEG", quality=92)
        cousin_jpg.write_bytes(buf.getvalue())
        target_nsm = ep2 / "cover.jpg.nsm"
        target_nsm.write_bytes(b"\x00" * 100)
        cands = _find_sibling_jpeg_headers(str(target_nsm))
        self.assertTrue(any("001.jpg" in name for name, _ in cands), cands)

        # 4) Encrypted 7z/RAR header raises clear UnrecoverableFormatError (no cryptic ZIP EOCD error)
        raw_7z = b"\x00" * 8192
        nsm_7z = self.tmp / "locked.7z.nsm"
        nsm_7z.write_bytes(make_harr_nsm(raw_7z, "7z", enc_len=4096))
        with self.assertRaises(UnrecoverableFormatError) as ctx:
            recover_and_verify_file(str(nsm_7z), str(self.tmp / "locked.7z"), parse_harr_footer_file(nsm_7z))
        self.assertIn("7z", str(ctx.exception))

    @unittest.skipUnless(shutil.which("ffmpeg") and shutil.which("ffprobe"), "ffmpeg required")
    def test_flac_e2e_24bit_96khz_recovery(self):
        src_flac = self.tmp / "hires.flac"
        subprocess.run(
            [
                "ffmpeg", "-y", "-v", "error",
                "-f", "lavfi", "-i", "sine=frequency=440:sample_rate=96000",
                "-t", "3.0", "-ac", "2", "-sample_fmt", "s32", "-bits_per_raw_sample", "24", "-c:a", "flac",
                str(src_flac),
            ],
            check=True,
        )
        nsm_flac = self.tmp / "hires.flac.nsm"
        nsm_flac.write_bytes(make_harr_nsm(src_flac.read_bytes(), "flac", enc_len=4096))
        out_flac = self.tmp / "hires_out.flac"
        m, v = recover_and_verify_file(str(nsm_flac), str(out_flac), parse_harr_footer_file(nsm_flac))
        self.assertTrue(v["ok"], v)
        self.assertIn("flac_streaminfo", m)


if __name__ == "__main__":
    unittest.main()
