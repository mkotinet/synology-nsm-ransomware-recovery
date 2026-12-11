"""Audio structural recovery & verification engine (MP3, M4A, FLAC, WAV, OGG, WMA)."""

from __future__ import annotations

import json
import os
import shutil
import struct
import subprocess
from pathlib import Path
from typing import Callable

from ..harr import JobCancelledError, UnrecoverableFormatError
from .video_engine import _check_cancel, _run_ffmpeg


_MPEG1_L3_BR = [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0]
_MPEG2_L3_BR = [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0]
_SR_TABLE = {
    3: [44100, 48000, 32000],  # MPEG 1
    2: [22050, 24000, 16000],  # MPEG 2
    0: [11025, 12000, 8000],   # MPEG 2.5
}


def _mp3_frame_len(buf: bytes, pos: int) -> tuple[int, int] | None:
    """Validate an MPEG Audio frame header and return (frame_len, sample_rate) or None."""
    if pos + 4 > len(buf):
        return None
    b0, b1, b2, _ = buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]
    if b0 != 0xFF or (b1 & 0xE0) != 0xE0:
        return None
    ver = (b1 >> 3) & 0x03
    layer = (b1 >> 1) & 0x03
    if ver == 1 or layer == 0:
        return None
    br_idx = (b2 >> 4) & 0x0F
    sr_idx = (b2 >> 2) & 0x03
    pad = (b2 >> 1) & 0x01
    if br_idx in (0, 15) or sr_idx == 3:
        return None
    sr = _SR_TABLE[ver][sr_idx]
    if layer == 1:  # Layer III
        br = (_MPEG1_L3_BR[br_idx] if ver == 3 else _MPEG2_L3_BR[br_idx]) * 1000
        coef = 144 if ver == 3 else 72
        flen = (coef * br) // sr + pad
    elif layer == 2:  # Layer II
        br = _MPEG1_L3_BR[br_idx] * 1000
        flen = (144 * br) // sr + pad
    else:
        return None
    if flen < 24:
        return None
    return flen, sr


def _recover_mp3(src_path: str, out_path: str, orig_size: int, enc_len: int) -> str:
    """Scan past encrypted prefix (up to 16MB for large ID3v2 cover art) for 3 consecutive valid MPEG frames."""
    with open(src_path, "rb") as src:
        src.seek(enc_len)
        probe = src.read(min(16 * 1024 * 1024, max(0, orig_size - enc_len)))
        sync_pos = -1
        for i in range(max(0, len(probe) - 16)):
            f1 = _mp3_frame_len(probe, i)
            if not f1:
                continue
            p2 = i + f1[0]
            f2 = _mp3_frame_len(probe, p2)
            if not f2 or f2[1] != f1[1]:
                continue
            p3 = p2 + f2[0]
            f3 = _mp3_frame_len(probe, p3)
            if f3 and f3[1] == f1[1]:
                sync_pos = enc_len + i
                break

        if sync_pos == -1:
            raise ValueError("Valid consecutive MP3 sync frames not found")

        with open(out_path, "wb") as dst:
            src.seek(sync_pos)
            rem = orig_size - sync_pos
            buf_sz = 4 * 1024 * 1024
            while rem > 0:
                c = src.read(min(buf_sz, rem))
                if not c:
                    break
                dst.write(c)
                rem -= len(c)

    return f"mp3_frame_resync(off={sync_pos})"


def _recover_wav(src_path: str, out_path: str, orig_size: int, enc_len: int) -> str:
    """Rebuild standard 44-byte RIFF/WAVE header aligned past enc_len."""
    # Check sibling WAV fmt chunk in same directory
    fmt_chunk = None
    parent = Path(src_path).parent
    if parent.is_dir():
        for p in sorted(parent.iterdir()):
            if p.is_file() and p.suffix.lower() == ".wav" and p.stat().st_size > 64:
                with open(p, "rb") as sf:
                    sh = sf.read(64)
                if sh[:4] == b"RIFF" and sh[8:12] == b"WAVE" and sh[12:16] == b"fmt ":
                    fmt_sz = struct.unpack("<I", sh[16:20])[0]
                    if 16 <= fmt_sz <= 40:
                        fmt_chunk = sh[12:20 + fmt_sz]
                        break

    if not fmt_chunk:
        # Standard PCM 16-bit 44100 Hz Stereo
        fmt_chunk = b"fmt " + struct.pack("<IHHIIHH", 16, 1, 2, 44100, 44100 * 4, 4, 16)

    hdr_total = 12 + len(fmt_chunk) + 8
    pcm_start = max(hdr_total, enc_len)
    # Keep 4-byte sample block alignment
    if (pcm_start - hdr_total) % 4 != 0:
        pcm_start += 4 - ((pcm_start - hdr_total) % 4)
    if pcm_start >= orig_size:
        raise ValueError("WAV payload too small past encrypted header")

    data_size = orig_size - pcm_start
    riff_size = 4 + len(fmt_chunk) + 8 + data_size
    riff_hdr = b"RIFF" + struct.pack("<I", min(0xFFFFFFFF, riff_size)) + b"WAVE"
    data_hdr = b"data" + struct.pack("<I", min(0xFFFFFFFF, data_size))

    with open(src_path, "rb") as src, open(out_path, "wb") as dst:
        dst.write(riff_hdr + fmt_chunk + data_hdr)
        src.seek(pcm_start)
        rem = data_size
        while rem > 0:
            c = src.read(min(4 * 1024 * 1024, rem))
            if not c:
                break
            dst.write(c)
            rem -= len(c)
    return f"wav_riff_rebuild(pcm_start={pcm_start})"


_FLAC_SR_TABLE = {
    1: 88200, 2: 176400, 3: 192000, 4: 8000, 5: 16000, 6: 22050,
    7: 24000, 8: 32000, 9: 44100, 10: 48000, 11: 96000,
}
_FLAC_BPS_TABLE = {1: 8, 2: 12, 4: 16, 5: 20, 6: 24}


def _flac_crc8(data: bytes) -> int:
    """Compute FLAC frame header CRC-8 (polynomial 0x07)."""
    crc = 0
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = ((crc << 1) ^ 0x07) & 0xFF if (crc & 0x80) else ((crc << 1) & 0xFF)
    return crc


def _parse_flac_frame_header(buf: bytes, off: int, allow_bps0: bool = False) -> dict | None:
    """Parse and CRC-8 validate a FLAC frame header at buf[off]."""
    n = len(buf)
    if off + 6 > n:
        return None
    b0, b1, b2, b3 = buf[off], buf[off + 1], buf[off + 2], buf[off + 3]
    if b0 != 0xFF or (b1 & 0xFE) != 0xF8 or (b3 & 0x01) != 0:
        return None
    bs_code = b2 >> 4
    sr_code = b2 & 0x0F
    ch_assign = b3 >> 4
    bps_code = (b3 >> 1) & 0x07
    if bs_code == 0 or sr_code in (0, 15) or ch_assign >= 11:
        return None
    if bps_code in _FLAC_BPS_TABLE:
        bps = _FLAC_BPS_TABLE[bps_code]
    elif allow_bps0 and bps_code == 0:
        bps = 24
    else:
        return None

    channels = (ch_assign + 1) if ch_assign <= 7 else 2

    # UTF-8 coded frame or sample number at off + 4
    pos = off + 4
    if pos >= n:
        return None
    v0 = buf[pos]
    if (v0 & 0x80) == 0:
        extra = 0
        frame_num = v0
    else:
        ones = 0
        mask = 0x80
        while mask and (v0 & mask):
            ones += 1
            mask >>= 1
        if not (2 <= ones <= 7):
            return None
        extra = ones - 1
        frame_num = v0 & ((1 << (7 - ones)) - 1)
    if pos + 1 + extra > n:
        return None
    for k in range(1, 1 + extra):
        ck = buf[pos + k]
        if (ck & 0xC0) != 0x80:
            return None
        frame_num = (frame_num << 6) | (ck & 0x3F)
    pos += 1 + extra

    if bs_code == 1:
        block_size = 192
    elif 2 <= bs_code <= 5:
        block_size = 576 << (bs_code - 2)
    elif bs_code == 6:
        if pos + 1 > n:
            return None
        block_size = buf[pos] + 1
        pos += 1
    elif bs_code == 7:
        if pos + 2 > n:
            return None
        block_size = struct.unpack_from(">H", buf, pos)[0] + 1
        pos += 2
    else:
        block_size = 256 << (bs_code - 8)

    if sr_code in _FLAC_SR_TABLE:
        sample_rate = _FLAC_SR_TABLE[sr_code]
    elif sr_code == 12:
        if pos + 1 > n:
            return None
        sample_rate = buf[pos] * 1000
        pos += 1
    elif sr_code == 13:
        if pos + 2 > n:
            return None
        sample_rate = struct.unpack_from(">H", buf, pos)[0]
        pos += 2
    elif sr_code == 14:
        if pos + 2 > n:
            return None
        sample_rate = struct.unpack_from(">H", buf, pos)[0] * 10
        pos += 2
    else:
        return None

    if pos >= n or sample_rate <= 0:
        return None
    if _flac_crc8(buf[off:pos]) != buf[pos]:
        return None
    return {
        "block_size": block_size,
        "sample_rate": sample_rate,
        "channels": channels,
        "bits_per_sample": bps,
        "hdr_len": pos + 1 - off,
        "var_bs": bool(b1 & 0x01),
        "frame_num": frame_num,
    }


def _build_flac_streaminfo_header(
    block_size: int,
    sample_rate: int,
    channels: int,
    bits_per_sample: int,
    total_samples: int = 0,
) -> bytes:
    """Construct 42-byte 'fLaC' + last-metadata STREAMINFO block."""
    bs = max(16, min(65535, int(block_size)))
    packed = (
        ((int(sample_rate) & 0xFFFFF) << 44)
        | (((int(channels) - 1) & 0x7) << 41)
        | (((int(bits_per_sample) - 1) & 0x1F) << 36)
        | (int(max(0, total_samples)) & 0xFFFFFFFFF)
    )
    si = struct.pack(">HH", bs, bs) + b"\x00\x00\x00\x00\x00\x00" + struct.pack(">Q", packed) + (b"\x00" * 16)
    return b"fLaC\x80\x00\x00\x22" + si


def _recover_flac(
    src_path: str,
    out_path: str,
    orig_size: int,
    enc_len: int,
    cancel_check: Callable[[], bool] | None = None,
) -> str:
    """Scan past enc_len for CRC-8 validated FLAC frames, synthesize 42B fLaC+STREAMINFO, and remux."""
    _check_cancel(cancel_check)
    with open(src_path, "rb") as src:
        src.seek(enc_len)
        probe = src.read(min(4 * 1024 * 1024, max(0, orig_size - enc_len)))

        # Check direct intact 'fLaC' marker past enc_len first
        flac_idx = probe.find(b"fLaC")
        synth_hdr = b""
        sync_abs = -1
        tag_desc = ""

        if flac_idx != -1 and flac_idx + 42 < len(probe) and (probe[flac_idx + 4] & 0x7F) == 0:
            sync_abs = enc_len + flac_idx
            tag_desc = "flac_marker"
        else:
            pos = 0
            best_single: tuple[int, dict] | None = None
            n = len(probe)
            for pass_bps0 in (False, True):
                if sync_abs != -1:
                    break
                pos = 0
                while pos + 6 < n:
                    _check_cancel(cancel_check)
                    idx = probe.find(b"\xff", pos)
                    if idx == -1 or idx + 6 >= n:
                        break
                    if (probe[idx + 1] & 0xFE) == 0xF8:
                        info = _parse_flac_frame_header(probe, idx, allow_bps0=pass_bps0)
                        if info:
                            if best_single is None:
                                best_single = (idx, info)
                            confirmed = False
                            nxt = idx + 16
                            limit = min(n - 6, idx + 131072)
                            while nxt < limit:
                                j = probe.find(b"\xff", nxt, limit)
                                if j == -1:
                                    break
                                if (probe[j + 1] & 0xFE) == 0xF8:
                                    info2 = _parse_flac_frame_header(probe, j, allow_bps0=pass_bps0)
                                    if (
                                        info2
                                        and info2["sample_rate"] == info["sample_rate"]
                                        and info2["channels"] == info["channels"]
                                        and info2["bits_per_sample"] == info["bits_per_sample"]
                                    ):
                                        confirmed = True
                                        break
                                nxt = j + 1
                            if confirmed:
                                sync_abs = enc_len + idx
                                synth_hdr = _build_flac_streaminfo_header(
                                    info["block_size"], info["sample_rate"], info["channels"], info["bits_per_sample"]
                                )
                                tag_desc = f"flac_streaminfo({info['sample_rate']}Hz/{info['channels']}ch/{info['bits_per_sample']}bit)"
                                break
                    pos = idx + 1

            if sync_abs == -1 and best_single is not None:
                idx, info = best_single
                sync_abs = enc_len + idx
                synth_hdr = _build_flac_streaminfo_header(
                    info["block_size"], info["sample_rate"], info["channels"], info["bits_per_sample"]
                )
                tag_desc = f"flac_streaminfo({info['sample_rate']}Hz/{info['channels']}ch/{info['bits_per_sample']}bit)"

        if sync_abs == -1:
            raise UnrecoverableFormatError("유효한 FLAC 프레임 동기화(CRC-8)를 암호화 구간 이후에서 찾을 수 없습니다.")

        if synth_hdr:
            # Estimate exact total_samples from the final FLAC frame at tail so duration > 0 cleanly
            total_samples = 0
            tail_rd = min(131072, max(0, orig_size - sync_abs))
            if tail_rd >= 16:
                src.seek(orig_size - tail_rd)
                tail_buf = src.read(tail_rd)
                rpos = len(tail_buf) - 6
                last_info = None
                while rpos >= 0:
                    j = tail_buf.rfind(b"\xff", 0, rpos + 1)
                    if j == -1:
                        break
                    if j + 6 <= len(tail_buf) and (tail_buf[j + 1] & 0xFE) == 0xF8:
                        cand = _parse_flac_frame_header(tail_buf, j, allow_bps0=True)
                        if (
                            cand
                            and cand["sample_rate"] == info["sample_rate"]
                            and cand["channels"] == info["channels"]
                            and cand["bits_per_sample"] == info["bits_per_sample"]
                            and cand["var_bs"] == info["var_bs"]
                            and cand["frame_num"] >= info["frame_num"]
                        ):
                            last_info = cand
                            break
                    rpos = j - 1
                if last_info:
                    if info["var_bs"]:
                        total_samples = (last_info["frame_num"] - info["frame_num"]) + last_info["block_size"]
                    else:
                        total_samples = (last_info["frame_num"] - info["frame_num"] + 1) * info["block_size"]
            if total_samples <= 0:
                total_samples = max(info["block_size"], info["sample_rate"])
            synth_hdr = _build_flac_streaminfo_header(
                info["block_size"],
                info["sample_rate"],
                info["channels"],
                info["bits_per_sample"],
                total_samples=total_samples,
            )

        raw_flac = out_path + ".raw.flac"
        try:
            with open(raw_flac, "wb") as dst:
                if synth_hdr:
                    dst.write(synth_hdr)
                src.seek(sync_abs)
                rem = orig_size - sync_abs
                while rem > 0:
                    _check_cancel(cancel_check)
                    chunk = src.read(min(4 * 1024 * 1024, rem))
                    if not chunk:
                        break
                    dst.write(chunk)
                    rem -= len(chunk)

            if shutil.which("ffmpeg"):
                r = _run_ffmpeg(
                    ["ffmpeg", "-y", "-v", "error", "-fflags", "+genpts", "-i", raw_flac, "-c:a", "copy", "-f", "flac", out_path],
                    timeout=300,
                    cancel_check=cancel_check,
                )
                if r.returncode == 0 and os.path.exists(out_path) and os.path.getsize(out_path) > 128:
                    return tag_desc
            shutil.move(raw_flac, out_path)
            return tag_desc
        finally:
            if os.path.exists(raw_flac):
                try:
                    os.remove(raw_flac)
                except OSError:
                    pass


def _recover_audio_ffmpeg_salvage(
    src_path: str,
    out_path: str,
    orig_size: int,
    enc_len: int,
    orig_ext: str,
    cancel_check: Callable[[], bool] | None = None,
) -> str:
    """Fallback FFmpeg container/stream salvage past encrypted prefix for FLAC/M4A/OGG/AAC/WMA."""
    raw_tail = out_path + f".raw{orig_ext}"
    try:
        with open(src_path, "rb") as src:
            src.seek(enc_len)
            probe = src.read(min(2 * 1024 * 1024, max(0, orig_size - enc_len)))
            start_off = enc_len
            if orig_ext == ".flac":
                # Search for FLAC frame sync 0xFFF8 / 0xFFF9 or fLaC marker
                idx = probe.find(b"fLaC")
                if idx != -1:
                    start_off = enc_len + idx
            with open(raw_tail, "wb") as dst:
                src.seek(start_off)
                rem = orig_size - start_off
                buf_sz = 4 * 1024 * 1024
                while rem > 0:
                    _check_cancel(cancel_check)
                    c = src.read(min(buf_sz, rem))
                    if not c:
                        break
                    dst.write(c)
                    rem -= len(c)

        fmt_map = {".mp3": "mp3", ".m4a": "ipod", ".aac": "adts", ".flac": "flac", ".ogg": "ogg", ".wav": "wav"}
        fmt = fmt_map.get(orig_ext, orig_ext.lstrip("."))
        r = _run_ffmpeg(
            ["ffmpeg", "-y", "-v", "error", "-err_detect", "ignore_err", "-i", raw_tail, "-c", "copy", "-f", fmt, out_path],
            timeout=300,
            cancel_check=cancel_check,
        )
        if r.returncode == 0 and os.path.exists(out_path) and os.path.getsize(out_path) > 1024:
            return f"audio_ffmpeg_remux({fmt})"
        r2 = _run_ffmpeg(
            ["ffmpeg", "-y", "-v", "error", "-err_detect", "ignore_err", "-i", raw_tail, "-f", fmt, out_path],
            timeout=300,
            cancel_check=cancel_check,
        )
        if r2.returncode == 0 and os.path.exists(out_path) and os.path.getsize(out_path) > 1024:
            return f"audio_ffmpeg_salvage({fmt})"
        raise RuntimeError(f"Audio recovery failed: {r.stderr[:180]}")
    finally:
        if os.path.exists(raw_tail):
            os.remove(raw_tail)


def verify_audio_file(fpath: str, cancel_check: Callable[[], bool] | None = None) -> dict:
    """Verify recovered audio with ffprobe and full decode pass via ffmpeg."""
    _check_cancel(cancel_check)
    pr = _run_ffmpeg(
        [
            "ffprobe", "-v", "error",
            "-show_entries", "stream=index,codec_type,codec_name,channels,sample_rate",
            "-show_entries", "format=duration,size",
            "-of", "json", fpath,
        ],
        timeout=60,
        cancel_check=cancel_check,
    )
    if pr.returncode != 0:
        return {"ok": False, "detail": f"ffprobe failed: {pr.stderr.strip()[:200]}"}
    meta = json.loads(pr.stdout)
    dur = float(meta.get("format", {}).get("duration") or 0)
    streams = meta.get("streams", [])
    if dur <= 0 or not any(s.get("codec_type") == "audio" for s in streams):
        return {"ok": False, "detail": f"Invalid audio stream or duration={dur}"}

    dr = _run_ffmpeg(
        ["ffmpeg", "-v", "error", "-i", fpath, "-f", "null", "-"],
        timeout=180,
        cancel_check=cancel_check,
    )
    ok = dr.returncode == 0
    ast = next((s for s in streams if s.get("codec_type") == "audio"), {})
    detail = f"{ast.get('codec_name')} {ast.get('sample_rate')}Hz {ast.get('channels')}ch dur={dur:.1f}s decode={'OK' if ok else dr.stderr[:120]}"
    return {"ok": ok, "duration": round(dur, 2), "streams": streams, "detail": detail}


def _recover_m4a_faststart(
    src_path: str,
    out_path: str,
    orig_size: int,
    enc_len: int,
    cancel_check: Callable[[], bool] | None = None,
) -> str:
    """Track 8: Rebuild Faststart .m4a when ftyp/mvhd (<4KB) was encrypted but stsd(esds/alac)+stsz+stco survived >=4KB."""
    from app.engines.video_engine import (
        _box, _copy_range, _iter_mp4_boxes, _make_dinf, _make_hdlr,
        _make_mdhd, _make_mvhd, _make_stco, _make_stsc, _make_stsz, _make_stts, _make_tkhd, _fullbox,
    )

    _check_cancel(cancel_check)
    with open(src_path, "rb") as f:
        f.seek(enc_len)
        head = f.read(min(8 * 1024 * 1024, max(0, orig_size - enc_len)))

    # Locate surviving mdat box
    mdat_rel = -1
    mdat_hdr_sz = 8
    search_p = 0
    while search_p < len(head):
        idx = head.find(b"mdat", search_p)
        if idx < 4:
            if idx == -1:
                break
            search_p = idx + 4
            continue
        bsz = struct.unpack_from(">I", head, idx - 4)[0]
        abs_m = enc_len + idx - 4
        if bsz == 1 and idx + 12 <= len(head):
            bsz64 = struct.unpack_from(">Q", head, idx + 4)[0]
            if bsz64 >= 16 and abs_m + bsz64 <= orig_size + 64:
                mdat_rel = idx - 4
                mdat_hdr_sz = 16
                break
        elif bsz == 0 or (bsz >= 16 and abs_m + bsz <= orig_size + 64):
            mdat_rel = idx - 4
            mdat_hdr_sz = 8
            break
        search_p = idx + 4

    if mdat_rel == -1:
        raise ValueError("M4A faststart mdat box not found past enc_len")

    meta_buf = head[:mdat_rel]
    orig_mdat_abs = enc_len + mdat_rel
    mdat_data_start = orig_mdat_abs + mdat_hdr_sz
    mdat_data_len = max(0, orig_size - mdat_data_start)
    if mdat_data_len < 64:
        raise ValueError("M4A mdat payload empty")

    # Extract surviving stsd, stts, stsc, stsz, stco/co64 boxes from meta_buf
    def _find_box(btype: bytes) -> bytes | None:
        sp = 0
        while sp < len(meta_buf):
            i = meta_buf.find(btype, sp)
            if i == -1:
                return None
            if i >= 4:
                bsz = struct.unpack_from(">I", meta_buf, i - 4)[0]
                if 8 <= bsz <= len(meta_buf) - (i - 4):
                    return meta_buf[i - 4 : i - 4 + bsz]
            sp = i + 4
        return None

    stsd_box = _find_box(b"stsd")
    stsz_box = _find_box(b"stsz")
    stco_box = _find_box(b"stco")
    co64_box = _find_box(b"co64")
    stsc_box = _find_box(b"stsc")
    stts_box = _find_box(b"stts")

    if not stsz_box or (not stco_box and not co64_box):
        raise ValueError("M4A stsz/stco tables lost inside encrypted prefix")

    # Parse stsz sample count & sizes
    fixed_sz, sample_cnt = struct.unpack_from(">II", stsz_box, 12)
    if sample_cnt == 0:
        raise ValueError("M4A stsz has 0 samples")
    if fixed_sz > 0:
        sizes = [fixed_sz] * sample_cnt
    else:
        if 20 + sample_cnt * 4 > len(stsz_box):
            raise ValueError("M4A stsz truncated")
        sizes = list(struct.unpack_from(f">{sample_cnt}I", stsz_box, 20))

    # Parse stco / co64 chunk offsets
    if co64_box and len(co64_box) >= 16:
        ccnt = struct.unpack_from(">I", co64_box, 12)[0]
        offs = list(struct.unpack_from(f">{ccnt}Q", co64_box, 16))
    elif stco_box and len(stco_box) >= 16:
        ccnt = struct.unpack_from(">I", stco_box, 12)[0]
        offs = list(struct.unpack_from(f">{ccnt}I", stco_box, 16))
    else:
        raise ValueError("M4A empty stco/co64")

    # Determine sample rate & synthesize stsd if stsd was inside <4KB (standard 44.1kHz stereo AAC-LC mp4a/esds)
    sr = 44100
    if stsd_box is None:
        # Build standard AAC-LC 44.1kHz stereo esds (ASC = 0x12 0x10)
        asc = b"\x12\x10"
        dec_spec = bytes([0x05, len(asc)]) + asc
        dec_cfg = bytes([0x04, 13 + len(dec_spec), 0x40, 0x15, 0x00, 0x18, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00]) + dec_spec
        sl_cfg = b"\x06\x01\x02"
        es_body = b"\x00\x01\x00" + dec_cfg + sl_cfg
        es_desc = bytes([0x03, len(es_body)]) + es_body
        esds_box = _fullbox(b"esds", 0, 0, es_desc)
        mp4a_pay = (
            b"\x00" * 6 + struct.pack(">H", 1) + b"\x00" * 8
            + struct.pack(">HHII", 2, 16, 0, sr << 16)
            + esds_box
        )
        stsd_box = _fullbox(b"stsd", 0, 0, struct.pack(">I", 1) + _box(b"mp4a", mp4a_pay))
    else:
        # Read sample rate from mp4a/alac AudioSampleEntry if available
        if len(stsd_box) >= 48:
            sr_cand = struct.unpack_from(">I", stsd_box, 40)[0] >> 16
            if 8000 <= sr_cand <= 192000:
                sr = sr_cand

    if stts_box is None:
        stts_box = _make_stts([(sample_cnt, 1024)])
    if stsc_box is None:
        spc = max(1, (sample_cnt + len(offs) - 1) // max(1, len(offs)))
        stsc_box = _make_stsc([(1, spc, 1)])

    dur_ticks = sample_cnt * 1024
    smhd = _fullbox(b"smhd", 0, 0, b"\x00\x00\x00\x00")
    ftyp = _box(b"ftyp", b"M4A \x00\x00\x00\x00M4A mp42isom")

    # Compute exact new chunk offsets relative to new mdat_data_start (2-pass because moov sits after mdat!)
    new_mdat_hdr = (
        struct.pack(">I4sQ", 1, b"mdat", 16 + mdat_data_len)
        if (16 + mdat_data_len) > 0xFFFFFFFF
        else struct.pack(">I4s", 8 + mdat_data_len, b"mdat")
    )
    new_mdat_data_start = len(ftyp) + len(new_mdat_hdr)
    delta = new_mdat_data_start - mdat_data_start
    shifted_offs = [max(new_mdat_data_start, o + delta) for o in offs]
    new_stco = _make_stco(shifted_offs)

    stbl = _box(b"stbl", stsd_box + stts_box + stsc_box + _make_stsz(sizes) + new_stco)
    minf = _box(b"minf", smhd + _make_dinf() + stbl)
    mdia = _box(b"mdia", _make_mdhd(sr, dur_ticks) + _make_hdlr(b"soun", b"SoundHandler\x00") + minf)
    trak = _box(b"trak", _make_tkhd(1, dur_ticks, 0, 0) + mdia)
    moov = _box(b"moov", _make_mvhd(sr, dur_ticks, next_track_id=2) + trak)

    raw_m4a = out_path + ".fs_raw.m4a"
    try:
        with open(src_path, "rb") as src, open(raw_m4a, "wb") as dst:
            dst.write(ftyp + new_mdat_hdr)
            src.seek(mdat_data_start)
            _copy_range(src, dst, mdat_data_len, cancel_check=cancel_check)
            dst.write(moov)

        r = _run_ffmpeg(
            ["ffmpeg", "-y", "-v", "error", "-i", raw_m4a, "-c:a", "copy", "-movflags", "+faststart", "-f", "ipod", out_path],
            timeout=240,
            cancel_check=cancel_check,
        )
        if r.returncode == 0 and os.path.isfile(out_path) and os.path.getsize(out_path) > 512:
            return f"m4a_faststart_stbl_rebuild(samples={sample_cnt}, sr={sr})"
        shutil.move(raw_m4a, out_path)
        return f"m4a_faststart_raw(samples={sample_cnt}, sr={sr})"
    finally:
        if os.path.exists(raw_m4a):
            try:
                os.remove(raw_m4a)
            except OSError:
                pass


def recover_and_verify_audio(
    src_nsm_path: str,
    out_path: str,
    orig_size: int,
    enc_len: int,
    orig_ext: str,
    cancel_check: Callable[[], bool] | None = None,
) -> tuple[str, dict]:
    """Recover audio container and verify playability."""
    _check_cancel(cancel_check)
    if orig_size <= enc_len + 128:
        raise UnrecoverableFormatError(f"암호화 길이({enc_len}B) 이후 유효 오디오 데이터가 없습니다.")
    ext = orig_ext.lower()
    if ext == ".mp3":
        method = _recover_mp3(src_nsm_path, out_path, orig_size, enc_len)
    elif ext == ".wav":
        method = _recover_wav(src_nsm_path, out_path, orig_size, enc_len)
    elif ext == ".flac":
        method = _recover_flac(src_nsm_path, out_path, orig_size, enc_len, cancel_check=cancel_check)
    elif ext == ".m4a":
        method = ""
        try:
            from app.engines.video_engine import _recover_tail_moov
            method = _recover_tail_moov(src_nsm_path, out_path, orig_size, enc_len, cancel_check=cancel_check)
        except JobCancelledError:
            raise
        except Exception:
            try:
                method = _recover_m4a_faststart(src_nsm_path, out_path, orig_size, enc_len, cancel_check=cancel_check)
            except JobCancelledError:
                raise
            except Exception:
                method = _recover_audio_ffmpeg_salvage(src_nsm_path, out_path, orig_size, enc_len, ext, cancel_check=cancel_check)
    else:
        method = _recover_audio_ffmpeg_salvage(src_nsm_path, out_path, orig_size, enc_len, ext, cancel_check=cancel_check)

    verify = verify_audio_file(out_path, cancel_check=cancel_check)
    if not verify.get("ok"):
        raise RuntimeError(f"Audio verification failed ({method}): {verify.get('detail')}")
    return method, verify
