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
    """Scan past encrypted prefix for 3 consecutive valid MPEG frames & preserve trailing ID3v1."""
    with open(src_path, "rb") as src:
        src.seek(enc_len)
        probe = src.read(min(1024 * 1024, max(0, orig_size - enc_len)))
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
    elif ext == ".m4a":
        try:
            from app.engines.video_engine import _recover_tail_moov
            method = _recover_tail_moov(src_nsm_path, out_path, orig_size, enc_len, cancel_check=cancel_check)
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
