"""HEIC/HEIF photo recovery engine (embedded Motion Photo MP4 + EXIF + embedded JPEG preview + @eaDir)."""

from __future__ import annotations

import os
import shutil
import struct
import subprocess
from typing import Callable

from ..harr import JobCancelledError, UnrecoverableFormatError
from .image_engine import find_synology_eadir_thumb, verify_image_file


def _check_cancel(cancel_check: Callable[[], bool] | None) -> None:
    if cancel_check and cancel_check():
        raise JobCancelledError("사용자에 의해 작업이 취소되었습니다.")


def _find_embedded_mp4_span(body: bytes, enc_len: int) -> tuple[int, int] | None:
    """Locate an intact embedded Motion Photo MP4 (ftyp + mdat + moov) past enc_len."""
    pos = enc_len
    n = len(body)
    while pos < n - 32:
        idx = body.find(b"ftyp", pos)
        if idx == -1 or idx < enc_len + 4:
            break
        start = idx - 4
        bsz = struct.unpack(">I", body[start:start + 4])[0]
        if 16 <= bsz <= 128 and start + bsz < n:
            brand = body[idx + 4:idx + 8]
            if brand in (b"mp42", b"mp41", b"isom", b"qt  ", b"M4V ", b"avc1", b"3gp4"):
                # Walk top-level MP4 boxes from start
                cur = start
                seen_mdat = False
                seen_moov = False
                last_end = start
                steps = 0
                while cur + 8 <= n and steps < 64:
                    sz = struct.unpack(">I", body[cur:cur + 4])[0]
                    btype = body[cur + 4:cur + 8]
                    if sz == 1 and cur + 16 <= n:
                        sz = struct.unpack(">Q", body[cur + 8:cur + 16])[0]
                    if sz < 8 or cur + sz > n:
                        break
                    if btype == b"mdat":
                        seen_mdat = True
                    elif btype == b"moov":
                        seen_moov = True
                    cur += sz
                    last_end = cur
                    steps += 1
                if seen_mdat and seen_moov and (last_end - start) >= 16384:
                    return start, last_end
        pos = idx + 4
    return None


def _extract_best_embedded_jpeg(body: bytes, enc_len: int, out_path: str) -> dict | None:
    """Scan past enc_len for complete embedded JPEG previews (SOI..EOI) and pick the largest Pillow-verified one."""
    best_bytes: bytes | None = None
    best_ver: dict | None = None
    pos = enc_len
    n = len(body)
    found = 0
    while pos < n - 64 and found < 16:
        soi = body.find(b"\xff\xd8\xff", pos)
        if soi == -1:
            break
        eoi = body.find(b"\xff\xd9", soi + 32)
        if eoi == -1:
            break
        cand = body[soi:eoi + 2]
        if 512 <= len(cand) <= 20 * 1024 * 1024:
            try:
                with open(out_path, "wb") as f:
                    f.write(cand)
                ver = verify_image_file(out_path)
                if ver.get("ok"):
                    area = ver["width"] * ver["height"]
                    if best_ver is None or area > best_ver["width"] * best_ver["height"]:
                        best_ver = ver
                        best_bytes = cand
                    found += 1
            except Exception:
                pass
        pos = soi + 3

    if best_bytes is not None and best_ver is not None:
        with open(out_path, "wb") as f:
            f.write(best_bytes)
        return best_ver
    return None


def recover_and_verify_heic(
    src_nsm_path: str,
    out_path: str,
    orig_size: int,
    enc_len: int,
    orig_name: str,
    cancel_check: Callable[[], bool] | None = None,
) -> tuple[str, dict]:
    """Recover HEIC/HEIF via embedded Motion Photo MP4 keyframe, embedded JPEG preview, or Synology @eaDir."""
    _check_cancel(cancel_check)

    if orig_size > enc_len:
        with open(src_nsm_path, "rb") as f:
            body = f.read(orig_size)

        # 1. Embedded Motion Photo MP4 (100% plaintext past 4KB) -> extract full-frame keyframe JPEG
        mp4_span = _find_embedded_mp4_span(body, enc_len)
        if mp4_span and shutil.which("ffmpeg"):
            s_off, e_off = mp4_span
            tmp_mp4 = out_path + ".motion.mp4"
            try:
                with open(tmp_mp4, "wb") as mf:
                    mf.write(body[s_off:e_off])
                r = subprocess.run(
                    ["ffmpeg", "-y", "-v", "error", "-i", tmp_mp4, "-frames:v", "1", "-q:v", "2", out_path],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                if r.returncode == 0 and os.path.isfile(out_path) and os.path.getsize(out_path) > 2048:
                    ver = verify_image_file(out_path)
                    if ver.get("ok"):
                        ver["promoted_ext"] = ".jpg"
                        ver["detail"] = f"HEIC Motion Photo keyframe OK ({ver['width']}x{ver['height']}, mp4={e_off - s_off:,}B)"
                        return "heic_motion_photo_keyframe", ver
            finally:
                if os.path.exists(tmp_mp4):
                    try:
                        os.remove(tmp_mp4)
                    except OSError:
                        pass

        # 2. Embedded JPEG preview inside HEIC container past enc_len
        jpg_ver = _extract_best_embedded_jpeg(body, enc_len, out_path)
        if jpg_ver is not None:
            jpg_ver["promoted_ext"] = ".jpg"
            jpg_ver["detail"] = f"HEIC embedded JPEG preview OK ({jpg_ver['width']}x{jpg_ver['height']})"
            return "heic_embedded_jpeg", jpg_ver

    # 3. Synology @eaDir high-res thumbnail fallback
    thumb = find_synology_eadir_thumb(src_nsm_path, orig_name)
    if thumb is not None:
        shutil.copy2(thumb, out_path)
        ver = verify_image_file(out_path)
        if ver.get("ok"):
            ver["promoted_ext"] = ".jpg"
            return f"heic_eadir_thumb({thumb.name})", ver

    raise UnrecoverableFormatError(
        "HEIC/HEIF 복구 불가: 선두 4KB 헤더 파손 및 내장 모션포토·JPEG 프리뷰·@eaDir 썸네일이 존재하지 않습니다."
    )
