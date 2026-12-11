"""Image structural recovery & Synology @eaDir XL extraction engine (JPG, PNG, WebP)."""

from __future__ import annotations

import os
import re
import shutil
import struct
from pathlib import Path
from typing import Callable

from ..harr import JobCancelledError, UnrecoverableFormatError


def find_synology_eadir_thumb(nsm_path: str, orig_name: str, verify_pixels: bool = True) -> Path | None:
    """Locate Synology Photos @eaDir high-res thumbnail if it survived outside encryption.

    Supports case-insensitive directory matching on Linux Synology filesystems (e.g. .JPG vs .jpg).
    """
    p = Path(nsm_path)
    parent = p.parent
    eadir_root = parent / "@eaDir"
    if not eadir_root.is_dir():
        return None

    thumb_names = ("SYNOPHOTO_THUMB_XL.jpg", "SYNOPHOTO_THUMB_B.jpg", "SYNOPHOTO_THUMB_M.jpg")
    candidate_dirs: list[Path] = []
    seen_dirs: set[str] = set()

    for direct in (eadir_root / orig_name, eadir_root / p.name):
        if direct.is_dir():
            s = str(direct)
            if s not in seen_dirs:
                seen_dirs.add(s)
                candidate_dirs.append(direct)

    # Case-insensitive fallback scan inside @eaDir (handles .JPG/.JPEG/.PNG case mismatch on Linux)
    if not candidate_dirs:
        target_lowers = {orig_name.lower(), p.name.lower(), p.stem.lower()}
        orig_stem_lower = Path(orig_name).stem.lower()
        try:
            with os.scandir(eadir_root) as it:
                for ent in it:
                    if not ent.is_dir(follow_symlinks=False):
                        continue
                    el = ent.name.lower()
                    if el in target_lowers or Path(ent.name).stem.lower() == orig_stem_lower:
                        if ent.path not in seen_dirs:
                            seen_dirs.add(ent.path)
                            candidate_dirs.append(Path(ent.path))
        except OSError:
            pass

    for cdir in candidate_dirs:
        for tname in thumb_names:
            c = cdir / tname
            if not c.is_file():
                continue
            try:
                if c.stat().st_size <= 512:
                    continue
                if verify_pixels:
                    from PIL import Image
                    with Image.open(c) as im:
                        im.load()
                else:
                    with open(c, "rb") as f:
                        if f.read(2) != b"\xff\xd8":
                            continue
                return c
            except Exception:
                continue
    return None


def _extract_jpeg_header_up_to_sos(jpg_bytes: bytes) -> bytes | None:
    """Parse JPEG segments from SOI (FF D8) through SOS (FF DA) header cleanly."""
    if len(jpg_bytes) < 64 or jpg_bytes[:2] != b"\xff\xd8":
        return None
    pos = 2
    while pos + 4 <= len(jpg_bytes):
        if jpg_bytes[pos] != 0xFF:
            return None
        while pos < len(jpg_bytes) and jpg_bytes[pos] == 0xFF:
            pos += 1
        if pos >= len(jpg_bytes):
            return None
        marker = jpg_bytes[pos - 1:pos + 1]
        m_byte = jpg_bytes[pos]
        pos += 1
        if m_byte == 0xD9:  # EOI before SOS?
            return None
        if m_byte == 0x00 or (0xD0 <= m_byte <= 0xD7) or m_byte == 0x01:
            continue
        if pos + 2 > len(jpg_bytes):
            return None
        seg_len = int.from_bytes(jpg_bytes[pos:pos + 2], "big")
        if seg_len < 2 or pos + seg_len > len(jpg_bytes):
            return None
        if m_byte == 0xDA:  # Start of Scan! Header ends right after SOS segment
            end_hdr = pos + seg_len
            return jpg_bytes[:end_hdr]
        pos += seg_len
    return None


def _find_sibling_jpeg_headers(src_path: str, sibling_bytes: bytes | None = None) -> list[tuple[str, bytes]]:
    """Collect candidate intact JPEG headers from caller bytes or sibling JPEGs in folder."""
    candidates: list[tuple[str, bytes]] = []
    if sibling_bytes:
        hdr = _extract_jpeg_header_up_to_sos(sibling_bytes)
        if hdr:
            candidates.append(("remote_sibling", hdr))

    parent = Path(src_path).parent
    if parent.is_dir():
        def _scan_dir_for_jpegs(d: Path, limit: int) -> None:
            try:
                for ent in sorted(d.iterdir()):
                    if ent.is_file() and ent.suffix.lower() in (".jpg", ".jpeg") and ent.stat().st_size > 4096:
                        with open(ent, "rb") as f:
                            buf = f.read(min(256 * 1024, ent.stat().st_size))
                        hdr = _extract_jpeg_header_up_to_sos(buf)
                        if hdr:
                            candidates.append((ent.name, hdr))
                            if len(candidates) >= limit:
                                return
            except Exception:
                pass

        _scan_dir_for_jpegs(parent, 5)
        # Cousin sibling search (1-2 ancestor levels, max 40 subdirs, up to 8 candidates)
        if len(candidates) < 2:
            try:
                from app.config import should_skip_nas_dir
            except Exception:
                should_skip_nas_dir = lambda name: name.startswith("@") or name.startswith("#")
            visited_dirs: set[Path] = {parent}
            scanned_dirs = 0
            for anc in (parent.parent, parent.parent.parent):
                if not anc or not anc.is_dir() or anc == anc.parent:
                    continue
                try:
                    for sub in sorted(anc.iterdir()):
                        if scanned_dirs >= 40 or len(candidates) >= 8:
                            break
                        if not sub.is_dir() or sub in visited_dirs or should_skip_nas_dir(sub.name):
                            continue
                        visited_dirs.add(sub)
                        scanned_dirs += 1
                        _scan_dir_for_jpegs(sub, 8)
                except Exception:
                    pass
                if len(candidates) >= 8 or scanned_dirs >= 40:
                    break
    return candidates


def verify_image_file(fpath: str) -> dict:
    """Verify full pixel decoding of a recovered image file via Pillow."""
    from PIL import Image

    with Image.open(fpath) as im:
        im.load()
        w, h = im.size
        fmt = im.format
        mode = im.mode
    if w <= 0 or h <= 0:
        return {"ok": False, "detail": f"Invalid dimensions {w}x{h}"}
    return {
        "ok": True,
        "width": w,
        "height": h,
        "format": fmt,
        "detail": f"PIL {fmt} {w}x{h} ({mode}) full pixel load OK",
    }


def _carve_self_contained_jpeg(scan_body: bytes) -> bytes | None:
    """EXIF/XMP/ICC 블록이 enc_len을 넘어 DQT/SOF/DHT/SOS 테이블이 온전한 단독 JPEG을 형제 파일 없이 카빙한다."""
    limit = min(len(scan_body), 512 * 1024)
    # DQT(FF DB), SOF0/1/2(FF C0..C2), DHT(FF C4) 마커 시작 후보 탐색
    pos = 0
    while True:
        idx = scan_body.find(b"\xff", pos, limit - 4)
        if idx == -1:
            break
        mk = scan_body[idx + 1]
        if mk in (0xDB, 0xC0, 0xC1, 0xC2, 0xC4, 0xDD, 0xE0, 0xE1, 0xE2, 0xED, 0xEE):
            cur = idx
            has_dqt = False
            has_sof = False
            has_sos = False
            steps = 0
            while cur + 4 <= limit and steps < 64:
                if scan_body[cur] != 0xFF:
                    break
                cmk = scan_body[cur + 1]
                if cmk == 0xDA:  # Start of Scan (SOS)
                    has_sos = True
                    break
                if cmk in (0x00, 0xFF, 0xD8, 0xD9):
                    break
                if cmk == 0xDB:
                    has_dqt = True
                elif cmk in (0xC0, 0xC1, 0xC2):
                    has_sof = True
                if 0xD0 <= cmk <= 0xD7:
                    cur += 2
                else:
                    seg_len = int.from_bytes(scan_body[cur + 2:cur + 4], "big")
                    if seg_len < 2 or cur + 2 + seg_len >= len(scan_body):
                        break
                    cur += 2 + seg_len
                steps += 1
            if has_sos and has_dqt and has_sof:
                return b"\xff\xd8" + scan_body[idx:]
        pos = idx + 1
    return None


def _find_tiff_tail_ifd(buf: bytes, base_off: int, orig_size: int) -> list[tuple[str, int]]:
    """Scan surviving TIFF bytes past enc_len for valid Little-Endian ('II') or Big-Endian ('MM') IFD tables."""
    found: list[tuple[str, int]] = []
    n = len(buf)
    # Search from tail backwards (tail IFDs usually live near EOF!)
    for endian, magic_code in (("<", "II"), (">", "MM")):
        # Fast scan for tag 256 (ImageWidth) + valid TIFF type (3=SHORT or 4=LONG) + count=1
        pat_short = struct.pack(f"{endian}HHI", 256, 3, 1)
        pat_long = struct.pack(f"{endian}HHI", 256, 4, 1)
        for pat in (pat_short, pat_long):
            pos = n
            while pos > 0 and len(found) < 12:
                idx = buf.rfind(pat, 0, pos)
                if idx == -1:
                    break
                pos = idx
                # Tag 256 is typically entry 0..4 in a sorted IFD; check candidate IFD starts
                for entry_idx in range(0, 6):
                    ifd_rel = idx - 2 - entry_idx * 12
                    if ifd_rel < 0 or ifd_rel + 2 > n:
                        continue
                    cnt = struct.unpack_from(f"{endian}H", buf, ifd_rel)[0]
                    if not (5 <= cnt <= 48) or ifd_rel + 2 + cnt * 12 + 4 > n:
                        continue
                    tags_seen: list[int] = []
                    valid = True
                    for k in range(cnt):
                        t, ftype, fcnt = struct.unpack_from(f"{endian}HHI", buf, ifd_rel + 2 + k * 12)
                        if not (1 <= ftype <= 13) or fcnt == 0 or fcnt > 10_000_000:
                            valid = False
                            break
                        if tags_seen and t <= tags_seen[-1]:
                            valid = False
                            break
                        tags_seen.append(t)
                    if not valid:
                        continue
                    tset = set(tags_seen)
                    if 256 in tset and 257 in tset and (273 in tset or 324 in tset):
                        abs_ifd = base_off + ifd_rel
                        if abs_ifd < orig_size:
                            cand = (magic_code, abs_ifd)
                            if cand not in found:
                                found.append(cand)
    return found


def _recover_tiff_tail_ifd(
    src_nsm_path: str,
    out_path: str,
    orig_size: int,
    enc_len: int,
    cancel_check: Callable[[], bool] | None = None,
) -> tuple[str, dict] | None:
    """Reconstruct 8-byte TIFF header pointing to surviving tail IFD (past enc_len) and verify pixel load."""
    if orig_size <= enc_len + 64:
        return None
    tail_len = min(orig_size - enc_len, 4 * 1024 * 1024)
    tail_base = orig_size - tail_len
    with open(src_nsm_path, "rb") as f:
        f.seek(tail_base)
        tail_buf = f.read(tail_len)

    cands = _find_tiff_tail_ifd(tail_buf, tail_base, orig_size)
    if not cands and tail_base > enc_len:
        with open(src_nsm_path, "rb") as f:
            f.seek(enc_len)
            head_buf = f.read(min(tail_base - enc_len, 2 * 1024 * 1024))
        cands = _find_tiff_tail_ifd(head_buf, enc_len, orig_size)

    if not cands:
        return None

    for magic_code, ifd_off in cands:
        if cancel_check and cancel_check():
            raise JobCancelledError("사용자에 의해 작업이 취소되었습니다.")
        hdr = (
            b"II\x2a\x00" + struct.pack("<I", ifd_off)
            if magic_code == "II"
            else b"MM\x00\x2a" + struct.pack(">I", ifd_off)
        )
        with open(src_nsm_path, "rb") as src, open(out_path, "wb") as dst:
            dst.write(hdr)
            dst.write(b"\x00" * max(0, enc_len - 8))
            src.seek(enc_len)
            rem = orig_size - enc_len
            while rem > 0:
                ch = src.read(min(4 * 1024 * 1024, rem))
                if not ch:
                    break
                dst.write(ch)
                rem -= len(ch)
        try:
            ver = verify_image_file(out_path)
            if ver.get("ok"):
                return f"tiff_tail_ifd({magic_code}, ifd=0x{ifd_off:X})", ver
        except Exception:
            continue
    return None


def recover_and_verify_image(
    src_nsm_path: str,
    out_path: str,
    orig_size: int,
    enc_len: int,
    orig_ext: str,
    orig_name: str,
    sibling_head_bytes: bytes | None = None,
    cancel_check: Callable[[], bool] | None = None,
) -> tuple[str, dict]:
    """Recover encrypted image via TIFF tail-IFD, self-contained JPEG carving, sibling header transplant, or @eaDir fallback."""
    if cancel_check and cancel_check():
        raise JobCancelledError("사용자에 의해 작업이 취소되었습니다.")

    ext = orig_ext.lower()
    if ext in (".tif", ".tiff") and orig_size > enc_len:
        tiff_res = _recover_tiff_tail_ifd(src_nsm_path, out_path, orig_size, enc_len, cancel_check=cancel_check)
        if tiff_res is not None:
            return tiff_res

    if ext in (".jpg", ".jpeg", ".jfif") and orig_size > enc_len:
        with open(src_nsm_path, "rb") as f:
            f.seek(enc_len)
            tail_scan = f.read(orig_size - enc_len)

        eoi_idx = tail_scan.rfind(b"\xff\xd9")
        scan_body = tail_scan[:eoi_idx + 2] if eoi_idx != -1 else (tail_scan + b"\xff\xd9")

        # 1. 형제 파일 없는 대용량 EXIF/ICC 단독 JPEG 마커 체인 카빙 우선 시도
        self_carved = _carve_self_contained_jpeg(scan_body)
        if self_carved:
            try:
                with open(out_path, "wb") as dst:
                    dst.write(self_carved)
                ver = verify_image_file(out_path)
                if ver.get("ok"):
                    return "jpeg_self_contained_carve", ver
            except Exception:
                pass

        # Build candidate scan body start offsets (memoryview avoids duplicating full image buffers)
        candidate_offsets: list[tuple[int, str]] = []
        sos_pos = scan_body[:32768].find(b"\xff\xda")
        if sos_pos != -1 and sos_pos + 4 <= len(scan_body):
            sos_len = int.from_bytes(scan_body[sos_pos + 2:sos_pos + 4], "big")
            if 4 <= sos_len <= 64 and sos_pos + 2 + sos_len < len(scan_body):
                candidate_offsets.append((sos_pos + 2 + sos_len, "sos_aligned"))

        rst_match = re.search(b"\xff[\xd0-\xd7]", scan_body[:65536])
        if rst_match:
            candidate_offsets.append((rst_match.end(), "rst_aligned"))

        candidate_offsets.append((0, "raw_splice"))
        scan_mv = memoryview(scan_body)

        headers = _find_sibling_jpeg_headers(src_nsm_path, sibling_bytes=sibling_head_bytes)
        for sib_name, hdr in headers:
            if cancel_check and cancel_check():
                raise JobCancelledError("사용자에 의해 작업이 취소되었습니다.")
            for start_off, tag in candidate_offsets:
                try:
                    with open(out_path, "wb") as dst:
                        dst.write(hdr)
                        dst.write(scan_mv[start_off:])
                    ver = verify_image_file(out_path)
                    if ver.get("ok"):
                        return f"jpeg_header_transplant({tag}, sib={sib_name})", ver
                except Exception:
                    continue

    # Check Synology Photos @eaDir 1280px surviving thumbnail fallback
    thumb = find_synology_eadir_thumb(src_nsm_path, orig_name)
    if thumb is not None:
        shutil.copy2(thumb, out_path)
        ver = verify_image_file(out_path)
        if ver.get("ok"):
            return f"synology_eadir_thumb({thumb.name})", ver

    raise UnrecoverableFormatError("No self-contained JPEG markers, intact sibling header, or @eaDir thumbnail available")
