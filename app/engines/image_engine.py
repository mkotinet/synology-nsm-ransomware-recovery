"""Image structural recovery & Synology @eaDir XL extraction engine (JPG, PNG, WebP)."""

from __future__ import annotations

import os
import re
import shutil
from pathlib import Path


def find_synology_eadir_thumb(nsm_path: str, orig_name: str) -> Path | None:
    """Locate Synology Photos @eaDir high-res thumbnail if it survived outside encryption."""
    from PIL import Image

    p = Path(nsm_path)
    parent = p.parent
    candidates = [
        parent / "@eaDir" / orig_name / "SYNOPHOTO_THUMB_XL.jpg",
        parent / "@eaDir" / orig_name / "SYNOPHOTO_THUMB_B.jpg",
        parent / "@eaDir" / p.name / "SYNOPHOTO_THUMB_XL.jpg",
    ]
    for c in candidates:
        if c.is_file() and c.stat().st_size > 2048:
            try:
                with Image.open(c) as im:
                    im.load()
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
        try:
            for ent in sorted(parent.iterdir()):
                if ent.is_file() and ent.suffix.lower() in (".jpg", ".jpeg") and ent.stat().st_size > 4096:
                    with open(ent, "rb") as f:
                        buf = f.read(min(256 * 1024, ent.stat().st_size))
                    hdr = _extract_jpeg_header_up_to_sos(buf)
                    if hdr:
                        candidates.append((ent.name, hdr))
                        if len(candidates) >= 5:
                            break
        except Exception:
            pass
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


def recover_and_verify_image(
    src_nsm_path: str,
    out_path: str,
    orig_size: int,
    enc_len: int,
    orig_ext: str,
    orig_name: str,
    sibling_head_bytes: bytes | None = None,
) -> tuple[str, dict]:
    """Recover encrypted image via sibling JPEG header transplant or Synology @eaDir XL fallback."""
    ext = orig_ext.lower()
    if ext in (".jpg", ".jpeg") and orig_size > enc_len:
        with open(src_nsm_path, "rb") as f:
            f.seek(enc_len)
            tail_scan = f.read(orig_size - enc_len)

        eoi_idx = tail_scan.rfind(b"\xff\xd9")
        scan_body = tail_scan[:eoi_idx + 2] if eoi_idx != -1 else (tail_scan + b"\xff\xd9")

        # Build candidate scan bodies:
        # 1) If SOS header (FF DA) sits intact inside tail_scan (e.g. small enc_len or large EXIF), jump right past it!
        candidates_body: list[tuple[bytes, str]] = []
        sos_pos = scan_body[:32768].find(b"\xff\xda")
        if sos_pos != -1 and sos_pos + 4 <= len(scan_body):
            sos_len = int.from_bytes(scan_body[sos_pos + 2:sos_pos + 4], "big")
            if 4 <= sos_len <= 64 and sos_pos + 2 + sos_len < len(scan_body):
                candidates_body.append((scan_body[sos_pos + 2 + sos_len:], "sos_aligned"))

        # 2) If JPEG restart markers exist (FF D0..D7), jump to first restart marker for clean MCU alignment
        rst_match = re.search(b"\xff[\xd0-\xd7]", scan_body[:65536])
        if rst_match:
            candidates_body.append((scan_body[rst_match.end():], "rst_aligned"))

        candidates_body.append((scan_body, "raw_splice"))

        headers = _find_sibling_jpeg_headers(src_nsm_path, sibling_bytes=sibling_head_bytes)
        for sib_name, hdr in headers:
            for candidate_body, tag in candidates_body:
                try:
                    with open(out_path, "wb") as dst:
                        dst.write(hdr)
                        dst.write(candidate_body)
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

    raise RuntimeError("No intact sibling JPEG header or surviving @eaDir thumbnail available for image reconstruction")
