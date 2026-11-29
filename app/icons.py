"""High-DPI PWA PNG icon generator for NSM Recovery Hub (180, 192, 512 px)."""

from __future__ import annotations

from pathlib import Path
import struct
import zlib


def _write_pure_png(fpath: Path, size: int) -> None:
    """Zero-dependency pure-Python PNG generator drawing crisp dark shield + recovery check."""
    rows = bytearray()
    cx = size * 0.5
    cy = size * 0.5
    r_pad = size * 0.06
    corner_r = size * 0.22

    def in_rounded_box(x: float, y: float) -> tuple[bool, bool]:
        if x < r_pad or x > size - r_pad or y < r_pad or y > size - r_pad:
            return False, False
        dx = max(0.0, abs(x - cx) - (size * 0.5 - r_pad - corner_r))
        dy = max(0.0, abs(y - cy) - (size * 0.5 - r_pad - corner_r))
        d = (dx * dx + dy * dy) ** 0.5
        if d > corner_r:
            return False, False
        return True, d >= (corner_r - max(2.0, size * 0.032))

    def dist_to_segment(px: float, py: float, x1: float, y1: float, x2: float, y2: float) -> float:
        vx, vy = x2 - x1, y2 - y1
        wx, wy = px - x1, py - y1
        len2 = vx * vx + vy * vy
        t = 0.0 if len2 == 0 else max(0.0, min(1.0, (wx * vx + wy * vy) / len2))
        nx, ny = x1 + t * vx, y1 + t * vy
        return ((px - nx) ** 2 + (py - ny) ** 2) ** 0.5

    s = float(size)
    stroke_w = max(2.5, s * 0.036)
    for y in range(size):
        rows.append(0)
        for x in range(size):
            inside_box, on_border = in_rounded_box(x + 0.5, y + 0.5)
            nx = abs((x + 0.5) - cx) / (s * 0.30)
            ny = ((y + 0.5) - s * 0.48) / (s * 0.34)
            in_shield = (nx <= 0.95) and (ny >= -0.88 + 0.28 * nx) and (ny <= 1.0 - 0.85 * (nx ** 1.4))

            d1 = dist_to_segment(x + 0.5, y + 0.5, s * 0.36, s * 0.50, s * 0.47, s * 0.62)
            d2 = dist_to_segment(x + 0.5, y + 0.5, s * 0.47, s * 0.62, s * 0.67, s * 0.39)
            on_check = min(d1, d2) <= stroke_w

            if on_check:
                rows.extend((52, 211, 153, 255))
            elif in_shield:
                rows.extend((30, 58, 138, 255))
            elif on_border:
                rows.extend((56, 189, 248, 255))
            elif inside_box:
                rows.extend((15, 23, 42, 255))
            else:
                rows.extend((11, 15, 23, 255))

    def chunk(ctype: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", zlib.crc32(ctype + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    png_bytes = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(bytes(rows), 6)) + chunk(b"IEND", b"")
    fpath.write_bytes(png_bytes)


def ensure_pwa_icons(icons_dir: Path) -> None:
    """Ensure 180, 192, and 512 px PWA PNG icons exist cleanly on disk."""
    icons_dir.mkdir(parents=True, exist_ok=True)
    targets = {
        "apple-touch-icon.png": 180,
        "icon-192.png": 192,
        "icon-512.png": 512,
    }
    try:
        from PIL import Image, ImageDraw
        use_pil = True
    except ImportError:
        use_pil = False

    for fname, sz in targets.items():
        fpath = icons_dir / fname
        if fpath.is_file() and fpath.stat().st_size > 100:
            continue
        if not use_pil:
            _write_pure_png(fpath, sz)
            continue
        img = Image.new("RGBA", (sz, sz), (11, 15, 23, 255))
        draw = ImageDraw.Draw(img)
        pad = int(sz * 0.06)
        draw.rounded_rectangle(
            [pad, pad, sz - pad, sz - pad],
            radius=int(sz * 0.22),
            fill=(15, 23, 42, 255),
            outline=(56, 189, 248, 220),
            width=max(2, int(sz * 0.035)),
        )
        cx = sz * 0.5
        shield = [
            (cx, sz * 0.18),
            (sz * 0.78, sz * 0.28),
            (sz * 0.74, sz * 0.58),
            (cx, sz * 0.84),
            (sz * 0.26, sz * 0.58),
            (sz * 0.22, sz * 0.28),
        ]
        draw.polygon(shield, fill=(30, 58, 138, 255), outline=(56, 189, 248, 255))
        stroke = max(3, int(sz * 0.07))
        draw.line(
            [(sz * 0.36, sz * 0.50), (sz * 0.47, sz * 0.62), (sz * 0.67, sz * 0.39)],
            fill=(52, 211, 153, 255),
            width=stroke,
            joint="curve",
        )
        img.save(fpath, format="PNG")
