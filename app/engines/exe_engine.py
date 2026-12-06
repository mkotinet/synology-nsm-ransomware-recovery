"""Windows .exe PyInstaller CArchive extractor and SFX embedded archive carving engine."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import struct
import subprocess
from typing import Callable
import zipfile
import zlib

from ..harr import JobCancelledError, UnrecoverableFormatError

_PYI_MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"


def _check_cancel(cancel_check: Callable[[], bool] | None) -> None:
    if cancel_check and cancel_check():
        raise JobCancelledError("사용자에 의해 작업이 취소되었습니다.")


def _find_pyinstaller_cookie(f, orig_size: int, enc_len: int) -> dict | None:
    """Locate intact PyInstaller CArchive MEI cookie near EOF and verify pkg_start >= enc_len."""
    tail_len = min(256 * 1024, max(0, orig_size - enc_len))
    if tail_len < 24:
        return None
    tail_base = orig_size - tail_len
    f.seek(tail_base)
    buf = f.read(tail_len)
    idx = buf.rfind(_PYI_MAGIC)
    if idx == -1:
        return None

    # Try PyInstaller 2.1+ 88-byte cookie first, then legacy 24-byte cookie
    rem = len(buf) - idx
    if rem >= 88:
        pkg_len, toc_off, toc_len, pyver = struct.unpack("!IIII", buf[idx + 8:idx + 24])
        pylib = buf[idx + 24:idx + 88].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        cookie_end = tail_base + idx + 88
        pkg_start = cookie_end - pkg_len
        if pkg_start >= enc_len and 0 < toc_len < pkg_len and toc_off + toc_len <= pkg_len:
            return {
                "pkg_start": pkg_start,
                "pkg_len": pkg_len,
                "toc_off": toc_off,
                "toc_len": toc_len,
                "pyver": pyver,
                "pylib": pylib,
            }
    if rem >= 24:
        pkg_len, toc_off, toc_len, pyver = struct.unpack("!IIII", buf[idx + 8:idx + 24])
        cookie_end = tail_base + idx + 24
        pkg_start = cookie_end - pkg_len
        if pkg_start >= enc_len and 0 < toc_len < pkg_len and toc_off + toc_len <= pkg_len:
            return {
                "pkg_start": pkg_start,
                "pkg_len": pkg_len,
                "toc_off": toc_off,
                "toc_len": toc_len,
                "pyver": pyver,
                "pylib": "",
            }
    return None


def probe_exe_salvage_kind(src_nsm_path: str, orig_size: int, enc_len: int) -> str | None:
    """Fast scan-time check returning 'pyinstaller', 'sfx_7z', 'sfx_zip', or None for pure PE binaries."""
    if orig_size <= enc_len + 64:
        return None
    try:
        with open(src_nsm_path, "rb") as f:
            if _find_pyinstaller_cookie(f, orig_size, enc_len) is not None:
                return "pyinstaller"
            # Check for embedded 7z signature in first 8MB past enc_len
            f.seek(enc_len)
            head = f.read(min(8 * 1024 * 1024, orig_size - enc_len))
            if b"7z\xbc\xaf\x27\x1c" in head:
                return "sfx_7z"
            # Check for embedded ZIP EOCD in last 128KB
            tlen = min(131072, orig_size - enc_len)
            f.seek(orig_size - tlen)
            tail = f.read(tlen)
            if b"PK\x05\x06" in tail and b"PK\x03\x04" in head:
                return "sfx_zip"
    except OSError:
        return None
    return None


def _sanitize_zip_member_name(name: str) -> str:
    clean = name.replace("\\", "/").lstrip("/")
    parts = [p for p in clean.split("/") if p not in ("", ".", "..")]
    return "/".join(parts) or "unnamed_entry"


def _recover_pyinstaller_exe(
    src_nsm_path: str,
    out_path: str,
    orig_size: int,
    enc_len: int,
    cancel_check: Callable[[], bool] | None = None,
) -> tuple[str, dict] | None:
    with open(src_nsm_path, "rb") as f:
        meta = _find_pyinstaller_cookie(f, orig_size, enc_len)
        if not meta:
            return None

        pkg_start = meta["pkg_start"]
        f.seek(pkg_start + meta["toc_off"])
        toc = f.read(meta["toc_len"])

        entries: list[dict] = []
        pos = 0
        while pos + 18 <= len(toc):
            esize, epos, cmprsd, uncmprsd, cmprsflag, typecmprs = struct.unpack("!IIIIBB", toc[pos:pos + 18])
            if esize < 18 or pos + esize > len(toc):
                break
            raw_name = toc[pos + 18:pos + esize].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            entries.append({
                "pos": epos,
                "cmprsd": cmprsd,
                "uncmprsd": uncmprsd,
                "cmprsflag": cmprsflag,
                "type": chr(typecmprs),
                "name": raw_name,
            })
            pos += esize

        if not entries:
            return None

        extracted = 0
        manifest_lines = [
            f"Recovered PyInstaller CArchive from {os.path.basename(src_nsm_path)}",
            f"Python version code: {meta['pyver']} ({meta['pylib']})",
            f"Package start offset: {pkg_start:,}B (> enc_len {enc_len:,}B, 100% intact)",
            f"Total TOC entries: {len(entries)}",
            "",
        ]
        seen_names: set[str] = set()
        with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True) as zout:
            for ent in entries:
                _check_cancel(cancel_check)
                abs_pos = pkg_start + ent["pos"]
                if abs_pos < enc_len or abs_pos + ent["cmprsd"] > orig_size:
                    continue
                f.seek(abs_pos)
                raw = f.read(ent["cmprsd"])
                if ent["cmprsflag"] == 1:
                    try:
                        raw = zlib.decompress(raw)
                    except Exception:
                        continue
                zname = _sanitize_zip_member_name(ent["name"])
                if ent["type"] == "s" and not zname.endswith((".pyc", ".py")):
                    zname += ".pyc"
                if zname in seen_names:
                    zname = f"{zname}_{extracted}"
                seen_names.add(zname)
                zout.writestr(zname, raw)
                extracted += 1
                if ent["type"] in ("s", "z") or zname.endswith((".py", ".ipynb", ".xlsx", ".csv", ".json")):
                    manifest_lines.append(f"[{ent['type']}] {zname} ({len(raw):,}B)")

            zout.writestr("RECOVERY_MANIFEST.txt", "\n".join(manifest_lines).encode("utf-8"))

        if extracted == 0:
            raise UnrecoverableFormatError("PyInstaller CArchive 내 추출 가능한 항목이 0개입니다.")

        with zipfile.ZipFile(out_path, "r") as zchk:
            bad = zchk.testzip()
            if bad is not None:
                raise RuntimeError(f"PyInstaller extracted ZIP CRC check failed: {bad}")

        return f"exe_pyinstaller_carchive({extracted}/{len(entries)})", {
            "ok": True,
            "kept": extracted,
            "total": len(entries),
            "promoted_ext": ".zip",
            "detail": f"PyInstaller CArchive extracted to verified ZIP ({extracted}/{len(entries)} entries, py={meta['pyver']})",
        }


def recover_and_verify_exe(
    src_nsm_path: str,
    out_path: str,
    orig_size: int,
    enc_len: int,
    cancel_check: Callable[[], bool] | None = None,
) -> tuple[str, dict]:
    """Salvage PyInstaller CArchive or SFX embedded 7z/ZIP payload past enc_len; reject pure PE binaries cleanly."""
    _check_cancel(cancel_check)

    # 1. PyInstaller CArchive (100% intact past PE bootloader)
    pyi_res = _recover_pyinstaller_exe(src_nsm_path, out_path, orig_size, enc_len, cancel_check=cancel_check)
    if pyi_res is not None:
        return pyi_res

    # 2. SFX embedded 7z archive past enc_len
    seven_z = shutil.which("7z")
    with open(src_nsm_path, "rb") as src:
        src.seek(enc_len)
        probe = src.read(min(16 * 1024 * 1024, max(0, orig_size - enc_len)))
        sig7_idx = probe.find(b"7z\xbc\xaf\x27\x1c")
        if sig7_idx != -1 and seven_z:
            sig_off = enc_len + sig7_idx
            with open(out_path, "wb") as dst:
                src.seek(sig_off)
                rem = orig_size - sig_off
                while rem > 0:
                    _check_cancel(cancel_check)
                    ch = src.read(min(4 * 1024 * 1024, rem))
                    if not ch:
                        break
                    dst.write(ch)
                    rem -= len(ch)
            rt = subprocess.run([seven_z, "t", "-y", out_path], capture_output=True, text=True, timeout=180)
            if rt.returncode == 0:
                return f"exe_sfx_7z(off={sig_off})", {
                    "ok": True,
                    "promoted_ext": ".7z",
                    "detail": f"SFX embedded 7z carved at {sig_off} and verified via 7z t (rc=0)",
                }
            if os.path.exists(out_path):
                os.remove(out_path)

    # 3. SFX embedded ZIP archive past enc_len
    try:
        from .archive_engine import recover_and_verify_archive
        method, ver = recover_and_verify_archive(
            src_nsm_path, out_path, orig_size, enc_len, ".zip", cancel_check=cancel_check
        )
        if ver.get("ok"):
            ver["promoted_ext"] = ".zip"
            return f"exe_sfx_{method}", ver
    except Exception:
        if os.path.exists(out_path):
            try:
                os.remove(out_path)
            except OSError:
                pass

    raise UnrecoverableFormatError(
        "순수 PE 실행파일(.exe) — 선두 4KB 코드(.text) 및 PE 헤더 파손으로 원본 복원 불가 (공식 배포본 재다운로드 권장)"
    )
