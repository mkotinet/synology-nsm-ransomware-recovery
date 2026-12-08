"""ISO 9660 / UDF optical disc image recovery & verification engine."""

from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from typing import Callable

from ..harr import JobCancelledError, UnrecoverableFormatError


def _check_cancel(cancel_check: Callable[[], bool] | None) -> None:
    if cancel_check and cancel_check():
        raise JobCancelledError("사용자에 의해 작업이 취소되었습니다.")


def _find_case_insensitive_rel(root_dir: str, target_rel: str) -> str | None:
    """Find a relative path under root_dir matching case-insensitively and return its actual relative POSIX path."""
    parts = [p for p in target_rel.replace("\\", "/").split("/") if p]
    cur = Path(root_dir)
    actual_parts: list[str] = []
    for part in parts:
        pl = part.lower()
        matched = None
        try:
            for ent in cur.iterdir():
                if ent.name.lower() == pl:
                    matched = ent
                    break
        except OSError:
            return None
        if matched is None:
            return None
        actual_parts.append(matched.name)
        cur = matched
    return "/".join(actual_parts) if cur.is_file() else None


def _sanitize_volume_id(name: str) -> str:
    stem = Path(name).stem
    ascii_only = re.sub(r"[^A-Za-z0-9_]", "_", stem).strip("_")
    return (ascii_only or "RECOVERED_ISO")[:32]


def _parse_7z_file_count(stdout: str) -> int:
    m = re.search(r"(\d+)\s+files?", stdout)
    return int(m.group(1)) if m else 0


def recover_and_verify_iso(
    src_nsm_path: str,
    out_path: str,
    orig_size: int,
    enc_len: int,
    cancel_check: Callable[[], bool] | None = None,
) -> tuple[str, dict]:
    """Recover .iso via ISO9660 System-Area zero-padding (enc_len <= 32KB) or UDF extraction + xorriso rebuild."""
    _check_cancel(cancel_check)
    seven_z = shutil.which("7z")

    # Path 1: ISO 9660 System Area (0x0000..0x7FFF = 32KB) zero-padding when CD001 at 0x8001 survived
    if enc_len <= 0x8000 and orig_size > 0x8006:
        with open(src_nsm_path, "rb") as src:
            src.seek(0x8000)
            pvd = src.read(8)
            if pvd[1:6] == b"CD001":
                with open(out_path, "wb") as dst:
                    dst.write(b"\x00" * enc_len)
                    src.seek(enc_len)
                    rem = orig_size - enc_len
                    while rem > 0:
                        _check_cancel(cancel_check)
                        chunk = src.read(min(4 * 1024 * 1024, rem))
                        if not chunk:
                            break
                        dst.write(chunk)
                        rem -= len(chunk)

                file_cnt = 0
                if seven_z:
                    rt = subprocess.run([seven_z, "t", "-y", out_path], capture_output=True, text=True, timeout=300)
                    if rt.returncode != 0:
                        raise RuntimeError(f"ISO9660 7z integrity check failed: {(rt.stderr or rt.stdout)[-200:]}")
                    file_cnt = _parse_7z_file_count(rt.stdout)
                return "iso9660_zero_sysarea", {
                    "ok": True,
                    "files": file_cnt,
                    "detail": f"ISO9660 OK (zeroed {enc_len}B system area, CD001 intact, 7z t rc=0, files={file_cnt})",
                }

    # Path 2: UDF ISO (e.g., Windows 10/11 ISOs with enc_len=256KB where UDF AVDP at 512KB / EOF-2KB survived)
    if not seven_z:
        raise UnrecoverableFormatError("UDF ISO 복구를 위한 7z 바이너리가 설치되어 있지 않습니다.")

    rl = subprocess.run([seven_z, "l", "-tudf", src_nsm_path], capture_output=True, text=True, timeout=60)
    udf_files = _parse_7z_file_count(rl.stdout)
    if rl.returncode != 0 or udf_files <= 0:
        raise UnrecoverableFormatError(
            f"ISO9660 헤더(32KB)가 암호화 구간({enc_len:,}B) 내부에 잠겨 있고 UDF 디스크립터도 존재하지 않습니다 (공식 ISO 재다운로드 권장)."
        )

    staging_parent = os.path.dirname(os.path.abspath(out_path)) or None
    with tempfile.TemporaryDirectory(prefix="nsm_iso_udf_", dir=staging_parent) as xdir:
        _check_cancel(cancel_check)
        rx = subprocess.run([seven_z, "x", "-tudf", "-y", f"-o{xdir}", src_nsm_path], capture_output=True, text=True, timeout=1800)
        if rx.returncode != 0:
            raise RuntimeError(f"UDF ISO extraction failed: {(rx.stderr or rx.stdout)[-240:]}")

        extracted_count = sum(1 for p in Path(xdir).rglob("*") if p.is_file())
        if extracted_count == 0:
            raise UnrecoverableFormatError("UDF 추출 결과 파일이 0개입니다.")

        xorriso = shutil.which("xorriso")
        mkisofs = shutil.which("mkisofs") or shutil.which("genisoimage")
        vol_id = _sanitize_volume_id(os.path.basename(src_nsm_path))

        bios_boot = _find_case_insensitive_rel(xdir, "boot/etfsboot.com")
        uefi_boot = (
            _find_case_insensitive_rel(xdir, "efi/microsoft/boot/efisys.bin")
            or _find_case_insensitive_rel(xdir, "efi/microsoft/boot/efisys_noprompt.bin")
        )

        if xorriso or mkisofs:
            if xorriso:
                base_cmd = [xorriso, "-as", "mkisofs"]
                # xorriso -as mkisofs supports ISO9660 Level 3 (>4GB files) + Joliet + RockRidge, NOT -udf
                common_opts = ["-iso-level", "3", "-J", "-joliet-long", "-r", "-V", vol_id]
            else:
                base_cmd = [mkisofs]
                common_opts = ["-iso-level", "3", "-udf", "-allow-limited-size", "-J", "-joliet-long", "-V", vol_id]
            boot_cmds: list[tuple[list[str], str]] = []
            if bios_boot and uefi_boot:
                boot_cmds.append((
                    base_cmd + common_opts + [
                        "-b", bios_boot, "-no-emul-boot", "-boot-load-size", "8",
                        "-eltorito-alt-boot", "-e", uefi_boot, "-no-emul-boot",
                        "-o", out_path, xdir,
                    ],
                    "udf_remaster_bios_uefi",
                ))
            elif uefi_boot:
                boot_cmds.append((
                    base_cmd + common_opts + [
                        "-e", uefi_boot, "-no-emul-boot",
                        "-o", out_path, xdir,
                    ],
                    "udf_remaster_uefi",
                ))
            elif bios_boot:
                boot_cmds.append((
                    base_cmd + common_opts + [
                        "-b", bios_boot, "-no-emul-boot", "-boot-load-size", "8",
                        "-o", out_path, xdir,
                    ],
                    "udf_remaster_bios",
                ))
            boot_cmds.append((base_cmd + common_opts + ["-o", out_path, xdir], "udf_remaster_data"))

            built_tag = ""
            last_err = ""
            for cmd, tag in boot_cmds:
                _check_cancel(cancel_check)
                if os.path.exists(out_path):
                    os.remove(out_path)
                rb = subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
                if rb.returncode == 0 and os.path.isfile(out_path) and os.path.getsize(out_path) > 32768:
                    built_tag = tag
                    break
                last_err = (rb.stderr or rb.stdout)[-240:]

            if not built_tag:
                raise RuntimeError(f"ISO remaster failed: {last_err}")

            rv = subprocess.run([seven_z, "l", out_path], capture_output=True, text=True, timeout=120)
            if rv.returncode != 0:
                raise RuntimeError(f"Rebuilt ISO 7z verification failed: {(rv.stderr or rv.stdout)[-200:]}")
            rebuilt_files = _parse_7z_file_count(rv.stdout)
            if rebuilt_files < max(1, extracted_count // 2):
                raise RuntimeError(f"Rebuilt ISO file count mismatch ({rebuilt_files} vs {extracted_count})")

            return f"{built_tag}({extracted_count}files)", {
                "ok": True,
                "files": extracted_count,
                "bios_boot": bool(bios_boot),
                "uefi_boot": bool(uefi_boot),
                "detail": f"UDF ISO rebuilt ({built_tag}): {extracted_count} files verified via 7z l",
            }

        # Fallback if neither xorriso nor mkisofs is installed: preserve all extracted files in a verified ZIP
        import zipfile
        with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_STORED, allowZip64=True) as zout:
            for p in sorted(Path(xdir).rglob("*")):
                if p.is_file():
                    _check_cancel(cancel_check)
                    zout.write(p, p.relative_to(xdir).as_posix())
        with zipfile.ZipFile(out_path, "r") as zchk:
            if len(zchk.infolist()) < extracted_count:
                raise RuntimeError("UDF fallback ZIP entry count mismatch")
        return f"udf_extract_zip({extracted_count}files)", {
            "ok": True,
            "files": extracted_count,
            "promoted_ext": ".zip",
            "detail": f"UDF ISO extracted to verified ZIP ({extracted_count} files; install xorriso for direct .iso output)",
        }
