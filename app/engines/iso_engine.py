"""ISO 9660 / UDF / IMG / macOS DMG / Hybrid GPT disk image recovery & verification engine."""

from __future__ import annotations

import base64
import bz2
import lzma
import os
from pathlib import Path
import plistlib
import re
import shutil
import struct
import tempfile
import zipfile
import zlib
from typing import Callable

from ..harr import JobCancelledError, UnrecoverableFormatError
from .subproc import run_cancellable_subproc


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


def _is_valid_udf_avdp(blk: bytes) -> bool:
    """Check ECMA-167 Anchor Volume Descriptor Pointer (TagId == 2) with valid descriptor checksum."""
    if len(blk) < 512:
        return False
    tag_id = struct.unpack_from("<H", blk, 0)[0]
    if tag_id != 2:
        return False
    expected_cksum = blk[4]
    calc_cksum = (sum(blk[0:4]) + sum(blk[5:16])) & 0xFF
    return calc_cksum == expected_cksum


def _has_udf_avdp(src_path: str, orig_size: int) -> tuple[bool, int]:
    """Check Sector 256 (524288) and orig_size - 2048 for valid UDF AVDP; returns (found, descriptor_version)."""
    if orig_size < 526336:
        return False, 2
    try:
        with open(src_path, "rb") as f:
            for off in (524288, orig_size - 2048, orig_size - 257 * 2048):
                if off < 0 or off + 512 > orig_size:
                    continue
                f.seek(off)
                blk = f.read(512)
                if _is_valid_udf_avdp(blk):
                    ver = struct.unpack_from("<H", blk, 2)[0]
                    return True, ver
    except OSError:
        return False, 2
    return False, 2


def _write_clean_zeroed_image(
    src_nsm_path: str,
    dest_path: str,
    orig_size: int,
    enc_len: int,
    *,
    udf_vrs_ver: int | None = None,
    cancel_check: Callable[[], bool] | None = None,
) -> None:
    """Copy exact orig_size bytes (stripping trailing HARR footer), zeroing 0..enc_len, optionally synthesizing UDF VRS."""
    zero_len = min(enc_len, orig_size)
    with open(src_nsm_path, "rb") as src, open(dest_path, "wb") as dst:
        rem_zero = zero_len
        zbuf = b"\x00" * min(1024 * 1024, max(4096, zero_len))
        while rem_zero > 0:
            _check_cancel(cancel_check)
            w = min(len(zbuf), rem_zero)
            dst.write(zbuf[:w])
            rem_zero -= w

        src.seek(zero_len)
        rem = orig_size - zero_len
        while rem > 0:
            _check_cancel(cancel_check)
            chunk = src.read(min(4 * 1024 * 1024, rem))
            if not chunk:
                break
            dst.write(chunk)
            rem -= len(chunk)

        # Synthesize standard ECMA-167 / UDF Volume Recognition Sequence at sectors 16..18 (0x8000..0x9800)
        if udf_vrs_ver is not None and orig_size >= 0xA000 and zero_len >= 0x8000:
            nsr = b"NSR03" if udf_vrs_ver >= 3 else b"NSR02"
            vrs = bytearray(3 * 2048)
            vrs[0:8] = b"\x00BEA01\x01\x00"
            vrs[2048:2056] = b"\x00" + nsr + b"\x01\x00"
            vrs[4096:4104] = b"\x00TEA01\x01\x00"
            dst.seek(0x8000)
            dst.write(vrs)


def _decode_dmg_blkx_to_raw(
    clean_dmg_path: str,
    out_raw_path: str,
    enc_len: int,
    orig_size: int,
    cancel_check: Callable[[], bool] | None = None,
) -> tuple[bool, int, int]:
    """Reconstruct raw HFS+/APFS partition image from intact UDIF koly XML blkx table, zeroing only enc_len-damaged chunk 0."""
    if orig_size < 1024:
        return False, 0, 0
    with open(clean_dmg_path, "rb") as f:
        f.seek(orig_size - 512)
        koly = f.read(512)
        if len(koly) != 512 or koly[:4] != b"koly":
            return False, 0, 0
        data_fork_off = struct.unpack_from(">Q", koly, 24)[0]
        xml_off = struct.unpack_from(">Q", koly, 216)[0]
        xml_len = struct.unpack_from(">Q", koly, 224)[0]
        if xml_len <= 0 or xml_len > 32 * 1024 * 1024 or xml_off + xml_len > orig_size - 512:
            return False, 0, 0
        f.seek(xml_off)
        xml_bytes = f.read(xml_len)

        try:
            plist = plistlib.loads(xml_bytes)
        except Exception:
            return False, 0, 0

        blkx_list = (plist.get("resource-fork") or {}).get("blkx") or []
        if not blkx_list:
            return False, 0, 0

        # Pick the largest partition (typically Apple_HFS / Apple_HFSX)
        best_blkx = None
        best_sectors = -1
        for entry in blkx_list:
            raw_mish = entry.get("Data")
            if isinstance(raw_mish, str):
                raw_mish = base64.b64decode(raw_mish)
            if not isinstance(raw_mish, (bytes, bytearray)) or len(raw_mish) < 204 or raw_mish[:4] != b"mish":
                continue
            sec_cnt = struct.unpack_from(">Q", raw_mish, 16)[0]
            name = str(entry.get("Name") or "")
            score = sec_cnt + (1_000_000_000 if ("HFS" in name.upper() or "APFS" in name.upper()) else 0)
            if score > best_sectors:
                best_sectors = score
                best_blkx = raw_mish

        if not best_blkx:
            return False, 0, 0

        blocks_run_cnt = struct.unpack_from(">I", best_blkx, 200)[0]
        if 204 + blocks_run_cnt * 40 > len(best_blkx):
            return False, 0, 0

        ok_chunks = 0
        zeroed_chunks = 0
        with open(out_raw_path, "wb") as out_f:
            for i in range(blocks_run_cnt):
                _check_cancel(cancel_check)
                off = 204 + i * 40
                ctype, _c, sec_num, sec_cnt, comp_off, comp_len = struct.unpack_from(">IIQQQQ", best_blkx, off)
                if ctype == 0xFFFFFFFF:  # End of blkx table
                    break
                if ctype == 0x7FFFFFFE or sec_cnt == 0:  # Comment / ignore
                    continue
                target_bytes = sec_cnt * 512
                out_f.seek(sec_num * 512)
                if ctype in (0x00000000, 0x00000002):  # Zero-fill / ignored
                    rem = target_bytes
                    z = b"\x00" * min(1024 * 1024, rem)
                    while rem > 0:
                        w = min(len(z), rem)
                        out_f.write(z[:w])
                        rem -= w
                    ok_chunks += 1
                    continue

                abs_off = data_fork_off + comp_off
                if abs_off < enc_len or abs_off + comp_len > orig_size - 512:
                    # Single chunk overlapping encrypted 0..enc_len (typically unused/GPT boot sector) -> zero-fill
                    out_f.write(b"\x00" * target_bytes)
                    zeroed_chunks += 1
                    continue

                f.seek(abs_off)
                raw_chunk = f.read(comp_len)
                try:
                    if ctype == 0x00000001:  # Raw uncompressed
                        dec = raw_chunk
                    elif ctype == 0x80000005:  # Zlib
                        dec = zlib.decompress(raw_chunk)
                    elif ctype == 0x80000006:  # Bzip2
                        dec = bz2.decompress(raw_chunk)
                    elif ctype == 0x80000008:  # LZMA
                        dec = lzma.decompress(raw_chunk)
                    else:
                        return False, ok_chunks, zeroed_chunks
                except Exception:
                    out_f.write(b"\x00" * target_bytes)
                    zeroed_chunks += 1
                    continue

                if len(dec) < target_bytes:
                    dec += b"\x00" * (target_bytes - len(dec))
                elif len(dec) > target_bytes:
                    dec = dec[:target_bytes]
                out_f.write(dec)
                ok_chunks += 1

        return ok_chunks > 0, ok_chunks, zeroed_chunks


def _recover_dmg(
    src_nsm_path: str,
    out_path: str,
    orig_size: int,
    enc_len: int,
    seven_z: str | None,
    cancel_check: Callable[[], bool] | None = None,
) -> tuple[str, dict]:
    """Recover macOS UDIF .dmg using intact EOF-512 koly trailer + 7z -tdmg or Python blkx HFS+ extraction."""
    _check_cancel(cancel_check)
    if orig_size < 1024:
        raise UnrecoverableFormatError("DMG 파일 크기가 너무 작습니다.")

    with open(src_nsm_path, "rb") as f:
        f.seek(orig_size - 512)
        koly = f.read(512)
    if len(koly) != 512 or koly[:4] != b"koly":
        raise UnrecoverableFormatError("DMG koly 트레일러가 손실되어 복구할 수 없습니다.")

    # Step 1: Write footer-stripped, zeroed-head .dmg directly
    _write_clean_zeroed_image(src_nsm_path, out_path, orig_size, enc_len, cancel_check=cancel_check)

    if seven_z:
        rt = run_cancellable_subproc([seven_z, "t", "-tdmg", "-y", out_path], timeout=300, cancel_check=cancel_check)
        if rt.returncode == 0:
            files = _parse_7z_file_count(rt.stdout)
            return "dmg_koly_direct", {
                "ok": True,
                "files": max(1, files),
                "detail": f"macOS DMG OK (HARR 푸터 제거 + koly 검증 통과, 7z t -tdmg rc=0, files={files})",
            }

        # Step 2: Chunk 0 overlapped enc_len -> extract surviving contents via 7z -tdmg or Python blkx decode -> verified ZIP
        staging_parent = os.path.dirname(os.path.abspath(out_path)) or None
        with tempfile.TemporaryDirectory(prefix="nsm_dmg_", dir=staging_parent) as work_dir:
            xdir = os.path.join(work_dir, "extracted")
            os.makedirs(xdir, exist_ok=True)
            run_cancellable_subproc(
                [seven_z, "x", "-tdmg", "-y", f"-o{xdir}", out_path], timeout=600, cancel_check=cancel_check
            )
            extracted_files = [p for p in Path(xdir).rglob("*") if p.is_file() and p.stat().st_size > 0]

            # Step 2a: If 7z -tdmg extracted partition slices (e.g. 4.hfs / 2.apfs), unpack inner HFS+/APFS app files!
            inner_xdir = os.path.join(work_dir, "inner_fs")
            os.makedirs(inner_xdir, exist_ok=True)
            part_candidates = [
                p for p in extracted_files
                if p.suffix.lower() in (".hfs", ".hfsx", ".apfs", ".img", ".fat", ".ntfs", ".iso")
                and p.stat().st_size > 65536
            ]
            for part_p in sorted(part_candidates, key=lambda p: p.stat().st_size, reverse=True)[:2]:
                _check_cancel(cancel_check)
                run_cancellable_subproc(
                    [seven_z, "x", "-y", f"-o{inner_xdir}", str(part_p)], timeout=600, cancel_check=cancel_check
                )
            inner_files = [p for p in Path(inner_xdir).rglob("*") if p.is_file() and p.stat().st_size > 0]
            used_inner_fs = False
            if inner_files:
                xdir = inner_xdir
                extracted_files = inner_files
                used_inner_fs = True

            # Step 2b: If 7z -tdmg could not unpack inner FS (e.g., chunk 0 damaged), try Python blkx -> HFS+ extraction
            ok_chunks = 0
            zero_chunks = 0
            if not used_inner_fs:
                hfs_part = os.path.join(work_dir, "partition.hfs")
                ok_blkx, ok_chunks, zero_chunks = _decode_dmg_blkx_to_raw(
                    out_path, hfs_part, enc_len, orig_size, cancel_check=cancel_check
                )
                if ok_blkx and os.path.isfile(hfs_part) and os.path.getsize(hfs_part) > 4096:
                    hfs_xdir = os.path.join(work_dir, "hfs_out")
                    os.makedirs(hfs_xdir, exist_ok=True)
                    run_cancellable_subproc(
                        [seven_z, "x", "-thfs", "-y", f"-o{hfs_xdir}", hfs_part], timeout=600, cancel_check=cancel_check
                    )
                    hfs_files = [p for p in Path(hfs_xdir).rglob("*") if p.is_file() and p.stat().st_size > 0]
                    if hfs_files:
                        xdir = hfs_xdir
                        extracted_files = hfs_files
                        used_inner_fs = True

            if extracted_files:
                # Guard against all-zero partition slices
                has_nonzero = False
                for p in sorted(extracted_files, key=lambda x: x.stat().st_size, reverse=True)[:3]:
                    with open(p, "rb") as chk_f:
                        sample = chk_f.read(65536)
                        if any(sample):
                            has_nonzero = True
                            break
                if not has_nonzero:
                    raise UnrecoverableFormatError("DMG 추출 파티션이 모두 0으로 채워져 복구할 수 없습니다.")

                zip_tmp = os.path.join(work_dir, "recovered_dmg.zip")
                with zipfile.ZipFile(
                    zip_tmp, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=1, allowZip64=True
                ) as zout:
                    for p in sorted(extracted_files):
                        _check_cancel(cancel_check)
                        zout.write(p, p.relative_to(xdir).as_posix())
                with zipfile.ZipFile(zip_tmp, "r") as zchk:
                    cnt = len(zchk.infolist())
                if cnt > 0:
                    shutil.move(zip_tmp, out_path)
                    tag = "dmg_fs_extract" if used_inner_fs else "dmg_part_salvage"
                    detail = (
                        f"macOS DMG 내부 HFS+/APFS 파일 추출 완료 ({cnt}개 파일, ZIP 압축)"
                        if used_inner_fs
                        else f"macOS DMG 파티션 이미지 추출 복구 완료 ({cnt}개 파티션, blkx={ok_chunks}청크 정상/{zero_chunks}청크 0-패딩)"
                    )
                    return f"{tag}({cnt}files)", {
                        "ok": True,
                        "files": cnt,
                        "promoted_ext": ".zip",
                        "detail": detail,
                    }

    raise UnrecoverableFormatError("DMG koly 트레일러는 존재하나 HFS+/APFS 콘텐츠 추출에 실패했습니다.")


def _try_hybrid_gpt_recovery(
    src_nsm_path: str,
    out_path: str,
    orig_size: int,
    enc_len: int,
    seven_z: str,
    cancel_check: Callable[[], bool] | None = None,
) -> tuple[str, dict] | None:
    """Fallback for Hybrid GPT Linux ISOs (e.g., Ubuntu Server) with intact Backup GPT at orig_size - 512."""
    if orig_size < 4096:
        return None
    with open(src_nsm_path, "rb") as f:
        f.seek(orig_size - 512)
        gpt = f.read(512)
    if len(gpt) != 512 or gpt[:8] != b"EFI PART":
        return None

    part_lba = struct.unpack_from("<Q", gpt, 72)[0]
    num_entries = struct.unpack_from("<I", gpt, 80)[0]
    entry_size = struct.unpack_from("<I", gpt, 84)[0]
    if num_entries == 0 or num_entries > 256 or entry_size < 128 or entry_size > 1024:
        return None
    arr_off = part_lba * 512
    arr_len = num_entries * entry_size
    if arr_off < enc_len or arr_off + arr_len > orig_size - 512:
        return None

    partitions: list[tuple[int, int, str]] = []
    with open(src_nsm_path, "rb") as f:
        f.seek(arr_off)
        arr = f.read(arr_len)
    for i in range(num_entries):
        ent = arr[i * entry_size : (i + 1) * entry_size]
        if len(ent) < 128 or ent[:16] == b"\x00" * 16:
            continue
        first_lba, last_lba = struct.unpack_from("<QQ", ent, 32)
        if last_lba <= first_lba:
            continue
        p_start = first_lba * 512
        p_end = (last_lba + 1) * 512
        if p_start >= enc_len and p_end <= orig_size:
            name = ent[56:128].decode("utf-16le", errors="ignore").rstrip("\x00") or f"part{i+1}"
            partitions.append((p_start, p_end - p_start, name))

    if not partitions:
        return None

    staging_parent = os.path.dirname(os.path.abspath(out_path)) or None
    with tempfile.TemporaryDirectory(prefix="nsm_gpt_", dir=staging_parent) as work_dir:
        xdir = os.path.join(work_dir, "parts")
        os.makedirs(xdir, exist_ok=True)
        extracted_total = 0
        for idx, (p_start, p_size, p_name) in enumerate(partitions):
            _check_cancel(cancel_check)
            if p_size > 2 * 1024 * 1024 * 1024:
                continue
            part_img = os.path.join(work_dir, f"p{idx}.img")
            with open(src_nsm_path, "rb") as src, open(part_img, "wb") as dst:
                src.seek(p_start)
                rem = p_size
                while rem > 0:
                    _check_cancel(cancel_check)
                    ch = src.read(min(4 * 1024 * 1024, rem))
                    if not ch:
                        break
                    dst.write(ch)
                    rem -= len(ch)
            sub_out = os.path.join(xdir, re.sub(r"[^A-Za-z0-9._-]", "_", p_name) or f"part{idx}")
            os.makedirs(sub_out, exist_ok=True)
            rx = run_cancellable_subproc([seven_z, "x", "-y", f"-o{sub_out}", part_img], timeout=300, cancel_check=cancel_check)
            cnt = sum(1 for p in Path(sub_out).rglob("*") if p.is_file() and p.stat().st_size > 0)
            if rx.returncode == 0 and cnt > 0:
                extracted_total += cnt

        if extracted_total > 0:
            with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_STORED, allowZip64=True) as zout:
                for p in sorted(Path(xdir).rglob("*")):
                    if p.is_file():
                        _check_cancel(cancel_check)
                        zout.write(p, p.relative_to(xdir).as_posix())
            return f"hybrid_gpt_salvage({extracted_total}files)", {
                "ok": True,
                "files": extracted_total,
                "promoted_ext": ".zip",
                "detail": f"Hybrid GPT 백업 파티션 구출 완료 ({extracted_total}개 파일, ZIP 패키징)",
            }
    return None


def recover_and_verify_iso(
    src_nsm_path: str,
    out_path: str,
    orig_size: int,
    enc_len: int,
    cancel_check: Callable[[], bool] | None = None,
    orig_ext: str = "",
) -> tuple[str, dict]:
    """Recover .iso/.img/.udf/.dmg via ISO9660 zero-pad, UDF normalize+remaster, DMG koly, or Hybrid GPT."""
    _check_cancel(cancel_check)
    seven_z = shutil.which("7z")
    ext_l = (orig_ext or os.path.splitext(out_path)[1]).lower()

    # Path 0: macOS UDIF .dmg
    if ext_l == ".dmg":
        return _recover_dmg(src_nsm_path, out_path, orig_size, enc_len, seven_z, cancel_check=cancel_check)

    # Path 1: ISO 9660 System Area (0x0000..0x7FFF = 32KB) zero-padding when CD001 at 0x8001 survived
    if enc_len <= 0x8000 and orig_size > 0x8006:
        with open(src_nsm_path, "rb") as src:
            src.seek(0x8000)
            pvd = src.read(8)
        if pvd[1:6] == b"CD001":
            _write_clean_zeroed_image(src_nsm_path, out_path, orig_size, enc_len, cancel_check=cancel_check)
            file_cnt = 0
            if seven_z:
                rt = run_cancellable_subproc(
                    [seven_z, "t", "-tiso", "-y", out_path], timeout=300, cancel_check=cancel_check
                )
                if rt.returncode != 0:
                    rt = run_cancellable_subproc([seven_z, "t", "-y", out_path], timeout=300, cancel_check=cancel_check)
                if rt.returncode != 0:
                    raise RuntimeError(f"ISO9660 7z integrity check failed: {(rt.stderr or rt.stdout)[-200:]}")
                file_cnt = _parse_7z_file_count(rt.stdout)
            return "iso9660_zero_sysarea", {
                "ok": True,
                "files": file_cnt,
                "detail": f"ISO9660 OK (zeroed {enc_len}B system area, CD001 intact, 7z t rc=0, files={file_cnt})",
            }

    # Path 2: UDF ISO / IMG (e.g., Windows 10/11 ISOs, Office 365 .img with enc_len=256KB)
    if not seven_z:
        raise UnrecoverableFormatError("UDF ISO/IMG 복구를 위한 7z 바이너리가 설치되어 있지 않습니다.")

    staging_parent = os.path.dirname(os.path.abspath(out_path)) or None
    with tempfile.TemporaryDirectory(prefix="nsm_iso_udf_", dir=staging_parent) as work_dir:
        udf_src = src_nsm_path
        rl = run_cancellable_subproc([seven_z, "l", "-tudf", udf_src], timeout=90, cancel_check=cancel_check)
        udf_files = _parse_7z_file_count(rl.stdout)

        # Track 2 Fix: When trailing +54B HARR footer shifts EOF-2048 AVDP or unzeroed 0..enc_len confuses 7z,
        # strip exact HARR footer + zero 0..enc_len + synthesize ECMA-167 VRS (BEA01/NSR02/TEA01)!
        if rl.returncode != 0 or udf_files <= 0:
            has_avdp, avdp_ver = _has_udf_avdp(src_nsm_path, orig_size)
            if has_avdp:
                norm_iso = os.path.join(work_dir, "normalized_udf.iso")
                _write_clean_zeroed_image(
                    src_nsm_path,
                    norm_iso,
                    orig_size,
                    enc_len,
                    udf_vrs_ver=avdp_ver,
                    cancel_check=cancel_check,
                )
                rl = run_cancellable_subproc([seven_z, "l", "-tudf", norm_iso], timeout=120, cancel_check=cancel_check)
                udf_files = _parse_7z_file_count(rl.stdout)
                if (rl.returncode != 0 or udf_files <= 0) and avdp_ver != 3:
                    # Retry with NSR03 VRS
                    with open(norm_iso, "r+b") as nf:
                        nf.seek(0x8800)
                        nf.write(b"\x00NSR03\x01\x00")
                    rl = run_cancellable_subproc([seven_z, "l", "-tudf", norm_iso], timeout=120, cancel_check=cancel_check)
                    udf_files = _parse_7z_file_count(rl.stdout)
                if rl.returncode == 0 and udf_files > 0:
                    udf_src = norm_iso

        if rl.returncode != 0 or udf_files <= 0:
            # Path 3: Hybrid GPT Linux ISO fallback (e.g., Ubuntu Server)
            gpt_res = _try_hybrid_gpt_recovery(
                src_nsm_path, out_path, orig_size, enc_len, seven_z, cancel_check=cancel_check
            )
            if gpt_res is not None:
                return gpt_res
            raise UnrecoverableFormatError(
                f"ISO9660 헤더(32KB)가 암호화 구간({enc_len:,}B) 내부에 잠겨 있고 UDF 디스크립터도 존재하지 않습니다 (공식 ISO 재다운로드 권장)."
            )

        xdir = os.path.join(work_dir, "extracted")
        os.makedirs(xdir, exist_ok=True)
        _check_cancel(cancel_check)
        rx = run_cancellable_subproc(
            [seven_z, "x", "-tudf", "-y", f"-o{xdir}", udf_src], timeout=2400, cancel_check=cancel_check
        )
        if rx.returncode != 0:
            raise RuntimeError(f"UDF ISO extraction failed: {(rx.stderr or rx.stdout)[-240:]}")

        # Remove normalized copy immediately before xorriso remastering to save disk space!
        if udf_src != src_nsm_path and os.path.exists(udf_src):
            try:
                os.remove(udf_src)
            except OSError:
                pass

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
                rb = run_cancellable_subproc(cmd, timeout=2400, cancel_check=cancel_check)
                if rb.returncode == 0 and os.path.isfile(out_path) and os.path.getsize(out_path) > 32768:
                    built_tag = tag
                    break
                last_err = (rb.stderr or rb.stdout)[-240:]

            if not built_tag:
                raise RuntimeError(f"ISO remaster failed: {last_err}")

            # Track 2 Critical Fix: Force `-tiso` so 7z reads ISO9660/Joliet instead of El-Torito 1-file boot image!
            rv = run_cancellable_subproc([seven_z, "l", "-tiso", out_path], timeout=120, cancel_check=cancel_check)
            rebuilt_files = _parse_7z_file_count(rv.stdout) if rv.returncode == 0 else 0
            if (rv.returncode != 0 or rebuilt_files < max(1, extracted_count // 2)) and xorriso:
                rxv = run_cancellable_subproc(
                    [xorriso, "-indev", out_path, "-find", "/", "-type", "f"], timeout=120, cancel_check=cancel_check
                )
                if rxv.returncode == 0:
                    rebuilt_files = sum(1 for ln in rxv.stdout.splitlines() if ln.strip().startswith("'/"))
            if rebuilt_files < max(1, extracted_count // 2):
                raise RuntimeError(f"Rebuilt ISO file count mismatch ({rebuilt_files} vs {extracted_count})")

            return f"{built_tag}({extracted_count}files)", {
                "ok": True,
                "files": extracted_count,
                "bios_boot": bool(bios_boot),
                "uefi_boot": bool(uefi_boot),
                "detail": f"UDF ISO/IMG rebuilt ({built_tag}): {extracted_count} files verified (rebuilt={rebuilt_files})",
            }

        # Fallback if neither xorriso nor mkisofs is installed: preserve all extracted files in a verified ZIP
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
