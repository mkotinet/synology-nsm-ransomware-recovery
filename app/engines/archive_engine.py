"""ZIP / CBZ / EPUB / DOCX / XLSX / PPTX / HWPX Central-Directory carving & verification engine."""

from __future__ import annotations

import io
import os
from pathlib import Path
import shutil
import struct
import subprocess
from typing import Callable
import xml.etree.ElementTree as ET
import zipfile
import zlib

from ..harr import JobCancelledError, UnrecoverableFormatError


def _check_cancel(cancel_check: Callable[[], bool] | None) -> None:
    if cancel_check and cancel_check():
        raise JobCancelledError("사용자에 의해 작업이 취소되었습니다.")


def _find_eocd_and_cd(buf_tail: bytes, total_orig_size: int, enc_len: int):
    """Locate EOCD (PK\\x05\\x06) and ZIP64 EOCD (PK\\x06\\x06) near EOF and return (total, cd_size, cd_offset)."""
    eocd_sig = b"PK\x05\x06"
    idx = len(buf_tail)
    matched_idx = -1
    while idx > 0:
        cand = buf_tail.rfind(eocd_sig, 0, idx)
        if cand == -1:
            break
        if cand + 22 <= len(buf_tail):
            clen = struct.unpack("<H", buf_tail[cand + 20:cand + 22])[0]
            if cand + 22 + clen <= len(buf_tail):
                matched_idx = cand
                break
        idx = cand

    if matched_idx == -1:
        raise ValueError("ZIP End of Central Directory (PK\\x05\\x06) not found")

    _, _, _, _, total_entries, cd_size, cd_offset, _ = struct.unpack(
        "<IHHHHIIH", buf_tail[matched_idx:matched_idx + 22]
    )

    # Check ZIP64 EOCD Locator (PK\x06\x07) or ZIP64 EOCD Record (PK\x06\x06) when 32-bit fields overflow
    if 0xFFFF in (total_entries,) or 0xFFFFFFFF in (cd_size, cd_offset):
        z64_off = -1
        # Standard ZIP64 Locator sits immediately before EOCD (20 bytes)
        if matched_idx >= 20 and buf_tail[matched_idx - 20:matched_idx - 16] == b"PK\x06\x07":
            _, _, rel_eocd64, _ = struct.unpack("<IIQI", buf_tail[matched_idx - 20:matched_idx])
            tail_base = total_orig_size - len(buf_tail)
            if tail_base <= rel_eocd64 <= total_orig_size - 56:
                z64_off = rel_eocd64 - tail_base
        if z64_off == -1:
            z64_off = buf_tail.rfind(b"PK\x06\x06", 0, matched_idx)
        if z64_off != -1 and z64_off + 56 <= matched_idx:
            z64 = struct.unpack("<IQHHIIQQQQ", buf_tail[z64_off:z64_off + 56])
            if z64[0] == 0x06064B50:
                total_entries = z64[7]
                cd_size = z64[8]
                cd_offset = z64[9]

    return total_entries, cd_size, cd_offset


def _parse_zip64_extra(extra: bytes, uncomp_sz: int, comp_sz: int, local_off: int) -> tuple[int, int, int]:
    """Decode ZIP64 Extended Information Extra Field (Tag 0x0001) per PKWARE APPNOTE."""
    p = 0
    while p + 4 <= len(extra):
        tag, sz = struct.unpack("<HH", extra[p:p + 4])
        p += 4
        if p + sz > len(extra):
            break
        if tag == 0x0001:
            ep = p
            end = p + sz
            if uncomp_sz == 0xFFFFFFFF and ep + 8 <= end:
                uncomp_sz = struct.unpack("<Q", extra[ep:ep + 8])[0]
                ep += 8
            if comp_sz == 0xFFFFFFFF and ep + 8 <= end:
                comp_sz = struct.unpack("<Q", extra[ep:ep + 8])[0]
                ep += 8
            if local_off == 0xFFFFFFFF and ep + 8 <= end:
                local_off = struct.unpack("<Q", extra[ep:ep + 8])[0]
                ep += 8
            break
        p += sz
    return uncomp_sz, comp_sz, local_off


def _strip_zip64_extra(extra: bytes) -> bytes:
    """Remove stale 0x0001 ZIP64 block from extra field while keeping WinZip AES(0x9901)/Unicode/NTFS intact."""
    out = bytearray()
    p = 0
    while p + 4 <= len(extra):
        tag, sz = struct.unpack("<HH", extra[p:p + 4])
        nxt = p + 4 + sz
        if nxt > len(extra):
            break
        if tag != 0x0001:
            out.extend(extra[p:nxt])
        p = nxt
    return bytes(out)


def _parse_cd_entries(cd_bytes: bytes) -> list[dict]:
    """Parse PK\\x01\\x02 Central Directory records including ZIP64 0x0001 extra fields."""
    entries = []
    pos = 0
    while pos + 46 <= len(cd_bytes):
        if cd_bytes[pos:pos + 4] != b"PK\x01\x02":
            break
        fields = struct.unpack("<IHHHHHHIIIHHHHHII", cd_bytes[pos:pos + 46])
        ver_made = fields[1]
        ver_needed = fields[2]
        flag_bits = fields[3]
        comp_method = fields[4]
        dos_time = fields[5]
        dos_date = fields[6]
        crc32 = fields[7]
        comp_sz = fields[8]
        uncomp_sz = fields[9]
        fname_len = fields[10]
        extra_len = fields[11]
        comment_len = fields[12]
        int_attr = fields[14]
        ext_attr = fields[15]
        local_off = fields[16]

        fn_start = pos + 46
        ex_start = fn_start + fname_len
        cm_start = ex_start + extra_len
        fname_bytes = cd_bytes[fn_start:ex_start]
        extra_bytes = cd_bytes[ex_start:cm_start]
        comment_bytes = cd_bytes[cm_start:cm_start + comment_len]

        if 0xFFFFFFFF in (uncomp_sz, comp_sz, local_off):
            uncomp_sz, comp_sz, local_off = _parse_zip64_extra(extra_bytes, uncomp_sz, comp_sz, local_off)

        try:
            fname = fname_bytes.decode("utf-8" if (flag_bits & 0x800) else "cp949", errors="replace")
        except Exception:
            fname = fname_bytes.decode("utf-8", errors="replace")

        entries.append({
            "filename": fname,
            "fname_bytes": fname_bytes,
            "ver_made": ver_made,
            "ver_needed": ver_needed,
            "flag_bits": flag_bits,
            "compress_type": comp_method,
            "dos_time": dos_time,
            "dos_date": dos_date,
            "crc32": crc32,
            "compress_size": comp_sz,
            "file_size": uncomp_sz,
            "local_offset": local_off,
            "int_attr": int_attr,
            "ext_attr": ext_attr,
            "extra": extra_bytes,
            "comment": comment_bytes,
        })
        pos = cm_start + comment_len
    return entries


def _synthesize_office_boilerplate(ext: str, existing_names: set[str]) -> dict[str, bytes]:
    """Generate missing boilerplate ZIP entries ([Content_Types].xml, _rels/.rels, mimetype) encrypted in first 4KB."""
    files: dict[str, bytes] = {}
    if ext == ".epub":
        if "mimetype" not in existing_names:
            files["mimetype"] = b"application/epub+zip"
        if "META-INF/container.xml" not in existing_names:
            opf = next((n for n in sorted(existing_names) if n.lower().endswith(".opf")), "OEBPS/content.opf")
            files["META-INF/container.xml"] = (
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container">'
                "<rootfiles>"
                f'<rootfile full-path="{opf}" media-type="application/oebps-package+xml"/>'
                "</rootfiles></container>"
            ).encode("utf-8")
        return files

    if ext == ".hwpx":
        if "mimetype" not in existing_names:
            files["mimetype"] = b"application/hwp+zip"
        if "META-INF/container.xml" not in existing_names:
            hpf = next((n for n in sorted(existing_names) if n.lower().endswith(".hpf")), "Contents/content.hpf")
            files["META-INF/container.xml"] = (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes" ?>\n'
                '<ocf:container xmlns:ocf="urn:oasis:names:tc:opendocument:xmlns:container">'
                "<ocf:rootfiles>"
                f'<ocf:rootfile full-path="{hpf}" media-type="application/hwpml-package+xml"/>'
                "</ocf:rootfiles></ocf:container>"
            ).encode("utf-8")
        if "version.xml" not in existing_names:
            files["version.xml"] = (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes" ?>\n'
                '<hv:HCFVersion xmlns:hv="http://www.hancom.co.kr/hwpml/2011/version" '
                'tagetApplication="WORDPROCESSOR" major="5" minor="1" micro="0" buildNumber="0"/>'
            ).encode("utf-8")
        return files

    if ext in (".docx", ".xlsx", ".pptx"):
        if "_rels/.rels" not in existing_names:
            if ext == ".docx":
                target, rtype = "word/document.xml", "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument"
            elif ext == ".xlsx":
                target, rtype = "xl/workbook.xml", "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument"
            else:
                target, rtype = "ppt/presentation.xml", "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument"
            files["_rels/.rels"] = (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                f'<Relationship Id="rId1" Type="{rtype}" Target="{target}"/>'
                "</Relationships>"
            ).encode("utf-8")

        if "[Content_Types].xml" not in existing_names:
            exact_ct = {
                "docprops/core.xml": "application/vnd.openxmlformats-package.core-properties+xml",
                "docprops/app.xml": "application/vnd.openxmlformats-officedocument.extended-properties+xml",
                "word/document.xml": "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
                "word/styles.xml": "application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml",
                "word/settings.xml": "application/vnd.openxmlformats-officedocument.wordprocessingml.settings+xml",
                "word/numbering.xml": "application/vnd.openxmlformats-officedocument.wordprocessingml.numbering+xml",
                "word/fonttable.xml": "application/vnd.openxmlformats-officedocument.wordprocessingml.fontTable+xml",
                "xl/workbook.xml": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
                "xl/sharedstrings.xml": "application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml",
                "xl/styles.xml": "application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml",
                "xl/calcchain.xml": "application/vnd.openxmlformats-officedocument.spreadsheetml.calcChain+xml",
                "ppt/presentation.xml": "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml",
                "ppt/presprops.xml": "application/vnd.openxmlformats-officedocument.presentationml.presProps+xml",
                "ppt/viewprops.xml": "application/vnd.openxmlformats-officedocument.presentationml.viewProps+xml",
                "ppt/tablestyles.xml": "application/vnd.openxmlformats-officedocument.presentationml.tableStyles+xml",
            }
            overrides = []
            for name in sorted(existing_names):
                ln = name.lower()
                p = "/" + name.lstrip("/")
                if ln in exact_ct:
                    overrides.append(f'<Override PartName="{p}" ContentType="{exact_ct[ln]}"/>')
                elif ln.startswith("xl/worksheets/sheet") and ln.endswith(".xml"):
                    overrides.append(f'<Override PartName="{p}" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>')
                elif ln.endswith(".xml") and ("/theme/theme" in ln):
                    overrides.append(f'<Override PartName="{p}" ContentType="application/vnd.openxmlformats-officedocument.theme+xml"/>')
                elif ln.startswith("ppt/slides/slide") and ln.endswith(".xml"):
                    overrides.append(f'<Override PartName="{p}" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>')
                elif ln.startswith("ppt/slidelayouts/slidelayout") and ln.endswith(".xml"):
                    overrides.append(f'<Override PartName="{p}" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slideLayout+xml"/>')
                elif ln.startswith("ppt/slidemasters/slidemaster") and ln.endswith(".xml"):
                    overrides.append(f'<Override PartName="{p}" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slideMaster+xml"/>')
                elif ln.startswith("ppt/notesslides/notesslide") and ln.endswith(".xml"):
                    overrides.append(f'<Override PartName="{p}" ContentType="application/vnd.openxmlformats-officedocument.presentationml.notesSlide+xml"/>')
            ct_xml = (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
                '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                '<Default Extension="xml" ContentType="application/xml"/>'
                '<Default Extension="png" ContentType="image/png"/>'
                '<Default Extension="jpeg" ContentType="image/jpeg"/>'
                '<Default Extension="jpg" ContentType="image/jpeg"/>'
                + "".join(overrides)
                + "</Types>"
            )
            files["[Content_Types].xml"] = ct_xml.encode("utf-8")
    return files


def _carve_forward_zip_entries(src, orig_size: int, enc_len: int, cancel_check: Callable[[], bool] | None = None) -> list[dict]:
    """EOCD 누락/손상 시 enc_len 이후를 전진 스캔해 온전한 PK\\x03\\x04 엔트리를 수집한다."""
    entries: list[dict] = []
    scan_limit = min(orig_size, enc_len + 128 * 1024 * 1024)
    pos = enc_len
    overlap = 64
    chunk_sz = 4 * 1024 * 1024
    while pos < scan_limit:
        _check_cancel(cancel_check)
        src.seek(pos)
        buf = src.read(min(chunk_sz, scan_limit - pos))
        if len(buf) < 30:
            break
        cur = 0
        while True:
            idx = buf.find(b"PK\x03\x04", cur)
            if idx == -1 or idx + 30 > len(buf):
                break
            abs_off = pos + idx
            lhdr = buf[idx:idx + 30]
            _, ver_needed, flag_bits, comp_method, dos_time, dos_date, crc32, comp_sz, uncomp_sz, l_fn_len, l_ex_len = struct.unpack(
                "<IHHHHHIIIHH", lhdr
            )
            data_start = abs_off + 30 + l_fn_len + l_ex_len
            if (flag_bits & 0x08) == 0 and 0 < l_fn_len <= 512 and comp_sz > 0 and data_start + comp_sz <= orig_size:
                src.seek(abs_off + 30)
                fn_bytes = src.read(l_fn_len)
                ex_bytes = src.read(l_ex_len) if l_ex_len else b""
                if 0xFFFFFFFF in (comp_sz, uncomp_sz):
                    uncomp_sz, comp_sz, _ = _parse_zip64_extra(ex_bytes, uncomp_sz, comp_sz, 0)
                if data_start + comp_sz <= orig_size:
                    try:
                        fname = fn_bytes.decode("utf-8" if (flag_bits & 0x800) else "cp949", errors="replace")
                    except Exception:
                        fname = fn_bytes.decode("utf-8", errors="replace")
                    entries.append({
                        "filename": fname,
                        "fname_bytes": fn_bytes,
                        "ver_made": 45,
                        "ver_needed": ver_needed,
                        "flag_bits": flag_bits,
                        "compress_type": comp_method,
                        "dos_time": dos_time,
                        "dos_date": dos_date,
                        "crc32": crc32,
                        "compress_size": comp_sz,
                        "file_size": uncomp_sz,
                        "local_offset": abs_off,
                        "int_attr": 0,
                        "ext_attr": 0,
                        "extra": ex_bytes,
                        "comment": b"",
                    })
                    cur = idx + 30 + l_fn_len + l_ex_len
                    continue
            cur = idx + 4
        if pos + len(buf) >= scan_limit:
            break
        pos += max(1, len(buf) - overlap)
    return entries


def _write_raw_zip_entries(
    src,
    out_path: str,
    entries_with_data_off: list[tuple[dict, int]],
    cancel_check: Callable[[], bool] | None = None,
) -> None:
    """암호화(WinZip AES method=99 포함)·ZIP64·대용량 ZIP 엔트리를 재압축 없이 원문 스트림 그대로 무결성 재조립한다."""
    cd_records = bytearray()
    any_z64 = len(entries_with_data_off) >= 0xFFFF

    with open(out_path, "wb") as dst:
        for ent, data_start in entries_with_data_off:
            _check_cancel(cancel_check)
            new_loff = dst.tell()
            comp_sz = ent["compress_size"]
            uncomp_sz = ent["file_size"]
            new_flags = ent["flag_bits"] & ~0x0008  # Data Descriptor 플래그 해제 (헤더에 크기 명시)
            base_extra = _strip_zip64_extra(ent.get("extra", b""))
            fn_bytes = ent["fname_bytes"]

            need_lfh_z64 = comp_sz >= 0xFFFFFFFF or uncomp_sz >= 0xFFFFFFFF
            lfh_extra = base_extra
            if need_lfh_z64:
                any_z64 = True
                lfh_extra += struct.pack("<HHQQ", 0x0001, 16, uncomp_sz, comp_sz)

            ver_need = max(ent.get("ver_needed", 20), 45 if (need_lfh_z64 or new_loff >= 0xFFFFFFFF) else 20)
            lfh = struct.pack(
                "<IHHHHHIIIHH",
                0x04034B50,
                ver_need,
                new_flags,
                ent["compress_type"],
                ent.get("dos_time", 0),
                ent.get("dos_date", 0),
                ent["crc32"],
                0xFFFFFFFF if need_lfh_z64 else comp_sz,
                0xFFFFFFFF if need_lfh_z64 else uncomp_sz,
                len(fn_bytes),
                len(lfh_extra),
            )
            dst.write(lfh + fn_bytes + lfh_extra)

            src.seek(data_start)
            rem = comp_sz
            buf_sz = 4 * 1024 * 1024
            while rem > 0:
                _check_cancel(cancel_check)
                chunk = src.read(min(buf_sz, rem))
                if not chunk:
                    break
                dst.write(chunk)
                rem -= len(chunk)

            cd_z64_vals: list[int] = []
            if uncomp_sz >= 0xFFFFFFFF:
                cd_z64_vals.append(uncomp_sz)
            if comp_sz >= 0xFFFFFFFF:
                cd_z64_vals.append(comp_sz)
            if new_loff >= 0xFFFFFFFF:
                cd_z64_vals.append(new_loff)
            cd_extra = base_extra
            if cd_z64_vals:
                any_z64 = True
                cd_extra += struct.pack(f"<HH{len(cd_z64_vals)}Q", 0x0001, 8 * len(cd_z64_vals), *cd_z64_vals)

            cm_bytes = ent.get("comment", b"")
            cd_rec = struct.pack(
                "<IHHHHHHIIIHHHHHII",
                0x02014B50,
                max(ent.get("ver_made", 45), 45 if cd_z64_vals else 20),
                45 if cd_z64_vals else ver_need,
                new_flags,
                ent["compress_type"],
                ent.get("dos_time", 0),
                ent.get("dos_date", 0),
                ent["crc32"],
                0xFFFFFFFF if comp_sz >= 0xFFFFFFFF else comp_sz,
                0xFFFFFFFF if uncomp_sz >= 0xFFFFFFFF else uncomp_sz,
                len(fn_bytes),
                len(cd_extra),
                len(cm_bytes),
                0,
                ent.get("int_attr", 0),
                ent.get("ext_attr", 0),
                0xFFFFFFFF if new_loff >= 0xFFFFFFFF else new_loff,
            )
            cd_records.extend(cd_rec + fn_bytes + cd_extra + cm_bytes)

        cd_off = dst.tell()
        dst.write(cd_records)
        cd_sz = len(cd_records)
        n_ent = len(entries_with_data_off)

        if any_z64 or cd_off >= 0xFFFFFFFF or cd_sz >= 0xFFFFFFFF or n_ent >= 0xFFFF:
            z64_eocd_off = dst.tell()
            dst.write(struct.pack("<IQHHIIQQQQ", 0x06064B50, 44, 45, 45, 0, 0, n_ent, n_ent, cd_sz, cd_off))
            dst.write(struct.pack("<IIQI", 0x07064B50, 0, z64_eocd_off, 1))
        dst.write(struct.pack(
            "<IHHHHIIH",
            0x06054B50, 0, 0,
            min(n_ent, 0xFFFF), min(n_ent, 0xFFFF),
            min(cd_sz, 0xFFFFFFFF), min(cd_off, 0xFFFFFFFF), 0,
        ))


def _reconstruct_7z_via_eof_header(
    src_nsm_path: str,
    out_path: str,
    orig_size: int,
    enc_len: int,
    cancel_check: Callable[[], bool] | None = None,
) -> tuple[str, dict] | None:
    """Reconstruct 32-byte 7z SignatureHeader from intact EOF EncodedHeader (0x17 0x06) or Header (0x01 0x04)."""
    import re
    import tempfile

    seven_z = shutil.which("7z")
    if not seven_z or orig_size <= enc_len + 64:
        return None

    tail_len = min(512 * 1024, orig_size - enc_len)
    tail_base = orig_size - tail_len
    with open(src_nsm_path, "rb") as src:
        src.seek(tail_base)
        eof_buf = src.read(tail_len)

    # Search backwards for 7z EncodedHeader (0x17 0x06) or raw Header (0x01 0x04)
    cands: list[int] = []
    for i in range(len(eof_buf) - 2, -1, -1):
        b0, b1 = eof_buf[i], eof_buf[i + 1]
        if (b0 == 0x17 and b1 == 0x06) or (b0 == 0x01 and b1 == 0x04):
            cands.append(i)
            if len(cands) >= 12:
                break

    if not cands:
        return None

    staging_parent = os.path.dirname(os.path.abspath(out_path)) or None
    for cand in cands:
        _check_cancel(cancel_check)
        hdr_off = tail_base + cand
        nh_bytes = eof_buf[cand:]
        if len(nh_bytes) < 8:
            continue
        nh_crc = zlib.crc32(nh_bytes) & 0xFFFFFFFF
        rel_off = hdr_off - 32
        sig_body = struct.pack("<QQI", rel_off, len(nh_bytes), nh_crc)
        start_crc = zlib.crc32(sig_body) & 0xFFFFFFFF
        sig_hdr = b"7z\xbc\xaf\x27\x1c\x00\x04" + struct.pack("<I", start_crc) + sig_body

        with tempfile.TemporaryDirectory(prefix="nsm_7z_hdr_", dir=staging_parent) as work_dir:
            rebuilt_7z = os.path.join(work_dir, "rebuilt.7z")
            with open(src_nsm_path, "rb") as src, open(rebuilt_7z, "wb") as dst:
                dst.write(sig_hdr)
                dst.write(b"\x00" * max(0, enc_len - 32))
                src.seek(enc_len)
                rem = orig_size - enc_len
                while rem > 0:
                    _check_cancel(cancel_check)
                    ch = src.read(min(4 * 1024 * 1024, rem))
                    if not ch:
                        break
                    dst.write(ch)
                    rem -= len(ch)

            rl = subprocess.run([seven_z, "l", "-slt", rebuilt_7z], capture_output=True, text=True, timeout=60)
            if rl.returncode != 0:
                continue

            member_paths = [
                m.group(1).strip()
                for m in re.finditer(r"^Path = (.+)$", rl.stdout, flags=re.MULTILINE)
            ]
            # First Path= is the archive itself
            member_paths = [p for p in member_paths[1:] if p]
            if not member_paths:
                continue

            # Run 7z t to identify which members pass CRC cleanly (non-solid or 2nd+ solid block!)
            rt = subprocess.run([seven_z, "t", "-y", rebuilt_7z], capture_output=True, text=True, timeout=300)
            bad_members = set(
                m.group(1).strip()
                for m in re.finditer(r"ERROR: (?:Data Error|CRC Failed|Headers Error)\s*:\s*(.+)$", rt.stdout + "\n" + rt.stderr, flags=re.MULTILINE)
            )
            good_members = [m for m in member_paths if m not in bad_members]

            if rt.returncode == 0:
                shutil.copy2(rebuilt_7z, out_path)
                return f"7z_eof_header_full({len(member_paths)})", {
                    "ok": True,
                    "kept": len(member_paths),
                    "total": len(member_paths),
                    "detail": f"7z SignatureHeader rebuilt from EOF (all {len(member_paths)} members CRC OK)",
                }

            if good_members:
                xdir = os.path.join(work_dir, "extracted")
                os.makedirs(xdir, exist_ok=True)
                subprocess.run([seven_z, "x", "-y", f"-o{xdir}", rebuilt_7z], capture_output=True, text=True, timeout=600)
                # Remove known corrupted members before repacking
                for bm in bad_members:
                    bp = Path(xdir) / bm
                    if bp.is_file():
                        try:
                            bp.unlink()
                        except OSError:
                            pass
                surviving = [p for p in Path(xdir).rglob("*") if p.is_file() and p.stat().st_size > 0]
                if surviving:
                    ar = subprocess.run([seven_z, "a", "-y", out_path, "."], cwd=xdir, capture_output=True, text=True, timeout=600)
                    if ar.returncode == 0 and os.path.isfile(out_path):
                        vt = subprocess.run([seven_z, "t", "-y", out_path], capture_output=True, text=True, timeout=180)
                        if vt.returncode == 0:
                            return f"7z_eof_header_partial({len(surviving)}/{len(member_paths)})", {
                                "ok": True,
                                "kept": len(surviving),
                                "total": len(member_paths),
                                "detail": f"7z EOF header rebuilt & salvaged {len(surviving)}/{len(member_paths)} intact non-solid members",
                            }

            preview = ", ".join(member_paths[:6]) + (" ..." if len(member_paths) > 6 else "")
            raise UnrecoverableFormatError(
                f".7z 단일 솔리드 블록 선두({enc_len}B) 암호화로 데이터 손상 — 말단 헤더로 내부 목록 {len(member_paths)}개 확인: {preview}"
            )
    return None


def _recover_7z_or_rar_archive(
    src_nsm_path: str,
    out_path: str,
    orig_size: int,
    enc_len: int,
    ext: str,
    cancel_check: Callable[[], bool] | None = None,
) -> tuple[str, dict]:
    """Handle .7z and .rar archives: carve surviving archive past enc_len, rebuild 7z EOF header, or fail clearly."""
    import tempfile

    _check_cancel(cancel_check)
    sigs = (b"7z\xbc\xaf\x27\x1c",) if ext == ".7z" else (b"Rar!\x1a\x07\x01\x00", b"Rar!\x1a\x07\x00")
    sig_off = -1
    with open(src_nsm_path, "rb") as src:
        src.seek(enc_len)
        probe = src.read(min(64 * 1024 * 1024, max(0, orig_size - enc_len)))
        for s in sigs:
            idx = probe.find(s)
            if idx != -1:
                sig_off = enc_len + idx
                break

        if sig_off != -1:
            with open(out_path, "wb") as dst:
                src.seek(sig_off)
                rem = orig_size - sig_off
                while rem > 0:
                    _check_cancel(cancel_check)
                    chunk = src.read(min(4 * 1024 * 1024, rem))
                    if not chunk:
                        break
                    dst.write(chunk)
                    rem -= len(chunk)
            if shutil.which("7z"):
                r = subprocess.run(["7z", "t", "-y", out_path], capture_output=True, text=True, timeout=180)
                if r.returncode != 0:
                    raise UnrecoverableFormatError(f"{ext} 아카이브 무결성 검증 실패: {(r.stderr or r.stdout)[:160]}")
            return f"archive_carve_{ext.lstrip('.')}", {
                "ok": True,
                "kept": 1,
                "total": 1,
                "detail": f"Archive OK ({ext} signature carved at {sig_off})",
            }

    if ext == ".7z":
        res7 = _reconstruct_7z_via_eof_header(src_nsm_path, out_path, orig_size, enc_len, cancel_check=cancel_check)
        if res7 is not None:
            return res7

    # Try salvaging partial members if 7z CLI can extract unencrypted files
    if shutil.which("7z"):
        with tempfile.TemporaryDirectory(prefix="nsm_7z_") as xdir:
            r = subprocess.run(["7z", "x", "-y", f"-o{xdir}", src_nsm_path], capture_output=True, text=True, timeout=180)
            extracted_files = [p for p in Path(xdir).rglob("*") if p.is_file() and p.stat().st_size > 0]
            if extracted_files:
                a_cmd = ["7z", "a", "-y", out_path, "."] if ext == ".7z" else None
                if a_cmd:
                    ar = subprocess.run(a_cmd, cwd=xdir, capture_output=True, text=True, timeout=180)
                    if ar.returncode == 0 and os.path.exists(out_path):
                        return f"7z_salvage_members({len(extracted_files)})", {
                            "ok": True,
                            "kept": len(extracted_files),
                            "total": len(extracted_files),
                            "detail": f"Archive OK (7z salvaged {len(extracted_files)} members)",
                        }

    raise UnrecoverableFormatError(
        f"{ext} 아카이브 헤더가 암호화 구간({enc_len}B) 내부에 잠겨 있어 복구할 수 없습니다 (7z/RAR 헤더 필요)."
    )


def recover_and_verify_archive(
    src_nsm_path: str,
    out_path: str,
    orig_size: int,
    enc_len: int,
    orig_ext: str,
    cancel_check: Callable[[], bool] | None = None,
) -> tuple[str, dict]:
    """Carve intact ZIP/ZIP64/AES/Office/EPUB entries past encrypted prefix and verify archive integrity."""
    _check_cancel(cancel_check)
    ext = orig_ext.lower()
    if ext in (".7z", ".rar"):
        return _recover_7z_or_rar_archive(
            src_nsm_path, out_path, orig_size, enc_len, ext, cancel_check=cancel_check
        )

    kept = 0
    total_cd = 0
    synthesized = 0

    with open(src_nsm_path, "rb") as src:
        entries: list[dict] = []
        used_forward_carve = False
        tail_len = min(64 * 1024 * 1024, orig_size)
        src.seek(orig_size - tail_len)
        tail_buf = src.read(tail_len)

        try:
            _, cd_size, cd_offset = _find_eocd_and_cd(tail_buf, orig_size, enc_len)
            if cd_offset < enc_len or cd_offset + cd_size > orig_size:
                raise ValueError(f"CD overlaps encrypted zone (cd_off={cd_offset}, enc_len={enc_len})")
            src.seek(cd_offset)
            cd_bytes = src.read(cd_size)
            entries = _parse_cd_entries(cd_bytes)
        except Exception:
            entries = _carve_forward_zip_entries(src, orig_size, enc_len, cancel_check=cancel_check)
            used_forward_carve = True

        total_cd = len(entries)
        if not entries:
            raise UnrecoverableFormatError("유효한 ZIP/ZIP64 엔트리가 암호화 구간 이후에 존재하지 않습니다.")

        # 1단계: 온전한(PK\x03\x04 헤더 + 비제로 페이로드 + enc_len 이후) 엔트리만 필터링 (sparse hole 00000000 스킵)
        valid_raw_members: list[tuple[dict, int]] = []
        plain_members: list[tuple[dict, bytes]] = []
        has_encrypted_or_exotic = False
        large_or_zip64 = False

        for ent in entries:
            _check_cancel(cancel_check)
            fname = ent["filename"]
            if fname.endswith("/"):
                continue
            loff = ent["local_offset"]
            if loff < enc_len:
                continue
            src.seek(loff)
            lhdr = src.read(30)
            if len(lhdr) < 30 or lhdr[:4] != b"PK\x03\x04":
                continue
            l_fn_len, l_ex_len = struct.unpack("<HH", lhdr[26:30])
            data_start = loff + 30 + l_fn_len + l_ex_len
            comp_sz = ent["compress_size"]
            if data_start < enc_len or data_start + comp_sz > orig_size:
                continue

            is_enc = bool(ent["flag_bits"] & 0x01)
            ctype = ent["compress_type"]
            if is_enc or ctype not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                # WinZip AES(99), BZIP2(12), LZMA(14), PKZIP 암호화 엔트리 -> 앞 64B 제로홀 여부만 검사
                src.seek(data_start)
                head_sample = src.read(min(64, comp_sz))
                if comp_sz >= 64 and head_sample == b"\x00" * 64:
                    continue
                has_encrypted_or_exotic = True
                valid_raw_members.append((ent, data_start))
            else:
                if comp_sz >= 128 * 1024 * 1024 or ent["file_size"] >= 0xFFFFFFFF:
                    large_or_zip64 = True
                    valid_raw_members.append((ent, data_start))
                    continue
                src.seek(data_start)
                comp_payload = src.read(comp_sz)
                if len(comp_payload) != comp_sz:
                    continue
                try:
                    raw = comp_payload if ctype == zipfile.ZIP_STORED else zlib.decompress(comp_payload, -zlib.MAX_WBITS)
                    if (zlib.crc32(raw) & 0xFFFFFFFF) != ent["crc32"]:
                        continue
                    plain_members.append((ent, raw))
                    valid_raw_members.append((ent, data_start))
                except Exception:
                    continue

        if not valid_raw_members:
            raise UnrecoverableFormatError(
                f"암호화 구간(enc_len={enc_len}) 이후 온전한 아카이브 멤버가 0개입니다 (total_cd={total_cd})."
            )

        # APK 전용 무결성 가드 및 v1+v2 재서명 (AndroidManifest.xml + classes.dex 생존 시에만 설치 가능 복원)
        if ext == ".apk":
            surviving_set = {ent["filename"] for ent, _ in valid_raw_members}
            missing_critical = [req for req in ("AndroidManifest.xml", "classes.dex") if req not in surviving_set]
            # Also reject if any native .so library or resources.arsc was locked inside < enc_len
            damaged_entries = [
                e["filename"] for e in entries
                if not e["filename"].endswith("/") and e["local_offset"] < enc_len
            ]
            damaged_critical = [
                d for d in damaged_entries
                if d in ("AndroidManifest.xml", "classes.dex", "resources.arsc") or d.endswith(".so")
            ]
            if missing_critical or damaged_critical:
                bad_list = ", ".join(sorted(set(missing_critical + damaged_critical)))
                raise UnrecoverableFormatError(
                    f"APK 핵심 실행 파일({bad_list})이 암호화 구간({enc_len}B) 내부에 잠겨 설치 가능 복원 불가 — 원본 보존 및 재다운로드 권장"
                )
            from .apk_signer import sign_apk_v1_v2
            unsigned_tmp = out_path + ".unsigned.apk"
            try:
                _write_raw_zip_entries(src, unsigned_tmp, valid_raw_members, cancel_check=cancel_check)
                sig_ver = sign_apk_v1_v2(unsigned_tmp, out_path)
            finally:
                if os.path.exists(unsigned_tmp):
                    try:
                        os.remove(unsigned_tmp)
                    except OSError:
                        pass
            with zipfile.ZipFile(out_path, "r") as zver:
                bad = zver.testzip()
                if bad is not None:
                    raise RuntimeError(f"Signed APK ZIP CRC verification failed on member: {bad}")
            kept = len(valid_raw_members)
            return f"apk_resigned_v1v2({kept}/{total_cd})", {
                "ok": True,
                "kept": kept,
                "total": total_cd,
                "detail": f"APK OK ({kept}/{total_cd} entries, {sig_ver['detail']})",
            }

        kept = len(valid_raw_members)
        if has_encrypted_or_exotic or large_or_zip64:
            _write_raw_zip_entries(src, out_path, valid_raw_members, cancel_check=cancel_check)
        else:
            surviving_names: set[str] = set()
            with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True) as zout:
                for ent, raw in plain_members:
                    fname = ent["filename"]
                    if ext == ".epub" and fname == "mimetype":
                        zout.writestr(fname, raw, compress_type=zipfile.ZIP_STORED)
                    else:
                        zout.writestr(fname, raw)
                    surviving_names.add(fname)
                synth_files = _synthesize_office_boilerplate(ext, surviving_names)
                for sname, sbytes in synth_files.items():
                    if ext == ".epub" and sname == "mimetype":
                        zout.writestr(sname, sbytes, compress_type=zipfile.ZIP_STORED)
                    else:
                        zout.writestr(sname, sbytes)
                    synthesized += 1

    # 검증: 비암호화 ZIP/Office는 zipfile.testzip() + XML 파싱, AES/ZIP64는 zipfile infolist + 7z l -slt
    with zipfile.ZipFile(out_path, "r") as zver:
        infos = zver.infolist()
        if len(infos) < kept:
            raise RuntimeError(f"ZIP central directory mismatch ({len(infos)} < {kept})")
        if not has_encrypted_or_exotic and not large_or_zip64:
            bad = zver.testzip()
            if bad is not None:
                raise RuntimeError(f"ZIP CRC verification failed on member: {bad}")
            if ext in (".docx", ".xlsx", ".pptx", ".epub"):
                for req in zver.namelist():
                    if req.lower().endswith(".xml") and req in ("[Content_Types].xml", "_rels/.rels", "word/document.xml", "xl/workbook.xml", "ppt/presentation.xml"):
                        ET.fromstring(zver.read(req))

    if (has_encrypted_or_exotic or large_or_zip64) and shutil.which("7z"):
        r7 = subprocess.run(["7z", "l", "-slt", out_path], capture_output=True, text=True, timeout=60)
        if r7.returncode != 0 or "Errors:" in (r7.stdout + r7.stderr):
            raise RuntimeError(f"7z ZIP64/AES structure check failed: {(r7.stderr or r7.stdout)[:200]}")

    mode_tag = "zip_forward_carving" if used_forward_carve else ("zip64_aes_raw" if has_encrypted_or_exotic else "zip_cd_carving")
    detail = f"Archive OK ({mode_tag}): {kept}/{total_cd} entries" + (f" + {synthesized} synthesized metadata" if synthesized else "")
    return f"{mode_tag}({kept}/{total_cd})", {"ok": True, "kept": kept, "total": total_cd, "synthesized": synthesized, "detail": detail}
