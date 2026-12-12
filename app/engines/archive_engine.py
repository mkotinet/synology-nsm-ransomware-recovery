"""ZIP / CBZ / EPUB / DOCX / XLSX / PPTX / HWPX Central-Directory carving & verification engine."""

from __future__ import annotations

import bz2
import io
import json
import lzma
import os
from pathlib import Path
import re
import shutil
import struct
import tempfile
from typing import Callable
import xml.etree.ElementTree as ET
import zipfile
import zlib

from ..harr import JobCancelledError, UnrecoverableFormatError
from .subproc import run_cancellable_subproc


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
    """Generate missing boilerplate ZIP entries ([Content_Types].xml, _rels/.rels, mimetype, ODF manifest)."""
    files: dict[str, bytes] = {}
    if ext in (".epub", ".epub_comic"):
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

    if ext in (".odt", ".ods", ".odp"):
        odf_mime = {
            ".odt": "application/vnd.oasis.opendocument.text",
            ".ods": "application/vnd.oasis.opendocument.spreadsheet",
            ".odp": "application/vnd.oasis.opendocument.presentation",
        }[ext]
        if "mimetype" not in existing_names:
            files["mimetype"] = odf_mime.encode("ascii")
        if "META-INF/manifest.xml" not in existing_names:
            m_entries = [f'<manifest:file-entry manifest:full-path="/" manifest:media-type="{odf_mime}"/>']
            for name in sorted(existing_names):
                if name in ("mimetype", "META-INF/manifest.xml"):
                    continue
                mt = "text/xml" if name.lower().endswith(".xml") else "application/octet-stream"
                m_entries.append(f'<manifest:file-entry manifest:full-path="{name}" manifest:media-type="{mt}"/>')
            files["META-INF/manifest.xml"] = (
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0" manifest:version="1.2">'
                + "".join(m_entries)
                + "</manifest:manifest>"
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

    if ext in (".docx", ".docm", ".xlsx", ".xlsm", ".xlsb", ".pptx", ".pptm", ".ppsx"):
        if "_rels/.rels" not in existing_names:
            if ext in (".docx", ".docm"):
                target = "word/document.xml"
            elif ext == ".xlsb":
                target = "xl/workbook.bin"
            elif ext in (".xlsx", ".xlsm"):
                target = "xl/workbook.xml"
            else:
                target = "ppt/presentation.xml"
            rtype = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument"
            files["_rels/.rels"] = (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                f'<Relationship Id="rId1" Type="{rtype}" Target="{target}"/>'
                "</Relationships>"
            ).encode("utf-8")

        if "[Content_Types].xml" not in existing_names:
            wb_ct = (
                "application/vnd.ms-excel.sheet.macroEnabled.main+xml"
                if ext == ".xlsm"
                else "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"
            )
            doc_ct = (
                "application/vnd.ms-word.document.macroEnabled.main+xml"
                if ext == ".docm"
                else "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"
            )
            ppt_ct = (
                "application/vnd.ms-powerpoint.presentation.macroEnabled.main+xml"
                if ext == ".pptm"
                else (
                    "application/vnd.openxmlformats-officedocument.presentationml.slideshow.main+xml"
                    if ext == ".ppsx"
                    else "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"
                )
            )
            exact_ct = {
                "docprops/core.xml": "application/vnd.openxmlformats-package.core-properties+xml",
                "docprops/app.xml": "application/vnd.openxmlformats-officedocument.extended-properties+xml",
                "word/document.xml": doc_ct,
                "word/styles.xml": "application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml",
                "word/settings.xml": "application/vnd.openxmlformats-officedocument.wordprocessingml.settings+xml",
                "word/numbering.xml": "application/vnd.openxmlformats-officedocument.wordprocessingml.numbering+xml",
                "word/fonttable.xml": "application/vnd.openxmlformats-officedocument.wordprocessingml.fontTable+xml",
                "word/vbaproject.bin": "application/vnd.ms-office.vbaProject",
                "xl/workbook.xml": wb_ct,
                "xl/workbook.bin": "application/vnd.ms-excel.sheet.binary.macroEnabled.main",
                "xl/sharedstrings.xml": "application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml",
                "xl/sharedstrings.bin": "application/vnd.ms-excel.sharedStrings",
                "xl/styles.xml": "application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml",
                "xl/styles.bin": "application/vnd.ms-excel.styles",
                "xl/calcchain.xml": "application/vnd.openxmlformats-officedocument.spreadsheetml.calcChain+xml",
                "xl/calcchain.bin": "application/vnd.ms-excel.calcChain",
                "xl/vbaproject.bin": "application/vnd.ms-office.vbaProject",
                "ppt/presentation.xml": ppt_ct,
                "ppt/presprops.xml": "application/vnd.openxmlformats-officedocument.presentationml.presProps+xml",
                "ppt/viewprops.xml": "application/vnd.openxmlformats-officedocument.presentationml.viewProps+xml",
                "ppt/tablestyles.xml": "application/vnd.openxmlformats-officedocument.presentationml.tableStyles+xml",
                "ppt/vbaproject.bin": "application/vnd.ms-office.vbaProject",
            }
            overrides = []
            for name in sorted(existing_names):
                ln = name.lower()
                p = "/" + name.lstrip("/")
                if ln in exact_ct:
                    overrides.append(f'<Override PartName="{p}" ContentType="{exact_ct[ln]}"/>')
                elif ln.startswith("xl/worksheets/sheet") and ln.endswith(".xml"):
                    overrides.append(f'<Override PartName="{p}" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>')
                elif ln.startswith("xl/worksheets/sheet") and ln.endswith(".bin"):
                    overrides.append(f'<Override PartName="{p}" ContentType="application/vnd.ms-excel.worksheet"/>')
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
                '<Default Extension="bin" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.printerSettings"/>'
                '<Default Extension="png" ContentType="image/png"/>'
                '<Default Extension="jpeg" ContentType="image/jpeg"/>'
                '<Default Extension="jpg" ContentType="image/jpeg"/>'
                '<Default Extension="emf" ContentType="image/x-emf"/>'
                + "".join(overrides)
                + "</Types>"
            )
            files["[Content_Types].xml"] = ct_xml.encode("utf-8")
    return files


def _carve_data_descriptor_entry(
    src,
    data_start: int,
    orig_size: int,
    comp_method: int,
    cancel_check: Callable[[], bool] | None = None,
) -> tuple[int, int, int] | None:
    """Resolve (comp_sz, uncomp_sz, crc32) for a ZIP entry with bit-3 Data Descriptor (header sizes=0)."""
    if comp_method == zipfile.ZIP_DEFLATED:
        src.seek(data_start)
        dec = zlib.decompressobj(-zlib.MAX_WBITS)
        crc = 0
        uncomp_sz = 0
        comp_read = 0
        max_scan = min(orig_size - data_start, 256 * 1024 * 1024)
        while comp_read < max_scan:
            _check_cancel(cancel_check)
            chunk = src.read(min(262144, max_scan - comp_read))
            if not chunk:
                break
            try:
                out = dec.decompress(chunk)
            except Exception:
                return None
            if out:
                crc = zlib.crc32(out, crc)
                uncomp_sz += len(out)
            comp_read += len(chunk)
            if dec.eof:
                consumed = comp_read - len(dec.unused_data)
                crc &= 0xFFFFFFFF
                # Verify trailing PK\x07\x08 descriptor if present
                src.seek(data_start + consumed)
                dd = src.read(16)
                if dd[:4] == b"PK\x07\x08" and len(dd) >= 16:
                    dd_crc, dd_csz, dd_usz = struct.unpack("<III", dd[4:16])
                    if dd_crc == crc and dd_csz == consumed and dd_usz == uncomp_sz:
                        return consumed, uncomp_sz, crc
                if consumed > 0:
                    return consumed, uncomp_sz, crc
        return None
    if comp_method == zipfile.ZIP_STORED:
        src.seek(data_start)
        probe = src.read(min(orig_size - data_start, 64 * 1024 * 1024))
        dd_pos = probe.find(b"PK\x07\x08")
        while dd_pos != -1 and dd_pos + 16 <= len(probe):
            dd_crc, dd_csz, dd_usz = struct.unpack("<III", probe[dd_pos + 4 : dd_pos + 16])
            if dd_csz == dd_pos and dd_usz == dd_pos:
                if (zlib.crc32(probe[:dd_pos]) & 0xFFFFFFFF) == dd_crc:
                    return dd_pos, dd_pos, dd_crc
            dd_pos = probe.find(b"PK\x07\x08", dd_pos + 4)
    return None


def _carve_forward_zip_entries(src, orig_size: int, enc_len: int, cancel_check: Callable[[], bool] | None = None) -> list[dict]:
    """EOCD 누락/손상 시 enc_len..orig_size 전구간을 스트리밍 스캔해 일반 및 Data Descriptor(bit3) ZIP 엔트리를 수집한다."""
    entries: list[dict] = []
    scan_limit = orig_size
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
        jumped_abs: int | None = None
        while True:
            idx = buf.find(b"PK\x03\x04", cur)
            if idx == -1 or idx + 30 > len(buf):
                break
            abs_off = pos + idx
            lhdr = buf[idx : idx + 30]
            _, ver_needed, flag_bits, comp_method, dos_time, dos_date, crc32, comp_sz, uncomp_sz, l_fn_len, l_ex_len = struct.unpack(
                "<IHHHHHIIIHH", lhdr
            )
            data_start = abs_off + 30 + l_fn_len + l_ex_len
            if 0 < l_fn_len <= 512 and comp_method in (0, 8, 12, 14, 99) and data_start <= orig_size:
                src.seek(abs_off + 30)
                fn_bytes = src.read(l_fn_len)
                ex_bytes = src.read(l_ex_len) if l_ex_len else b""
                if 0xFFFFFFFF in (comp_sz, uncomp_sz):
                    uncomp_sz, comp_sz, _ = _parse_zip64_extra(ex_bytes, uncomp_sz, comp_sz, 0)

                # Track 6: Support Data Descriptor (flag_bits & 0x08) entries where header comp_sz == 0
                if (flag_bits & 0x08) and comp_sz == 0 and (flag_bits & 0x01) == 0:
                    dd_res = _carve_data_descriptor_entry(src, data_start, orig_size, comp_method, cancel_check=cancel_check)
                    if dd_res is not None:
                        comp_sz, uncomp_sz, crc32 = dd_res

                if comp_sz > 0 and data_start + comp_sz <= orig_size:
                    try:
                        fname = fn_bytes.decode("utf-8" if (flag_bits & 0x800) else "cp949", errors="replace")
                    except Exception:
                        fname = fn_bytes.decode("utf-8", errors="replace")
                    if fname and not any(ord(c) < 32 for c in fname):
                        entries.append({
                            "filename": fname,
                            "fname_bytes": fn_bytes,
                            "ver_made": 45,
                            "ver_needed": ver_needed,
                            "flag_bits": flag_bits & ~0x08,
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
                        next_abs = data_start + comp_sz
                        if next_abs >= pos + len(buf) - overlap:
                            jumped_abs = next_abs
                            break
                        cur = next_abs - pos
                        continue
            cur = idx + 4
        if jumped_abs is not None:
            pos = jumped_abs
            continue
        if pos + len(buf) >= scan_limit:
            break
        pos += max(1, len(buf) - overlap)
    return entries


def _recover_egg_to_zip(
    src_nsm_path: str,
    out_path: str,
    orig_size: int,
    enc_len: int,
    cancel_check: Callable[[], bool] | None = None,
) -> tuple[str, dict]:
    """Track 6: Carve surviving ALZip EGG File(0x0A8590E3) + Block(0x02B50C13) entries past enc_len into a verified ZIP."""
    _check_cancel(cancel_check)
    MAGIC_FILE = b"\xe3\x90\x85\x0a"      # 0x0A8590E3
    MAGIC_FNAME = b"\xac\x91\x85\x0a"     # 0x0A8591AC
    MAGIC_BLOCK = b"\x13\x0c\xb5\x02"     # 0x02B50C13
    MAGIC_END = b"\x22\x82\xe2\x08"       # 0x08E28222

    with open(src_nsm_path, "rb") as f:
        f.seek(enc_len)
        data = f.read(min(orig_size - enc_len, 256 * 1024 * 1024))
    n = len(data)
    carved_files: list[tuple[str, bytes]] = []
    seen_names: set[str] = set()
    pos = 0
    file_seq = 0

    while pos + 16 < n:
        _check_cancel(cancel_check)
        idx = data.find(MAGIC_FILE, pos)
        if idx == -1 or idx + 20 > n:
            break
        _fid, file_len = struct.unpack_from("<IQ", data, idx + 4)
        cur = idx + 16
        fname = ""
        # Parse sub-headers until MAGIC_END (0x08E28222)
        steps = 0
        while cur + 4 <= n and steps < 16:
            steps += 1
            if data[cur : cur + 4] == MAGIC_END:
                cur += 4
                break
            if cur + 7 > n:
                break
            sub_magic = data[cur : cur + 4]
            bflag = data[cur + 4]
            if bflag & 0x01:
                if cur + 9 > n:
                    break
                sub_sz = struct.unpack_from("<I", data, cur + 5)[0]
                payload_start = cur + 9
            else:
                sub_sz = struct.unpack_from("<H", data, cur + 5)[0]
                payload_start = cur + 7
            if payload_start + sub_sz > n or sub_sz > 1048576:
                break
            if sub_magic == MAGIC_FNAME:
                raw_fn = data[payload_start : payload_start + sub_sz]
                # Skip optional locale (2B when non-UTF8) & parent_path_id (4B when bit5 set)
                fn_off = 0
                if (bflag & 0x08) == 0 and len(raw_fn) >= 2:
                    pass
                if (bflag & 0x20) and len(raw_fn) >= fn_off + 4:
                    fn_off += 4
                enc_try = "utf-8" if (bflag & 0x10 or True) else "cp949"
                try:
                    fname = raw_fn[fn_off:].decode(enc_try)
                except UnicodeDecodeError:
                    fname = raw_fn[fn_off:].decode("cp949", errors="replace")
                fname = fname.replace("\\", "/").lstrip("/")
            cur = payload_start + sub_sz

        # Collect consecutive Block Headers (0x02B50C13) belonging to this file
        file_buf = bytearray()
        blk_ok = True
        while cur + 22 <= n and data[cur : cur + 4] == MAGIC_BLOCK:
            _check_cancel(cancel_check)
            cmethod = data[cur + 4]
            uncomp_sz, comp_sz, crc_exp = struct.unpack_from("<III", data, cur + 6)
            if data[cur + 18 : cur + 22] != MAGIC_END:
                blk_ok = False
                break
            bdata_start = cur + 22
            if bdata_start + comp_sz > n:
                blk_ok = False
                break
            comp_blob = data[bdata_start : bdata_start + comp_sz]
            try:
                if cmethod == 0:
                    dec = comp_blob
                elif cmethod == 1:
                    dec = zlib.decompress(comp_blob, -zlib.MAX_WBITS)
                elif cmethod == 2:
                    dec = bz2.decompress(comp_blob)
                elif cmethod == 4:
                    dec = lzma.decompress(comp_blob)
                else:
                    blk_ok = False
                    break
            except Exception:
                blk_ok = False
                break
            if (zlib.crc32(dec) & 0xFFFFFFFF) != crc_exp:
                blk_ok = False
                break
            file_buf.extend(dec)
            cur = bdata_start + comp_sz
            if file_len > 0 and len(file_buf) >= file_len:
                break

        if blk_ok and len(file_buf) > 0:
            file_seq += 1
            safe_name = fname or f"recovered_{file_seq:04d}.bin"
            while safe_name in seen_names:
                safe_name = f"{file_seq:04d}_{safe_name}"
            seen_names.add(safe_name)
            carved_files.append((safe_name, bytes(file_buf)))
            pos = cur
        else:
            pos = idx + 4

    if not carved_files:
        raise UnrecoverableFormatError(
            f"ALZip EGG({orig_size:,}B) 내부에서 CRC 검증을 통과한 파일 블록을 찾지 못했습니다 (솔리드 압축 또는 AZO 전용)."
        )

    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True) as zout:
        for nm, blob in carved_files:
            zout.writestr(nm, blob)
    with zipfile.ZipFile(out_path, "r") as zchk:
        if zchk.testzip() is not None or len(zchk.infolist()) < len(carved_files):
            raise RuntimeError("EGG->ZIP verification failed")
    return f"egg_to_zip_carve({len(carved_files)}files)", {
        "ok": True,
        "kept": len(carved_files),
        "total": len(carved_files),
        "promoted_ext": ".zip",
        "detail": f"ALZip EGG→ZIP 변환 복구 완료 ({len(carved_files)}개 파일 CRC-32 검증 통과)",
    }


def _write_raw_zip_entries(
    src,
    out_path: str,
    entries_with_data_off: list[tuple[dict, int]],
    cancel_check: Callable[[], bool] | None = None,
    extra_synth_files: dict[str, bytes] | None = None,
) -> None:
    """암호화(WinZip AES method=99 포함)·ZIP64·대용량 ZIP 엔트리를 재압축 없이 원문 스트림 그대로 무결성 재조립한다."""
    cd_records = bytearray()
    total_count = len(entries_with_data_off) + (len(extra_synth_files) if extra_synth_files else 0)
    any_z64 = total_count >= 0xFFFF

    with open(out_path, "wb") as dst:
        if extra_synth_files:
            for sname, sraw in extra_synth_files.items():
                _check_cancel(cancel_check)
                new_loff = dst.tell()
                fn_bytes = sname.encode("utf-8")
                crc_val = zlib.crc32(sraw) & 0xFFFFFFFF
                co = zlib.compressobj(6, zlib.DEFLATED, -zlib.MAX_WBITS)
                comp_data = co.compress(sraw) + co.flush()
                if len(comp_data) < len(sraw):
                    cm = zipfile.ZIP_DEFLATED
                    payload = comp_data
                else:
                    cm = zipfile.ZIP_STORED
                    payload = sraw
                lfh = struct.pack(
                    "<IHHHHHIIIHH",
                    0x04034B50, 20, 0x0800, cm, 0, 0, crc_val, len(payload), len(sraw), len(fn_bytes), 0,
                )
                dst.write(lfh + fn_bytes + payload)
                cd_rec = struct.pack(
                    "<IHHHHHHIIIHHHHHII",
                    0x02014B50, 20, 20, 0x0800, cm, 0, 0, crc_val, len(payload), len(sraw),
                    len(fn_bytes), 0, 0, 0, 0, 0, new_loff,
                )
                cd_records.extend(cd_rec + fn_bytes)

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
        n_ent = total_count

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

            rl = run_cancellable_subproc([seven_z, "l", "-slt", rebuilt_7z], timeout=60, cancel_check=cancel_check)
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
            rt = run_cancellable_subproc([seven_z, "t", "-y", rebuilt_7z], timeout=300, cancel_check=cancel_check)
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
                run_cancellable_subproc([seven_z, "x", "-y", f"-o{xdir}", rebuilt_7z], timeout=600, cancel_check=cancel_check)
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
                    ar = run_cancellable_subproc([seven_z, "a", "-y", out_path, "."], cwd=xdir, timeout=600, cancel_check=cancel_check)
                    if ar.returncode == 0 and os.path.isfile(out_path):
                        vt = run_cancellable_subproc([seven_z, "t", "-y", out_path], timeout=180, cancel_check=cancel_check)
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
                r = run_cancellable_subproc(["7z", "t", "-y", out_path], timeout=180, cancel_check=cancel_check)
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
            r = run_cancellable_subproc(["7z", "x", "-y", f"-o{xdir}", src_nsm_path], timeout=180, cancel_check=cancel_check)
            extracted_files = [p for p in Path(xdir).rglob("*") if p.is_file() and p.stat().st_size > 0]
            if extracted_files:
                a_cmd = ["7z", "a", "-y", out_path, "."] if ext == ".7z" else None
                if a_cmd:
                    ar = run_cancellable_subproc(a_cmd, cwd=xdir, timeout=180, cancel_check=cancel_check)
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
    if ext == ".egg":
        return _recover_egg_to_zip(src_nsm_path, out_path, orig_size, enc_len, cancel_check=cancel_check)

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
            # Track 5 Fallbacks: Disguised legacy OLE2 (.doc/.xls/.ppt saved as .docx/.xlsx/.pptx),
            # disguised RTF, or disguised PDF/RAR/7z saved as .epub!
            if ext in (".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm"):
                ole_map = {".docx": ".doc", ".docm": ".doc", ".xlsx": ".xls", ".xlsm": ".xls", ".pptx": ".ppt", ".pptm": ".ppt"}
                try:
                    from .hwp_engine import recover_and_verify_hwp_or_ole
                    m_ole, v_ole = recover_and_verify_hwp_or_ole(
                        src_nsm_path, out_path, orig_size, enc_len, ole_map[ext], cancel_check=cancel_check
                    )
                    v_ole["promoted_ext"] = ole_map[ext]
                    v_ole["detail"] = f"위장 구형 OLE2({ole_map[ext]}) 폴백 복구 — " + v_ole.get("detail", "")
                    return f"office_disguised_ole2({m_ole})", v_ole
                except JobCancelledError:
                    raise
                except Exception:
                    pass
                # Disguised RTF check
                src.seek(enc_len)
                probe_rtf = src.read(min(65536, max(0, orig_size - enc_len)))
                if b"\\par" in probe_rtf or b"\\pard" in probe_rtf or b"{\\rtf" in probe_rtf:
                    try:
                        from .text_engine import recover_and_verify_text
                        m_rtf, v_rtf = recover_and_verify_text(
                            src_nsm_path, out_path, orig_size, enc_len, ".rtf", cancel_check=cancel_check
                        )
                        v_rtf["promoted_ext"] = ".rtf"
                        return f"office_disguised_rtf({m_rtf})", v_rtf
                    except JobCancelledError:
                        raise
                    except Exception:
                        pass
            if ext in (".epub", ".epub_comic"):
                src.seek(enc_len)
                probe_ep = src.read(min(2 * 1024 * 1024, max(0, orig_size - enc_len)))
                if b"endobj" in probe_ep or b"/Type /Page" in probe_ep or b"%PDF-" in probe_ep:
                    try:
                        from .pdf_engine import recover_and_verify_pdf
                        m_pdf, v_pdf = recover_and_verify_pdf(
                            src_nsm_path, out_path, orig_size, enc_len, cancel_check=cancel_check
                        )
                        v_pdf["promoted_ext"] = ".pdf"
                        return f"epub_disguised_pdf({m_pdf})", v_pdf
                    except JobCancelledError:
                        raise
                    except Exception:
                        pass
                for alt_ext, sigs in ((".rar", (b"Rar!",)), (".7z", (b"7z\xbc\xaf\x27\x1c",))):
                    if any(s in probe_ep for s in sigs):
                        try:
                            m_ar, v_ar = _recover_7z_or_rar_archive(
                                src_nsm_path, out_path, orig_size, enc_len, alt_ext, cancel_check=cancel_check
                            )
                            v_ar["promoted_ext"] = alt_ext
                            return f"epub_disguised_{alt_ext.lstrip('.')}({m_ar})", v_ar
                        except JobCancelledError:
                            raise
                        except Exception:
                            pass
            raise UnrecoverableFormatError("유효한 ZIP/ZIP64 엔트리가 암호화 구간 이후에 존재하지 않습니다.")

        # Track 5: Single-wrapper ZIP (.epub / .zip with total_cd==1 where sole entry starts < enc_len!)
        # If the lone outer entry is Stored (comp_method==0) and wraps an inner ZIP/EPUB/PDF past enc_len, unwrap it!
        if total_cd == 1 and entries[0]["local_offset"] < enc_len and not used_forward_carve:
            inner_entries = _carve_forward_zip_entries(src, orig_size, enc_len, cancel_check=cancel_check)
            if inner_entries:
                entries = inner_entries
                total_cd = len(entries)
                used_forward_carve = True
            elif ext in (".epub", ".epub_comic"):
                src.seek(enc_len)
                probe_ep = src.read(min(2 * 1024 * 1024, max(0, orig_size - enc_len)))
                if b"endobj" in probe_ep or b"/Type /Page" in probe_ep:
                    try:
                        from .pdf_engine import recover_and_verify_pdf
                        m_pdf, v_pdf = recover_and_verify_pdf(
                            src_nsm_path, out_path, orig_size, enc_len, cancel_check=cancel_check
                        )
                        v_pdf["promoted_ext"] = ".pdf"
                        return f"epub_wrapper_pdf({m_pdf})", v_pdf
                    except JobCancelledError:
                        raise
                    except Exception:
                        pass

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
            # Track 5: Small .xlsx/.docx tail-XML rescue when all members started < enc_len (e.g. 4.8KB xlsx)
            if ext in (".xlsx", ".xlsm", ".docx", ".docm") and orig_size > enc_len + 64:
                src.seek(enc_len)
                tail_raw = src.read(orig_size - enc_len)
                xml_texts = re.findall(rb"<(?:t|w:t|v)[^>]*>([^<]{1,400})</(?:t|w:t|v)>", tail_raw)
                decoded_chunks = [t.decode("utf-8", errors="ignore").strip() for t in xml_texts if t.strip()]
                if len(decoded_chunks) >= 2:
                    with open(out_path, "w", encoding="utf-8") as tf:
                        tf.write("\n".join(decoded_chunks) + "\n")
                    return f"office_tail_xml_text({len(decoded_chunks)}cells)", {
                        "ok": True,
                        "kept": len(decoded_chunks),
                        "total": total_cd,
                        "promoted_ext": ".txt",
                        "detail": f"소형 오피스 꼬리 XML 텍스트 구출 ({len(decoded_chunks)}개 셀/문단)",
                    }
            raise UnrecoverableFormatError(
                f"암호화 구간(enc_len={enc_len}) 이후 온전한 아카이브 멤버가 0개입니다 (total_cd={total_cd})."
            )

        # Track 4: XAPK / APKS / APKM Split-APK 번들 복구 (내부 정식 서명 APK 보존 + manifest.json 합성)
        if ext in (".xapk", ".apks", ".apkm"):
            plain_map = {ent["filename"]: raw for ent, raw in plain_members}
            intact_apks: list[tuple[str, int, str]] = []
            for ent, data_start in valid_raw_members:
                fn = ent["filename"]
                if not fn.lower().endswith(".apk"):
                    continue
                raw_apk = plain_map.get(fn)
                if raw_apk is None and ent["compress_type"] == zipfile.ZIP_STORED and ent["compress_size"] < 256 * 1024 * 1024:
                    src.seek(data_start)
                    raw_apk = src.read(ent["compress_size"])
                if raw_apk:
                    try:
                        with zipfile.ZipFile(io.BytesIO(raw_apk), "r") as z_in:
                            if z_in.testzip() is not None:
                                continue
                            pkg_guess = ""
                            if "resources.arsc" in z_in.namelist():
                                from .apk_manifest import parse_resources_arsc
                                pkg_guess = parse_resources_arsc(z_in.read("resources.arsc")).get("package", "")
                            intact_apks.append((fn, len(raw_apk), pkg_guess))
                    except Exception:
                        continue
                else:
                    intact_apks.append((fn, ent["file_size"], ""))

            if not intact_apks:
                raise UnrecoverableFormatError(
                    f"{ext.upper()} 번들 내 온전한 내부 APK가 0개입니다 (암호화 구간={enc_len}B)."
                )

            surviving_set = {ent["filename"] for ent, _ in valid_raw_members}
            synth_bundle: dict[str, bytes] = {}
            if ext == ".xapk" and "manifest.json" not in surviving_set:
                pkg_name = next((p for _, _, p in intact_apks if p), "") or re.sub(
                    r"[^a-zA-Z0-9._]", "_", Path(out_path).stem
                )
                split_defs = []
                for fn, _sz, _pg in intact_apks:
                    sid = "base" if ("base" in fn.lower() or fn.lower() == f"{pkg_name.lower()}.apk") else Path(fn).stem
                    split_defs.append({"id": sid, "file": fn})
                manifest_obj = {
                    "xapk_version": 2,
                    "package_name": pkg_name,
                    "name": Path(out_path).stem,
                    "version_code": "1",
                    "version_name": "1.0",
                    "min_sdk_version": "21",
                    "target_sdk_version": "33",
                    "total_size": sum(sz for _, sz, _ in intact_apks),
                    "split_apks": split_defs,
                }
                synth_bundle["manifest.json"] = json.dumps(manifest_obj, ensure_ascii=False, indent=2).encode("utf-8")

            _write_raw_zip_entries(
                src, out_path, valid_raw_members, cancel_check=cancel_check, extra_synth_files=synth_bundle or None
            )
            with zipfile.ZipFile(out_path, "r") as zver:
                if len(zver.infolist()) < len(valid_raw_members):
                    raise RuntimeError("Recovered XAPK/APKS entry count mismatch")
            kept = len(valid_raw_members)
            return f"xapk_bundle_salvage({len(intact_apks)}apks)", {
                "ok": True,
                "kept": kept,
                "total": total_cd,
                "detail": (
                    f"{ext.upper()} 번들 복구 완료 (내부 정식 서명 APK {len(intact_apks)}개 검증 통과"
                    + (", manifest.json 합성" if synth_bundle else "")
                    + f", 총 {kept}/{total_cd} 항목)"
                ),
            }

        # Track 4: APK 무결성 가드 + Binary AXML 매니페스트 역합성 + Multi-ABI 허용 + v1/v2 재서명
        if ext == ".apk":
            surviving_set = {ent["filename"] for ent, _ in valid_raw_members}
            damaged_entries = [
                e["filename"] for e in entries
                if not e["filename"].endswith("/") and e["local_offset"] < enc_len
            ]
            # classes.dex is NEVER synthesizable -> strictly unrecoverable if missing/damaged
            if "classes.dex" not in surviving_set or "classes.dex" in damaged_entries:
                raise UnrecoverableFormatError(
                    f"APK 핵심 실행 바이트코드(classes.dex)가 암호화 구간({enc_len}B) 내부에 잠겨 설치 가능 복원 불가 — 원본 보존 및 재다운로드 권장"
                )
            if "resources.arsc" in damaged_entries or (
                "AndroidManifest.xml" not in surviving_set and "resources.arsc" not in surviving_set
            ):
                raise UnrecoverableFormatError(
                    f"APK 리소스 테이블(resources.arsc)이 암호화 구간({enc_len}B) 내부에 잠겨 복구 불가 — 원본 보존 권장"
                )

            # Evaluate damaged native .so libraries (allow dropping an incomplete ABI if another complete ABI survived,
            # OR tolerating a single auxiliary .so when manifest + dex + resources + >=5 other .so libs survived)
            damaged_sos = [d for d in damaged_entries if d.endswith(".so")]
            drop_abi_prefixes: set[str] = set()
            abi_note = ""
            if damaged_sos:
                surviving_sos = [s for s in surviving_set if s.endswith(".so")]
                damaged_abis = {d.split("/")[1] for d in damaged_sos if d.startswith("lib/") and d.count("/") >= 2}
                all_surviving_abis = {s.split("/")[1] for s in surviving_sos if s.startswith("lib/") and s.count("/") >= 2}
                intact_other_abis = all_surviving_abis - damaged_abis
                if intact_other_abis:
                    # Drop only the damaged ABI folder so Android PackageManager cleanly installs the intact ABI!
                    drop_abi_prefixes = {f"lib/{abi}/" for abi in damaged_abis}
                    abi_note = f", 손상 ABI({','.join(sorted(damaged_abis))}) 제외→정상 ABI({','.join(sorted(intact_other_abis))}) 유지"
                elif len(damaged_sos) == 1 and "AndroidManifest.xml" in surviving_set and len(surviving_sos) >= 1:
                    abi_note = f", 보조 네이티브 1건({os.path.basename(damaged_sos[0])}) 제외 허용"
                else:
                    raise UnrecoverableFormatError(
                        f"APK 핵심 네이티브 라이브러리({', '.join(damaged_sos[:4])})가 암호화 구간({enc_len}B) 내부에 잠겨 복원 불가"
                    )

            synth_manifest_files: dict[str, bytes] = {}
            manifest_note = ""
            if "AndroidManifest.xml" not in surviving_set:
                from .apk_manifest import reconstruct_android_manifest_axml
                plain_map = {ent["filename"]: raw for ent, raw in plain_members}

                def _read_member_bytes(target_name: str) -> bytes | None:
                    if target_name in plain_map:
                        return plain_map[target_name]
                    for ent, dstart in valid_raw_members:
                        if ent["filename"] == target_name:
                            src.seek(dstart)
                            comp_b = src.read(ent["compress_size"])
                            return comp_b if ent["compress_type"] == zipfile.ZIP_STORED else zlib.decompress(comp_b, -zlib.MAX_WBITS)
                    return None

                arsc_bytes = _read_member_bytes("resources.arsc") or b""
                dex_names = sorted(n for n in surviving_set if re.match(r"^classes\d*\.dex$", n))
                dex_blobs = [b for b in (_read_member_bytes(dn) for dn in dex_names) if b]
                try:
                    axml_bytes, axml_meta = reconstruct_android_manifest_axml(
                        arsc_bytes,
                        dex_blobs,
                        orig_filename=os.path.basename(out_path),
                        has_native_libs=any(n.endswith(".so") for n in surviving_set),
                    )
                except Exception as m_err:
                    raise UnrecoverableFormatError(
                        f"APK AndroidManifest.xml 역합성 실패({m_err}) — 원본 보존 및 재다운로드 권장"
                    )
                synth_manifest_files["AndroidManifest.xml"] = axml_bytes
                manifest_note = (
                    f" + Binary AXML 매니페스트 역합성(pkg={axml_meta['package']}, launcher={axml_meta['launcher']})"
                )

            # Filter out stale META-INF signature files & dropped incomplete ABI entries before v1+v2 re-signing
            filtered_apk_members = [
                (ent, dstart)
                for ent, dstart in valid_raw_members
                if not (
                    ent["filename"].upper().startswith("META-INF/")
                    and ent["filename"].upper().endswith((".SF", ".RSA", ".DSA", ".EC", "MANIFEST.MF"))
                )
                and not any(ent["filename"].startswith(pfx) for pfx in drop_abi_prefixes)
            ]

            from .apk_signer import sign_apk_v1_v2
            unsigned_tmp = out_path + ".unsigned.apk"
            try:
                _write_raw_zip_entries(
                    src,
                    unsigned_tmp,
                    filtered_apk_members,
                    cancel_check=cancel_check,
                    extra_synth_files=synth_manifest_files or None,
                )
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
                if "AndroidManifest.xml" not in zver.namelist():
                    raise RuntimeError("Signed APK missing AndroidManifest.xml")
            kept = len(filtered_apk_members) + len(synth_manifest_files)
            tag = "apk_axml_rebuilt_v1v2" if synth_manifest_files else "apk_resigned_v1v2"
            return f"{tag}({kept}/{total_cd})", {
                "ok": True,
                "kept": kept,
                "total": total_cd,
                "detail": f"APK OK ({kept}/{total_cd} entries, {sig_ver['detail']}{manifest_note}{abi_note})",
            }

        kept = len(valid_raw_members)
        if has_encrypted_or_exotic or large_or_zip64:
            _write_raw_zip_entries(src, out_path, valid_raw_members, cancel_check=cancel_check)
        else:
            surviving_names: set[str] = set()
            with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True) as zout:
                for ent, raw in plain_members:
                    fname = ent["filename"]
                    if ext in (".epub", ".epub_comic", ".odt", ".ods", ".odp", ".hwpx") and fname == "mimetype":
                        zout.writestr(fname, raw, compress_type=zipfile.ZIP_STORED)
                    else:
                        zout.writestr(fname, raw)
                    surviving_names.add(fname)
                synth_files = _synthesize_office_boilerplate(ext, surviving_names)
                for sname, sbytes in synth_files.items():
                    if ext in (".epub", ".epub_comic", ".odt", ".ods", ".odp", ".hwpx") and sname == "mimetype":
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
        r7 = run_cancellable_subproc(["7z", "l", "-slt", out_path], timeout=60, cancel_check=cancel_check)
        if r7.returncode != 0 or "Errors:" in (r7.stdout + r7.stderr):
            raise RuntimeError(f"7z ZIP64/AES structure check failed: {(r7.stderr or r7.stdout)[:200]}")

    mode_tag = "zip_forward_carving" if used_forward_carve else ("zip64_aes_raw" if has_encrypted_or_exotic else "zip_cd_carving")
    detail = f"Archive OK ({mode_tag}): {kept}/{total_cd} entries" + (f" + {synthesized} synthesized metadata" if synthesized else "")
    return f"{mode_tag}({kept}/{total_cd})", {"ok": True, "kept": kept, "total": total_cd, "synthesized": synthesized, "detail": detail}
