"""ZIP / CBZ / EPUB / DOCX / XLSX / PPTX / HWPX Central-Directory carving & verification engine."""

from __future__ import annotations

import io
import os
import struct
import xml.etree.ElementTree as ET
import zipfile


def _find_eocd_and_cd(buf_tail: bytes, total_orig_size: int, enc_len: int):
    """Locate End of Central Directory (PK\x05\x06) near EOF and parse CD entries."""
    eocd_sig = b"PK\x05\x06"
    idx = buf_tail.rfind(eocd_sig)
    if idx == -1 or idx + 22 > len(buf_tail):
        raise ValueError("ZIP End of Central Directory (PK\\x05\\x06) not found")

    _, _, _, _, total_entries, cd_size, cd_offset, _ = struct.unpack(
        "<IHHHHIIH", buf_tail[idx:idx + 22]
    )
    if cd_offset < enc_len and cd_offset + cd_size <= total_orig_size:
        # Might still work if cd_offset + cd_size is past enc_len, check overlap
        pass
    return total_entries, cd_size, cd_offset


def _parse_cd_entries(cd_bytes: bytes) -> list[dict]:
    """Parse PK\x01\x02 Central Directory records cleanly."""
    entries = []
    pos = 0
    while pos + 46 <= len(cd_bytes):
        if cd_bytes[pos:pos + 4] != b"PK\x01\x02":
            break
        fields = struct.unpack("<IHHHHHHIIIHHHHHII", cd_bytes[pos:pos + 46])
        comp_method = fields[4]
        crc32 = fields[7]
        comp_sz = fields[8]
        uncomp_sz = fields[9]
        fname_len = fields[10]
        extra_len = fields[11]
        comment_len = fields[12]
        local_off = fields[16]
        flag_bits = fields[3]
        fname_bytes = cd_bytes[pos + 46:pos + 46 + fname_len]
        try:
            fname = fname_bytes.decode("utf-8" if (flag_bits & 0x800) else "cp949", errors="replace")
        except Exception:
            fname = fname_bytes.decode("utf-8", errors="replace")

        entries.append({
            "filename": fname,
            "compress_type": comp_method,
            "crc32": crc32,
            "compress_size": comp_sz,
            "file_size": uncomp_sz,
            "local_offset": local_off,
        })
        pos += 46 + fname_len + extra_len + comment_len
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


def recover_and_verify_archive(
    src_nsm_path: str, out_path: str, orig_size: int, enc_len: int, orig_ext: str
) -> tuple[str, dict]:
    """Carve intact ZIP/Office/EPUB entries past encrypted prefix and verify archive integrity."""
    ext = orig_ext.lower()
    kept = 0
    total_cd = 0
    synthesized = 0

    with open(src_nsm_path, "rb") as src:
        # Read tail window to find EOCD + Central Directory
        tail_len = min(8 * 1024 * 1024, orig_size)
        src.seek(orig_size - tail_len)
        tail_buf = src.read(tail_len)
        total_entries, cd_size, cd_offset = _find_eocd_and_cd(tail_buf, orig_size, enc_len)

        if cd_offset < enc_len or cd_offset + cd_size > orig_size:
            raise ValueError(f"ZIP Central Directory overlaps encrypted zone (cd_off={cd_offset}, enc_len={enc_len})")

        src.seek(cd_offset)
        cd_bytes = src.read(cd_size)
        entries = _parse_cd_entries(cd_bytes)
        total_cd = len(entries)
        if not entries:
            raise ValueError("No valid ZIP Central Directory entries found")

        surviving_map: dict[str, tuple[int, int, int, int]] = {}
        # Scan each local file header completely in unencrypted area (>= enc_len)
        with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True) as zout:
            for ent in entries:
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
                src.seek(data_start)
                comp_payload = src.read(comp_sz)

                try:
                    if ent["compress_type"] == zipfile.ZIP_STORED:
                        raw = comp_payload
                    elif ent["compress_type"] == zipfile.ZIP_DEFLATED:
                        import zlib
                        raw = zlib.decompress(comp_payload, -zlib.MAX_WBITS)
                    else:
                        continue
                    import zlib as _z
                    if (_z.crc32(raw) & 0xFFFFFFFF) != ent["crc32"]:
                        continue
                    # Write EPUB mimetype stored uncompressed first if needed
                    if ext == ".epub" and fname == "mimetype":
                        zout.writestr(fname, raw, compress_type=zipfile.ZIP_STORED)
                    else:
                        zout.writestr(fname, raw)
                    surviving_map[fname] = (1, 0, 0, 0)
                    kept += 1
                except Exception:
                    continue

            # Inject missing Office / EPUB boilerplate entries destroyed inside [0..enc_len]
            if kept == 0:
                raise ValueError("Zero surviving intact archive entries found past encrypted header")

            synth_files = _synthesize_office_boilerplate(ext, set(surviving_map.keys()))
            for sname, sbytes in synth_files.items():
                if ext == ".epub" and sname == "mimetype":
                    zout.writestr(sname, sbytes, compress_type=zipfile.ZIP_STORED)
                else:
                    zout.writestr(sname, sbytes)
                synthesized += 1

    # Structural verification via zipfile.testzip() + XML parse for Office
    with zipfile.ZipFile(out_path, "r") as zver:
        bad = zver.testzip()
        if bad is not None:
            raise RuntimeError(f"ZIP CRC verification failed on member: {bad}")
        names = zver.namelist()
        if ext in (".docx", ".xlsx", ".pptx", ".epub"):
            for req in names:
                if req.lower().endswith(".xml") and req in ("[Content_Types].xml", "_rels/.rels", "word/document.xml", "xl/workbook.xml", "ppt/presentation.xml"):
                    ET.fromstring(zver.read(req))

    detail = f"ZipFile testzip OK: {kept}/{total_cd} original entries + {synthesized} synthesized metadata"
    return f"zip_cd_carving({kept}/{total_cd})", {"ok": True, "kept": kept, "total": total_cd, "synthesized": synthesized, "detail": detail}
