"""HWP v5 OLE2 Section/PrvText carving -> KS X 6101 (.hwpx) & legacy OLE2 -> OOXML recovery engine."""
from __future__ import annotations

import os
import re
import struct
from typing import Callable
from xml.sax.saxutils import escape as xml_escape
import xml.etree.ElementTree as ET
import zipfile
import zlib

from app.harr import JobCancelledError, UnrecoverableFormatError

_HWP5_EXTENDED_CTRL_CODES = frozenset({
    1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
})


def _check_cancel(cancel_check: Callable[[], bool] | None) -> None:
    if cancel_check and cancel_check():
        raise JobCancelledError("작업이 사용자에 의해 취소되었습니다.")


def _decode_hwp5_para_text(payload: bytes) -> str:
    """Decode HWPTAG_PARA_TEXT (tag=67) UTF-16LE payload handling 16B extended/inline controls."""
    n_w = len(payload) // 2
    if n_w == 0:
        return ""
    wchars = struct.unpack(f"<{n_w}H", payload[:n_w * 2])
    out: list[str] = []
    i = 0
    while i < n_w:
        ch = wchars[i]
        if ch in _HWP5_EXTENDED_CTRL_CODES:
            if ch == 9:
                out.append("\t")
            elif ch == 11 and out and not out[-1].endswith((" ", "\n", "\t")):
                out.append(" ")
            if i + 8 <= n_w and wchars[i + 7] == ch:
                i += 8
            else:
                i += 1
            continue
        if ch in (10, 13):
            if ch == 10:
                out.append("\n")
            i += 1
            continue
        if ch == 24:
            out.append("-")
            i += 1
            continue
        if ch in (30, 31):
            out.append(" ")
            i += 1
            continue
        if ch < 32:
            i += 1
            continue
        if 0xD800 <= ch <= 0xDBFF and i + 1 < n_w and 0xDC00 <= wchars[i + 1] <= 0xDFFF:
            try:
                out.append(payload[i * 2:(i + 2) * 2].decode("utf-16-le"))
            except UnicodeDecodeError:
                pass
            i += 2
            continue
        if not (0xD800 <= ch <= 0xDFFF):
            out.append(chr(ch))
        i += 1
    return "".join(out).strip("\x00\r ")


def _parse_hwp5_section_records(raw: bytes) -> list[str] | None:
    """Parse an uncompressed HWP 5.0 Section* record stream; return paragraph texts or None if invalid."""
    n = len(raw)
    if n < 8:
        return None
    pos = 0
    total_recs = 0
    para_headers = 0
    paras: list[str] = []
    first_hdr = struct.unpack_from("<I", raw, 0)[0]
    first_tag = first_hdr & 0x3FF
    first_lvl = (first_hdr >> 10) & 0x3FF
    if first_tag != 66 or first_lvl != 0:
        return None

    while pos + 4 <= n:
        hdr = struct.unpack_from("<I", raw, pos)[0]
        tag_id = hdr & 0x3FF
        level = (hdr >> 10) & 0x3FF
        sz = (hdr >> 20) & 0xFFF
        pos += 4
        if sz == 0xFFF:
            if pos + 4 > n:
                return None
            sz = struct.unpack_from("<I", raw, pos)[0]
            pos += 4
        if not (16 <= tag_id <= 160) or level > 64 or sz > 16 * 1024 * 1024 or pos + sz > n:
            if total_recs >= 3 and para_headers >= 1 and pos >= int(n * 0.90):
                break
            return None
        rec_payload = raw[pos:pos + sz]
        pos += sz
        total_recs += 1
        if tag_id == 66:
            para_headers += 1
        elif tag_id == 67:
            txt = _decode_hwp5_para_text(rec_payload)
            if txt.strip():
                paras.append(txt)

    if pos != n and not (total_recs >= 3 and para_headers >= 1 and pos >= int(n * 0.90)):
        return None
    if para_headers == 0 or total_recs < 2:
        return None
    return paras


def _try_decompress_hwp_candidate(buf: bytes, start: int, wbits: int) -> tuple[bytes, int] | None:
    """Attempt bounded inflate from buf[start:] and return (raw, consumed_bytes) if valid."""
    try:
        dec = zlib.decompressobj(wbits)
        out = bytearray()
        pos = start
        n = len(buf)
        max_out = 8 * 1024 * 1024
        while pos < n and len(out) < max_out:
            chunk = buf[pos:pos + 32768]
            out.extend(dec.decompress(chunk, max_out - len(out)))
            pos += len(chunk)
            if dec.eof:
                consumed = pos - start - len(dec.unused_data)
                return bytes(out), max(1, consumed)
            if len(out) >= 16:
                hdr = struct.unpack_from("<I", out, 0)[0]
                if (hdr & 0x3FF) != 66 or ((hdr >> 10) & 0x3FF) != 0:
                    return None
        if len(out) >= 8:
            return bytes(out), pos - start
    except Exception:
        return None
    return None


def _carve_images_in_tail(tail: bytes) -> list[tuple[str, bytes]]:
    """Carve intact JPEG/PNG payloads embedded inside surviving OLE2 BinData sectors."""
    images: list[tuple[str, bytes]] = []
    idx = 0
    pos = 0
    n = len(tail)
    while pos < n and len(images) < 32:
        j = tail.find(b"\xff\xd8\xff", pos)
        p = tail.find(b"\x89PNG\r\n\x1a\n", pos)
        cands = [x for x in (j, p) if x != -1]
        if not cands:
            break
        off = min(cands)
        if off == j:
            end = tail.find(b"\xff\xd9", off + 4)
            if end != -1 and 512 <= (end + 2 - off) <= 16 * 1024 * 1024:
                blob = tail[off:end + 2]
                idx += 1
                images.append((f"image{idx}.jpg", blob))
                pos = end + 2
                continue
            pos = off + 3
        else:
            iend = tail.find(b"IEND\xaeB`\x82", off + 8)
            if iend != -1 and 256 <= (iend + 8 - off) <= 16 * 1024 * 1024:
                blob = tail[off:iend + 8]
                idx += 1
                images.append((f"image{idx}.png", blob))
                pos = iend + 8
                continue
            pos = off + 8
    return images


def _extract_utf16le_paragraphs(tail: bytes, min_chars: int = 4) -> list[str]:
    """Extract clean readable UTF-16LE / UTF-8 / CP949 text segments for OLE2 fallback recovery."""
    paras: list[str] = []
    seen: set[str] = set()
    # 1. Scan UTF-16LE runs containing Korean Hangul or ASCII printable lines
    # Match >= min_chars UTF-16LE chars (printable ASCII 0x20..0x7E or Hangul Syllables/Jamo or CJK)
    pattern = re.compile(
        rb"(?:(?:[\x20-\x7e\t]\x00)|(?:[\x00-\xff][\xac-\xd7\x31\x4e-\x9f])){4,512}"
    )
    for m in pattern.finditer(tail):
        raw = m.group(0)
        if len(raw) & 1:
            raw = raw[:-1]
        try:
            txt = raw.decode("utf-16-le").strip()
        except UnicodeDecodeError:
            continue
        if len(txt) < min_chars:
            continue
        # Reject OLE2 directory entry stream names noise
        if txt in ("Root Entry", "SummaryInformation", "DocumentSummaryInformation", "FileHeader", "DocInfo", "BodyText", "BinData"):
            continue
        good = sum(1 for c in txt if c.isalnum() or ("\uac00" <= c <= "\ud7a3") or c in " .,!?()-:;/[]'\"%")
        if good >= len(txt) * 0.70 and txt not in seen:
            seen.add(txt)
            paras.append(txt)
            if len(paras) >= 2000:
                break
    return paras


def _build_hwpx_bytes(
    paragraphs: list[str],
    images: list[tuple[str, bytes]],
    out_path: str,
) -> None:
    """Assemble a KS X 6101 compliant .hwpx package and verify ZIP + XML integrity."""
    manifest_items = [
        '<opf:item id="header" href="Contents/header.xml" media-type="application/xml"/>',
        '<opf:item id="section0" href="Contents/section0.xml" media-type="application/xml"/>',
    ]
    for idx, (img_name, _) in enumerate(images, start=1):
        mt = "image/jpeg" if img_name.endswith(".jpg") else "image/png"
        manifest_items.append(f'<opf:item id="img{idx}" href="BinData/{xml_escape(img_name)}" media-type="{mt}" isEmbeded="1"/>')

    content_hpf = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<opf:package xmlns:opf="http://www.idpf.org/2007/opf/" version="" unique-identifier="" id="">'
        '<opf:metadata><opf:title>Recovered HWP Document</opf:title><opf:language>ko</opf:language></opf:metadata>'
        f'<opf:manifest>{"".join(manifest_items)}</opf:manifest>'
        '<opf:spine><opf:itemref idref="header" linear="yes"/><opf:itemref idref="section0" linear="yes"/></opf:spine>'
        '</opf:package>'
    ).encode("utf-8")

    container_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<ocf:container xmlns:ocf="urn:oasis:names:tc:opendocument:xmlns:container">'
        '<ocf:rootfiles>'
        '<ocf:rootfile full-path="Contents/content.hpf" media-type="application/hwpml-package+xml"/>'
        '</ocf:rootfiles></ocf:container>'
    ).encode("utf-8")

    version_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<hv:HCFVersion xmlns:hv="http://www.hancom.co.kr/hwpml/2011/version" '
        'tagetApplication="WORDPROCESSOR" major="5" minor="1" micro="0" buildNumber="0" os="1"/>'
    ).encode("utf-8")

    header_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<hh:head xmlns:hh="http://www.hancom.co.kr/hwpml/2011/head" version="1.4" secCnt="1">'
        '<hh:beginNum page="1" footnote="1" endnote="1" pic="1" tbl="1" equation="1"/>'
        '<hh:refList>'
        '<hh:fontfaces itemCnt="1"><hh:fontface lang="HANGUL" fontCnt="1">'
        '<hh:font id="0" face="맑은 고딕" type="TTF" isEmbedded="0"/>'
        '</hh:fontface></hh:fontfaces>'
        '<hh:charProperties itemCnt="1">'
        '<hh:charPr id="0" height="1000" textColor="#000000" shadeColor="none" useFontSpace="0" useKerning="0" symMark="NONE" borderFillIDRef="0"/>'
        '</hh:charProperties>'
        '<hh:paraProperties itemCnt="1">'
        '<hh:paraPr id="0" tabPrIDRef="0" condense="0" fontLineHeight="0" snapToGrid="1" suppressLineNumbers="0" checked="0"/>'
        '</hh:paraProperties>'
        '</hh:refList>'
        '</hh:head>'
    ).encode("utf-8")

    p_xml_parts: list[str] = []
    if not paragraphs and images:
        paragraphs = [f"[복구된 본문 이미지 {len(images)}건 (BinData 폴더 내 포함)]"]
    for idx, para_text in enumerate(paragraphs):
        lines = para_text.splitlines() or [""]
        for line_idx, ln in enumerate(lines):
            pid = idx * 10 + line_idx + 1
            safe_ln = xml_escape(ln)
            p_xml_parts.append(
                f'<hp:p id="{pid}" paraPrIDRef="0" styleIDRef="0" pageBreak="0" columnBreak="0" merged="0">'
                f'<hp:run charPrIDRef="0"><hp:t>{safe_ln}</hp:t></hp:run>'
                '</hp:p>'
            )

    section0_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<hs:sec xmlns:hs="http://www.hancom.co.kr/hwpml/2011/section" '
        'xmlns:hp="http://www.hancom.co.kr/hwpml/2011/paragraph">'
        + "".join(p_xml_parts)
        + '</hs:sec>'
    ).encode("utf-8")

    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True) as zf:
        zf.writestr("mimetype", b"application/hwp+zip", compress_type=zipfile.ZIP_STORED)
        zf.writestr("version.xml", version_xml)
        zf.writestr("META-INF/container.xml", container_xml)
        zf.writestr("Contents/content.hpf", content_hpf)
        zf.writestr("Contents/header.xml", header_xml)
        zf.writestr("Contents/section0.xml", section0_xml)
        for img_name, img_bytes in images:
            zf.writestr(f"BinData/{img_name}", img_bytes, compress_type=zipfile.ZIP_STORED)

    # Strict validation: ZIP CRC + XML parse of every XML/HPF part
    with zipfile.ZipFile(out_path, "r") as zchk:
        bad = zchk.testzip()
        if bad is not None:
            raise RuntimeError(f"HWPX ZIP CRC check failed on {bad}")
        for name in zchk.namelist():
            if name.endswith((".xml", ".hpf")):
                ET.fromstring(zchk.read(name))


def _build_ooxml_from_paragraphs(paragraphs: list[str], orig_ext: str, out_path: str) -> str:
    """Wrap extracted legacy OLE2 paragraphs (.doc/.xls/.ppt) into standard OOXML (.docx/.xlsx/.pptx)."""
    target_ext = f"{orig_ext}x"
    if orig_ext == ".doc":
        body = "".join(f"<w:p><w:r><w:t>{xml_escape(p)}</w:t></w:r></w:p>" for p in paragraphs)
        main_path = "word/document.xml"
        main_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            f"<w:body>{body}</w:body></w:document>"
        ).encode("utf-8")
        ct_type = "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"
    elif orig_ext == ".xls":
        rows = "".join(
            f'<row r="{i}"><c r="A{i}" t="inlineStr"><is><t>{xml_escape(p)}</t></is></c></row>'
            for i, p in enumerate(paragraphs, start=1)
        )
        main_path = "xl/worksheets/sheet1.xml"
        main_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            f"<sheetData>{rows}</sheetData></worksheet>"
        ).encode("utf-8")
        ct_type = "application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"
    else:
        paras_xml = "".join(f"<a:p><a:r><a:t>{xml_escape(p)}</a:t></a:r></a:p>" for p in paragraphs[:100])
        main_path = "ppt/slides/slide1.xml"
        main_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" '
            'xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">'
            f"<p:cSld><p:spTree><p:sp><p:txBody><a:bodyPr/>{paras_xml}</p:txBody></p:sp></p:spTree></p:cSld></p:sld>"
        ).encode("utf-8")
        ct_type = "application/vnd.openxmlformats-officedocument.presentationml.slide+xml"

    ct_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        f'<Override PartName="/{main_path}" ContentType="{ct_type}"/>'
        "</Types>"
    ).encode("utf-8")
    rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        f'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="{main_path}"/>'
        "</Relationships>"
    ).encode("utf-8")

    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", ct_xml)
        zf.writestr("_rels/.rels", rels_xml)
        zf.writestr(main_path, main_xml)
    with zipfile.ZipFile(out_path, "r") as zchk:
        if zchk.testzip() is not None:
            raise RuntimeError("OOXML ZIP check failed")
        ET.fromstring(zchk.read(main_path))
    return target_ext


def recover_and_verify_hwp_or_ole(
    src_nsm_path: str,
    out_path: str,
    orig_size: int,
    enc_len: int,
    orig_ext: str,
    cancel_check: Callable[[], bool] | None = None,
) -> tuple[str, dict]:
    """Recover encrypted HWP v5 (.hwp -> .hwpx) or legacy OLE2 Office (.doc/.xls/.ppt -> OOXML)."""
    _check_cancel(cancel_check)
    ext = orig_ext.lower()
    if orig_size <= enc_len + 16:
        raise UnrecoverableFormatError(f"암호화 구간({enc_len}B) 이후 유효 문서 데이터가 없습니다.")

    read_len = min(orig_size - enc_len, 64 * 1024 * 1024)
    with open(src_nsm_path, "rb") as f:
        f.seek(enc_len)
        tail = f.read(read_len)

    if ext == ".hwp":
        section_paras: list[str] = []
        n = len(tail)
        step = 512
        off = 0
        # Phase 1: OLE2 512B-sector scan for compressed / uncompressed HWP5 Section* streams
        while off + 8 <= n:
            _check_cancel(cancel_check)
            b0 = tail[off]
            found_stream = False
            # Raw HWP5 deflate block header: BTYPE != 3 ((b0 & 0x06) != 0x06)
            if (b0 & 0x06) != 0x06:
                res = _try_decompress_hwp_candidate(tail, off, -zlib.MAX_WBITS)
                if res:
                    raw, consumed = res
                    parsed = _parse_hwp5_section_records(raw)
                    if parsed is not None:
                        section_paras.extend(parsed)
                        off += ((max(512, consumed) + 511) // 512) * 512
                        found_stream = True
            if not found_stream and b0 == 0x78 and tail[off + 1:off + 2] in (b"\x9c", b"\xda", b"\x01"):
                res = _try_decompress_hwp_candidate(tail, off, zlib.MAX_WBITS)
                if res:
                    raw, consumed = res
                    parsed = _parse_hwp5_section_records(raw)
                    if parsed is not None:
                        section_paras.extend(parsed)
                        off += ((max(512, consumed) + 511) // 512) * 512
                        found_stream = True
            if not found_stream and (struct.unpack_from("<I", tail, off)[0] & 0x3FF) == 66:
                parsed = _parse_hwp5_section_records(tail[off:min(n, off + 2 * 1024 * 1024)])
                if parsed is not None:
                    section_paras.extend(parsed)
                    off += 512
                    found_stream = True
            if not found_stream:
                off += step

        # Phase 2: Embedded BinData images (JPEG/PNG) and PrvText fallback
        images = _carve_images_in_tail(tail)
        used_fallback = False
        if not section_paras:
            prv_paras = _extract_utf16le_paragraphs(tail, min_chars=4)
            if prv_paras:
                section_paras = prv_paras
                used_fallback = True

        if not section_paras and not images:
            raise UnrecoverableFormatError(
                "HWP5 Section/PrvText 스트림 또는 내장 이미지를 복구 구간에서 찾지 못했습니다."
            )

        _build_hwpx_bytes(section_paras, images, out_path)
        mode = "hwp5_prvtext_to_hwpx" if used_fallback else "hwp5_section_to_hwpx"
        detail = f"HWPX OK ({mode}): {len(section_paras)} paragraphs, {len(images)} embedded images"
        return f"{mode}(p={len(section_paras)},img={len(images)})", {
            "ok": True,
            "promoted_ext": ".hwpx",
            "paragraphs": len(section_paras),
            "images": len(images),
            "detail": detail,
        }

    # Legacy OLE2 (.doc / .xls / .ppt) plaintext rescue -> OOXML
    if ext in (".doc", ".xls", ".ppt"):
        paras = _extract_utf16le_paragraphs(tail, min_chars=4)
        if not paras:
            raise UnrecoverableFormatError(f"레거시 OLE2({ext})에서 복구 가능한 본문 텍스트를 찾지 못했습니다.")
        promoted = _build_ooxml_from_paragraphs(paras, ext, out_path)
        detail = f"OLE2 Rescue OK ({ext}->{promoted}): {len(paras)} text segments"
        return f"ole2_text_to_{promoted.lstrip('.')}(p={len(paras)})", {
            "ok": True,
            "promoted_ext": promoted,
            "paragraphs": len(paras),
            "detail": detail,
        }

    raise UnrecoverableFormatError(f"Unsupported HWP/OLE2 extension: {orig_ext}")
