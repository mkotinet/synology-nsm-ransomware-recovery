"""Large PDF (>enc_len) stream-aware indirect-object carving, /ObjStm rescue, xref synthesis, and pypdf verification engine."""

from __future__ import annotations

from io import BytesIO
import os
import re
import struct
from typing import Callable
import zlib

from ..harr import JobCancelledError, UnrecoverableFormatError


def _check_cancel(cancel_check: Callable[[], bool] | None) -> None:
    if cancel_check and cancel_check():
        raise JobCancelledError("사용자에 의해 작업이 취소되었습니다.")


def _undo_pdf_png_predictor(raw: bytes, predictor: int, columns: int, colors: int = 1, bpc: int = 8) -> bytes:
    """Decode PDF /Predictor >= 10 (PNG None/Sub/Up/Avg/Paeth) row filters."""
    if predictor < 10 or columns <= 0:
        return raw
    bpp = max(1, (colors * bpc + 7) // 8)
    row_bytes = columns * bpp
    stride = row_bytes + 1
    out = bytearray()
    prev_row = bytes(row_bytes)
    n = len(raw)
    pos = 0
    while pos + 1 < n:
        filt = raw[pos]
        cur_in = raw[pos + 1:pos + 1 + row_bytes]
        pos += stride
        if not cur_in:
            break
        rlen = len(cur_in)
        cur = bytearray(rlen)
        if filt == 0:
            cur[:] = cur_in
        elif filt == 1:  # Sub
            for i in range(rlen):
                left = cur[i - bpp] if i >= bpp else 0
                cur[i] = (cur_in[i] + left) & 0xFF
        elif filt == 2:  # Up
            for i in range(rlen):
                cur[i] = (cur_in[i] + prev_row[i]) & 0xFF
        elif filt == 3:  # Avg
            for i in range(rlen):
                left = cur[i - bpp] if i >= bpp else 0
                up = prev_row[i]
                cur[i] = (cur_in[i] + ((left + up) >> 1)) & 0xFF
        elif filt == 4:  # Paeth
            for i in range(rlen):
                a = cur[i - bpp] if i >= bpp else 0
                b = prev_row[i]
                c = prev_row[i - bpp] if i >= bpp else 0
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pr = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                cur[i] = (cur_in[i] + pr) & 0xFF
        else:
            cur[:] = cur_in
        out.extend(cur)
        prev_row = bytes(cur) if len(cur) == row_bytes else prev_row
    return bytes(out)


def _decompress_zlib_tolerant(raw_stream: bytes) -> bytes | None:
    """Decompress PDF FlateDecode stream tolerating trailing CR/LF or minor padding."""
    for cand in (raw_stream, raw_stream.lstrip(b"\r\n"), raw_stream.strip()):
        if not cand:
            continue
        for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
            try:
                d = zlib.decompressobj(wbits)
                out = d.decompress(cand) + d.flush()
                if out:
                    return out
            except Exception:
                continue
    return None


def _scan_pdf_indirect_objects(
    tail_data: bytes,
    cancel_check: Callable[[], bool] | None = None,
) -> list[tuple[int, bytes, bytes]]:
    """Stream-aware PDF indirect object scanner that respects direct /Length and never truncates binary streams."""
    results: list[tuple[int, bytes, bytes]] = []
    n = len(tail_data)
    obj_hdr_re = re.compile(rb"(?:^|[\r\n])(\d{1,7})\s+(\d{1,5})\s+obj(?:\s|<<|\[|/|\()")
    direct_len_re = re.compile(rb"/Length\s+(\d+)(?!\s+\d+\s+R)\b")
    stream_kw_re = re.compile(rb"\bstream(?:\r\n|\n|\r)")

    pos = 0
    while pos < n:
        _check_cancel(cancel_check)
        m = obj_hdr_re.search(tail_data, pos)
        if not m:
            break
        obj_num = int(m.group(1))
        obj_start = m.start(1)
        body_start = m.end() - (1 if tail_data[m.end() - 1 : m.end()] in (b"<", b"[", b"/", b"(") else 0)
        # Inspect header slice up to first endobj or stream
        hdr_probe_end = min(n, body_start + 8192)
        hdr_slice = tail_data[body_start:hdr_probe_end]

        sm = stream_kw_re.search(hdr_slice)
        em_early = re.search(rb"\bendobj\b", hdr_slice)

        if sm and (not em_early or sm.start() < em_early.start()):
            dict_part = hdr_slice[: sm.start()]
            stream_data_start = body_start + sm.end()
            # 1) Prefer exact direct /Length jump (immune to binary data containing 'endobj' / 'endstream')
            end_obj_pos = -1
            m_len = direct_len_re.search(dict_part)
            if m_len:
                s_len = int(m_len.group(1))
                est_end = stream_data_start + s_len
                if 0 <= s_len and est_end <= n:
                    after_win = tail_data[est_end : min(n, est_end + 128)]
                    es_m = re.search(rb"^\s*endstream\s+endobj\b", after_win)
                    if es_m:
                        end_obj_pos = est_end + es_m.end()
                    else:
                        es2 = re.search(rb"endstream\s*endobj\b", tail_data[max(stream_data_start, est_end - 8) : min(n, est_end + 256)])
                        if es2:
                            end_obj_pos = max(stream_data_start, est_end - 8) + es2.end()
            # 2) Indirect /Length or slight drift -> locate `endstream` followed by `endobj`
            if end_obj_pos == -1:
                es_idx = tail_data.find(b"endstream", stream_data_start)
                if es_idx != -1:
                    eo_m = re.search(rb"\s*endobj\b", tail_data[es_idx + 9 : min(n, es_idx + 128)])
                    if eo_m:
                        end_obj_pos = es_idx + 9 + eo_m.end()
            if end_obj_pos != -1 and end_obj_pos > body_start:
                full_obj = tail_data[obj_start:end_obj_pos]
                body = tail_data[body_start : end_obj_pos - 6]
                results.append((obj_num, full_obj, body))
                pos = end_obj_pos
                continue
            # Truncated/unterminated stream object -> skip safely instead of poisoning raw.pdf
            pos = body_start + 4
            continue

        # Non-stream object: locate matching endobj
        if em_early:
            end_obj_pos = body_start + em_early.end()
        else:
            eo_idx = tail_data.find(b"endobj", body_start, min(n, body_start + 262144))
            end_obj_pos = (eo_idx + 6) if eo_idx != -1 else -1

        if end_obj_pos != -1:
            body = tail_data[body_start : end_obj_pos - 6]
            # Reject garbage binary chunks falsely starting with digits + "obj"
            stripped = body.lstrip()
            if stripped and stripped[:1] in (b"<", b"[", b"/", b"(", b"-", b"+", b".", b"t", b"f", b"n") or stripped[:1].isdigit():
                full_obj = tail_data[obj_start:end_obj_pos]
                results.append((obj_num, full_obj, body))
            pos = end_obj_pos
        else:
            pos = body_start + 4

    return results


def _extract_objstm_inner_objects(obj_bytes: bytes) -> dict[int, bytes]:
    """PDF 1.5+ /Type /ObjStm 스트림을 유연하게 압축 해제하여 은닉된 /Page 및 /Catalog 객체를 복원한다."""
    extracted: dict[int, bytes] = {}
    m_n = re.search(rb"/N\s+(\d+)", obj_bytes)
    m_first = re.search(rb"/First\s+(\d+)", obj_bytes)
    if not m_n or not m_first:
        return extracted
    n_objs = int(m_n.group(1))
    first_off = int(m_first.group(1))

    st_m = re.search(rb"\bstream(?:\r\n|\n|\r)", obj_bytes)
    es_idx = obj_bytes.rfind(b"endstream")
    if not st_m or es_idx == -1 or es_idx <= st_m.end():
        return extracted
    raw_stream = obj_bytes[st_m.end() : es_idx]
    dec = _decompress_zlib_tolerant(raw_stream)
    if not dec:
        return extracted

    m_pred = re.search(rb"/Predictor\s+(\d+)", obj_bytes)
    if m_pred:
        pred = int(m_pred.group(1))
        m_cols = re.search(rb"/Columns\s+(\d+)", obj_bytes)
        m_colors = re.search(rb"/Colors\s+(\d+)", obj_bytes)
        cols = int(m_cols.group(1)) if m_cols else 1
        colors = int(m_colors.group(1)) if m_colors else 1
        if pred >= 10:
            dec = _undo_pdf_png_predictor(dec, pred, cols, colors=colors)

    if first_off > len(dec):
        return extracted
    hdr_tokens = dec[:first_off].decode("latin-1", errors="ignore").split()
    pairs: list[tuple[int, int]] = []
    for k in range(0, min(len(hdr_tokens) - 1, n_objs * 2), 2):
        try:
            pairs.append((int(hdr_tokens[k]), int(hdr_tokens[k + 1])))
        except ValueError:
            continue
    body_buf = dec[first_off:]
    for idx, (oid, off) in enumerate(pairs):
        end_off = pairs[idx + 1][1] if idx + 1 < len(pairs) else len(body_buf)
        if 0 <= off < end_off <= len(body_buf):
            inner_body = body_buf[off:end_off].strip()
            extracted[oid] = f"{oid} 0 obj\n".encode() + inner_body + b"\nendobj"
    return extracted


def _wrap_ccitt_g4_as_tiff(g4_bytes: bytes, width: int, height: int, black_is_1: bool = False) -> bytes:
    """Wrap raw CCITT Group 4 fax stream in a minimal single-strip TIFF container for Pillow decoding."""
    photometric = 1 if black_is_1 else 0
    tags = [
        (256, 4, 1, width),
        (257, 4, 1, height),
        (258, 3, 1, 1),
        (259, 3, 1, 4),  # Compression = CCITT Group 4 (T.6)
        (262, 3, 1, photometric),
        (273, 4, 1, 8 + 2 + 8 * 12 + 4),  # StripOffsets right after IFD
        (278, 4, 1, height),
        (279, 4, 1, len(g4_bytes)),
    ]
    buf = bytearray(b"II\x2a\x00" + struct.pack("<I", 8))
    buf.extend(struct.pack("<H", len(tags)))
    for tag, typ, cnt, val in tags:
        buf.extend(struct.pack("<HHII", tag, typ, cnt, val))
    buf.extend(struct.pack("<I", 0))
    buf.extend(g4_bytes)
    return bytes(buf)


def _carve_images_to_pdf(
    objects: dict[int, bytes],
    tail_data: bytes,
    out_path: str,
    cancel_check: Callable[[], bool] | None = None,
) -> tuple[str, dict] | None:
    """Carve surviving /Subtype /Image XObjects (DCT/Flate/CCITT/JPX) or raw JPEGs into a clean verified PDF."""
    from PIL import Image
    from pypdf import PdfReader

    pil_pages: list = []

    # 1) Structured /Subtype /Image XObjects first (captures FlateDecode, CCITTFaxDecode, JPXDecode, DCTDecode!)
    for oid in sorted(objects.keys()):
        _check_cancel(cancel_check)
        if len(pil_pages) >= 400:
            break
        obj_b = objects[oid]
        if not re.search(rb"/Subtype\s*/Image\b", obj_b):
            continue
        st_m = re.search(rb"\bstream(?:\r\n|\n|\r)", obj_b)
        es_idx = obj_b.rfind(b"endstream")
        if not st_m or es_idx == -1 or es_idx <= st_m.end():
            continue
        dict_b = obj_b[: st_m.start()]
        stream_b = obj_b[st_m.end() : es_idx]
        if len(stream_b) < 256:
            continue
        mw = re.search(rb"/Width\s+(\d+)", dict_b)
        mh = re.search(rb"/Height\s+(\d+)", dict_b)
        w = int(mw.group(1)) if mw else 0
        h = int(mh.group(1)) if mh else 0
        if w > 0 and h > 0 and (w < 64 or h < 64):
            continue  # skip tiny icons/masks

        try:
            if b"/DCTDecode" in dict_b or b"/JPXDecode" in dict_b:
                with Image.open(BytesIO(stream_b)) as im:
                    if im.width >= 64 and im.height >= 64:
                        pil_pages.append(im.convert("RGB"))
            elif b"/CCITTFaxDecode" in dict_b and w >= 64 and h >= 64:
                black1 = b"/BlackIs1 true" in dict_b
                tiff_b = _wrap_ccitt_g4_as_tiff(stream_b, w, h, black_is_1=black1)
                with Image.open(BytesIO(tiff_b)) as im:
                    pil_pages.append(im.convert("RGB"))
            elif b"/FlateDecode" in dict_b and w >= 64 and h >= 64 and w <= 12000 and h <= 12000:
                dec = _decompress_zlib_tolerant(stream_b)
                if not dec:
                    continue
                if b"/DeviceGray" in dict_b:
                    mode, ch = "L", 1
                elif b"/DeviceCMYK" in dict_b:
                    mode, ch = "CMYK", 4
                elif b"/DeviceRGB" in dict_b:
                    mode, ch = "RGB", 3
                else:
                    continue
                m_pred = re.search(rb"/Predictor\s+(\d+)", dict_b)
                if m_pred and int(m_pred.group(1)) >= 10:
                    dec = _undo_pdf_png_predictor(dec, int(m_pred.group(1)), w, colors=ch)
                need = w * h * ch
                if len(dec) >= need:
                    im = Image.frombytes(mode, (w, h), dec[:need])
                    pil_pages.append(im.convert("RGB"))
        except Exception:
            continue

    # 2) Raw JPEG scan fallback if no XObject images yielded pages
    if not pil_pages:
        pos = 0
        n_tail = len(tail_data)
        while pos < n_tail and len(pil_pages) < 400:
            _check_cancel(cancel_check)
            soi = tail_data.find(b"\xff\xd8\xff", pos)
            if soi == -1:
                break
            eoi = tail_data.find(b"\xff\xd9", soi + 4)
            if eoi == -1:
                break
            jpg_len = eoi + 2 - soi
            if 512 <= jpg_len <= 64 * 1024 * 1024:
                blob = tail_data[soi : eoi + 2]
                try:
                    with Image.open(BytesIO(blob)) as im:
                        im.verify()
                    with Image.open(BytesIO(blob)) as im2:
                        if im2.width >= 64 and im2.height >= 64:
                            pil_pages.append(im2.convert("RGB"))
                    pos = eoi + 2
                    continue
                except Exception:
                    pass
            pos = soi + 3

    if not pil_pages:
        return None

    try:
        pil_pages[0].save(out_path, "PDF", save_all=True, append_images=pil_pages[1:])
    finally:
        for p_im in pil_pages:
            try:
                p_im.close()
            except Exception:
                pass
    ver_reader = PdfReader(out_path)
    ver_pages = len(ver_reader.pages)
    if ver_pages >= 1:
        return f"pdf_image_xobject_carve(pages={ver_pages})", {
            "ok": True,
            "pages": ver_pages,
            "detail": f"pypdf verified OK (Image XObject/JPEG scan rescue): {ver_pages} pages",
        }
    return None


def _write_raw_pdf(raw_pdf: str, objects: dict[int, bytes], catalog_id: int) -> None:
    sorted_ids = sorted(objects.keys())
    max_obj = sorted_ids[-1]
    offsets: dict[int, int] = {}
    with open(raw_pdf, "wb") as dst:
        dst.write(b"%PDF-1.5\n%\xe2\xe3\xcf\xd3\n")
        for oid in sorted_ids:
            offsets[oid] = dst.tell()
            dst.write(objects[oid])
            dst.write(b"\n")
        xref_off = dst.tell()
        dst.write(f"xref\n0 {max_obj + 1}\n".encode())
        dst.write(b"0000000000 65535 f \n")
        for i in range(1, max_obj + 1):
            if i in offsets:
                dst.write(f"{offsets[i]:010d} 00000 n \n".encode())
            else:
                dst.write(b"0000000000 65535 f \n")
        dst.write(
            f"trailer\n<< /Size {max_obj + 1} /Root {catalog_id} 0 R >>\nstartxref\n{xref_off}\n%%EOF\n".encode()
        )


def _sanitize_page_null_refs(page) -> None:
    """Remove dangling NullObject indirect references from a pypdf PageObject so PdfWriter doesn't crash."""
    from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject, NullObject

    def _is_dead(val) -> bool:
        try:
            if isinstance(val, IndirectObject):
                return isinstance(val.get_object(), NullObject)
            return isinstance(val, NullObject)
        except Exception:
            return True

    for key in ("/Annots", "/Contents", "/Beads"):
        if key in page:
            try:
                v = page[key]
                resolved = v.get_object() if isinstance(v, IndirectObject) else v
                if isinstance(resolved, NullObject):
                    del page[key]
                elif isinstance(resolved, ArrayObject):
                    cleaned = ArrayObject([x for x in resolved if not _is_dead(x)])
                    if cleaned:
                        page[key] = cleaned
                    else:
                        del page[key]
            except Exception:
                try:
                    del page[key]
                except Exception:
                    pass

    if "/Resources" in page:
        try:
            res = page["/Resources"]
            res_obj = res.get_object() if isinstance(res, IndirectObject) else res
            if isinstance(res_obj, NullObject):
                del page["/Resources"]
            elif isinstance(res_obj, DictionaryObject):
                for rk in list(res_obj.keys()):
                    rv = res_obj[rk]
                    if _is_dead(rv):
                        del res_obj[rk]
        except Exception:
            pass


def _try_normalize_pdf(
    raw_pdf: str,
    out_path: str,
    cancel_check: Callable[[], bool] | None = None,
) -> int:
    """Normalize raw_pdf into out_path via pypdf with NullObject scrubbing and per-page resilience."""
    from pypdf import PdfReader, PdfWriter

    reader = PdfReader(raw_pdf, strict=False)
    total_pages = len(reader.pages)
    if total_pages < 1:
        return 0

    writer = PdfWriter()
    added = 0
    for idx in range(total_pages):
        _check_cancel(cancel_check)
        try:
            page = reader.pages[idx]
            _sanitize_page_null_refs(page)
            writer.add_page(page)
            added += 1
        except Exception:
            continue

    if added < 1:
        return 0

    try:
        with open(out_path, "wb") as fout:
            writer.write(fout)
    except Exception:
        # Fallback: try adding pages incrementally via writer.append isolating bad pages
        writer2 = PdfWriter()
        ok_pages = 0
        for idx in range(total_pages):
            _check_cancel(cancel_check)
            test_w = PdfWriter()
            try:
                p = reader.pages[idx]
                _sanitize_page_null_refs(p)
                test_w.add_page(p)
                buf = BytesIO()
                test_w.write(buf)
                writer2.add_page(p)
                ok_pages += 1
            except Exception:
                continue
        if ok_pages < 1:
            return 0
        with open(out_path, "wb") as fout:
            writer2.write(fout)

    ver_reader = PdfReader(out_path, strict=False)
    return len(ver_reader.pages)


def recover_and_verify_pdf(
    src_nsm_path: str,
    out_path: str,
    orig_size: int,
    enc_len: int,
    cancel_check: Callable[[], bool] | None = None,
) -> tuple[str, dict]:
    """Carve surviving indirect PDF objects (stream-aware + /ObjStm), rebuild xref/Catalog/Pages, and verify via pypdf."""
    _check_cancel(cancel_check)

    if orig_size <= enc_len:
        raise UnrecoverableFormatError(f"Unrecoverable small PDF: orig_size={orig_size} <= enc_len={enc_len}")

    with open(src_nsm_path, "rb") as src:
        src.seek(enc_len)
        tail_data = src.read(orig_size - enc_len)

    re_catalog = re.compile(rb"/Type\s*/Catalog\b")
    re_pages = re.compile(rb"/Type\s*/Pages\b")
    re_page = re.compile(rb"/Type\s*/Page(?![a-zA-Z0-9])")
    re_objstm = re.compile(rb"/Type\s*/ObjStm\b")

    objects: dict[int, bytes] = {}
    has_catalog = False
    catalog_id = 0
    pages_obj_id = None
    page_ids: list[int] = []

    def classify_obj(obj_num: int, full_obj: bytes, body: bytes) -> None:
        nonlocal has_catalog, catalog_id, pages_obj_id
        objects[obj_num] = full_obj
        if re_catalog.search(body):
            has_catalog = True
            catalog_id = obj_num
        if re_pages.search(body):
            pages_obj_id = obj_num
        elif re_page.search(body):
            if obj_num not in page_ids:
                page_ids.append(obj_num)

    for obj_num, full_obj, body in _scan_pdf_indirect_objects(tail_data, cancel_check=cancel_check):
        if re_objstm.search(body[:1024]):
            for inner_id, inner_obj in _extract_objstm_inner_objects(full_obj).items():
                classify_obj(inner_id, inner_obj, inner_obj)
        else:
            classify_obj(obj_num, full_obj, body)

    # Attempt 1: Use surviving Catalog/Pages when present, else synthesize Pages+Catalog
    raw_pdf = out_path + ".raw.pdf"
    try:
        if objects and ((has_catalog and pages_obj_id is not None) or page_ids):
            ver_pages = 0
            used_synth = False
            if has_catalog and pages_obj_id is not None:
                try:
                    _write_raw_pdf(raw_pdf, objects, catalog_id)
                    ver_pages = _try_normalize_pdf(raw_pdf, out_path, cancel_check=cancel_check)
                except Exception:
                    ver_pages = 0

            # Track 5 Fix: If existing Catalog/Pages yielded 0 pages (or lost >50% of surviving /Page objects
            # due to dead <256KB /Kids), force-synthesize a clean flat /Pages + /Catalog tree!
            if page_ids and (ver_pages < 1 or ver_pages < max(1, len(page_ids) // 2)):
                synth_objs = dict(objects)
                max_id = max(synth_objs.keys())
                synth_pages_id = max_id + 1
                synth_catalog_id = max_id + 2
                kids_refs = b" ".join(f"{pid} 0 R".encode() for pid in page_ids)
                for pid in page_ids:
                    patched = re.sub(
                        rb"/Parent\s+\d+\s+\d+\s+R", f"/Parent {synth_pages_id} 0 R".encode(), synth_objs[pid]
                    )
                    synth_objs[pid] = patched
                synth_objs[synth_pages_id] = (
                    f"{synth_pages_id} 0 obj\n<< /Type /Pages /Kids [ ".encode()
                    + kids_refs
                    + f" ] /Count {len(page_ids)} >>\nendobj".encode()
                )
                synth_objs[synth_catalog_id] = (
                    f"{synth_catalog_id} 0 obj\n<< /Type /Catalog /Pages {synth_pages_id} 0 R >>\nendobj".encode()
                )
                try:
                    _write_raw_pdf(raw_pdf, synth_objs, synth_catalog_id)
                    ver2 = _try_normalize_pdf(raw_pdf, out_path, cancel_check=cancel_check)
                    if ver2 > ver_pages:
                        ver_pages = ver2
                        used_synth = True
                except Exception:
                    pass

            if ver_pages >= 1:
                tag = "pdf_synth_pages" if used_synth else "pdf_obj_carving"
                detail = f"pypdf verified OK: {ver_pages} pages ({len(objects)} carved objects)"
                return f"{tag}(objs={len(objects)}, pages={ver_pages})", {
                    "ok": True,
                    "pages": ver_pages,
                    "detail": detail,
                }

        # Attempt 2: Image XObject (/DCTDecode, /FlateDecode, /CCITTFaxDecode, /JPXDecode) & JPEG scan carving
        img_res = _carve_images_to_pdf(objects, tail_data, out_path, cancel_check=cancel_check)
        if img_res is not None:
            return img_res

        if not objects:
            raise UnrecoverableFormatError("Zero intact PDF indirect objects found past encrypted header")
        raise UnrecoverableFormatError("No recoverable PDF page objects or images found past encrypted header")
    finally:
        if os.path.exists(raw_pdf):
            try:
                os.remove(raw_pdf)
            except OSError:
                pass
