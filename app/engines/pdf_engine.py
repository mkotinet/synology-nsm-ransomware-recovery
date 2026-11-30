"""Large PDF (>enc_len) indirect-object carving, xref synthesis, and pypdf verification engine."""

from __future__ import annotations

import os
import re
from typing import Callable
import zlib

from ..harr import JobCancelledError, UnrecoverableFormatError


def _extract_objstm_inner_objects(obj_bytes: bytes) -> dict[int, bytes]:
    """PDF 1.5+ /Type /ObjStm 스트림을 압축 해제하여 은닉된 /Page 및 /Catalog 객체를 복원한다."""
    extracted: dict[int, bytes] = {}
    m_n = re.search(rb"/N\s+(\d+)", obj_bytes)
    m_first = re.search(rb"/First\s+(\d+)", obj_bytes)
    if not m_n or not m_first:
        return extracted
    n_objs = int(m_n.group(1))
    first_off = int(m_first.group(1))

    st_m = re.search(rb"\bstream\r?\n(.*?)\r?\n?endstream\b", obj_bytes, re.DOTALL)
    if not st_m:
        return extracted
    raw_stream = st_m.group(1)
    try:
        dec = zlib.decompress(raw_stream)
    except Exception:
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


def recover_and_verify_pdf(
    src_nsm_path: str,
    out_path: str,
    orig_size: int,
    enc_len: int,
    cancel_check: Callable[[], bool] | None = None,
) -> tuple[str, dict]:
    """Carve surviving indirect PDF objects (including /ObjStm) past enc_len, rebuild xref/trailer, and normalize via pypdf."""
    from pypdf import PdfReader, PdfWriter

    if cancel_check and cancel_check():
        raise JobCancelledError("사용자에 의해 작업이 취소되었습니다.")

    if orig_size <= enc_len:
        raise UnrecoverableFormatError(f"Unrecoverable small PDF: orig_size={orig_size} <= enc_len={enc_len}")

    with open(src_nsm_path, "rb") as src:
        src.seek(enc_len)
        tail_data = src.read(orig_size - enc_len)

    # Extract all surviving `N G obj ... endobj` objects + decompress /ObjStm containers
    obj_pat = re.compile(rb"(\d+)\s+(\d+)\s+obj\b(.*?)\bendobj", re.DOTALL)
    objects: dict[int, bytes] = {}
    has_catalog = False
    catalog_id = 0
    pages_obj_id = None
    page_ids: list[int] = []

    def classify_obj(obj_num: int, full_obj: bytes, body: bytes) -> None:
        nonlocal has_catalog, catalog_id, pages_obj_id
        objects[obj_num] = full_obj
        if b"/Type /Catalog" in body or b"/Type/Catalog" in body:
            has_catalog = True
            catalog_id = obj_num
        if b"/Type /Pages" in body or b"/Type/Pages" in body:
            pages_obj_id = obj_num
        elif b"/Type /Page" in body or b"/Type/Page" in body:
            if b"/Type /Pages" not in body and b"/Type/Pages" not in body:
                if obj_num not in page_ids:
                    page_ids.append(obj_num)

    for m in obj_pat.finditer(tail_data):
        if cancel_check and cancel_check():
            raise JobCancelledError("사용자에 의해 작업이 취소되었습니다.")
        obj_num = int(m.group(1))
        full_obj = m.group(0)
        body = m.group(3)
        if b"/Type /ObjStm" in body or b"/Type/ObjStm" in body:
            for inner_id, inner_obj in _extract_objstm_inner_objects(full_obj).items():
                classify_obj(inner_id, inner_obj, inner_obj)
        else:
            classify_obj(obj_num, full_obj, body)

    if not objects:
        raise UnrecoverableFormatError("Zero intact PDF indirect objects found past encrypted header")

    if not has_catalog or pages_obj_id is None:
        if not page_ids:
            raise UnrecoverableFormatError("No recoverable PDF page objects found past encrypted header")
        # Synthesize Pages and Catalog objects cleanly using high non-colliding IDs
        max_id = max(objects.keys())
        synth_pages_id = max_id + 1
        synth_catalog_id = max_id + 2
        kids_refs = b" ".join(f"{pid} 0 R".encode() for pid in page_ids)
        # Re-parent salvaged pages to synthesized Pages node if needed
        for pid in page_ids:
            patched = re.sub(rb"/Parent\s+\d+\s+\d+\s+R", f"/Parent {synth_pages_id} 0 R".encode(), objects[pid])
            objects[pid] = patched
        objects[synth_pages_id] = (
            f"{synth_pages_id} 0 obj\n<< /Type /Pages /Kids [ ".encode()
            + kids_refs
            + f" ] /Count {len(page_ids)} >>\nendobj".encode()
        )
        objects[synth_catalog_id] = (
            f"{synth_catalog_id} 0 obj\n<< /Type /Catalog /Pages {synth_pages_id} 0 R >>\nendobj".encode()
        )
        catalog_id = synth_catalog_id

    raw_pdf = out_path + ".raw.pdf"
    try:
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

        # Normalize & verify readability via pypdf
        reader = PdfReader(raw_pdf, strict=False)
        page_cnt = len(reader.pages)
        if page_cnt < 1:
            raise RuntimeError("Recovered PDF contains 0 pages")
        writer = PdfWriter()
        for page in reader.pages:
            writer.add_page(page)
        with open(out_path, "wb") as fout:
            writer.write(fout)

        # Confirm final normalized file opens cleanly
        ver_reader = PdfReader(out_path)
        ver_pages = len(ver_reader.pages)
        if ver_pages < 1:
            raise RuntimeError("Final PDF verification failed (0 pages)")
        detail = f"pypdf verified OK: {ver_pages} pages ({len(sorted_ids)} carved objects)"
        return f"pdf_obj_carving(objs={len(sorted_ids)}, pages={ver_pages})", {"ok": True, "pages": ver_pages, "detail": detail}
    finally:
        if os.path.exists(raw_pdf):
            os.remove(raw_pdf)
