"""Nintendo Switch (.xci / .nsp / .nsz / .xcz) forensic recovery & SHA-256 verified repackaging engine."""

from __future__ import annotations

import hashlib
import os
import re
import struct
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import Callable

from ..harr import JobCancelledError, UnrecoverableFormatError


def _check_cancel(cancel_check: Callable[[], bool] | None) -> None:
    if cancel_check and cancel_check():
        raise JobCancelledError("사용자에 의해 작업이 취소되었습니다.")


@dataclass
class _Hfs0Entry:
    name: str
    abs_offset: int
    size: int
    hashed_region_size: int
    sha256_hash: bytes


def _parse_and_verify_hfs0(
    f,
    hfs0_offset: int,
    orig_size: int,
    enc_len: int,
    *,
    require_nca: bool = False,
    verify_hashes: bool = True,
    cancel_check: Callable[[], bool] | None = None,
) -> list[_Hfs0Entry] | None:
    """Parse an HFS0 partition header at hfs0_offset and cryptographically verify every entry's SHA-256."""
    if hfs0_offset < enc_len or hfs0_offset + 16 > orig_size:
        return None
    f.seek(hfs0_offset)
    hdr = f.read(16)
    if len(hdr) != 16 or hdr[:4] != b"HFS0":
        return None
    file_cnt, str_tbl_sz, reserved = struct.unpack_from("<III", hdr, 4)
    if file_cnt == 0 or file_cnt > 256 or str_tbl_sz == 0 or str_tbl_sz > 1_048_576 or reserved != 0:
        return None

    tbl_len = file_cnt * 64
    if hfs0_offset + 16 + tbl_len + str_tbl_sz > orig_size:
        return None
    tbl = f.read(tbl_len)
    str_tbl = f.read(str_tbl_sz)
    if len(tbl) != tbl_len or len(str_tbl) != str_tbl_sz:
        return None

    data_start = hfs0_offset + 16 + tbl_len + str_tbl_sz
    entries: list[_Hfs0Entry] = []
    has_nca = False
    for i in range(file_cnt):
        _check_cancel(cancel_check)
        rel_off, sz, str_off, hash_sz, _res = struct.unpack_from("<QQIIQ", tbl, i * 64)
        sha256_expected = tbl[i * 64 + 32 : i * 64 + 64]
        if str_off >= str_tbl_sz or sz == 0:
            return None
        nul = str_tbl.find(b"\x00", str_off)
        raw_name = str_tbl[str_off : nul if nul != -1 else str_tbl_sz]
        try:
            name = raw_name.decode("ascii")
        except UnicodeDecodeError:
            return None
        if not name or any(ord(ch) < 32 or ord(ch) > 126 for ch in name):
            return None
        abs_off = data_start + rel_off
        if abs_off < enc_len or abs_off + sz > orig_size:
            return None
        if name.lower().endswith(".nca"):
            has_nca = True
        entries.append(_Hfs0Entry(name=name, abs_offset=abs_off, size=sz, hashed_region_size=hash_sz, sha256_hash=sha256_expected))

    if require_nca and not has_nca:
        return None

    if verify_hashes:
        for ent in entries:
            _check_cancel(cancel_check)
            if ent.hashed_region_size > 0 and ent.hashed_region_size <= ent.size:
                f.seek(ent.abs_offset)
                h = hashlib.sha256()
                rem = ent.hashed_region_size
                while rem > 0:
                    ch = f.read(min(1024 * 1024, rem))
                    if not ch:
                        return None
                    h.update(ch)
                    rem -= len(ch)
                if h.digest() != ent.sha256_hash:
                    return None
    return entries


def _write_pfs0_from_slices(
    src_path: str,
    out_path: str,
    slices: list[tuple[str, int, int]],
    cancel_check: Callable[[], bool] | None = None,
) -> dict:
    """Assemble a clean 16-byte-aligned PFS0 (.nsp) from verified (name, abs_offset, size) slices."""
    str_parts: list[bytes] = []
    str_offsets: list[int] = []
    cur_str_off = 0
    for name, _, _ in slices:
        enc_name = name.encode("utf-8") + b"\x00"
        str_offsets.append(cur_str_off)
        str_parts.append(enc_name)
        cur_str_off += len(enc_name)

    raw_str_tbl = b"".join(str_parts)
    base_hdr_len = 16 + len(slices) * 24 + len(raw_str_tbl)
    pad_len = (-base_hdr_len) % 16
    str_tbl = raw_str_tbl + (b"\x00" * pad_len)

    header = bytearray()
    header.extend(b"PFS0")
    header.extend(struct.pack("<III", len(slices), len(str_tbl), 0))
    rel_off = 0
    for idx, (_name, _abs_off, sz) in enumerate(slices):
        header.extend(struct.pack("<QQII", rel_off, sz, str_offsets[idx], 0))
        rel_off += sz
    header.extend(str_tbl)

    with open(src_path, "rb") as src, open(out_path, "wb") as dst:
        dst.write(header)
        for _name, abs_off, sz in slices:
            src.seek(abs_off)
            rem = sz
            while rem > 0:
                _check_cancel(cancel_check)
                ch = src.read(min(4 * 1024 * 1024, rem))
                if not ch:
                    raise RuntimeError("PFS0 재조립 중 원본 읽기 조기 종료")
                dst.write(ch)
                rem -= len(ch)

    # Read-back structural verification
    out_sz = os.path.getsize(out_path)
    expected_total = len(header) + rel_off
    if out_sz != expected_total:
        raise RuntimeError(f"PFS0 출력 크기 불일치 ({out_sz} != {expected_total})")
    with open(out_path, "rb") as vf:
        vhdr = vf.read(16)
        if vhdr[:4] != b"PFS0":
            raise RuntimeError("PFS0 매직 검증 실패")
        vcnt, vstr_sz, _ = struct.unpack_from("<III", vhdr, 4)
        if vcnt != len(slices) or vstr_sz != len(str_tbl):
            raise RuntimeError("PFS0 헤더 엔트리 수 불일치")
    return {"files": len(slices), "data_bytes": rel_off, "total_bytes": out_sz}


def _recover_xci_to_nsp(
    src_nsm_path: str,
    out_path: str,
    orig_size: int,
    enc_len: int,
    cancel_check: Callable[[], bool] | None = None,
) -> tuple[str, dict]:
    """Extract intact HFS0 secure partition from .xci/.xcz with SHA-256 verification and repackage losslessly as .nsp."""
    _check_cancel(cancel_check)
    best_entries: list[_Hfs0Entry] | None = None
    best_total_nca = -1
    found_offset = -1

    with open(src_nsm_path, "rb") as f:
        # 1) Fast path: Root HFS0 at 0xF000 (standard for enc_len <= 0xF000) -> follow 'secure' partition directly
        if enc_len <= 0xF000 and orig_size > 0x10000:
            root_entries = _parse_and_verify_hfs0(
                f, 0xF000, orig_size, enc_len, require_nca=False, verify_hashes=True, cancel_check=cancel_check
            )
            if root_entries:
                for rent in root_entries:
                    if rent.name.lower() == "secure":
                        sec_entries = _parse_and_verify_hfs0(
                            f, rent.abs_offset, orig_size, enc_len, require_nca=True, verify_hashes=True, cancel_check=cancel_check
                        )
                        if sec_entries:
                            best_entries = sec_entries
                            best_total_nca = sum(e.size for e in sec_entries if e.name.lower().endswith(".nca"))
                            found_offset = rent.abs_offset
                            break

        # 2) Direct known secure HFS0 offsets (0x10000, 0xF800000 untrimmed 248MB, 0x1F800000)
        if best_entries is None:
            for cand in (0x10000, 0xF800000, 0x1F800000):
                if cand < enc_len or cand + 64 >= orig_size:
                    continue
                ents = _parse_and_verify_hfs0(
                    f, cand, orig_size, enc_len, require_nca=True, verify_hashes=True, cancel_check=cancel_check
                )
                if ents:
                    nca_sz = sum(e.size for e in ents if e.name.lower().endswith(".nca"))
                    if nca_sz > best_total_nca:
                        best_entries = ents
                        best_total_nca = nca_sz
                        found_offset = cand

        # 3) Aligned 0x200 scan up to 512MB (for trimmed >=1GB XCI where secure starts between 256KB and 512MB)
        if best_entries is None:
            scan_start = max(enc_len, 0x10000)
            scan_start = (scan_start + 0x1FF) & ~0x1FF
            scan_limit = min(orig_size - 64, 512 * 1024 * 1024)
            chunk_sz = 4 * 1024 * 1024
            pos = scan_start
            while pos < scan_limit:
                _check_cancel(cancel_check)
                f.seek(pos)
                buf = f.read(min(chunk_sz + 16, scan_limit - pos))
                if not buf:
                    break
                search_at = 0
                while True:
                    idx = buf.find(b"HFS0", search_at)
                    if idx == -1:
                        break
                    abs_cand = pos + idx
                    if abs_cand % 0x200 == 0:
                        ents = _parse_and_verify_hfs0(
                            f, abs_cand, orig_size, enc_len, require_nca=True, verify_hashes=True, cancel_check=cancel_check
                        )
                        if ents:
                            nca_sz = sum(e.size for e in ents if e.name.lower().endswith(".nca"))
                            if nca_sz > best_total_nca:
                                best_entries = ents
                                best_total_nca = nca_sz
                                found_offset = abs_cand
                    search_at = idx + 4
                if best_entries is not None and best_total_nca > 1024 * 1024:
                    break
                pos += chunk_sz

    if not best_entries:
        raise UnrecoverableFormatError(
            f"XCI 내부에서 SHA-256 무결성이 검증된 secure HFS0 파티션을 찾지 못했습니다 (enc_len={enc_len:,}B)."
        )

    slices = [(e.name, e.abs_offset, e.size) for e in best_entries]
    meta = _write_pfs0_from_slices(src_nsm_path, out_path, slices, cancel_check=cancel_check)
    return f"xci_hfs0_to_nsp({len(slices)}files)", {
        "ok": True,
        "files": len(slices),
        "promoted_ext": ".nsp",
        "hfs0_offset": found_offset,
        "detail": (
            f"XCI secure HFS0(0x{found_offset:X})→NSP(PFS0) 무손실 변환 및 SHA-256 전수 검증 완료 "
            f"({len(slices)}개 파일, {meta['total_bytes']/(1024**2):.1f}MB)"
        ),
    }


def _sha256_file_slice(f, offset: int, size: int, cancel_check: Callable[[], bool] | None = None) -> str:
    f.seek(offset)
    h = hashlib.sha256()
    rem = size
    while rem > 0:
        _check_cancel(cancel_check)
        ch = f.read(min(4 * 1024 * 1024, rem))
        if not ch:
            return ""
        h.update(ch)
        rem -= len(ch)
    return h.hexdigest().lower()


def _parse_cnmt_xml_contents(xml_bytes: bytes) -> list[dict]:
    """Parse Nintendo Switch .cnmt.xml <Content> entries returning [{type, id, size, hash}]."""
    try:
        root = ET.fromstring(xml_bytes)
    except Exception:
        return []
    contents: list[dict] = []
    for elem in root.iter():
        tag = elem.tag.split("}")[-1]
        if tag != "Content":
            continue
        cid = ""
        ctype = ""
        csize = 0
        chash = ""
        for ch in elem:
            ct = ch.tag.split("}")[-1]
            txt = (ch.text or "").strip()
            if ct == "Id":
                cid = txt.lower()
            elif ct == "Type":
                ctype = txt
            elif ct == "Size":
                try:
                    csize = int(txt)
                except ValueError:
                    csize = 0
            elif ct == "Hash":
                chash = txt.lower()
        if cid and csize > 0 and len(chash) == 64:
            contents.append({"type": ctype, "id": cid, "size": csize, "hash": chash})
    return contents


def _recover_nsp(
    src_nsm_path: str,
    out_path: str,
    orig_size: int,
    enc_len: int,
    cancel_check: Callable[[], bool] | None = None,
) -> tuple[str, dict]:
    """Recover intact or metadata-first .nsp (PFS0) when all required NCAs survive >= enc_len and match cnmt SHA-256."""
    _check_cancel(cancel_check)

    with open(src_nsm_path, "rb") as f:
        # 1) Intact PFS0 at offset 0 (when enc_len == 0 or already plaintext)
        hdr = f.read(16)
        if hdr[:4] == b"PFS0":
            fcnt, str_sz, _res = struct.unpack_from("<III", hdr, 4)
            if 1 <= fcnt <= 256 and 1 <= str_sz <= 1_048_576 and 16 + fcnt * 24 + str_sz < orig_size:
                tbl = f.read(fcnt * 24)
                stbl = f.read(str_sz)
                dstart = 16 + fcnt * 24 + str_sz
                slices = []
                valid = True
                for i in range(fcnt):
                    roff, sz, soff, _ = struct.unpack_from("<QQII", tbl, i * 24)
                    nul = stbl.find(b"\x00", soff)
                    nm = stbl[soff : nul if nul != -1 else str_sz].decode("utf-8", errors="ignore")
                    if not nm or dstart + roff + sz > orig_size:
                        valid = False
                        break
                    slices.append((nm, dstart + roff, sz))
                if valid and slices:
                    meta = _write_pfs0_from_slices(src_nsm_path, out_path, slices, cancel_check=cancel_check)
                    return f"nsp_pfs0_direct({len(slices)}files)", {
                        "ok": True,
                        "files": len(slices),
                        "detail": f"NSP PFS0 무손상 직접 복구 ({len(slices)}개 파일, {meta['total_bytes']/(1024**2):.1f}MB)",
                    }

        # 2) Scan head-after-enc_len (up to 4MB) and tail (up to 2MB) for intact .cnmt.xml, .tik, .cert
        scan_regions: list[tuple[int, bytes]] = []
        head_len = min(4 * 1024 * 1024, max(0, orig_size - enc_len))
        if head_len > 64:
            f.seek(enc_len)
            scan_regions.append((enc_len, f.read(head_len)))
        tail_start = max(enc_len + head_len, orig_size - 2 * 1024 * 1024)
        if orig_size > tail_start + 64:
            f.seek(tail_start)
            scan_regions.append((tail_start, f.read(orig_size - tail_start)))

        cnmt_xml_slices: list[tuple[int, int, list[dict]]] = []
        tik_slices: list[tuple[int, int]] = []
        cert_slices: list[tuple[int, int]] = []
        xml_re = re.compile(rb"(?:<\?xml[^>]*>\s*)?<ContentMeta\b.*?</ContentMeta>", re.DOTALL)

        for base_off, blob in scan_regions:
            _check_cancel(cancel_check)
            for m in xml_re.finditer(blob):
                contents = _parse_cnmt_xml_contents(m.group(0))
                if contents:
                    cnmt_xml_slices.append((base_off + m.start(), len(m.group(0)), contents))

            # Locate .tik (0x2C0 bytes) and .cert (0x700 bytes) via Root-CA00000003 signature at +0x140
            spos = 0
            while True:
                idx = blob.find(b"Root-CA00000003", spos)
                if idx == -1:
                    break
                spos = idx + 15
                if idx >= 0x140:
                    abs_s = base_off + idx - 0x140
                    if blob[idx : idx + 18].startswith(b"Root-CA00000003-XS"):
                        if abs_s >= enc_len and abs_s + 0x2C0 <= orig_size:
                            tik_slices.append((abs_s, 0x2C0))
                    elif blob[idx : idx + 18].startswith(b"Root-CA00000003-CP"):
                        if abs_s >= enc_len and abs_s + 0x700 <= orig_size:
                            cert_slices.append((abs_s, 0x700))

        if not cnmt_xml_slices:
            raise UnrecoverableFormatError(
                f"NSP 선두 PFS0 헤더 및 첫 NCA가 암호화 구간({enc_len:,}B) 안에 잠겨 있고 복구 가능한 .cnmt.xml 메타데이터가 없습니다."
            )

        # 3) Try backward-packed & boundary-aligned SHA-256 verification of EVERY <Content> NCA in .cnmt.xml!
        for xml_off, xml_len, contents in cnmt_xml_slices:
            _check_cancel(cancel_check)
            total_nca_bytes = sum(c["size"] for c in contents)
            if total_nca_bytes <= 0 or total_nca_bytes > orig_size - enc_len:
                continue

            # Candidate base start offsets for packed NCAs:
            # a) Packed ending right at orig_size
            # b) Packed ending right at xml_off (when .cnmt.xml sits at tail)
            # c) Packed starting right after xml/tik/cert end (with 0 / 16B / 512B alignment)
            cand_ends = [orig_size, xml_off]
            for ts, tl in tik_slices:
                cand_ends.append(ts)
            for cs, cl in cert_slices:
                cand_ends.append(cs)

            located: list[tuple[str, int, int]] = []
            remaining_contents = list(contents)

            # Fast backward greedy matching from known end boundaries (handles any order of NCAs!)
            def _match_from_end(end_pos: int, rem_list: list[dict], acc: list[tuple[str, int, int]]) -> bool:
                if not rem_list:
                    return True
                for idx_c, c in enumerate(rem_list):
                    _check_cancel(cancel_check)
                    st = end_pos - c["size"]
                    if st < enc_len:
                        continue
                    if _sha256_file_slice(f, st, c["size"], cancel_check=cancel_check) == c["hash"]:
                        acc.append((f"{c['id']}.nca", st, c["size"]))
                        next_rem = rem_list[:idx_c] + rem_list[idx_c + 1 :]
                        if _match_from_end(st, next_rem, acc):
                            return True
                        acc.pop()
                return False

            matched_ok = False
            for end_p in dict.fromkeys(cand_ends):
                if end_p - total_nca_bytes < enc_len:
                    continue
                located.clear()
                if _match_from_end(end_p, remaining_contents, located):
                    matched_ok = True
                    break

            if not matched_ok:
                # Forward match starting right after xml_off + xml_len (and 16B/32B aligned)
                xml_end = xml_off + xml_len
                cand_starts = [xml_end, (xml_end + 15) & ~15, (xml_end + 31) & ~31]
                for ts, tl in tik_slices:
                    cand_starts.extend([ts + tl, (ts + tl + 15) & ~15])
                for cs, cl in cert_slices:
                    cand_starts.extend([cs + cl, (cs + cl + 15) & ~15])

                def _match_from_start(start_pos: int, rem_list: list[dict], acc: list[tuple[str, int, int]]) -> bool:
                    if not rem_list:
                        return True
                    for idx_c, c in enumerate(rem_list):
                        _check_cancel(cancel_check)
                        if start_pos < enc_len or start_pos + c["size"] > orig_size:
                            continue
                        if _sha256_file_slice(f, start_pos, c["size"], cancel_check=cancel_check) == c["hash"]:
                            acc.append((f"{c['id']}.nca", start_pos, c["size"]))
                            next_rem = rem_list[:idx_c] + rem_list[idx_c + 1 :]
                            if _match_from_start(start_pos + c["size"], next_rem, acc):
                                return True
                            acc.pop()
                    return False

                for st_p in dict.fromkeys(cand_starts):
                    if st_p < enc_len or st_p + total_nca_bytes > orig_size:
                        continue
                    located.clear()
                    if _match_from_start(st_p, remaining_contents, located):
                        matched_ok = True
                        break

            if matched_ok and len(located) == len(contents):
                final_slices: list[tuple[str, int, int]] = []
                # Include surviving metadata files alongside verified NCAs
                final_slices.append((f"{contents[0]['id']}.cnmt.xml", xml_off, xml_len))
                if tik_slices:
                    final_slices.append(("title.tik", tik_slices[0][0], tik_slices[0][1]))
                if cert_slices:
                    final_slices.append(("title.cert", cert_slices[0][0], cert_slices[0][1]))
                final_slices.extend(sorted(located, key=lambda x: x[1]))
                meta = _write_pfs0_from_slices(src_nsm_path, out_path, final_slices, cancel_check=cancel_check)
                return f"nsp_cnmt_reassembled({len(located)}ncas)", {
                    "ok": True,
                    "files": len(final_slices),
                    "detail": (
                        f"NSP PFS0 재조립 및 .cnmt.xml 기반 NCA {len(located)}개 SHA-256 100% 검증 완료 "
                        f"({meta['total_bytes']/(1024**2):.1f}MB)"
                    ),
                }

    raise UnrecoverableFormatError(
        f"NSP 내 핵심 NCA 파일 일부가 암호화 구간(0..{enc_len:,}B)과 겹쳐 SHA-256 무결성 검증을 통과하지 못했습니다 (원본 재다운로드 권장)."
    )


def recover_and_verify_nintendo(
    src_nsm_path: str,
    out_path: str,
    orig_size: int,
    enc_len: int,
    orig_ext: str = "",
    cancel_check: Callable[[], bool] | None = None,
) -> tuple[str, dict]:
    """Dispatch Nintendo Switch (.xci/.xcz/.nsp/.nsz) forensic recovery."""
    _check_cancel(cancel_check)
    ext_l = (orig_ext or os.path.splitext(out_path)[1]).lower()
    if ext_l in (".xci", ".xcz"):
        return _recover_xci_to_nsp(src_nsm_path, out_path, orig_size, enc_len, cancel_check=cancel_check)
    if ext_l in (".nsp", ".nsz"):
        return _recover_nsp(src_nsm_path, out_path, orig_size, enc_len, cancel_check=cancel_check)
    raise UnrecoverableFormatError(f"미지원 닌텐도 포맷: {ext_l}")
