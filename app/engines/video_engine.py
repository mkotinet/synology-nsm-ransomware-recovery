"""Video structural recovery & multi-point FFmpeg verification engine (MP4, MOV, MKV, AVI, TS)."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
import shutil
import struct
import subprocess
from pathlib import Path
from typing import Callable


def _box(btype: bytes, payload: bytes) -> bytes:
    sz = 8 + len(payload)
    if sz <= 0xFFFFFFFF:
        return struct.pack(">I4s", sz, btype) + payload
    return struct.pack(">I4sQ", 1, btype, 16 + len(payload)) + payload


def _fullbox(btype: bytes, ver: int, flags: int, payload: bytes) -> bytes:
    return _box(btype, struct.pack(">I", (ver << 24) | (flags & 0xFFFFFF)) + payload)


def _make_mvhd(timescale: int, duration: int, next_track_id: int = 3) -> bytes:
    payload = struct.pack(">IIII", 0, 0, timescale, duration)
    payload += struct.pack(">IH", 0x00010000, 0x0100) + b"\x00" * 10
    payload += struct.pack(">9I", 0x00010000, 0, 0, 0, 0x00010000, 0, 0, 0, 0x40000000)
    payload += b"\x00" * 24 + struct.pack(">I", next_track_id)
    return _fullbox(b"mvhd", 0, 0, payload)


def _make_tkhd(track_id: int, duration: int, width: int, height: int) -> bytes:
    payload = struct.pack(">IIIII", 0, 0, track_id, 0, duration) + b"\x00" * 8
    payload += struct.pack(">HHHH", 0, 0, 0, 0)
    payload += struct.pack(">9I", 0x00010000, 0, 0, 0, 0x00010000, 0, 0, 0, 0x40000000)
    payload += struct.pack(">II", width << 16, height << 16)
    return _fullbox(b"tkhd", 0, 3, payload)


def _make_mdhd(timescale: int, duration: int, lang: int = 0x55C4) -> bytes:
    return _fullbox(b"mdhd", 0, 0, struct.pack(">IIIIHH", 0, 0, timescale, duration, lang, 0))


def _make_hdlr(subtype: bytes, name: bytes = b"VideoHandler\x00") -> bytes:
    return _fullbox(b"hdlr", 0, 0, struct.pack(">I4sIII", 0, subtype, 0, 0, 0) + name)


def _make_vmhd() -> bytes:
    return _fullbox(b"vmhd", 0, 1, struct.pack(">HHHH", 0, 0, 0, 0))


def _make_dinf() -> bytes:
    url_box = _fullbox(b"url ", 0, 1, b"")
    dref_box = _fullbox(b"dref", 0, 0, struct.pack(">I", 1) + url_box)
    return _box(b"dinf", dref_box)


def _make_stsd_avc1(width: int, height: int, avcc_box: bytes) -> bytes:
    # ISO/IEC 14496-12 VisualSampleEntry exact 18-byte block (>HHIIIH)
    entry_payload = (
        b"\x00" * 6
        + struct.pack(">H", 1)
        + b"\x00" * 16
        + struct.pack(">HHIIIH", width, height, 0x00480000, 0x00480000, 0, 1)
        + b"\x00" * 32
        + struct.pack(">Hh", 0x0018, -1)
        + avcc_box
    )
    return _fullbox(b"stsd", 0, 0, struct.pack(">I", 1) + _box(b"avc1", entry_payload))


def _make_avcc_from_sps_pps(sps: bytes, pps: bytes) -> bytes:
    payload = bytes([1, sps[1], sps[2], sps[3], 0xFF, 0xE1])
    payload += struct.pack(">H", len(sps)) + sps
    payload += bytes([1]) + struct.pack(">H", len(pps)) + pps
    return _box(b"avcC", payload)


def _make_stts(entries) -> bytes:
    payload = struct.pack(">I", len(entries))
    for cnt, dur in entries:
        payload += struct.pack(">II", cnt, dur)
    return _fullbox(b"stts", 0, 0, payload)


def _make_stss(keyframes) -> bytes:
    payload = struct.pack(">I", len(keyframes)) + struct.pack(f">{len(keyframes)}I", *keyframes)
    return _fullbox(b"stss", 0, 0, payload)


def _make_stsc(entries) -> bytes:
    payload = struct.pack(">I", len(entries))
    for fc, spc, sdi in entries:
        payload += struct.pack(">III", fc, spc, sdi)
    return _fullbox(b"stsc", 0, 0, payload)


def _make_stsz(sizes, fixed: int = 0) -> bytes:
    if fixed > 0:
        return _fullbox(b"stsz", 0, 0, struct.pack(">II", fixed, len(sizes)))
    payload = struct.pack(">II", 0, len(sizes)) + struct.pack(f">{len(sizes)}I", *sizes)
    return _fullbox(b"stsz", 0, 0, payload)


def _make_co64(offs) -> bytes:
    return _fullbox(b"co64", 0, 0, struct.pack(">I", len(offs)) + struct.pack(f">{len(offs)}Q", *offs))


def _make_stco(offs) -> bytes:
    if offs and max(offs) > 0xFFFFFFFF:
        return _make_co64(offs)
    return _fullbox(b"stco", 0, 0, struct.pack(">I", len(offs)) + struct.pack(f">{len(offs)}I", *offs))


def _iter_mp4_boxes(buf: bytes, start: int = 0, end: int | None = None):
    if end is None:
        end = len(buf)
    p = start
    while p + 8 <= end:
        bsz = struct.unpack(">I", buf[p:p + 4])[0]
        btp = buf[p + 4:p + 8]
        hdr = 8
        if bsz == 1 and p + 16 <= end:
            bsz = struct.unpack(">Q", buf[p + 8:p + 16])[0]
            hdr = 16
        elif bsz == 0:
            bsz = end - p
        if bsz < hdr or p + bsz > end:
            break
        yield btp, p, p + hdr, p + bsz
        p += bsz


def _shift_stco_box(trak_buf: bytes, delta: int) -> bytes:
    """Shift chunk offsets in stco/co64 recursively, auto-promoting stco -> co64 past 4GB."""
    containers = {b"trak", b"mdia", b"minf", b"stbl"}

    def rebuild(buf: bytes) -> bytes:
        out = bytearray()
        p = 0
        end = len(buf)
        while p + 8 <= end:
            bsz = struct.unpack(">I", buf[p:p + 4])[0]
            btp = buf[p + 4:p + 8]
            hdr = 8
            if bsz == 1 and p + 16 <= end:
                bsz = struct.unpack(">Q", buf[p + 8:p + 16])[0]
                hdr = 16
            elif bsz == 0:
                bsz = end - p
            if bsz < hdr or p + bsz > end:
                out.extend(buf[p:end])
                break
            payload = buf[p + hdr:p + bsz]
            if btp in containers:
                new_payload = rebuild(payload)
                out.extend(_box(btp, new_payload))
            elif btp == b"stco" and len(payload) >= 8:
                cnt = struct.unpack(">I", payload[4:8])[0]
                offs = [struct.unpack(">I", payload[8 + i * 4:12 + i * 4])[0] + delta for i in range(cnt)]
                out.extend(_make_stco(offs))
            elif btp == b"co64" and len(payload) >= 8:
                cnt = struct.unpack(">I", payload[4:8])[0]
                offs = [struct.unpack(">Q", payload[8 + i * 8:16 + i * 8])[0] + delta for i in range(cnt)]
                out.extend(_make_co64(offs))
            else:
                out.extend(buf[p:p + bsz])
            p += bsz
        return bytes(out)

    return rebuild(trak_buf)


def _parse_trak_timing_and_stco(trak_buf: bytes) -> dict:
    ts = dur = 0
    offs: list[int] = []
    stsc: list[tuple[int, int, int]] = []
    stsz: list[int] = []
    stts: list[tuple[int, int]] = []
    stss: list[int] = []

    def walk(start: int, end: int):
        nonlocal ts, dur
        for btp, p, h, b_end in _iter_mp4_boxes(trak_buf, start, end):
            if btp in (b"trak", b"mdia", b"minf", b"stbl"):
                walk(h, b_end)
            elif btp == b"mdhd":
                ver = trak_buf[h]
                if ver == 0:
                    ts, dur = struct.unpack(">II", trak_buf[h + 12:h + 20])
                else:
                    ts = struct.unpack(">I", trak_buf[h + 20:h + 24])[0]
                    dur = struct.unpack(">Q", trak_buf[h + 24:h + 32])[0]
            elif btp == b"stts":
                cnt = struct.unpack(">I", trak_buf[h + 4:h + 8])[0]
                stts.extend(struct.unpack(">II", trak_buf[h + 8 + i * 8:h + 16 + i * 8]) for i in range(cnt))
            elif btp == b"stss":
                cnt = struct.unpack(">I", trak_buf[h + 4:h + 8])[0]
                stss.extend(struct.unpack(f">{cnt}I", trak_buf[h + 8:h + 8 + 4 * cnt]))
            elif btp == b"stsc":
                cnt = struct.unpack(">I", trak_buf[h + 4:h + 8])[0]
                stsc.extend(struct.unpack(">III", trak_buf[h + 8 + i * 12:h + 20 + i * 12]) for i in range(cnt))
            elif btp == b"stsz":
                fixed_sz, cnt = struct.unpack(">II", trak_buf[h + 4:h + 12])
                if fixed_sz == 0:
                    stsz.extend(struct.unpack(f">{cnt}I", trak_buf[h + 12:h + 12 + 4 * cnt]))
                else:
                    stsz.extend([fixed_sz] * cnt)
            elif btp == b"stco":
                cnt = struct.unpack(">I", trak_buf[h + 4:h + 8])[0]
                offs.extend(struct.unpack(f">{cnt}I", trak_buf[h + 8:h + 8 + 4 * cnt]))
            elif btp == b"co64":
                cnt = struct.unpack(">I", trak_buf[h + 4:h + 8])[0]
                offs.extend(struct.unpack(f">{cnt}Q", trak_buf[h + 8:h + 8 + 8 * cnt]))

    walk(0, len(trak_buf))
    return {"ts": ts, "dur": dur, "stco": offs, "stsc": stsc, "stsz": stsz, "stts": stts, "stss": stss}


def _find_tail_moov(f, osize: int, enclen: int):
    read_sz = min(32 * 1024 * 1024, max(0, osize - enclen))
    if read_sz < 16:
        raise ValueError("File too small for tail moov search")
    f.seek(osize - read_sz)
    tb = f.read(read_sz)
    search_end = len(tb)
    while True:
        idx = tb.rfind(b"moov", 0, search_end)
        if idx < 4:
            raise ValueError("Tail moov box not found")
        mp = idx - 4
        bsz = struct.unpack(">I", tb[mp:mp + 4])[0]
        if mp + bsz == len(tb) or (
            mp + bsz + 8 <= len(tb) and tb[mp + bsz + 4:mp + bsz + 8] in (b"free", b"skip", b"wide", b"uuid")
        ):
            moov_off = osize - read_sz + mp
            return moov_off, tb[mp:mp + bsz], tb[mp:]
        search_end = idx


def _get_samples_in_chunks(stsc, stsz, stco, max_off: int | None = None, max_samples: int | None = None):
    vcc = len(stco)
    s_idx = 1
    out = []
    for si, (fc, spc, _) in enumerate(stsc):
        nfc = stsc[si + 1][0] if si + 1 < len(stsc) else (vcc + 1)
        for c1 in range(fc, min(nfc, vcc + 1)):
            cp = stco[c1 - 1]
            if max_off is not None and cp >= max_off and s_idx > 1:
                return out
            for _ in range(spc):
                if max_samples is not None and s_idx > max_samples:
                    return out
                ssz = stsz[s_idx - 1]
                out.append((s_idx, cp, ssz))
                cp += ssz
                s_idx += 1
    return out


def _sample_pts_sec(stts, ts: int, sample_1based: int) -> float:
    if not ts:
        return 0.0
    rem = sample_1based - 1
    ticks = 0
    for cnt, dur in stts:
        if rem <= cnt:
            ticks += rem * dur
            break
        ticks += cnt * dur
        rem -= cnt
    return ticks / ts


def _copy_range(src, dst, length: int):
    buf_sz = 8 * 1024 * 1024
    rem = length
    while rem > 0:
        chunk = src.read(min(buf_sz, rem))
        if not chunk:
            break
        dst.write(chunk)
        rem -= len(chunk)


def _build_filler_nal(size: int) -> bytes:
    if size <= 4:
        return b"\x00" * size
    if size == 5:
        return struct.pack(">I", 1) + b"\x0C"
    return struct.pack(">I", size - 4) + b"\x0C" + b"\xFF" * (size - 5)


def _recover_tail_moov(src_path: str, tmp_out: str, osize: int, enclen: int) -> str:
    with open(src_path, "rb") as src:
        moov_off, moov, _ = _find_tail_moov(src, osize, enclen)
        traks = []
        for btp, p, _, b_end in _iter_mp4_boxes(moov, 8, len(moov)):
            if btp == b"trak":
                traks.append(_parse_trak_timing_and_stco(moov[p:b_end]))
        if not traks:
            raise ValueError("No tracks inside tail moov")
        v_tr = next((t for t in traks if t["stss"]), traks[0])
        other_trs = [t for t in traks if t is not v_tr]

        all_ch = [c for t in traks for c in t["stco"] if c > 0]
        if not all_ch:
            raise ValueError("Empty stco offsets in tail moov")
        min_off = min(all_ch)
        if min_off < 24:
            raise ValueError(f"Unexpected min chunk off {min_off} < 24")

        v_corrupt = [x for x in _get_samples_in_chunks(v_tr["stsc"], v_tr["stsz"], v_tr["stco"], max_off=enclen) if x[1] < enclen]
        o_corrupt = []
        for ot in other_trs:
            o_corrupt.extend(x for x in _get_samples_in_chunks(ot["stsc"], ot["stsz"], ot["stco"], max_off=enclen) if x[1] < enclen)

        mdat_hdr_sz = 16 if (moov_off - (min_off - 16)) > 0xFFFFFFFF else 8
        mdat_start = min_off - mdat_hdr_sz
        mdat_total = moov_off - mdat_start
        ftyp_payload = b"isom\x00\x00\x02\x00isomiso2avc1mp41" if mdat_hdr_sz == 16 else b"isom\x00\x00\x02\x00isomavc1mp41"
        ftyp = _box(b"ftyp", ftyp_payload)
        if len(ftyp) > mdat_start:
            ftyp = _box(b"ftyp", b"isom\x00\x00\x02\x00isommp41")
        pad_len = mdat_start - len(ftyp)
        if pad_len == 0:
            pad = b""
        elif pad_len >= 8:
            pad = _box(b"free", b"\x00" * (pad_len - 8))
        else:
            ftyp = _box(b"ftyp", ftyp[8:] + b"\x00" * pad_len)
            pad = b""
        mdat_hdr = struct.pack(">I4sQ", 1, b"mdat", mdat_total) if mdat_hdr_sz == 16 else struct.pack(">I4s", mdat_total, b"mdat")
        prefix = ftyp + pad + mdat_hdr
        if len(prefix) != min_off:
            raise RuntimeError(f"Prefix size mismatch: {len(prefix)} != {min_off}")

        if len(v_corrupt) == 1 and len(o_corrupt) == 0 and v_corrupt[0][1] == min_off:
            _, _, s0_sz = v_corrupt[0]
            kfs = v_tr["stss"]
            max_kf_scan = min(len(kfs), 50)
            max_s = kfs[max_kf_scan - 1] if max_kf_scan else 1
            cand = []
            for s_idx, cp, ssz in _get_samples_in_chunks(v_tr["stsc"], v_tr["stsz"], v_tr["stco"], max_samples=max_s):
                if s_idx > 1 and s_idx in kfs[:max_kf_scan] and cp >= enclen:
                    rem = s0_sz - ssz
                    if rem == 0 or rem >= 5:
                        cand.append((ssz, s_idx, cp))
            cand.sort()
            if cand:
                kf_sz, kf_idx, kf_off = cand[0]
                src.seek(kf_off)
                kf_bytes = src.read(kf_sz)
                patch_s0 = kf_bytes + _build_filler_nal(s0_sz - kf_sz)
                mode = f"tail_moov_clean_idr(kf={kf_idx})"
            else:
                patch_s0 = _build_filler_nal(s0_sz)
                mode = "tail_moov_filler_s0"

            with open(tmp_out, "wb") as dst:
                dst.write(prefix)
                dst.write(patch_s0)
                resume_off = min_off + s0_sz
                if resume_off < enclen:
                    dst.write(b"\x00" * (enclen - resume_off))
                    resume_off = enclen
                src.seek(resume_off)
                _copy_range(src, dst, osize - resume_off)
            return mode

        # Multi-sample encrypted header -> trim cleanly past enclen at first clean keyframe
        last_bad_a_t = 0.0
        for ot in other_trs:
            ac = [x for x in _get_samples_in_chunks(ot["stsc"], ot["stsz"], ot["stco"], max_off=enclen) if x[1] < enclen]
            if ac and ot["stts"] and ot["ts"]:
                last_bad_a_t = max(last_bad_a_t, _sample_pts_sec(ot["stts"], ot["ts"], ac[-1][0] + 1))

        first_clean_kf = None
        if v_tr["stss"]:
            v_all_kfs = set(v_tr["stss"])
            lim_s = v_tr["stss"][min(20, len(v_tr["stss"]) - 1)]
            for s_idx, cp, _ in _get_samples_in_chunks(v_tr["stsc"], v_tr["stsz"], v_tr["stco"], max_samples=lim_s):
                if s_idx in v_all_kfs and cp >= enclen:
                    t_sec = _sample_pts_sec(v_tr["stts"], v_tr["ts"], s_idx)
                    if t_sec >= last_bad_a_t:
                        first_clean_kf = (s_idx, cp, t_sec)
                        break

        raw_tmp = tmp_out + ".raw.mp4"
        try:
            with open(raw_tmp, "wb") as dst:
                dst.write(prefix)
                if enclen > min_off:
                    dst.write(b"\x00" * (enclen - min_off))
                    src.seek(enclen)
                    _copy_range(src, dst, osize - enclen)
                else:
                    src.seek(min_off)
                    _copy_range(src, dst, osize - min_off)

            if first_clean_kf is not None:
                ss_t = first_clean_kf[2] + 0.015
                r = subprocess.run(
                    ["ffmpeg", "-y", "-v", "error", "-ss", f"{ss_t:.6f}", "-i", raw_tmp,
                     "-c", "copy", "-avoid_negative_ts", "make_zero", "-movflags", "+faststart", "-f", "mp4", tmp_out],
                    capture_output=True, text=True, timeout=600,
                )
                if r.returncode == 0 and os.path.exists(tmp_out) and os.path.getsize(tmp_out) > 0:
                    return f"tail_moov_clean_trim(ss={first_clean_kf[2]:.2f}s)"
            shutil.move(raw_tmp, tmp_out)
            return "tail_moov_zero_head"
        finally:
            if os.path.exists(raw_tmp):
                os.remove(raw_tmp)


def _scan_keyframes_in_mdat(f, stsc_entries, stsz_list, stco_list) -> list[int]:
    kfs = []
    s_idx = 0
    num_chunks = len(stco_list)
    total = len(stsz_list)
    buf_start = -1
    buf_data = b""
    BUF_CAP = 4 * 1024 * 1024

    def read_at(off: int, ln: int) -> bytes:
        nonlocal buf_start, buf_data
        if buf_start <= off and off + ln <= buf_start + len(buf_data):
            rel = off - buf_start
            return buf_data[rel:rel + ln]
        f.seek(off)
        buf_start = off
        buf_data = f.read(max(BUF_CAP, ln))
        return buf_data[:ln]

    for si, (fc, spc, _) in enumerate(stsc_entries):
        nfc = stsc_entries[si + 1][0] if si + 1 < len(stsc_entries) else (num_chunks + 1)
        for c1 in range(fc, min(nfc, num_chunks + 1)):
            cur = stco_list[c1 - 1]
            for _ in range(spc):
                if s_idx >= total:
                    return kfs
                ssz = stsz_list[s_idx]
                buf = read_at(cur, min(ssz, 1536))
                pos = 0
                is_idr = False
                while pos + 5 <= len(buf):
                    nl = struct.unpack(">I", buf[pos:pos + 4])[0]
                    nt = buf[pos + 4] & 0x1F
                    if nt == 5:
                        is_idr = True
                        break
                    if nl <= 0 or pos + 4 + nl > len(buf):
                        break
                    pos += 4 + nl
                if is_idr:
                    kfs.append(s_idx + 1)
                cur += ssz
                s_idx += 1
    return kfs


def _parse_sps_wh(sps: bytes) -> tuple[int, int]:
    rbsp = bytearray()
    i = 1
    while i < len(sps):
        if i + 2 < len(sps) and sps[i:i + 3] == b"\x00\x00\x03":
            rbsp.extend(b"\x00\x00")
            i += 3
        else:
            rbsp.append(sps[i])
            i += 1

    class _BR:
        def __init__(self, d: bytes):
            self.d = d
            self.p = 0

        def u(self, n: int) -> int:
            v = 0
            for _ in range(n):
                b = (self.d[self.p >> 3] >> (7 - (self.p & 7))) & 1
                v = (v << 1) | b
                self.p += 1
            return v

        def ue(self) -> int:
            z = 0
            while self.u(1) == 0:
                z += 1
            return ((1 << z) - 1) + self.u(z)

        def se(self) -> int:
            v = self.ue()
            return (v + 1) // 2 if (v & 1) else -(v // 2)

    br = _BR(bytes(rbsp))
    prof = br.u(8)
    _ = br.u(8)
    _ = br.u(8)
    _ = br.ue()
    if prof in (100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134):
        chroma = br.ue()
        if chroma == 3:
            br.u(1)
        br.ue()
        br.ue()
        br.u(1)
        if br.u(1):
            for idx in range(8 if chroma != 3 else 12):
                if br.u(1):
                    cnt = 16 if idx < 6 else 64
                    ls = ns = 8
                    for _ in range(cnt):
                        if ns != 0:
                            ns = (ls + br.se() + 256) % 256
                        ls = ls if ns == 0 else ns
    br.ue()
    poc = br.ue()
    if poc == 0:
        br.ue()
    elif poc == 1:
        br.u(1)
        br.se()
        br.se()
        for _ in range(br.ue()):
            br.se()
    br.ue()
    br.u(1)
    mbw = br.ue() + 1
    mbh = br.ue() + 1
    fmo = br.u(1)
    if not fmo:
        br.u(1)
    br.u(1)
    w = mbw * 16
    h = mbh * 16 * (2 - fmo)
    if br.u(1):
        cl, cr, ct, cb = br.ue(), br.ue(), br.ue(), br.ue()
        w -= 2 * (cl + cr)
        h -= 2 * (ct + cb)
    return w, h


def extract_avcc_from_mp4_head(head_bytes: bytes) -> tuple[bytes, int, int] | None:
    """Extract avcC box + width + height from an intact MP4/MOV header buffer (local sibling or remote range)."""
    idx = head_bytes.find(b"avcC")
    if idx < 4:
        return None
    bsz = struct.unpack(">I", head_bytes[idx - 4:idx])[0]
    if bsz < 15 or idx - 4 + bsz > len(head_bytes):
        return None
    avcc_box = head_bytes[idx - 4:idx - 4 + bsz]
    # Parse SPS inside avcC payload (offset 8+6=14 in avcC box)
    sps_cnt = avcc_box[8 + 5] & 0x1F
    if sps_cnt < 1 or len(avcc_box) < 16:
        return None
    sps_len = struct.unpack(">H", avcc_box[14:16])[0]
    if 16 + sps_len > len(avcc_box):
        return None
    sps = avcc_box[16:16 + sps_len]
    w, h = _parse_sps_wh(sps)
    return avcc_box, w, h


def find_sibling_avcc(src_path: str, sibling_bytes: bytes | None = None) -> tuple[bytes, int, int] | None:
    """Find intact avcC box from caller-supplied sibling bytes or same directory MP4/MOV siblings."""
    if sibling_bytes:
        parsed = extract_avcc_from_mp4_head(sibling_bytes)
        if parsed:
            return parsed

    parent = Path(src_path).parent
    if not parent.is_dir():
        return None
    try:
        for entry in sorted(parent.iterdir()):
            if entry.is_file() and entry.suffix.lower() in (".mp4", ".mov", ".m4v") and entry.stat().st_size > 2048:
                with open(entry, "rb") as f:
                    head = f.read(min(2 * 1024 * 1024, entry.stat().st_size))
                parsed = extract_avcc_from_mp4_head(head)
                if parsed:
                    return parsed
    except Exception:
        pass
    return None


def _recover_faststart_with_avcc(src_path: str, tmp_out: str, osize: int, enclen: int, avcc_box: bytes, width: int, height: int) -> str:
    with open(src_path, "rb") as f:
        f.seek(enclen)
        head_rd = min(16 * 1024 * 1024, max(0, osize - enclen))
        hb = f.read(head_rd)
        mdat_idx = hb.find(b"mdat")
        if mdat_idx < 4:
            raise ValueError("mdat not found in faststart head")
        orig_mdat_off = enclen + mdat_idx - 4

        ctts_pos = hb.find(b"ctts")
        ctts_box = b""
        if 4 <= ctts_pos < mdat_idx:
            ctts_p = ctts_pos - 4
            ctts_sz = struct.unpack(">I", hb[ctts_p:ctts_p + 4])[0]
            ctts_box = hb[ctts_p:ctts_p + ctts_sz]

        stsc_p = hb.find(b"stsc") - 4
        stsc_sz = struct.unpack(">I", hb[stsc_p:stsc_p + 4])[0]
        stsc_box = hb[stsc_p:stsc_p + stsc_sz]
        stsc_cnt = struct.unpack(">I", hb[stsc_p + 12:stsc_p + 16])[0]
        stsc_entries = [struct.unpack(">III", hb[stsc_p + 16 + k * 12:stsc_p + 28 + k * 12]) for k in range(stsc_cnt)]

        stsz_p = hb.find(b"stsz") - 4
        stsz_sz = struct.unpack(">I", hb[stsz_p:stsz_p + 4])[0]
        stsz_box = hb[stsz_p:stsz_p + stsz_sz]
        _, vsamp = struct.unpack(">II", hb[stsz_p + 12:stsz_p + 20])
        stsz_list = list(struct.unpack(f">{vsamp}I", hb[stsz_p + 20:stsz_p + 20 + 4 * vsamp]))

        stco_pos = hb.find(b"stco")
        is_co64 = False
        if stco_pos < 4 or stco_pos > (mdat_idx - 4):
            stco_pos = hb.find(b"co64")
            is_co64 = True
        stco_p = stco_pos - 4
        stco_sz = struct.unpack(">I", hb[stco_p:stco_p + 4])[0]
        vchunks = struct.unpack(">I", hb[stco_p + 12:stco_p + 16])[0]
        fmt_ch = "Q" if is_co64 else "I"
        v_stco = list(struct.unpack(f">{vchunks}{fmt_ch}", hb[stco_p + 16:stco_p + 16 + (8 if is_co64 else 4) * vchunks]))

        trak2_p = hb.find(b"trak", stco_p + stco_sz) - 4
        trak2_sz = struct.unpack(">I", hb[trak2_p:trak2_p + 4])[0]
        trak2_raw = hb[trak2_p:trak2_p + trak2_sz]
        a_info = _parse_trak_timing_and_stco(trak2_raw)
        a_sec = (a_info["dur"] / a_info["ts"]) if a_info["ts"] else (vsamp / 30.0)

        v_ts, v_delta = 15360, 512
        fps_est = (vsamp / a_sec) if a_sec > 0 else 30.0
        if abs(fps_est - 24.0) < 0.5:
            v_ts, v_delta = 24000, 1000
        elif abs(fps_est - 25.0) < 0.5:
            v_ts, v_delta = 12800, 512
        elif abs(fps_est - 60.0) < 0.5:
            v_ts, v_delta = 30720, 512

        dur_v = vsamp * v_delta
        mvhd_ts = 1000
        dur_m = int(round(max(dur_v / v_ts, a_sec) * mvhd_ts))
        kfs = _scan_keyframes_in_mdat(f, stsc_entries, stsz_list, v_stco)
        if not kfs:
            kfs = [1]

        def build_moov_for_delta(delta: int):
            shifted_v = [o + delta for o in v_stco]
            shifted_t2 = _shift_stco_box(trak2_raw, delta)
            stbl1 = _box(
                b"stbl",
                _make_stsd_avc1(width, height, avcc_box)
                + _make_stts([(vsamp, v_delta)])
                + ctts_box
                + _make_stss(kfs)
                + stsc_box
                + stsz_box
                + _make_stco(shifted_v),
            )
            minf1 = _box(b"minf", _make_vmhd() + _make_dinf() + stbl1)
            mdia1 = _box(b"mdia", _make_mdhd(v_ts, dur_v) + _make_hdlr(b"vide") + minf1)
            trak1 = _box(b"trak", _make_tkhd(1, int(round(dur_v * mvhd_ts / v_ts)), width, height) + mdia1)
            return _box(b"moov", _make_mvhd(mvhd_ts, dur_m, 3) + trak1 + shifted_t2)

        ftyp = _box(b"ftyp", b"isom\x00\x00\x02\x00isomiso2avc1mp41")
        moov0 = build_moov_for_delta(0)
        new_off0 = len(ftyp) + len(moov0)
        if new_off0 <= orig_mdat_off and (orig_mdat_off - new_off0) >= 8:
            free_pad = _box(b"free", b"\x00" * (orig_mdat_off - new_off0 - 8))
            header = ftyp + moov0 + free_pad
        elif new_off0 == orig_mdat_off:
            header = ftyp + moov0
        else:
            delta = new_off0 - orig_mdat_off
            moov1 = build_moov_for_delta(delta)
            if len(ftyp) + len(moov1) != orig_mdat_off + delta:
                delta = (len(ftyp) + len(moov1)) - orig_mdat_off
                moov1 = build_moov_for_delta(delta)
            header = ftyp + moov1

        with open(tmp_out, "wb") as dst:
            dst.write(header)
            f.seek(orig_mdat_off)
            _copy_range(f, dst, osize - orig_mdat_off)
    return f"faststart_sibling_avcc({width}x{height}, kfs={len(kfs)})"


def _recover_faststart_inband_aud(src_path: str, tmp_out: str, osize: int, enclen: int) -> str:
    with open(src_path, "rb") as f:
        f.seek(enclen)
        hb = f.read(min(2 * 1024 * 1024, max(0, osize - enclen)))
        mdat_idx = hb.find(b"mdat")
        if mdat_idx < 4:
            raise ValueError("mdat not found in faststart inband head")
        orig_mdat_off = enclen + mdat_idx - 4
        stco_pos = hb.find(b"stco")
        if stco_pos < 4:
            raise ValueError("stco not found for faststart inband")
        stco_p = stco_pos - 4
        vchunks = struct.unpack(">I", hb[stco_p + 12:stco_p + 16])[0]
        v_stco = list(struct.unpack(f">{vchunks}I", hb[stco_p + 16:stco_p + 16 + 4 * vchunks]))
        trak2_p = hb.find(b"trak", stco_p) - 4
        trak2_sz = struct.unpack(">I", hb[trak2_p:trak2_p + 4])[0]
        trak2_raw = hb[trak2_p:trak2_p + trak2_sz]
        a_info = _parse_trak_timing_and_stco(trak2_raw)
        a_sec = (a_info["dur"] / a_info["ts"]) if a_info["ts"] else 1.0

        all_pts = sorted([(o, 1, idx) for idx, o in enumerate(v_stco)] + [(o, 2, idx) for idx, o in enumerate(a_info["stco"])])
        all_pts.append((osize, 0, -1))
        chunk_ends = {}
        for k in range(len(all_pts) - 1):
            if all_pts[k][1] == 1:
                chunk_ends[all_pts[k][2]] = all_pts[k + 1][0]

        # Streaming chunk/NAL boundary scan (constant O(1) RAM even on 16GB+ 4K videos)
        v_sizes, v_stsc, v_stss = [], [], []
        sps = pps = None

        for ci, coff in enumerate(v_stco):
            cend = chunk_ends[ci]
            pos = coff
            chunk_samples = []
            cur_samp_start = pos
            cur_has_vcl = False
            cur_is_idr = False
            while pos + 5 <= cend:
                f.seek(pos)
                hdr5 = f.read(5)
                if len(hdr5) < 5:
                    break
                nl = struct.unpack(">I", hdr5[:4])[0]
                if nl <= 0 or pos + 4 + nl > cend:
                    break
                nt = hdr5[4] & 0x1F
                if nt == 9:
                    if cur_has_vcl:
                        chunk_samples.append((pos - cur_samp_start, cur_is_idr))
                        cur_samp_start = pos
                        cur_has_vcl = False
                        cur_is_idr = False
                else:
                    if nt == 7 and sps is None and nl <= 4096:
                        f.seek(pos + 4)
                        sps = f.read(nl)
                    elif nt == 8 and pps is None and nl <= 4096:
                        f.seek(pos + 4)
                        pps = f.read(nl)
                    elif nt == 5:
                        cur_is_idr = True
                        cur_has_vcl = True
                    elif nt in (1, 2, 3, 4):
                        cur_has_vcl = True
                pos += 4 + nl
            if cur_has_vcl or pos > cur_samp_start:
                chunk_samples.append((cend - cur_samp_start, cur_is_idr))

            if not v_stsc or v_stsc[-1][1] != len(chunk_samples):
                v_stsc.append((ci + 1, len(chunk_samples), 1))
            for ssz, idr in chunk_samples:
                v_sizes.append(ssz)
                if idr:
                    v_stss.append(len(v_sizes))

        if not sps or not pps:
            raise ValueError("In-band SPS/PPS not found inside mdat")

        width, height = _parse_sps_wh(sps)
        avcc_box = _make_avcc_from_sps_pps(sps, pps)
        vsamp = len(v_sizes)
        fps = max(1, int(round(vsamp / max(0.1, a_sec))))
        v_ts, v_delta = fps * 1000, 1000
        dur_v = vsamp * v_delta
        mvhd_ts = 1000
        dur_m = int(round(max(dur_v / v_ts, a_sec) * mvhd_ts))

        def build_moov_delta(delta: int):
            sv = [o + delta for o in v_stco]
            st2 = _shift_stco_box(trak2_raw, delta)
            stbl1 = _box(
                b"stbl",
                _make_stsd_avc1(width, height, avcc_box)
                + _make_stts([(vsamp, v_delta)])
                + _make_stss(v_stss or [1])
                + _make_stsc(v_stsc)
                + _make_stsz(v_sizes)
                + _make_stco(sv),
            )
            minf1 = _box(b"minf", _make_vmhd() + _make_dinf() + stbl1)
            mdia1 = _box(b"mdia", _make_mdhd(v_ts, dur_v) + _make_hdlr(b"vide") + minf1)
            trak1 = _box(b"trak", _make_tkhd(1, int(round(dur_v * mvhd_ts / v_ts)), width, height) + mdia1)
            return _box(b"moov", _make_mvhd(mvhd_ts, dur_m, 3) + trak1 + st2)

        ftyp = _box(b"ftyp", b"isom\x00\x00\x02\x00isomiso2avc1mp41")
        moov0 = build_moov_delta(0)
        delta = (len(ftyp) + len(moov0)) - orig_mdat_off
        moov1 = build_moov_delta(delta)
        if len(ftyp) + len(moov1) != orig_mdat_off + delta:
            delta = (len(ftyp) + len(moov1)) - orig_mdat_off
            moov1 = build_moov_delta(delta)
        with open(tmp_out, "wb") as dst:
            dst.write(ftyp + moov1)
            f.seek(orig_mdat_off)
            _copy_range(f, dst, osize - orig_mdat_off)
    return f"faststart_inband_aud({width}x{height}, fps={fps}, samples={vsamp})"


def _ebml_vint_size(n: int) -> bytes:
    for w in range(1, 9):
        if n <= ((1 << (7 * w)) - 2):
            return (n | (1 << (7 * w))).to_bytes(w, "big")
    raise ValueError(n)


def _mkv_elem(eid_hex: str, payload: bytes) -> bytes:
    return bytes.fromhex(eid_hex) + _ebml_vint_size(len(payload)) + payload


def _mkv_uint(eid_hex: str, v: int) -> bytes:
    ln = max(1, (v.bit_length() + 7) // 8)
    return _mkv_elem(eid_hex, v.to_bytes(ln, "big"))


def _mkv_str(eid_hex: str, s: str) -> bytes:
    return _mkv_elem(eid_hex, s.encode("utf-8"))


def _mkv_float(eid_hex: str, v: float) -> bytes:
    return _mkv_elem(eid_hex, struct.pack(">d", v))


def _read_vint(buf: bytes, p: int, is_id: bool = False):
    if p >= len(buf):
        return None, 0
    b0 = buf[p]
    for w in range(1, 9):
        if b0 & (1 << (8 - w)):
            if p + w > len(buf):
                return None, 0
            val = b0 if is_id else (b0 & ((1 << (8 - w)) - 1))
            for k in range(1, w):
                val = (val << 8) | buf[p + k]
            return val, w
    return None, 0


def _parse_ebml_elem(buf: bytes, p: int, end: int):
    eid, iw = _read_vint(buf, p, is_id=True)
    if not iw or p + iw >= end:
        return None
    esz, sw = _read_vint(buf, p + iw, is_id=False)
    if not sw:
        return None
    hdr = iw + sw
    if esz == ((1 << (7 * sw)) - 1):
        esz = end - (p + hdr)
    return eid, hdr, esz, p + hdr, min(end, p + hdr + esz)


def _build_hvcc(vps: bytes, sps: bytes, pps: bytes) -> bytes:
    rbsp = bytearray()
    i = 2
    while i < len(sps):
        if i + 2 < len(sps) and sps[i:i + 3] == b"\x00\x00\x03":
            rbsp.extend(b"\x00\x00")
            i += 3
        else:
            rbsp.append(sps[i])
            i += 1
    hdr = bytearray([1, rbsp[1] if len(rbsp) > 1 else 0])
    hdr.extend(rbsp[2:6].ljust(4, b"\x00"))
    hdr.extend(rbsp[6:12].ljust(6, b"\x00"))
    hdr.append(rbsp[12] if len(rbsp) > 12 else 90)
    hdr.extend(struct.pack(">H", 0xF000))
    hdr.extend([0xFC, 0xFD, 0xFA, 0xFA])
    hdr.extend(struct.pack(">H", 0))
    hdr.append((1 << 3) | (1 << 2) | 3)
    hdr.append(3)
    for ntype, nalu in [(32, vps), (33, sps), (34, pps)]:
        hdr.append(0x80 | ntype)
        hdr.extend(struct.pack(">HH", 1, len(nalu)))
        hdr.extend(nalu)
    return bytes(hdr)


def _parse_hevc_sps_wh(sps: bytes) -> tuple[int, int]:
    """Parse pic_width_in_luma_samples and pic_height_in_luma_samples from HEVC SPS NAL."""
    try:
        rbsp = bytearray()
        i = 2
        while i < len(sps):
            if i + 2 < len(sps) and sps[i:i + 3] == b"\x00\x00\x03":
                rbsp.extend(b"\x00\x00")
                i += 3
            else:
                rbsp.append(sps[i])
                i += 1

        pos = 0
        def u(n: int) -> int:
            nonlocal pos
            v = 0
            for _ in range(n):
                v = (v << 1) | ((rbsp[pos >> 3] >> (7 - (pos & 7))) & 1)
                pos += 1
            return v

        def ue() -> int:
            z = 0
            while u(1) == 0 and z < 32:
                z += 1
            return (1 << z) - 1 + u(z) if z else 0

        u(4)  # vps_id
        max_sub_layers_m1 = u(3)
        u(1)  # temporal_id_nesting_flag
        # profile_tier_level(1, max_sub_layers_m1)
        u(2); u(1); u(5); u(32); u(48); u(8)
        sub_prof = [u(1) for _ in range(max_sub_layers_m1)]
        sub_lvl = [u(1) for _ in range(max_sub_layers_m1)]
        if max_sub_layers_m1 > 0:
            for _ in range(8 - max_sub_layers_m1):
                u(2)
        for k in range(max_sub_layers_m1):
            if sub_prof[k]:
                u(88)
            if sub_lvl[k]:
                u(8)
        ue()  # sps_id
        cf = ue()
        if cf == 3:
            u(1)
        w = ue()
        h = ue()
        if 64 <= w <= 8192 and 64 <= h <= 8192:
            return w, h
    except Exception:
        pass
    return 1920, 1080


def _detect_video_codec_from_nals(payload: bytes) -> tuple[str, bytes | None, int, int]:
    """Detect H.264 AVC or HEVC + real (width, height) from Annex-B frames in a keyframe SimpleBlock."""
    if b"\x00\x00\x01" in payload[:256]:
        parts = [p for p in payload.split(b"\x00\x00\x01") if p]
        sps_h264 = pps_h264 = None
        vps = sps_hevc = pps_hevc = None
        for nal in parts:
            n = nal[:-1] if nal.endswith(b"\x00") else nal
            if not n:
                continue
            h264_t = n[0] & 0x1F
            hevc_t = (n[0] >> 1) & 0x3F
            if hevc_t == 32 and vps is None:
                vps = n
            elif hevc_t == 33 and sps_hevc is None:
                sps_hevc = n
            elif hevc_t == 34 and pps_hevc is None:
                pps_hevc = n
            elif h264_t == 7 and sps_h264 is None:
                sps_h264 = n
            elif h264_t == 8 and pps_h264 is None:
                pps_h264 = n
        if vps and sps_hevc and pps_hevc:
            w, h = _parse_hevc_sps_wh(sps_hevc)
            return "hevc", _build_hvcc(vps, sps_hevc, pps_hevc), w, h
        if sps_h264 and pps_h264:
            w, h = _parse_sps_wh(sps_h264)
            avcc = _make_avcc_from_sps_pps(sps_h264, pps_h264)
            return "avc", avcc[8:], w, h
    return "unknown", None, 1920, 1080


def _recover_mkv_dynamic(src_path: str, tmp_out: str, osize: int, enclen: int) -> str:
    """Dynamically locate first Cluster, probe active tracks & codecs, rebuild EBML & remux."""
    with open(src_path, "rb") as src:
        # 1. Search [enclen .. min(osize, enclen + 64MB)] for valid Cluster 0x1F43B675
        src.seek(enclen)
        head_scan = src.read(min(64 * 1024 * 1024, max(0, osize - enclen)))
        first_cluster_rel = -1
        pos = 0
        while True:
            idx = head_scan.find(b"\x1F\x43\xB6\x75", pos)
            if idx == -1:
                break
            el = _parse_ebml_elem(head_scan, idx, len(head_scan))
            if el and el[0] == 0x1F43B675 and 64 < el[2] < 64 * 1024 * 1024:
                # Confirm Timecode element (0xE7) near Cluster start
                sub = head_scan[el[3]:min(el[3] + 32, el[4])]
                if sub[:1] == b"\xe7":
                    first_cluster_rel = idx
                    break
            pos = idx + 1

        if first_cluster_rel == -1:
            raise ValueError("Matroska Cluster not found past encrypted header")

        cluster_start = enclen + first_cluster_rel

        # 2. Check for trailing Cues (0x1C53BB6B) near EOF to avoid reading non-cluster tail
        tail_read = min(16 * 1024 * 1024, osize - cluster_start)
        src.seek(osize - tail_read)
        tail_buf = src.read(tail_read)
        cues_idx = tail_buf.rfind(b"\x1c\x53\xbb\x6b")
        cues_off = (osize - tail_read + cues_idx) if cues_idx != -1 else osize

        # 3. Walk up to 40MB from cluster_start to inspect active track numbers + find keyframe cluster + codec payloads
        src.seek(cluster_start)
        scan = src.read(min(40 * 1024 * 1024, cues_off - cluster_start))
        track_samples: dict[int, list[bytes]] = {}
        kf_cluster_off = cluster_start
        found_kf = False
        cur_p = 0
        while cur_p + 8 < len(scan):
            el = _parse_ebml_elem(scan, cur_p, len(scan))
            if not el or el[0] != 0x1F43B675:
                break
            cp = el[3]
            while cp + 4 < el[4]:
                cel = _parse_ebml_elem(scan, cp, el[4])
                if not cel:
                    break
                ceid, _, _, cd0, cd1 = cel
                if ceid == 0xA3 and cd0 + 4 < cd1:
                    trk, tw = _read_vint(scan, cd0)
                    if trk:
                        flags = scan[cd0 + tw + 2] if cd0 + tw + 2 < cd1 else 0
                        payload = scan[cd0 + tw + 3:cd1]
                        lst = track_samples.setdefault(trk, [])
                        if len(lst) < 5:
                            lst.append(payload)
                        if trk == 1 and not found_kf and (flags & 0x80):
                            kf_cluster_off = cluster_start + cur_p
                            found_kf = True
                cp = cd1
            cur_p = el[4]
            if found_kf and len(track_samples) >= 2 and cur_p > 512 * 1024:
                break

        # 4. Inspect tracks & build TrackEntry elements dynamically
        ebml = _mkv_elem(
            "1a45dfa3",
            _mkv_uint("4286", 1) + _mkv_uint("42f7", 1) + _mkv_uint("42f2", 4)
            + _mkv_uint("42f3", 8) + _mkv_str("4282", "matroska")
            + _mkv_uint("4287", 4) + _mkv_uint("4285", 2),
        )
        info = _mkv_elem(
            "1549a966",
            _mkv_uint("2ad7b1", 1000000) + _mkv_str("4d80", "libebml") + _mkv_str("5741", "nsm-recovery"),
        )
        trks = bytearray()

        for tno in sorted(track_samples.keys()):
            samples = track_samples[tno]
            if tno == 1:
                codec_kind, priv, vid_w, vid_h = _detect_video_codec_from_nals(samples[0] if samples else b"")
                if codec_kind == "hevc" and priv:
                    vid_elems = (
                        _mkv_uint("d7", 1) + _mkv_uint("73c5", 1001) + _mkv_uint("83", 1)
                        + _mkv_str("86", "V_MPEGH/ISO/HEVC") + _mkv_elem("63a2", priv)
                        + _mkv_elem("e0", _mkv_uint("b0", vid_w) + _mkv_uint("ba", vid_h))
                    )
                elif codec_kind == "avc" and priv:
                    vid_elems = (
                        _mkv_uint("d7", 1) + _mkv_uint("73c5", 1001) + _mkv_uint("83", 1)
                        + _mkv_str("86", "V_MPEG4/ISO/AVC") + _mkv_elem("63a2", priv)
                        + _mkv_elem("e0", _mkv_uint("b0", vid_w) + _mkv_uint("ba", vid_h))
                    )
                else:
                    vid_elems = (
                        _mkv_uint("d7", 1) + _mkv_uint("73c5", 1001) + _mkv_uint("83", 1)
                        + _mkv_str("86", "V_MPEG4/ISO/AVC")
                        + _mkv_elem("e0", _mkv_uint("b0", vid_w) + _mkv_uint("ba", vid_h))
                    )
                trks.extend(_mkv_elem("ae", vid_elems))
            else:
                first = samples[0] if samples else b""
                if first[:2] == b"\x0b\x77":
                    # Distinguish AC-3 vs E-AC-3 (bsid > 10 in byte 5 >> 3)
                    bsid = (first[5] >> 3) if len(first) > 5 else 8
                    codec_id = "A_EAC3" if bsid > 10 else "A_AC3"
                    chans = 6 if bsid > 10 else 2
                    trks.extend(_mkv_elem("ae", (
                        _mkv_uint("d7", tno) + _mkv_uint("73c5", 1000 + tno) + _mkv_uint("83", 2)
                        + _mkv_str("86", codec_id)
                        + _mkv_elem("e1", _mkv_float("b5", 48000.0) + _mkv_uint("9f", chans))
                    )))
                elif len(first) >= 2 and first[0] == 0x78 and first[1] in (0x9C, 0xDA, 0x01):
                    # zlib compressed PGS subtitle
                    comp_zlib = _mkv_elem("6d80", _mkv_elem("6240", _mkv_elem("5034", _mkv_uint("4254", 0))))
                    trks.extend(_mkv_elem("ae", (
                        _mkv_uint("d7", tno) + _mkv_uint("73c5", 1000 + tno) + _mkv_uint("83", 0x11)
                        + _mkv_str("86", "S_HDMV/PGS") + comp_zlib
                    )))
                else:
                    trks.extend(_mkv_elem("ae", (
                        _mkv_uint("d7", tno) + _mkv_uint("73c5", 1000 + tno) + _mkv_uint("83", 2)
                        + _mkv_str("86", "A_AAC")
                        + _mkv_elem("e1", _mkv_float("b5", 48000.0) + _mkv_uint("9f", 2))
                    )))

        tracks = _mkv_elem("1654ae6b", bytes(trks))
        seg_hdr = bytes.fromhex("1853806701ffffffffffffff")

        raw_mkv = tmp_out + ".raw.mkv"
        try:
            with open(raw_mkv, "wb") as dst:
                dst.write(ebml + seg_hdr + info + tracks)
                src.seek(kf_cluster_off)
                _copy_range(src, dst, cues_off - kf_cluster_off)

            r = subprocess.run(
                ["ffmpeg", "-y", "-v", "error", "-i", raw_mkv, "-map", "0", "-c", "copy", "-f", "matroska", tmp_out],
                capture_output=True, text=True, timeout=900,
            )
            if r.returncode == 0 and os.path.exists(tmp_out) and os.path.getsize(tmp_out) > 64 * 1024:
                return f"mkv_dynamic_remux(tracks={len(track_samples)}, kf_off={kf_cluster_off})"
            shutil.move(raw_mkv, tmp_out)
            return f"mkv_raw(tracks={len(track_samples)}, kf_off={kf_cluster_off})"
        finally:
            if os.path.exists(raw_mkv):
                os.remove(raw_mkv)


def _recover_stream_salvage(src_path: str, tmp_out: str, osize: int, enclen: int, ext: str) -> str:
    """Fallback stream salvage for MPEG-TS / AVI / CCTV fragments past enclen."""
    raw_tail = tmp_out + ".tail.bin"
    try:
        with open(src_path, "rb") as src:
            src.seek(enclen)
            head = src.read(min(2 * 1024 * 1024, max(0, osize - enclen)))
            start_off = enclen
            # Check for MPEG-TS sync (0x47 every 188B)
            ts_off = head.find(b"\x47")
            while ts_off != -1 and ts_off + 376 < len(head):
                if head[ts_off + 188] == 0x47 and head[ts_off + 376] == 0x47:
                    start_off = enclen + ts_off
                    break
                ts_off = head.find(b"\x47", ts_off + 1)

            with open(raw_tail, "wb") as dst:
                src.seek(start_off)
                _copy_range(src, dst, osize - start_off)

        fmt = "matroska" if ext == ".mkv" else ("mpegts" if ext in (".ts", ".m2ts") else "mp4")
        r = subprocess.run(
            ["ffmpeg", "-y", "-v", "error", "-err_detect", "ignore_err", "-i", raw_tail, "-c", "copy", "-f", fmt, tmp_out],
            capture_output=True, text=True, timeout=600,
        )
        if r.returncode == 0 and os.path.exists(tmp_out) and os.path.getsize(tmp_out) > 4096:
            return f"stream_salvage_{fmt}"
        raise RuntimeError(f"FFmpeg stream salvage failed: {r.stderr[:200]}")
    finally:
        if os.path.exists(raw_tail):
            os.remove(raw_tail)


def verify_video_file(fpath: str) -> dict:
    """Verify video integrity via ffprobe + 3-point ffmpeg decode (start, mid, tail)."""
    pr = subprocess.run(
        [
            "ffprobe", "-v", "error",
            "-show_entries", "stream=index,codec_type,codec_name,width,height,r_frame_rate,channels,sample_rate",
            "-show_entries", "format=duration,size",
            "-of", "json", fpath,
        ],
        capture_output=True, text=True, timeout=60,
    )
    if pr.returncode != 0:
        return {"ok": False, "detail": f"ffprobe failed: {pr.stderr.strip()[:200]}"}
    meta = json.loads(pr.stdout)
    dur = float(meta.get("format", {}).get("duration") or 0)
    streams = meta.get("streams", [])
    if dur <= 0 or not streams:
        return {"ok": False, "detail": f"Invalid duration={dur} or streams={len(streams)}"}

    pts = [0.0, max(0.0, dur * 0.5), max(0.0, dur - min(5.0, dur * 0.25))]
    all_ok = True
    warns = []
    for label, ss in zip(["start", "mid", "tail"], pts):
        cmd = ["ffmpeg", "-v", "error"]
        if ss > 0:
            cmd += ["-ss", f"{ss:.2f}"]
        cmd += ["-i", fpath, "-t", "3", "-map", "0:v?", "-map", "0:a?", "-f", "null", "-"]
        dr = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if dr.returncode != 0:
            all_ok = False
            err_hint = dr.stderr.strip().splitlines()[0][:60] if dr.stderr.strip() else ""
            warns.append(f"{label}:rc={dr.returncode}" + (f"({err_hint})" if err_hint else ""))
    vs = next((s for s in streams if s.get("codec_type") == "video"), {})
    detail = f"ffprobe {len(streams)} streams ({vs.get('codec_name')} {vs.get('width')}x{vs.get('height')} dur={dur:.1f}s), 3pt decode={'OK' if all_ok else ','.join(warns)}"
    return {"ok": all_ok, "duration": round(dur, 2), "streams": streams, "detail": detail}


def _synthesize_avcc_from_x264_sei(src_path: str, osize: int, enclen: int, tmp_dir: str) -> list[tuple[bytes, int, int]]:
    """Parse x264 SEI options inside mdat and synthesize candidate avcC boxes via libx264."""
    if not shutil.which("ffmpeg"):
        return []
    try:
        with open(src_path, "rb") as f:
            f.seek(enclen)
            probe = f.read(min(4 * 1024 * 1024, max(0, osize - enclen)))
    except OSError:
        return []

    sei_idx = probe.find(b"x264 - core ")
    if sei_idx == -1:
        return []
    sei_end = probe.find(b"\x00", sei_idx, min(len(probe), sei_idx + 2048))
    sei_txt = probe[sei_idx:sei_end if sei_end != -1 else sei_idx + 512].decode("ascii", errors="ignore")

    opts: dict[str, str] = {}
    if "options:" in sei_txt:
        for tok in sei_txt.split("options:", 1)[1].split():
            if "=" in tok:
                k, v = tok.split("=", 1)
                opts[k.strip()] = v.strip()

    x264_params = []
    for key in ("cabac", "ref", "bframes", "b_pyramid", "deblock", "8x8dct", "weightp"):
        if key in opts:
            x264_params.append(f"{key.replace('_', '-')}={opts[key]}")
    profile = "high" if opts.get("8x8dct", "1") == "1" else ("main" if opts.get("cabac", "1") == "1" else "baseline")

    candidates: list[tuple[bytes, int, int]] = []
    for w, h in ((1920, 1080), (1280, 720), (1440, 1080), (3840, 2160)):
        synth_mp4 = os.path.join(tmp_dir, f".x264_synth_{w}x{h}.mp4")
        try:
            cmd = [
                "ffmpeg", "-y", "-v", "error",
                "-f", "lavfi", "-i", f"color=c=black:s={w}x{h}:r=30:d=0.1",
                "-frames:v", "1", "-c:v", "libx264", "-profile:v", profile, "-pix_fmt", "yuv420p",
            ]
            if x264_params:
                cmd += ["-x264-params", ":".join(x264_params)]
            cmd += [synth_mp4]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            if r.returncode == 0 and os.path.isfile(synth_mp4):
                with open(synth_mp4, "rb") as sf:
                    parsed = extract_avcc_from_mp4_head(sf.read())
                if parsed:
                    candidates.append(parsed)
        except Exception:
            continue
        finally:
            if os.path.exists(synth_mp4):
                try:
                    os.remove(synth_mp4)
                except OSError:
                    pass
    return candidates


def recover_and_verify_video(
    src_nsm_path: str,
    out_path: str,
    orig_size: int,
    enc_len: int,
    orig_ext: str,
    sibling_head_bytes: bytes | None = None,
) -> tuple[str, dict]:
    """Recover an encrypted video container (.mp4/.mov/.mkv/.avi/.ts) and verify via FFmpeg."""
    ext = orig_ext.lower()
    if ext == ".mkv":
        try:
            method = _recover_mkv_dynamic(src_nsm_path, out_path, orig_size, enc_len)
        except Exception:
            method = _recover_stream_salvage(src_nsm_path, out_path, orig_size, enc_len, ext)
    elif ext in (".mp4", ".mov", ".m4v", ".3gp"):
        with open(src_nsm_path, "rb") as f:
            f.seek(enc_len)
            probe_head = f.read(min(8 * 1024 * 1024, max(0, orig_size - enc_len)))
            stco_pos = probe_head.find(b"stco")
            if stco_pos == -1:
                stco_pos = probe_head.find(b"co64")
            mdat_pos = probe_head.find(b"mdat")
            is_faststart = (mdat_pos >= 4 and stco_pos != -1 and stco_pos < mdat_pos)

        if not is_faststart:
            try:
                method = _recover_tail_moov(src_nsm_path, out_path, orig_size, enc_len)
            except Exception:
                method = _recover_stream_salvage(src_nsm_path, out_path, orig_size, enc_len, ext)
        else:
            sib = find_sibling_avcc(src_nsm_path, sibling_bytes=sibling_head_bytes)
            if sib:
                avcc_box, w, h = sib
                method = _recover_faststart_with_avcc(src_nsm_path, out_path, orig_size, enc_len, avcc_box, w, h)
            else:
                method = ""
                try:
                    method = _recover_faststart_inband_aud(src_nsm_path, out_path, orig_size, enc_len)
                except Exception:
                    # Fallback: parse x264 SEI options in mdat and synthesize matching avcC box
                    sei_cands = _synthesize_avcc_from_x264_sei(
                        src_nsm_path, orig_size, enc_len, os.path.dirname(out_path) or "/tmp"
                    )
                    for avcc_box, w, h in sei_cands:
                        try:
                            m_try = _recover_faststart_with_avcc(
                                src_nsm_path, out_path, orig_size, enc_len, avcc_box, w, h
                            )
                            v_try = verify_video_file(out_path)
                            if v_try.get("ok"):
                                return m_try.replace("faststart_sibling_avcc", "faststart_x264_sei_synth"), v_try
                        except Exception:
                            continue
                    method = _recover_stream_salvage(src_nsm_path, out_path, orig_size, enc_len, ext)
    else:
        method = _recover_stream_salvage(src_nsm_path, out_path, orig_size, enc_len, ext)

    verify = verify_video_file(out_path)
    if not verify.get("ok"):
        raise RuntimeError(f"Video verification failed ({method}): {verify.get('detail')}")
    return method, verify
