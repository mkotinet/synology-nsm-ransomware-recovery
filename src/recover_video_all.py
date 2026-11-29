#!/usr/bin/env python3
"""
Non-destructive HARR (.nsm) video recovery & per-file ffprobe/ffmpeg verifier
for /volume1/video -> /volume1/cloud/recovered_carved/video.
"""

import os
import sys
import json
import time
import struct
import shutil
import subprocess
from datetime import datetime, timezone, timedelta

KST = timezone(timedelta(hours=9))
SRC_ROOT = "/ro_vol1/video"
OUT_ROOT = "/out_carved/video"
UID = 1026
GID = 100

CHOI_AVCC_HEX = "000000356176634301640028ffe1001e67640028acd100780227e5c05a808080a0000003002000000781e306224001000468eb8f2c"
MARVEL_AVCC_HEX = "000000386176634301640032ffe1001b67640032acd980780227e5c044000003000400000300f03c60c66801000668e97b132130fdf8f800"

MKV_VPS_HEX = "40010c01ffff022000000300900000030000030078998a0240"
MKV_SPS_HEX = "420101022000000300900000030000030078a003c080329f6d96662a4930a80400000fa40001770020"
MKV_PPS_HEX = "4401c172b470e724"
MKV_UIDS = [
    7985454654166198263,
    3732190130035964236,
    15786980373058207115,
    4356210613212093298,
    17030276944800661920,
    9353263419091325852,
    5433687842877979568,
    17847928083966460474,
    4395443324374981787,
    11716202630198079548,
]


LOG_FILE = os.path.join(OUT_ROOT, "RECOVERY_PROGRESS.log")


def log(msg: str):
    ts = datetime.now(KST).strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] {msg}"
    print(line, flush=True)
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as lf:
            lf.write(line + "\n")
    except Exception:
        pass


def parse_harr_info(f, sz: int):
    f.seek(sz - 80)
    t = f.read(80)
    if t[-4:] != b"HARR":
        raise ValueError("Missing trailing HARR magic")
    elen = t[-50]
    if t[-49:-45] != b"HARR":
        raise ValueError("Missing inner HARR magic")
    osize = struct.unpack(">Q", t[-20:-12])[0]
    enclen = struct.unpack(">I", t[-12:-8])[0]
    ext = t[-50 - elen:-50].decode("utf-8", "replace").lower().lstrip(".")
    return ext, osize, enclen


def box(btype: bytes, payload: bytes) -> bytes:
    sz = 8 + len(payload)
    if sz <= 0xFFFFFFFF:
        return struct.pack(">I4s", sz, btype) + payload
    return struct.pack(">I4sQ", 1, btype, 16 + len(payload)) + payload


def fullbox(btype: bytes, ver: int, flags: int, payload: bytes) -> bytes:
    return box(btype, struct.pack(">I", (ver << 24) | (flags & 0xFFFFFF)) + payload)


def make_mvhd(timescale: int, duration: int, next_track_id: int = 3) -> bytes:
    payload = struct.pack(">IIII", 0, 0, timescale, duration)
    payload += struct.pack(">IH", 0x00010000, 0x0100) + b"\x00" * 10
    payload += struct.pack(">9I", 0x00010000, 0, 0, 0, 0x00010000, 0, 0, 0, 0x40000000)
    payload += b"\x00" * 24
    payload += struct.pack(">I", next_track_id)
    return fullbox(b"mvhd", 0, 0, payload)


def make_tkhd(track_id: int, duration: int, width: int, height: int) -> bytes:
    payload = struct.pack(">IIIII", 0, 0, track_id, 0, duration)
    payload += b"\x00" * 8
    payload += struct.pack(">HHHH", 0, 0, 0, 0)
    payload += struct.pack(">9I", 0x00010000, 0, 0, 0, 0x00010000, 0, 0, 0, 0x40000000)
    payload += struct.pack(">II", width << 16, height << 16)
    return fullbox(b"tkhd", 0, 3, payload)


def make_mdhd(timescale: int, duration: int, lang: int = 0x55C4) -> bytes:
    payload = struct.pack(">IIIIHH", 0, 0, timescale, duration, lang, 0)
    return fullbox(b"mdhd", 0, 0, payload)


def make_hdlr(subtype: bytes, name: bytes = b"VideoHandler\x00") -> bytes:
    payload = struct.pack(">I4sIII", 0, subtype, 0, 0, 0) + name
    return fullbox(b"hdlr", 0, 0, payload)


def make_vmhd() -> bytes:
    return fullbox(b"vmhd", 0, 1, struct.pack(">HHHH", 0, 0, 0, 0))


def make_dinf() -> bytes:
    url_box = fullbox(b"url ", 0, 1, b"")
    dref_box = fullbox(b"dref", 0, 0, struct.pack(">I", 1) + url_box)
    return box(b"dinf", dref_box)


def make_stsd_avc1(width: int, height: int, avcc_box: bytes) -> bytes:
    entry_payload = (
        b"\x00" * 6 + struct.pack(">H", 1)
        + b"\x00" * 16
        + struct.pack(">HHIIIH", width, height, 0x00480000, 0x00480000, 0, 1)
        + b"\x00" * 32
        + struct.pack(">Hh", 0x0018, -1)
        + avcc_box
    )
    avc1 = box(b"avc1", entry_payload)
    return fullbox(b"stsd", 0, 0, struct.pack(">I", 1) + avc1)


def make_avcc_from_sps_pps(sps: bytes, pps: bytes) -> bytes:
    payload = bytes([1, sps[1], sps[2], sps[3], 0xFF, 0xE1])
    payload += struct.pack(">H", len(sps)) + sps
    payload += bytes([1]) + struct.pack(">H", len(pps)) + pps
    return box(b"avcC", payload)


def make_stts(entries) -> bytes:
    payload = struct.pack(">I", len(entries))
    for cnt, dur in entries:
        payload += struct.pack(">II", cnt, dur)
    return fullbox(b"stts", 0, 0, payload)


def make_stss(keyframes) -> bytes:
    payload = struct.pack(">I", len(keyframes)) + struct.pack(f">{len(keyframes)}I", *keyframes)
    return fullbox(b"stss", 0, 0, payload)


def make_stsc(entries) -> bytes:
    payload = struct.pack(">I", len(entries))
    for fc, spc, sdi in entries:
        payload += struct.pack(">III", fc, spc, sdi)
    return fullbox(b"stsc", 0, 0, payload)


def make_stsz(sizes, fixed: int = 0) -> bytes:
    if fixed > 0:
        return fullbox(b"stsz", 0, 0, struct.pack(">II", fixed, len(sizes)))
    payload = struct.pack(">II", 0, len(sizes)) + struct.pack(f">{len(sizes)}I", *sizes)
    return fullbox(b"stsz", 0, 0, payload)


def make_stco(offs) -> bytes:
    if offs and max(offs) > 0xFFFFFFFF:
        return fullbox(b"co64", 0, 0, struct.pack(">I", len(offs)) + struct.pack(f">{len(offs)}Q", *offs))
    return fullbox(b"stco", 0, 0, struct.pack(">I", len(offs)) + struct.pack(f">{len(offs)}I", *offs))


def iter_mp4_boxes(buf: bytes, start: int = 0, end: int = None):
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


def shift_stco_box(trak_buf: bytes, delta: int) -> bytes:
    out = bytearray(trak_buf)
    containers = {b"trak", b"mdia", b"minf", b"stbl"}

    def walk(start, end):
        p = start
        while p + 8 <= end:
            bsz = struct.unpack(">I", out[p:p + 4])[0]
            btp = bytes(out[p + 4:p + 8])
            hdr = 8
            if bsz == 1 and p + 16 <= end:
                bsz = struct.unpack(">Q", out[p + 8:p + 16])[0]
                hdr = 16
            elif bsz == 0:
                bsz = end - p
            if bsz < hdr or p + bsz > end:
                break
            if btp in containers:
                walk(p + hdr, p + bsz)
            elif btp == b"stco":
                cnt = struct.unpack(">I", out[p + 12:p + 16])[0]
                pos = p + 16
                for _ in range(cnt):
                    v = struct.unpack(">I", out[pos:pos + 4])[0] + delta
                    struct.pack_into(">I", out, pos, v)
                    pos += 4
            elif btp == b"co64":
                cnt = struct.unpack(">I", out[p + 12:p + 16])[0]
                pos = p + 16
                for _ in range(cnt):
                    v = struct.unpack(">Q", out[pos:pos + 8])[0] + delta
                    struct.pack_into(">Q", out, pos, v)
                    pos += 8
            p += bsz

    walk(0, len(out))
    return bytes(out)


def parse_trak_timing_and_stco(trak_buf: bytes):
    """Extract mdhd timescale/duration and stco/co64 offsets from a raw trak buffer."""
    ts = dur = 0
    offs = []
    stsc = []
    stsz = []
    fixed_sz = 0
    stts = []
    stss = []

    def walk(start, end):
        nonlocal ts, dur, fixed_sz
        for btp, p, h, b_end in iter_mp4_boxes(trak_buf, start, end):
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


def find_tail_moov(f, osize: int, enclen: int):
    """Find intact moov box near EOF."""
    read_sz = min(32 * 1024 * 1024, osize - enclen)
    f.seek(osize - read_sz)
    tb = f.read(read_sz)
    search_end = len(tb)
    while True:
        idx = tb.rfind(b"moov", 0, search_end)
        if idx < 4:
            raise ValueError("Tail moov box not found")
        mp = idx - 4
        bsz = struct.unpack(">I", tb[mp:mp + 4])[0]
        if mp + bsz == len(tb) or (mp + bsz < len(tb) and tb[mp + bsz + 4:mp + bsz + 8] in (b"free", b"skip", b"wide", b"uuid")):
            moov_off = osize - read_sz + mp
            return moov_off, tb[mp:mp + bsz], tb[mp:]
        search_end = idx


def get_samples_in_chunks(stsc, stsz, stco, max_off: int = None, max_samples: int = None):
    """Yield (1based_sample_idx, file_off, size)."""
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


def sample_pts_sec(stts, ts: int, sample_1based: int) -> float:
    rem = sample_1based - 1
    ticks = 0
    for cnt, dur in stts:
        if rem <= cnt:
            ticks += rem * dur
            break
        ticks += cnt * dur
        rem -= cnt
    return ticks / ts


def copy_range(src, dst, length: int):
    BUF = 8 * 1024 * 1024
    rem = length
    while rem > 0:
        c = src.read(min(BUF, rem))
        if not c:
            break
        dst.write(c)
        rem -= len(c)


def build_filler_nal(size: int) -> bytes:
    if size <= 4:
        return b"\x00" * size
    if size == 5:
        return struct.pack(">I", 1) + b"\x0C"
    return struct.pack(">I", size - 4) + b"\x0C" + b"\xFF" * (size - 5)


def recover_tail_moov(src_path: str, tmp_out: str, osize: int, enclen: int):
    with open(src_path, "rb") as src:
        moov_off, moov, tail_bytes = find_tail_moov(src, osize, enclen)
        traks = []
        for btp, p, h, b_end in iter_mp4_boxes(moov, 8, len(moov)):
            if btp == b"trak":
                traks.append(parse_trak_timing_and_stco(moov[p:b_end]))
        v_tr = next((t for t in traks if t["stss"]), traks[0])
        other_trs = [t for t in traks if t is not v_tr]

        all_ch = [c for t in traks for c in t["stco"] if c > 0]
        min_off = min(all_ch)
        if min_off < 40:
            raise ValueError(f"Unexpected min chunk off {min_off} < 40")

        # Count corrupted samples across all tracks (< enclen)
        v_corrupt = [x for x in get_samples_in_chunks(v_tr["stsc"], v_tr["stsz"], v_tr["stco"], max_off=enclen) if x[1] < enclen]
        o_corrupt = []
        for ot in other_trs:
            o_corrupt.extend(x for x in get_samples_in_chunks(ot["stsc"], ot["stsz"], ot["stco"], max_off=enclen) if x[1] < enclen)

        # Build prefix [ftyp][free?][mdat hdr] of exact length == min_off!
        mdat_hdr_sz = 16 if (moov_off - (min_off - 16)) > 0xFFFFFFFF else 8
        mdat_start = min_off - mdat_hdr_sz
        mdat_total = moov_off - mdat_start
        ftyp_payload = b"isom\x00\x00\x02\x00isomiso2avc1mp41" if mdat_hdr_sz == 16 else b"isom\x00\x00\x02\x00isomavc1mp41"
        ftyp = box(b"ftyp", ftyp_payload)
        if len(ftyp) > mdat_start:
            ftyp = box(b"ftyp", b"isom\x00\x00\x02\x00isommp41")
        pad_len = mdat_start - len(ftyp)
        if pad_len == 0:
            pad = b""
        elif pad_len >= 8:
            pad = box(b"free", b"\x00" * (pad_len - 8))
        else:
            ftyp = box(b"ftyp", ftyp[8:] + b"\x00" * pad_len)
            pad = b""
        mdat_hdr = struct.pack(">I4sQ", 1, b"mdat", mdat_total) if mdat_hdr_sz == 16 else struct.pack(">I4s", mdat_total, b"mdat")
        prefix = ftyp + pad + mdat_hdr
        assert len(prefix) == min_off, f"Prefix {len(prefix)} != min_off {min_off}"

        if len(v_corrupt) == 1 and len(o_corrupt) == 0 and v_corrupt[0][1] == min_off:
            # Case A: ONLY video sample #0 overlaps encrypted zone! Replace sample #0 cleanly with smallest fit IDR!
            s0_idx, s0_off, s0_sz = v_corrupt[0]
            kfs = v_tr["stss"]
            max_kf_scan = min(len(kfs), 50)
            max_s = kfs[max_kf_scan - 1] if max_kf_scan else 1
            cand = []
            for s_idx, cp, ssz in get_samples_in_chunks(v_tr["stsc"], v_tr["stsz"], v_tr["stco"], max_samples=max_s):
                if s_idx > 1 and s_idx in kfs[:max_kf_scan] and cp >= enclen:
                    rem = s0_sz - ssz
                    if rem == 0 or rem >= 5:
                        cand.append((ssz, s_idx, cp))
            cand.sort()
            if cand:
                kf_sz, kf_idx, kf_off = cand[0]
                src.seek(kf_off)
                kf_bytes = src.read(kf_sz)
                patch_s0 = kf_bytes + build_filler_nal(s0_sz - kf_sz)
                mode = f"tail_moov_clean_idr(kf={kf_idx})"
            else:
                patch_s0 = build_filler_nal(s0_sz)
                mode = "tail_moov_filler_s0"

            with open(tmp_out, "wb") as dst:
                dst.write(prefix)
                dst.write(patch_s0)
                resume_off = min_off + s0_sz
                if resume_off < enclen:
                    # Just in case padding lies between s0_end and enclen
                    dst.write(b"\x00" * (enclen - resume_off))
                    resume_off = enclen
                src.seek(resume_off)
                copy_range(src, dst, osize - resume_off)
            return mode

        # Case B: Multiple video or audio samples in [min_off .. enclen] (e.g. 아바타2 enc=262144)
        # Find first keyframe >= enclen AFTER last corrupted audio sample time!
        last_bad_a_t = 0.0
        for ot in other_trs:
            ac = [x for x in get_samples_in_chunks(ot["stsc"], ot["stsz"], ot["stco"], max_off=enclen) if x[1] < enclen]
            if ac and ot["stts"] and ot["ts"]:
                last_bad_a_t = max(last_bad_a_t, sample_pts_sec(ot["stts"], ot["ts"], ac[-1][0] + 1))

        first_clean_kf = None
        clean_kfs = []
        v_all_kfs = set(v_tr["stss"])
        for s_idx, cp, ssz in get_samples_in_chunks(v_tr["stsc"], v_tr["stsz"], v_tr["stco"], max_samples=v_tr["stss"][min(20, len(v_tr["stss"]) - 1)]):
            if s_idx in v_all_kfs and cp >= enclen:
                t_sec = sample_pts_sec(v_tr["stts"], v_tr["ts"], s_idx)
                if t_sec >= last_bad_a_t:
                    if first_clean_kf is None:
                        first_clean_kf = (s_idx, cp, t_sec)
                    clean_kfs.append(s_idx)

        raw_tmp = tmp_out + ".raw.mp4"
        try:
            # Also zero out encrypted zone [min_off..enclen] in raw_tmp so ffmpeg doesn't choke on random ciphertext
            with open(raw_tmp, "wb") as dst:
                dst.write(prefix)
                dst.write(b"\x00" * (enclen - min_off))
                src.seek(enclen)
                copy_range(src, dst, osize - enclen)

            if first_clean_kf is not None:
                ss_t = first_clean_kf[2] + 0.015
                r = subprocess.run(
                    ["ffmpeg", "-y", "-v", "error", "-ss", f"{ss_t:.6f}", "-i", raw_tmp,
                     "-c", "copy", "-avoid_negative_ts", "make_zero", "-movflags", "+faststart", "-f", "mp4", tmp_out],
                    capture_output=True, text=True, timeout=600
                )
                if r.returncode == 0 and os.path.exists(tmp_out) and os.path.getsize(tmp_out) > 0:
                    return f"tail_moov_clean_trim(ss={first_clean_kf[2]:.2f}s)"
            # Fallback if trim fails: keep raw_tmp
            shutil.move(raw_tmp, tmp_out)
            return "tail_moov_zero_head"
        finally:
            if os.path.exists(raw_tmp):
                os.remove(raw_tmp)


def scan_keyframes_in_mdat(f, stsc_entries, stsz_list, stco_list):
    kfs = []
    s_idx = 0
    num_chunks = len(stco_list)
    total = len(stsz_list)
    buf_start = -1
    buf_data = b""
    BUF_CAP = 4 * 1024 * 1024

    def read_at(off, ln):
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


def recover_faststart_known(src_path: str, tmp_out: str, osize: int, enclen: int, avcc_box: bytes, width: int, height: int):
    """Recover 최영아쌤 (6..11) and 마블 (1..6) using known avcC + intact ctts/stsc/stsz/stco/trak2."""
    with open(src_path, "rb") as f:
        f.seek(enclen)
        head_rd = min(16 * 1024 * 1024, osize - enclen)
        hb = f.read(head_rd)
        mdat_idx = hb.find(b"mdat")
        if mdat_idx < 4:
            raise ValueError("mdat not found in faststart head")
        orig_mdat_off = enclen + mdat_idx - 4

        ctts_p = hb.find(b"ctts") - 4
        ctts_sz = struct.unpack(">I", hb[ctts_p:ctts_p + 4])[0]
        ctts_box = hb[ctts_p:ctts_p + ctts_sz]
        ctts_cnt = struct.unpack(">I", hb[ctts_p + 12:ctts_p + 16])[0]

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

        stco_p = hb.find(b"stco") - 4
        is_co64 = False
        if stco_p < 0 or stco_p > (mdat_idx - 4):
            stco_p = hb.find(b"co64") - 4
            is_co64 = True
        stco_sz = struct.unpack(">I", hb[stco_p:stco_p + 4])[0]
        vchunks = struct.unpack(">I", hb[stco_p + 12:stco_p + 16])[0]
        fmt_ch = "Q" if is_co64 else "I"
        v_stco = list(struct.unpack(f">{vchunks}{fmt_ch}", hb[stco_p + 16:stco_p + 16 + (8 if is_co64 else 4) * vchunks]))

        # Audio trak2 starts immediately after video stbl/minf/mdia/trak!
        trak2_p = hb.find(b"trak", stco_p + stco_sz) - 4
        trak2_sz = struct.unpack(">I", hb[trak2_p:trak2_p + 4])[0]
        trak2_raw = hb[trak2_p:trak2_p + trak2_sz]
        a_info = parse_trak_timing_and_stco(trak2_raw)
        a_sec = a_info["dur"] / a_info["ts"]

        # Detect video timescale cleanly (30fps = 15360/512 vs 30000/1000)
        v_ts, v_delta = 15360, 512
        fps_est = (vsamp / a_sec) if a_sec > 0 else 30.0
        if abs(fps_est - 24.0) < 0.5:
            v_ts, v_delta = 24000, 1000
        elif abs(fps_est - 60.0) < 0.5:
            v_ts, v_delta = 30720, 512

        dur_v = vsamp * v_delta
        mvhd_ts = 1000
        dur_m = int(round(max(dur_v / v_ts, a_sec) * mvhd_ts))
        kfs = scan_keyframes_in_mdat(f, stsc_entries, stsz_list, v_stco)

        def build_moov_for_delta(delta: int):
            shifted_v = [o + delta for o in v_stco]
            shifted_t2 = shift_stco_box(trak2_raw, delta)
            stbl1 = box(b"stbl",
                make_stsd_avc1(width, height, avcc_box) +
                make_stts([(vsamp, v_delta)]) +
                ctts_box +
                make_stss(kfs) +
                stsc_box +
                stsz_box +
                make_stco(shifted_v)
            )
            minf1 = box(b"minf", make_vmhd() + make_dinf() + stbl1)
            mdia1 = box(b"mdia", make_mdhd(v_ts, dur_v) + make_hdlr(b"vide") + minf1)
            trak1 = box(b"trak", make_tkhd(1, int(round(dur_v * mvhd_ts / v_ts)), width, height) + mdia1)
            return box(b"moov", make_mvhd(mvhd_ts, dur_m, 3) + trak1 + shifted_t2)

        ftyp = box(b"ftyp", b"isom\x00\x00\x02\x00isomiso2avc1mp41")
        moov0 = build_moov_for_delta(0)
        new_off0 = len(ftyp) + len(moov0)
        if new_off0 <= orig_mdat_off and (orig_mdat_off - new_off0) >= 8:
            free_pad = box(b"free", b"\x00" * (orig_mdat_off - new_off0 - 8))
            header = ftyp + moov0 + free_pad
        elif new_off0 == orig_mdat_off:
            header = ftyp + moov0
        else:
            delta = new_off0 - orig_mdat_off
            moov1 = build_moov_for_delta(delta)
            # Recompute once in case co64 changed length (unlikely)
            if len(ftyp) + len(moov1) != orig_mdat_off + delta:
                delta = (len(ftyp) + len(moov1)) - orig_mdat_off
                moov1 = build_moov_for_delta(delta)
            header = ftyp + moov1

        with open(tmp_out, "wb") as dst:
            dst.write(header)
            f.seek(orig_mdat_off)
            copy_range(f, dst, osize - orig_mdat_off)
    return f"faststart_known({width}x{height}, kfs={len(kfs)})"


def parse_sps_wh(sps: bytes):
    rbsp = bytearray()
    i = 1
    while i < len(sps):
        if i + 2 < len(sps) and sps[i:i + 3] == b"\x00\x00\x03":
            rbsp.extend(b"\x00\x00")
            i += 3
        else:
            rbsp.append(sps[i])
            i += 1

    class BR:
        def __init__(self, d):
            self.d = d; self.p = 0
        def u(self, n):
            v = 0
            for _ in range(n):
                b = (self.d[self.p >> 3] >> (7 - (self.p & 7))) & 1
                v = (v << 1) | b; self.p += 1
            return v
        def ue(self):
            z = 0
            while self.u(1) == 0:
                z += 1
            return ((1 << z) - 1) + self.u(z)
        def se(self):
            v = self.ue()
            return (v + 1) // 2 if (v & 1) else -(v // 2)

    br = BR(bytes(rbsp))
    prof = br.u(8); _c = br.u(8); _l = br.u(8); _sid = br.ue()
    chroma = 1
    if prof in (100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134):
        chroma = br.ue()
        if chroma == 3:
            br.u(1)
        br.ue(); br.ue(); br.u(1)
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
        br.u(1); br.se(); br.se()
        for _ in range(br.ue()):
            br.se()
    br.ue(); br.u(1)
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


def recover_faststart_2025(src_path: str, tmp_out: str, osize: int, enclen: int):
    """Recover 2025_11_07 20_14.nsm where avcC/stts/stss/stsc/stsz were encrypted in [0..4096] but AUD+SPS/PPS live inside mdat."""
    with open(src_path, "rb") as f:
        f.seek(enclen)
        hb = f.read(1024 * 1024)
        mdat_idx = hb.find(b"mdat")
        orig_mdat_off = enclen + mdat_idx - 4
        stco_p = hb.find(b"stco") - 4
        vchunks = struct.unpack(">I", hb[stco_p + 12:stco_p + 16])[0]
        v_stco = list(struct.unpack(f">{vchunks}I", hb[stco_p + 16:stco_p + 16 + 4 * vchunks]))
        trak2_p = hb.find(b"trak", stco_p) - 4
        trak2_sz = struct.unpack(">I", hb[trak2_p:trak2_p + 4])[0]
        trak2_raw = hb[trak2_p:trak2_p + trak2_sz]
        a_info = parse_trak_timing_and_stco(trak2_raw)
        a_sec = a_info["dur"] / a_info["ts"]

        all_pts = sorted([(o, 1, idx) for idx, o in enumerate(v_stco)] + [(o, 2, idx) for idx, o in enumerate(a_info["stco"])])
        all_pts.append((osize, 0, -1))
        chunk_ends = {}
        for k in range(len(all_pts) - 1):
            if all_pts[k][1] == 1:
                chunk_ends[all_pts[k][2]] = all_pts[k + 1][0]

        f.seek(orig_mdat_off)
        mdat_data = f.read(osize - orig_mdat_off)
        v_sizes = []
        v_stsc = []
        v_stss = []
        sps = pps = None

        for ci, coff in enumerate(v_stco):
            cend = chunk_ends[ci]
            rel0 = coff - orig_mdat_off
            rel1 = cend - orig_mdat_off
            pos = rel0
            chunk_samples = []
            cur_samp_start = pos
            cur_has_vcl = False
            cur_is_idr = False
            while pos + 4 <= rel1:
                nl = struct.unpack(">I", mdat_data[pos:pos + 4])[0]
                if nl <= 0 or pos + 4 + nl > rel1:
                    break
                nal = mdat_data[pos + 4:pos + 4 + nl]
                nt = nal[0] & 0x1F
                if nt == 9:
                    if cur_has_vcl:
                        chunk_samples.append((pos - cur_samp_start, cur_is_idr))
                        cur_samp_start = pos
                        cur_has_vcl = False
                        cur_is_idr = False
                else:
                    if nt == 7 and sps is None:
                        sps = nal
                    elif nt == 8 and pps is None:
                        pps = nal
                    elif nt == 5:
                        cur_is_idr = True
                        cur_has_vcl = True
                    elif nt in (1, 2, 3, 4):
                        cur_has_vcl = True
                pos += 4 + nl
            if cur_has_vcl or pos > cur_samp_start:
                chunk_samples.append((rel1 - cur_samp_start, cur_is_idr))

            if not v_stsc or v_stsc[-1][1] != len(chunk_samples):
                v_stsc.append((ci + 1, len(chunk_samples), 1))
            for ssz, idr in chunk_samples:
                v_sizes.append(ssz)
                if idr:
                    v_stss.append(len(v_sizes))

        width, height = parse_sps_wh(sps)
        avcc_box = make_avcc_from_sps_pps(sps, pps)
        vsamp = len(v_sizes)
        fps = int(round(vsamp / a_sec))
        v_ts, v_delta = fps * 1000, 1000
        dur_v = vsamp * v_delta
        mvhd_ts = 1000
        dur_m = int(round(max(dur_v / v_ts, a_sec) * mvhd_ts))

        def build_moov_delta(delta: int):
            sv = [o + delta for o in v_stco]
            st2 = shift_stco_box(trak2_raw, delta)
            stbl1 = box(b"stbl",
                make_stsd_avc1(width, height, avcc_box) +
                make_stts([(vsamp, v_delta)]) +
                make_stss(v_stss) +
                make_stsc(v_stsc) +
                make_stsz(v_sizes) +
                make_stco(sv)
            )
            minf1 = box(b"minf", make_vmhd() + make_dinf() + stbl1)
            mdia1 = box(b"mdia", make_mdhd(v_ts, dur_v) + make_hdlr(b"vide") + minf1)
            trak1 = box(b"trak", make_tkhd(1, int(round(dur_v * mvhd_ts / v_ts)), width, height) + mdia1)
            return box(b"moov", make_mvhd(mvhd_ts, dur_m, 3) + trak1 + st2)

        ftyp = box(b"ftyp", b"isom\x00\x00\x02\x00isomiso2avc1mp41")
        moov0 = build_moov_delta(0)
        delta = (len(ftyp) + len(moov0)) - orig_mdat_off
        moov1 = build_moov_delta(delta)
        if len(ftyp) + len(moov1) != orig_mdat_off + delta:
            delta = (len(ftyp) + len(moov1)) - orig_mdat_off
            moov1 = build_moov_delta(delta)
        with open(tmp_out, "wb") as dst:
            dst.write(ftyp + moov1)
            dst.write(mdat_data)
    return f"faststart_inband({width}x{height}, fps={fps}, samples={vsamp})"


def ebml_vint_size(n: int) -> bytes:
    for w in range(1, 9):
        if n <= ((1 << (7 * w)) - 2):
            return (n | (1 << (7 * w))).to_bytes(w, "big")
    raise ValueError(n)


def mkv_elem(eid_hex: str, payload: bytes) -> bytes:
    return bytes.fromhex(eid_hex) + ebml_vint_size(len(payload)) + payload


def mkv_uint(eid_hex: str, v: int) -> bytes:
    ln = max(1, (v.bit_length() + 7) // 8)
    return mkv_elem(eid_hex, v.to_bytes(ln, "big"))


def mkv_str(eid_hex: str, s: str) -> bytes:
    return mkv_elem(eid_hex, s.encode("utf-8"))


def mkv_float(eid_hex: str, v: float) -> bytes:
    return mkv_elem(eid_hex, struct.pack(">d", v))


def read_vint(buf: bytes, p: int, is_id: bool = False):
    b0 = buf[p]
    for w in range(1, 9):
        if b0 & (1 << (8 - w)):
            val = b0 if is_id else (b0 & ((1 << (8 - w)) - 1))
            for k in range(1, w):
                val = (val << 8) | buf[p + k]
            return val, w
    return None, 0


def parse_ebml_elem(buf: bytes, p: int, end: int):
    eid, iw = read_vint(buf, p, is_id=True)
    if not iw or p + iw >= end:
        return None
    esz, sw = read_vint(buf, p + iw, is_id=False)
    if not sw:
        return None
    hdr = iw + sw
    if esz == ((1 << (7 * sw)) - 1):
        esz = end - (p + hdr)
    return eid, hdr, esz, p + hdr, min(end, p + hdr + esz)


def build_hvcc(vps: bytes, sps: bytes, pps: bytes) -> bytes:
    rbsp = bytearray()
    i = 2
    while i < len(sps):
        if i + 2 < len(sps) and sps[i:i + 3] == b"\x00\x00\x03":
            rbsp.extend(b"\x00\x00")
            i += 3
        else:
            rbsp.append(sps[i])
            i += 1
    hdr = bytearray([1, rbsp[1]])
    hdr.extend(rbsp[2:6])
    hdr.extend(rbsp[6:12])
    hdr.append(rbsp[12])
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


def recover_mkv(src_path: str, tmp_out: str, osize: int, enclen: int):
    vps = bytes.fromhex(MKV_VPS_HEX)
    sps = bytes.fromhex(MKV_SPS_HEX)
    pps = bytes.fromhex(MKV_PPS_HEX)
    hvcc = build_hvcc(vps, sps, pps)

    ebml = mkv_elem("1a45dfa3", (
        mkv_uint("4286", 1) + mkv_uint("42f7", 1) + mkv_uint("42f2", 4) +
        mkv_uint("42f3", 8) + mkv_str("4282", "matroska") +
        mkv_uint("4287", 4) + mkv_uint("4285", 2)
    ))
    info = mkv_elem("1549a966", (
        mkv_uint("2ad7b1", 1000000) +
        mkv_str("4d80", "libebml v1.4.5") +
        mkv_str("5741", "mkvmerge v86.0") +
        mkv_float("4489", 8020032.0)
    ))
    trks = bytearray()
    trks.extend(mkv_elem("ae", (
        mkv_uint("d7", 1) + mkv_uint("73c5", MKV_UIDS[0]) + mkv_uint("83", 1) +
        mkv_uint("9c", 0) + mkv_uint("23e383", 41708333) +
        mkv_str("86", "V_MPEGH/ISO/HEVC") +
        mkv_elem("63a2", hvcc) +
        mkv_elem("e0", mkv_uint("b0", 1920) + mkv_uint("ba", 804) + mkv_uint("54b0", 1920) + mkv_uint("54ba", 804))
    )))
    trks.extend(mkv_elem("ae", (
        mkv_uint("d7", 2) + mkv_uint("73c5", MKV_UIDS[1]) + mkv_uint("83", 2) +
        mkv_uint("9c", 0) + mkv_uint("23e383", 32000000) +
        mkv_str("86", "A_EAC3") +
        mkv_elem("e1", mkv_float("b5", 48000.0) + mkv_uint("9f", 8))
    )))
    for idx, tno in enumerate([3, 4, 5], 2):
        trks.extend(mkv_elem("ae", (
            mkv_uint("d7", tno) + mkv_uint("73c5", MKV_UIDS[idx]) + mkv_uint("83", 2) +
            mkv_uint("9c", 0) + mkv_uint("23e383", 32000000) +
            mkv_str("86", "A_AC3") +
            mkv_elem("e1", mkv_float("b5", 48000.0) + mkv_uint("9f", 2))
        )))
    comp_zlib = mkv_elem("6d80", mkv_elem("6240", mkv_elem("5034", mkv_uint("4254", 0))))
    for idx, tno in enumerate([6, 7, 8, 9, 10], 5):
        trks.extend(mkv_elem("ae", (
            mkv_uint("d7", tno) + mkv_uint("73c5", MKV_UIDS[idx]) + mkv_uint("83", 0x11) +
            mkv_uint("9c", 0) + mkv_str("86", "S_HDMV/PGS") +
            comp_zlib
        )))
    tracks = mkv_elem("1654ae6b", bytes(trks))
    seg_hdr = bytes.fromhex("1853806701ffffffffffffff")

    cues_off = 6799548997
    cluster_start = 1528733
    # Find first Cluster >= 1528733 whose first video SimpleBlock is an IDR/CRA keyframe!
    with open(src_path, "rb") as src:
        src.seek(cluster_start)
        scan = src.read(40 * 1024 * 1024)
        pos = 0
        kf_cluster_off = cluster_start
        while pos + 8 < len(scan):
            el = parse_ebml_elem(scan, pos, len(scan))
            if not el:
                break
            eid, _, _, d0, d1 = el
            if eid == 0x1F43B675:
                cp = d0
                found_kf = False
                while cp + 4 < d1:
                    cel = parse_ebml_elem(scan, cp, d1)
                    if not cel:
                        break
                    ceid, _, _, cd0, cd1 = cel
                    if ceid == 0xA3:
                        trk, tw = read_vint(scan, cd0)
                        if trk == 1:
                            flags = scan[cd0 + tw + 2]
                            if flags & 0x80:
                                found_kf = True
                            break
                    cp = cd1
                if found_kf:
                    kf_cluster_off = cluster_start + pos
                    break
            pos = d1

        raw_mkv = tmp_out + ".raw.mkv"
        try:
            with open(raw_mkv, "wb") as dst:
                dst.write(ebml + seg_hdr + info + tracks)
                src.seek(kf_cluster_off)
                copy_range(src, dst, cues_off - kf_cluster_off)

            # Remux to rebuild SeekHead + Cues index & normalize start timestamps cleanly!
            r = subprocess.run(
                ["ffmpeg", "-y", "-v", "error", "-i", raw_mkv, "-map", "0", "-c", "copy", "-f", "matroska", tmp_out],
                capture_output=True, text=True, timeout=900
            )
            if r.returncode == 0 and os.path.exists(tmp_out) and os.path.getsize(tmp_out) > 1000000:
                return f"mkv_remuxed_10tracks(kf_cluster_off={kf_cluster_off})"
            log(f"WARN mkv remux fallback: rc={r.returncode} err={r.stderr[:200]}")
            shutil.move(raw_mkv, tmp_out)
            return f"mkv_raw_10tracks(kf_cluster_off={kf_cluster_off})"
        finally:
            if os.path.exists(raw_mkv):
                os.remove(raw_mkv)


def verify_video(fpath: str):
    """Run ffprobe + 3-point ffmpeg decode verification (start, mid, tail)."""
    pr = subprocess.run(
        ["ffprobe", "-v", "error", "-show_entries",
         "stream=index,codec_type,codec_name,width,height,r_frame_rate,channels,sample_rate",
         "-show_entries", "format=duration,size",
         "-of", "json", fpath],
        capture_output=True, text=True, timeout=60
    )
    if pr.returncode != 0:
        return {"ok": False, "probe_err": pr.stderr.strip()[:300]}
    meta = json.loads(pr.stdout)
    dur = float(meta.get("format", {}).get("duration") or 0)
    streams = meta.get("streams", [])
    pts = [0.0, max(1.0, dur * 0.5), max(1.0, dur - 5.0)]
    dec_res = {}
    all_ok = True
    for label, ss in zip(["start", "mid", "tail"], pts):
        cmd = ["ffmpeg", "-v", "error"]
        if ss > 0:
            cmd += ["-ss", f"{ss:.2f}"]
        cmd += ["-i", fpath, "-t", "4", "-map", "0:v", "-map", "0:a", "-f", "null", "-"]
        dr = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        err = dr.stderr.strip()
        dec_res[label] = {"rc": dr.returncode, "err": err[:200]}
        if dr.returncode != 0:
            all_ok = False
    return {
        "ok": all_ok,
        "duration": round(dur, 2),
        "streams": streams,
        "decode": dec_res,
    }


def fix_owner_perm(path: str, is_dir: bool = False, mtime: float = None):
    try:
        os.chown(path, UID, GID)
        os.chmod(path, 0o755 if is_dir else 0o644)
        if not is_dir and mtime is not None:
            os.utime(path, (mtime, mtime))
    except Exception:
        pass


def ensure_out_dir(dir_path: str):
    rel_parts = os.path.relpath(dir_path, OUT_ROOT).split(os.sep) if dir_path != OUT_ROOT else []
    cur = OUT_ROOT
    os.makedirs(cur, exist_ok=True)
    fix_owner_perm(cur, is_dir=True)
    for part in rel_parts:
        if not part or part == ".":
            continue
        cur = os.path.join(cur, part)
        os.makedirs(cur, exist_ok=True)
        fix_owner_perm(cur, is_dir=True)


def main():
    os.nice(19)
    ensure_out_dir(OUT_ROOT)
    choi_avcc = bytes.fromhex(CHOI_AVCC_HEX)
    marvel_avcc = bytes.fromhex(MARVEL_AVCC_HEX)

    # Collect all .nsm files deterministically
    nsm_files = []
    for root, dirs, files in os.walk(SRC_ROOT):
        if "@eaDir" in root:
            continue
        dirs.sort()
        for fn in sorted(files):
            if fn.endswith(".nsm"):
                p = os.path.join(root, fn)
                rel = os.path.relpath(p, SRC_ROOT)
                nsm_files.append((p, rel))

    log(f"Found {len(nsm_files)} .nsm files under {SRC_ROOT}")
    results = []
    t0 = time.time()

    for idx, (src_p, rel) in enumerate(nsm_files, 1):
        sz = os.path.getsize(src_p)
        mtime = os.stat(src_p).st_mtime
        with open(src_p, "rb") as f:
            ext, osize, enclen = parse_harr_info(f, sz)

        base = rel[:-4] if rel.endswith(".nsm") else rel
        if not base.lower().endswith("." + ext.lower()):
            base = f"{base}.{ext}"
        out_p = os.path.join(OUT_ROOT, base)
        out_dir = os.path.dirname(out_p)
        ensure_out_dir(out_dir)

        if ext == "pdf":
            rec = {
                "idx": idx, "rel": rel, "ext": ext, "osize": osize, "enclen": enclen,
                "status": "unrecoverable_encrypted_small_pdf", "out": None
            }
            results.append(rec)
            log(f"[{idx}/{len(nsm_files)}] SKIP unrecoverable PDF (<enc_len): {rel} ({osize}B < {enclen}B)")
            continue

        # Resume safety: skip if final output already exists & passes quick probe
        if os.path.exists(out_p) and os.path.getsize(out_p) > 0:
            v = verify_video(out_p)
            if v.get("ok"):
                fix_owner_perm(out_p, is_dir=False, mtime=mtime)
                results.append({"idx": idx, "rel": rel, "out": base, "osize": osize, "enclen": enclen, "status": "already_ok", "verify": v})
                log(f"[{idx}/{len(nsm_files)}] ALREADY OK: {base} ({v.get('duration')}s)")
                continue

        tmp_p = out_p + f".recovering.{ext}"
        if os.path.exists(tmp_p):
            os.remove(tmp_p)

        try:
            f_start = time.time()
            # Classify video format
            if ext == "mkv":
                method = recover_mkv(src_p, tmp_p, osize, enclen)
            else:
                # Inspect encrypted MP4 to distinguish tail-moov vs faststart
                with open(src_p, "rb") as f:
                    f.seek(enclen)
                    probe_head = f.read(min(8 * 1024 * 1024, osize - enclen))
                    # In tail-moov, offset 4096..8MB is inside mdat (NOT containing stco/trak before mdat)
                    stco_pos = probe_head.find(b"stco")
                    mdat_pos = probe_head.find(b"mdat")
                    is_faststart = (mdat_pos >= 4 and (stco_pos != -1 and stco_pos < mdat_pos))
                    has_ctts = (probe_head.find(b"ctts") != -1 and probe_head.find(b"ctts") < mdat_pos) if is_faststart else False

                if not is_faststart:
                    method = recover_tail_moov(src_p, tmp_p, osize, enclen)
                elif "마블_기본편" in rel:
                    method = recover_faststart_known(src_p, tmp_p, osize, enclen, marvel_avcc, 1920, 1080)
                elif has_ctts:
                    method = recover_faststart_known(src_p, tmp_p, osize, enclen, choi_avcc, 1920, 1080)
                else:
                    method = recover_faststart_2025(src_p, tmp_p, osize, enclen)

            v = verify_video(tmp_p)
            if not v.get("ok"):
                raise RuntimeError(f"Verification failed: {v}")

            os.replace(tmp_p, out_p)
            fix_owner_perm(out_p, is_dir=False, mtime=mtime)
            dt = round(time.time() - f_start, 1)
            errs_summary = {k: dv["err"] for k, dv in v["decode"].items() if dv["err"]}
            rec = {
                "idx": idx, "rel": rel, "out": base, "ext": ext, "osize": osize,
                "final_size": os.path.getsize(out_p), "enclen": enclen, "method": method,
                "status": "recovered_ok", "sec": dt, "verify": v, "warn_summary": errs_summary,
            }
            results.append(rec)
            vs = next((s for s in v["streams"] if s.get("codec_type") == "video"), {})
            log(f"[{idx}/{len(nsm_files)}] OK ({dt}s) {base} | {method} | {vs.get('codec_name')} {vs.get('width')}x{vs.get('height')} dur={v['duration']}s warns={len(errs_summary)}")
        except Exception as e:
            if os.path.exists(tmp_p):
                os.remove(tmp_p)
            rec = {"idx": idx, "rel": rel, "out": base, "ext": ext, "osize": osize, "enclen": enclen, "status": "failed", "error": str(e)}
            results.append(rec)
            log(f"[{idx}/{len(nsm_files)}] FAIL {rel}: {e}")

    # Write final JSONL & human-readable report
    total_dt = round(time.time() - t0, 1)
    ok_list = [r for r in results if r["status"] in ("recovered_ok", "already_ok")]
    fail_list = [r for r in results if r["status"] == "failed"]
    unrec_list = [r for r in results if r["status"] == "unrecoverable_encrypted_small_pdf"]

    json_p = os.path.join(OUT_ROOT, "RECOVERY_VIDEO_RESULTS.json")
    with open(json_p, "w", encoding="utf-8") as jf:
        json.dump({
            "completed_kst": datetime.now(KST).isoformat(),
            "elapsed_sec": total_dt,
            "counts": {"total_nsm": len(nsm_files), "recovered_ok": len(ok_list), "failed": len(fail_list), "unrecoverable_pdf": len(unrec_list)},
            "items": results,
        }, jf, indent=2, ensure_ascii=False)
    fix_owner_perm(json_p, is_dir=False)

    summary_lines = [
        "================================================================",
        "DS1019+ /volume1/video HARR(.nsm) 비파괴 복구 결과 리포트",
        f"완료 시각(KST): {datetime.now(KST).strftime('%Y-%m-%d %H:%M:%S %Z')}",
        f"총 소요 시간: {total_dt}s",
        f"원본 경로(보존): /volume1/video (Read-Only 마운트, 원본 미수정)",
        f"복구 출력 경로: /volume1/cloud/recovered_carved/video (uid={UID}, gid={GID})",
        "================================================================",
        f"전체 .nsm 파일 수: {len(nsm_files)}개",
        f"  - 동영상 복구 및 ffprobe/ffmpeg 검증 완료: {len(ok_list)}개 / 86개",
        f"  - 복구 실패: {len(fail_list)}개",
        f"  - 복구 불가 (암호화 길이 256KB 미만 소형 PDF): {len(unrec_list)}개",
        "",
        "[복구 완료 동영상 목록 및 검증 결과]",
    ]
    for r in ok_list:
        v = r["verify"]
        vs = next((s for s in v["streams"] if s.get("codec_type") == "video"), {})
        w_cnt = sum(1 for dv in v["decode"].values() if dv.get("err"))
        sz_mb = round((r.get("final_size") or r["osize"]) / 1048576, 2)
        summary_lines.append(
            f"  - {r['out']} | {sz_mb} MB | {vs.get('codec_name')} {vs.get('width')}x{vs.get('height')} | "
            f"{v.get('duration')}s | {r.get('method', r['status'])} | decode_err_points={w_cnt}"
        )
    if fail_list:
        summary_lines.append("")
        summary_lines.append("[복구 실패 항목]")
        for r in fail_list:
            summary_lines.append(f"  - {r['rel']} : {r.get('error')}")
    summary_lines.append("")
    summary_lines.append("[복구 불가 소형 PDF 목록 (파일 전체 < enc_len=262,144B, 비암호화 데이터 0바이트)]")
    for r in unrec_list:
        summary_lines.append(f"  - {r['rel']} ({r['osize']} bytes < {r['enclen']} bytes)")

    sum_p = os.path.join(OUT_ROOT, "RECOVERY_VIDEO_SUMMARY.txt")
    with open(sum_p, "w", encoding="utf-8") as sf:
        sf.write("\n".join(summary_lines) + "\n")
    fix_owner_perm(sum_p, is_dir=False)
    fix_owner_perm(LOG_FILE, is_dir=False)

    log(f"ALL DONE in {total_dt}s: ok={len(ok_list)}, fail={len(fail_list)}, unrecoverable_pdf={len(unrec_list)}")


if __name__ == "__main__":
    main()
