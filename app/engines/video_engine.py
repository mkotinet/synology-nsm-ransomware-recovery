"""Video structural recovery & multi-point FFmpeg verification engine (MP4, MOV, MKV, AVI, TS)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import json
import os
import re
import shutil
import signal
import struct
import subprocess
from pathlib import Path
import time
from typing import Callable

from ..harr import JobCancelledError, UnrecoverableFormatError
from .subproc import kill_process_group


def _check_cancel(cancel_check: Callable[[], bool] | None) -> None:
    if cancel_check and cancel_check():
        raise JobCancelledError("사용자에 의해 작업이 취소되었습니다.")


def _run_ffmpeg(
    cmd: list[str],
    timeout: int = 300,
    cancel_check: Callable[[], bool] | None = None,
    input_bytes: bytes | None = None,
) -> subprocess.CompletedProcess:
    """cancel_check 폴링과 대용량 파이프 입출력 데드락 방지를 지원하는 FFmpeg 실행 헬퍼."""
    import threading

    _check_cancel(cancel_check)
    stdin_pipe = subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL
    proc = subprocess.Popen(
        cmd,
        stdin=stdin_pipe,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    feed_thread = None
    if input_bytes is not None and proc.stdin is not None:
        stdin_stream = proc.stdin

        def _feed_stdin() -> None:
            try:
                stdin_stream.write(input_bytes)
                stdin_stream.close()
            except OSError:
                pass

        feed_thread = threading.Thread(target=_feed_stdin, daemon=True)
        feed_thread.start()

    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []

    def _drain(stream, sink: list[bytes]) -> None:
        if stream is None:
            return
        try:
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    break
                sink.append(chunk)
        except OSError:
            pass
        finally:
            try:
                stream.close()
            except OSError:
                pass

    t_out = threading.Thread(target=_drain, args=(proc.stdout, out_chunks), daemon=True)
    t_err = threading.Thread(target=_drain, args=(proc.stderr, err_chunks), daemon=True)
    t_out.start()
    t_err.start()

    def _cleanup_streams() -> None:
        if feed_thread is not None:
            feed_thread.join(timeout=1.0)
            proc.stdin = None
        t_out.join(timeout=2.0)
        t_err.join(timeout=2.0)

    deadline = time.monotonic() + timeout
    poll_interval = 0.03
    while proc.poll() is None:
        if cancel_check and cancel_check():
            kill_process_group(proc)
            _cleanup_streams()
            raise JobCancelledError("사용자에 의해 작업이 취소되었습니다.")
        if time.monotonic() > deadline:
            kill_process_group(proc)
            _cleanup_streams()
            raise subprocess.TimeoutExpired(cmd, timeout)
        time.sleep(poll_interval)
        poll_interval = min(0.18, poll_interval * 1.5)
    proc.wait()
    _cleanup_streams()
    return subprocess.CompletedProcess(
        cmd,
        proc.returncode,
        stdout=b"".join(out_chunks).decode("utf-8", "replace"),
        stderr=b"".join(err_chunks).decode("utf-8", "replace"),
    )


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


def _make_stsd_video(codec_tag: bytes, width: int, height: int, codec_box: bytes) -> bytes:
    # ISO/IEC 14496-12 VisualSampleEntry exact 18-byte block (>HHIIIH)
    entry_payload = (
        b"\x00" * 6
        + struct.pack(">H", 1)
        + b"\x00" * 16
        + struct.pack(">HHIIIH", width, height, 0x00480000, 0x00480000, 0, 1)
        + b"\x00" * 32
        + struct.pack(">Hh", 0x0018, -1)
        + codec_box
    )
    return _fullbox(b"stsd", 0, 0, struct.pack(">I", 1) + _box(codec_tag, entry_payload))


def _make_stsd_avc1(width: int, height: int, avcc_box: bytes) -> bytes:
    return _make_stsd_video(b"avc1", width, height, avcc_box)


def _make_stsd_hvc1(width: int, height: int, hvcc_box: bytes) -> bytes:
    return _make_stsd_video(b"hvc1", width, height, hvcc_box)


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
    handler = b""
    has_stsd = False
    offs: list[int] = []
    stsc: list[tuple[int, int, int]] = []
    stsz: list[int] = []
    stts: list[tuple[int, int]] = []
    stss: list[int] = []

    def walk(start: int, end: int):
        nonlocal ts, dur, handler, has_stsd
        for btp, p, h, b_end in _iter_mp4_boxes(trak_buf, start, end):
            if btp in (b"trak", b"mdia", b"minf", b"stbl"):
                walk(h, b_end)
            elif btp == b"hdlr" and b_end - h >= 12:
                handler = trak_buf[h + 8:h + 12]
            elif btp == b"stsd":
                has_stsd = True
            elif btp == b"mdhd":
                ver = trak_buf[h]
                if ver == 0 and b_end - h >= 20:
                    ts, dur = struct.unpack(">II", trak_buf[h + 12:h + 20])
                elif b_end - h >= 32:
                    ts = struct.unpack(">I", trak_buf[h + 20:h + 24])[0]
                    dur = struct.unpack(">Q", trak_buf[h + 24:h + 32])[0]
            elif btp == b"stts" and b_end - h >= 8:
                cnt = struct.unpack(">I", trak_buf[h + 4:h + 8])[0]
                if h + 8 + cnt * 8 <= b_end:
                    stts.extend(struct.unpack(">II", trak_buf[h + 8 + i * 8:h + 16 + i * 8]) for i in range(cnt))
            elif btp == b"stss" and b_end - h >= 8:
                cnt = struct.unpack(">I", trak_buf[h + 4:h + 8])[0]
                if h + 8 + 4 * cnt <= b_end:
                    stss.extend(struct.unpack(f">{cnt}I", trak_buf[h + 8:h + 8 + 4 * cnt]))
            elif btp == b"stsc" and b_end - h >= 8:
                cnt = struct.unpack(">I", trak_buf[h + 4:h + 8])[0]
                if h + 8 + cnt * 12 <= b_end:
                    stsc.extend(struct.unpack(">III", trak_buf[h + 8 + i * 12:h + 20 + i * 12]) for i in range(cnt))
            elif btp == b"stsz" and b_end - h >= 12:
                fixed_sz, cnt = struct.unpack(">II", trak_buf[h + 4:h + 12])
                if fixed_sz == 0 and h + 12 + 4 * cnt <= b_end:
                    stsz.extend(struct.unpack(f">{cnt}I", trak_buf[h + 12:h + 12 + 4 * cnt]))
                elif fixed_sz > 0:
                    stsz.extend([fixed_sz] * cnt)
            elif btp == b"stco" and b_end - h >= 8:
                cnt = struct.unpack(">I", trak_buf[h + 4:h + 8])[0]
                if h + 8 + 4 * cnt <= b_end:
                    offs.extend(struct.unpack(f">{cnt}I", trak_buf[h + 8:h + 8 + 4 * cnt]))
            elif btp == b"co64" and b_end - h >= 8:
                cnt = struct.unpack(">I", trak_buf[h + 4:h + 8])[0]
                if h + 8 + 8 * cnt <= b_end:
                    offs.extend(struct.unpack(f">{cnt}Q", trak_buf[h + 8:h + 8 + 8 * cnt]))

    walk(0, len(trak_buf))
    return {
        "handler": handler,
        "has_stsd": has_stsd,
        "ts": ts,
        "dur": dur,
        "stco": offs,
        "stsc": stsc,
        "stsz": stsz,
        "stts": stts,
        "stss": stss,
    }


def _is_valid_moov_box(moov_buf: bytes) -> bool:
    """Validate that a candidate moov box parses cleanly into mvhd + at least one trak."""
    if len(moov_buf) < 24 or moov_buf[4:8] != b"moov":
        return False
    has_mvhd = False
    has_trak = False
    end_pos = 0
    for btp, _, _, b_end in _iter_mp4_boxes(moov_buf, 8, len(moov_buf)):
        if btp == b"mvhd":
            has_mvhd = True
        elif btp == b"trak":
            has_trak = True
        end_pos = b_end
    return has_mvhd and has_trak and end_pos == len(moov_buf)


def _find_tail_moov(f, osize: int, enclen: int):
    read_sz = min(64 * 1024 * 1024, max(0, osize - enclen))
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
        if 24 <= bsz <= len(tb) - mp:
            cand_moov = tb[mp:mp + bsz]
            at_eof_or_std_box = (mp + bsz == len(tb)) or (
                mp + bsz + 8 <= len(tb) and tb[mp + bsz + 4:mp + bsz + 8] in (b"free", b"skip", b"wide", b"uuid", b"meta", b"udta")
            )
            if at_eof_or_std_box or _is_valid_moov_box(cand_moov):
                moov_off = osize - read_sz + mp
                return moov_off, cand_moov, tb[mp:]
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


def _copy_range(src, dst, length: int, cancel_check: Callable[[], bool] | None = None):
    buf_sz = 8 * 1024 * 1024
    rem = length
    while rem > 0:
        _check_cancel(cancel_check)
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


def _recover_tail_moov(
    src_path: str,
    tmp_out: str,
    osize: int,
    enclen: int,
    cancel_check: Callable[[], bool] | None = None,
) -> str:
    with open(src_path, "rb") as src:
        moov_off, moov, _ = _find_tail_moov(src, osize, enclen)
        tail_end = moov_off + len(moov)
        traks = []
        for btp, p, _, b_end in _iter_mp4_boxes(moov, 8, len(moov)):
            if btp == b"trak":
                traks.append(_parse_trak_timing_and_stco(moov[p:b_end]))
        if not traks:
            raise ValueError("No tracks inside tail moov")
        v_tr = next(
            (t for t in traks if t.get("handler") == b"vide"),
            next((t for t in traks if t["stss"]), traks[0]),
        )
        other_trs = [t for t in traks if t is not v_tr]

        all_ch = [c for t in traks for c in t["stco"] if c > 0]
        if not all_ch:
            raise ValueError("Empty stco offsets in tail moov")
        min_off = min(all_ch)
        if min_off < 16:
            raise ValueError(f"Unexpected min chunk off {min_off} < 16")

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
        if len(ftyp) > mdat_start:
            ftyp = _box(b"ftyp", b"isom\x00\x00\x02\x00")
        pad_len = mdat_start - len(ftyp)
        if pad_len == 0:
            pad = b""
        elif pad_len >= 8:
            pad = _box(b"free", b"\x00" * (pad_len - 8))
        elif pad_len > 0:
            ftyp = _box(b"ftyp", ftyp[8:] + b"\x00" * pad_len)
            pad = b""
        else:
            raise ValueError(f"mdat_start ({mdat_start}) too small for ftyp box")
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
                _copy_range(src, dst, tail_end - resume_off, cancel_check=cancel_check)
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
                    _copy_range(src, dst, tail_end - enclen, cancel_check=cancel_check)
                else:
                    src.seek(min_off)
                    _copy_range(src, dst, tail_end - min_off, cancel_check=cancel_check)

            if first_clean_kf is not None:
                ss_t = first_clean_kf[2] + 0.015
                trim_attempts = [
                    ["ffmpeg", "-y", "-v", "error", "-ss", f"{ss_t:.6f}", "-i", raw_tmp,
                     "-c", "copy", "-avoid_negative_ts", "make_zero", "-movflags", "+faststart", "-f", "mp4", tmp_out],
                    # Track 7: Drop GoPro gpmd/tmcd/subtitle aux data tracks when standard copy fails
                    ["ffmpeg", "-y", "-v", "error", "-ss", f"{ss_t:.6f}", "-i", raw_tmp,
                     "-map", "0:v:0", "-map", "0:a:0?", "-dn", "-sn", "-c", "copy",
                     "-avoid_negative_ts", "make_zero", "-movflags", "+faststart", "-f", "mp4", tmp_out],
                ]
                for tcmd in trim_attempts:
                    r = _run_ffmpeg(tcmd, timeout=600, cancel_check=cancel_check)
                    if r.returncode == 0 and os.path.exists(tmp_out) and os.path.getsize(tmp_out) > 0:
                        return f"tail_moov_clean_trim(ss={first_clean_kf[2]:.2f}s)"
            # Also try aux-track drop remux on full raw_tmp before returning raw
            r_drop = _run_ffmpeg(
                ["ffmpeg", "-y", "-v", "error", "-i", raw_tmp, "-map", "0:v:0", "-map", "0:a:0?",
                 "-dn", "-sn", "-c", "copy", "-movflags", "+faststart", "-f", "mp4", tmp_out],
                timeout=600,
                cancel_check=cancel_check,
            )
            if r_drop.returncode == 0 and os.path.exists(tmp_out) and os.path.getsize(tmp_out) > 2048:
                return "tail_moov_drop_aux"
            shutil.move(raw_tmp, tmp_out)
            return "tail_moov_zero_head"
        finally:
            if os.path.exists(raw_tmp):
                os.remove(raw_tmp)


def _scan_keyframes_in_mdat(
    f,
    stsc_entries,
    stsz_list,
    stco_list,
    is_hevc: bool = False,
) -> list[int]:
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
                    if is_hevc:
                        nt = (buf[pos + 4] >> 1) & 0x3F
                        if 16 <= nt <= 21:
                            is_idr = True
                            break
                    else:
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
    if len(sps) < 4:
        raise ValueError("Truncated H.264 SPS")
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
            self.total_bits = len(d) * 8

        def u(self, n: int) -> int:
            if n <= 0:
                return 0
            if self.p + n > self.total_bits:
                raise ValueError("Truncated H.264 SPS")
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
                if z > 31:
                    raise ValueError("Invalid H.264 SPS Exp-Golomb")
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
        cnt = br.ue()
        if cnt > 256:
            raise ValueError("Invalid H.264 SPS ref frames in POC cycle")
        for _ in range(cnt):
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
    if w < 16 or h < 16 or w > 8192 or h > 8192:
        raise ValueError(f"Implausible H.264 SPS dimensions: {w}x{h}")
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
    sps_cnt = avcc_box[8 + 5] & 0x1F
    if sps_cnt < 1 or len(avcc_box) < 16:
        return None
    sps_len = struct.unpack(">H", avcc_box[14:16])[0]
    if 16 + sps_len > len(avcc_box):
        return None
    sps = avcc_box[16:16 + sps_len]
    try:
        w, h = _parse_sps_wh(sps)
    except ValueError:
        return None
    return avcc_box, w, h


def extract_codec_from_mp4_buf(buf: bytes) -> tuple[bytes, bytes, int, int] | None:
    """Extract (codec_tag, codec_box, width, height) for avc1/hvc1/av01/vp09 from MP4 header/tail."""
    avcc = extract_avcc_from_mp4_head(buf)
    if avcc:
        return b"avc1", avcc[0], avcc[1], avcc[2]

    for tag, box_name in ((b"hvc1", b"hvcC"), (b"hev1", b"hvcC"), (b"av01", b"av1C"), (b"vp09", b"vpcC")):
        t_idx = buf.find(tag)
        if t_idx < 4:
            continue
        t_sz = struct.unpack(">I", buf[t_idx - 4:t_idx])[0]
        if t_sz < 86 or t_idx - 4 + t_sz > len(buf):
            continue
        entry = buf[t_idx - 4:t_idx - 4 + t_sz]
        # VisualSampleEntry: width at +32, height at +34
        w, h = struct.unpack(">HH", entry[32:36])
        c_idx = entry.find(box_name, 78)
        if c_idx >= 4:
            c_sz = struct.unpack(">I", entry[c_idx - 4:c_idx])[0]
            if 12 <= c_sz <= len(entry) - (c_idx - 4) and 16 <= w <= 8192 and 16 <= h <= 8192:
                return tag, entry[c_idx - 4:c_idx - 4 + c_sz], w, h
    return None


def find_sibling_codec_config(src_path: str, sibling_bytes: bytes | None = None) -> tuple[bytes, bytes, int, int] | None:
    """Find intact video codec config (avcC/hvcC/av1C/vpcC) from caller bytes or same-dir MP4/MOV (head + tail)."""
    if sibling_bytes:
        parsed = extract_codec_from_mp4_buf(sibling_bytes)
        if parsed:
            return parsed

    parent = Path(src_path).parent
    if not parent.is_dir():
        return None
    try:
        for entry in sorted(parent.iterdir()):
            if entry.is_file() and entry.suffix.lower() in (".mp4", ".mov", ".m4v"):
                fsz = entry.stat().st_size
                if fsz <= 2048:
                    continue
                with open(entry, "rb") as f:
                    head = f.read(min(4 * 1024 * 1024, fsz))
                    parsed = extract_codec_from_mp4_buf(head)
                    if parsed:
                        return parsed
                    if fsz > 4 * 1024 * 1024:
                        tail_rd = min(16 * 1024 * 1024, fsz)
                        f.seek(fsz - tail_rd)
                        tail = f.read(tail_rd)
                        parsed_t = extract_codec_from_mp4_buf(tail)
                        if parsed_t:
                            return parsed_t
    except Exception:
        pass
    return None


def find_sibling_avcc(src_path: str, sibling_bytes: bytes | None = None) -> tuple[bytes, int, int] | None:
    """Find intact avcC box from caller-supplied sibling bytes or same directory MP4/MOV siblings (head + tail)."""
    res = find_sibling_codec_config(src_path, sibling_bytes=sibling_bytes)
    if res and res[0] == b"avc1":
        return res[1], res[2], res[3]
    return None


def _carve_video_samples_complement_of_audio(
    f,
    mdat_data_start: int,
    mdat_end: int,
    enclen: int,
    audio_traks: list[dict],
    is_hevc: bool = False,
    cancel_check: Callable[[], bool] | None = None,
) -> tuple[list[int], list[tuple[int, int, int]], list[int], list[int], bytes | None, bytes | None, bytes | None]:
    """Carve exact video sample/chunk tables by subtracting intact audio chunk ranges from mdat."""
    audio_intervals: list[tuple[int, int]] = []
    for at in audio_traks:
        stco_a = at.get("stco") or []
        stsc_a = at.get("stsc") or []
        stsz_a = at.get("stsz") or []
        if not stco_a or not stsc_a or not stsz_a:
            continue
        vcc = len(stco_a)
        s_i = 0
        for si, (fc, spc, _) in enumerate(stsc_a):
            nfc = stsc_a[si + 1][0] if si + 1 < len(stsc_a) else (vcc + 1)
            for c1 in range(fc, min(nfc, vcc + 1)):
                c_off = stco_a[c1 - 1]
                c_bytes = 0
                for _ in range(spc):
                    if s_i >= len(stsz_a):
                        break
                    c_bytes += stsz_a[s_i]
                    s_i += 1
                if c_bytes > 0:
                    audio_intervals.append((c_off, c_off + c_bytes))

    audio_intervals.sort()
    merged_audio: list[tuple[int, int]] = []
    for s, e in audio_intervals:
        if merged_audio and s <= merged_audio[-1][1]:
            merged_audio[-1] = (merged_audio[-1][0], max(merged_audio[-1][1], e))
        else:
            merged_audio.append((s, e))

    video_runs: list[tuple[int, int]] = []
    cur_pos = max(mdat_data_start, enclen)
    for a_s, a_e in merged_audio:
        if a_s > cur_pos and cur_pos < mdat_end:
            video_runs.append((cur_pos, min(a_s, mdat_end)))
        cur_pos = max(cur_pos, a_e)
    if cur_pos < mdat_end:
        video_runs.append((cur_pos, mdat_end))

    v_stco: list[int] = []
    v_stsc: list[tuple[int, int, int]] = []
    v_stsz: list[int] = []
    v_stss: list[int] = []
    inband_vps = inband_sps = inband_pps = None

    for run_idx, (r_start, r_end) in enumerate(video_runs):
        if run_idx % 64 == 0:
            _check_cancel(cancel_check)
        r_len = r_end - r_start
        if r_len < 5:
            continue
        f.seek(r_start)
        run_buf = f.read(r_len) if r_len <= 16 * 1024 * 1024 else b""
        if not run_buf:
            # Streaming fallback for huge single-run video
            pos = r_start
            chunk_samples: list[tuple[int, int, bool]] = []
            samp_start = pos
            has_vcl = is_idr = False
            while pos + 5 <= r_end:
                f.seek(pos)
                hdr5 = f.read(5)
                if len(hdr5) < 5:
                    break
                nl = struct.unpack(">I", hdr5[:4])[0]
                if nl <= 0 or pos + 4 + nl > r_end:
                    break
                b0 = hdr5[4]
                if (b0 & 0x80) == 0:
                    if is_hevc:
                        nt = (b0 >> 1) & 0x3F
                        if nt == 35 and has_vcl:
                            chunk_samples.append((samp_start, pos - samp_start, is_idr))
                            samp_start, has_vcl, is_idr = pos, False, False
                        elif nt in (32, 33, 34) and nl <= 4096:
                            if has_vcl:
                                chunk_samples.append((samp_start, pos - samp_start, is_idr))
                                samp_start, has_vcl, is_idr = pos, False, False
                            f.seek(pos + 4)
                            nb = f.read(nl)
                            if nt == 32 and inband_vps is None:
                                inband_vps = nb
                            elif nt == 33 and inband_sps is None:
                                inband_sps = nb
                            elif nt == 34 and inband_pps is None:
                                inband_pps = nb
                        elif 0 <= nt <= 31:
                            f.seek(pos + 4)
                            n_head = f.read(min(nl, 4))
                            new_pic = len(n_head) >= 3 and (n_head[2] & 0x80) != 0
                            if has_vcl and new_pic:
                                chunk_samples.append((samp_start, pos - samp_start, is_idr))
                                samp_start, has_vcl, is_idr = pos, False, False
                            has_vcl = True
                            if 16 <= nt <= 21:
                                is_idr = True
                    else:
                        nt = b0 & 0x1F
                        if nt == 9 and has_vcl:
                            chunk_samples.append((samp_start, pos - samp_start, is_idr))
                            samp_start, has_vcl, is_idr = pos, False, False
                        elif nt in (7, 8) and nl <= 4096:
                            if has_vcl:
                                chunk_samples.append((samp_start, pos - samp_start, is_idr))
                                samp_start, has_vcl, is_idr = pos, False, False
                            f.seek(pos + 4)
                            nb = f.read(nl)
                            if nt == 7 and inband_sps is None:
                                inband_sps = nb
                            elif nt == 8 and inband_pps is None:
                                inband_pps = nb
                        elif 1 <= nt <= 5:
                            f.seek(pos + 4)
                            n_head = f.read(min(nl, 3))
                            new_pic = len(n_head) >= 2 and (n_head[1] & 0x80) != 0
                            if has_vcl and new_pic:
                                chunk_samples.append((samp_start, pos - samp_start, is_idr))
                                samp_start, has_vcl, is_idr = pos, False, False
                            has_vcl = True
                            if nt == 5:
                                is_idr = True
                pos += 4 + nl
            if has_vcl and pos > samp_start:
                chunk_samples.append((samp_start, pos - samp_start, is_idr))
        else:
            pos = 0
            chunk_samples = []
            samp_start = 0
            has_vcl = is_idr = False
            n_run = len(run_buf)
            while pos + 5 <= n_run:
                nl = struct.unpack(">I", run_buf[pos:pos + 4])[0]
                if nl <= 0 or pos + 4 + nl > n_run:
                    break
                b0 = run_buf[pos + 4]
                if (b0 & 0x80) == 0:
                    if is_hevc:
                        nt = (b0 >> 1) & 0x3F
                        if nt == 35 and has_vcl:
                            chunk_samples.append((r_start + samp_start, pos - samp_start, is_idr))
                            samp_start, has_vcl, is_idr = pos, False, False
                        elif nt in (32, 33, 34) and nl <= 4096:
                            if has_vcl:
                                chunk_samples.append((r_start + samp_start, pos - samp_start, is_idr))
                                samp_start, has_vcl, is_idr = pos, False, False
                            nb = run_buf[pos + 4:pos + 4 + nl]
                            if nt == 32 and inband_vps is None:
                                inband_vps = nb
                            elif nt == 33 and inband_sps is None:
                                inband_sps = nb
                            elif nt == 34 and inband_pps is None:
                                inband_pps = nb
                        elif 0 <= nt <= 31:
                            new_pic = nl >= 3 and (run_buf[pos + 6] & 0x80) != 0
                            if has_vcl and new_pic:
                                chunk_samples.append((r_start + samp_start, pos - samp_start, is_idr))
                                samp_start, has_vcl, is_idr = pos, False, False
                            has_vcl = True
                            if 16 <= nt <= 21:
                                is_idr = True
                    else:
                        nt = b0 & 0x1F
                        if nt == 9 and has_vcl:
                            chunk_samples.append((r_start + samp_start, pos - samp_start, is_idr))
                            samp_start, has_vcl, is_idr = pos, False, False
                        elif nt in (7, 8) and nl <= 4096:
                            if has_vcl:
                                chunk_samples.append((r_start + samp_start, pos - samp_start, is_idr))
                                samp_start, has_vcl, is_idr = pos, False, False
                            nb = run_buf[pos + 4:pos + 4 + nl]
                            if nt == 7 and inband_sps is None:
                                inband_sps = nb
                            elif nt == 8 and inband_pps is None:
                                inband_pps = nb
                        elif 1 <= nt <= 5:
                            new_pic = nl >= 2 and (run_buf[pos + 5] & 0x80) != 0
                            if has_vcl and new_pic:
                                chunk_samples.append((r_start + samp_start, pos - samp_start, is_idr))
                                samp_start, has_vcl, is_idr = pos, False, False
                            has_vcl = True
                            if nt == 5:
                                is_idr = True
                pos += 4 + nl
            if has_vcl and pos > samp_start:
                chunk_samples.append((r_start + samp_start, pos - samp_start, is_idr))

        if chunk_samples:
            v_stco.append(chunk_samples[0][0])
            c_idx_1 = len(v_stco)
            if not v_stsc or v_stsc[-1][1] != len(chunk_samples):
                v_stsc.append((c_idx_1, len(chunk_samples), 1))
            for _, s_sz, s_idr in chunk_samples:
                v_stsz.append(s_sz)
                if s_idr:
                    v_stss.append(len(v_stsz))

    return v_stco, v_stsc, v_stsz, v_stss, inband_vps, inband_sps, inband_pps


def _find_faststart_mdat(hb: bytes, enclen: int, osize: int) -> tuple[int, int, int] | None:
    """Locate the real mdat box in faststart head buffer, ignoring spurious 'mdat' bytes inside tables."""
    pos = 0
    while True:
        idx = hb.find(b"mdat", pos)
        if idx == -1:
            return None
        if idx >= 4:
            box_p = idx - 4
            sz32 = struct.unpack(">I", hb[box_p:box_p + 4])[0]
            abs_off = enclen + box_p
            hdr_sz = 8
            real_sz = sz32
            if sz32 == 1 and box_p + 16 <= len(hb):
                real_sz = struct.unpack(">Q", hb[box_p + 8:box_p + 16])[0]
                hdr_sz = 16
            elif sz32 == 0:
                real_sz = osize - abs_off
            if real_sz >= 64 and abs_off + real_sz <= osize + 64 * 1024 * 1024:
                return idx, hdr_sz, real_sz
        pos = idx + 4


def _extract_faststart_layout(src_path: str, osize: int, enclen: int, cancel_check: Callable[[], bool] | None = None) -> dict:
    """Faststart MP4의 암호화 구간 이후(최대 32MB)에서 트랙 경계를 정확히 분리해 테이블과 mdat 오프셋을 추출한다."""
    with open(src_path, "rb") as f:
        f.seek(enclen)
        head_rd = min(32 * 1024 * 1024, max(0, osize - enclen))
        hb = f.read(head_rd)

        mdat_info = _find_faststart_mdat(hb, enclen, osize)
        if not mdat_info:
            raise ValueError("mdat not found in faststart head (32MB)")
        mdat_idx, mdat_hdr_sz, mdat_box_sz = mdat_info
        orig_mdat_off = enclen + mdat_idx - 4
        mdat_data_start = orig_mdat_off + mdat_hdr_sz
        mdat_end = min(osize, orig_mdat_off + mdat_box_sz)

        # Parse ONLY complete intact top-level trak boxes before mdat (prevent audio-to-video table cross-contamination!)
        intact_traks: list[tuple[int, int, bytes, dict]] = []
        scan_p = 0
        while scan_p < mdat_idx:
            t_idx = hb.find(b"trak", scan_p, mdat_idx)
            if t_idx < 4:
                break
            tp = t_idx - 4
            tsz = struct.unpack(">I", hb[tp:tp + 4])[0]
            if tsz >= 64 and tp + tsz <= mdat_idx:
                t_raw = hb[tp:tp + tsz]
                t_info = _parse_trak_timing_and_stco(t_raw)
                if t_info["stco"] and t_info["stsz"]:
                    intact_traks.append((tp, tp + tsz, t_raw, t_info))
                    scan_p = tp + tsz
                    continue
            scan_p = t_idx + 4

        first_trak_p = intact_traks[0][0] if intact_traks else mdat_idx
        pre_hb = hb[:first_trak_p]

        vide_trak = next((x for x in intact_traks if x[3].get("handler") == b"vide"), None)
        audio_traks = [x for x in intact_traks if x is not vide_trak and x[3].get("handler") != b"subt"]

        trak2_raw = b"".join(x[2] for x in audio_traks)
        a_sec = 0.0
        for _, _, _, a_info in audio_traks:
            if a_info.get("ts"):
                a_sec = max(a_sec, a_info["dur"] / a_info["ts"])

        ctts_box = b""
        ctts_src = vide_trak[2] if vide_trak else pre_hb
        ctts_pos = ctts_src.find(b"ctts")
        if ctts_pos >= 4:
            ctts_p = ctts_pos - 4
            ctts_sz = struct.unpack(">I", ctts_src[ctts_p:ctts_p + 4])[0]
            if 16 <= ctts_sz <= len(ctts_src) - ctts_p:
                ctts_box = ctts_src[ctts_p:ctts_p + ctts_sz]

        carved_kfs: list[int] = []
        carved_sps: bytes | None = None
        carved_pps: bytes | None = None
        carved_vps: bytes | None = None

        if vide_trak and vide_trak[3]["stsc"] and vide_trak[3]["stsz"] and vide_trak[3]["stco"]:
            vt = vide_trak[3]
            v_stco = vt["stco"]
            stsc_entries = vt["stsc"]
            stsz_list = vt["stsz"]
            vsamp = len(stsz_list)
            is_co64 = any(o > 0xFFFFFFFF for o in v_stco)
            stsc_box = _make_stsc(stsc_entries)
            stsz_box = _make_stsz(stsz_list)
            carved_kfs = vt["stss"]
        else:
            # Check if pre_hb (Track 1 partial survival before Track 2) has consistent stsc+stsz+stco
            use_pre = False
            stsc_pos = pre_hb.find(b"stsc")
            stsz_pos = pre_hb.find(b"stsz")
            stco_pos = pre_hb.find(b"stco")
            is_co64 = False
            if stco_pos < 4:
                stco_pos = pre_hb.find(b"co64")
                is_co64 = True
            if stsc_pos >= 4 and stsz_pos >= 4 and stco_pos >= 4:
                try:
                    stsc_p = stsc_pos - 4
                    stsc_sz = struct.unpack(">I", pre_hb[stsc_p:stsc_p + 4])[0]
                    stsc_cnt = struct.unpack(">I", pre_hb[stsc_p + 12:stsc_p + 16])[0]
                    stsz_p = stsz_pos - 4
                    stsz_sz = struct.unpack(">I", pre_hb[stsz_p:stsz_p + 4])[0]
                    fixed_sz, vsamp = struct.unpack(">II", pre_hb[stsz_p + 12:stsz_p + 20])
                    stco_p = stco_pos - 4
                    vchunks = struct.unpack(">I", pre_hb[stco_p + 12:stco_p + 16])[0]
                    if (
                        stsc_p + stsc_sz <= len(pre_hb)
                        and stsz_p + stsz_sz <= len(pre_hb)
                        and stco_p + 16 + (8 if is_co64 else 4) * vchunks <= len(pre_hb)
                        and vsamp > 0 and vchunks > 0 and stsc_cnt > 0
                    ):
                        stsc_entries = [struct.unpack(">III", pre_hb[stsc_p + 16 + k * 12:stsc_p + 28 + k * 12]) for k in range(stsc_cnt)]
                        stsz_list = [fixed_sz] * vsamp if fixed_sz > 0 else list(struct.unpack(f">{vsamp}I", pre_hb[stsz_p + 20:stsz_p + 20 + 4 * vsamp]))
                        fmt_ch = "Q" if is_co64 else "I"
                        v_stco = list(struct.unpack(f">{vchunks}{fmt_ch}", pre_hb[stco_p + 16:stco_p + 16 + (8 if is_co64 else 4) * vchunks]))
                        # Verify stsc+stco matches vsamp
                        if stsc_entries[0][0] == 1 and v_stco[0] >= orig_mdat_off:
                            stsc_box = pre_hb[stsc_p:stsc_p + stsc_sz]
                            stsz_box = pre_hb[stsz_p:stsz_p + stsz_sz]
                            use_pre = True
                except Exception:
                    use_pre = False

            if not use_pre:
                fname_low = Path(src_path).name.lower()
                guess_hevc = any(k in fname_low for k in ("x265", "hevc", "h265"))
                v_stco, stsc_entries, stsz_list, carved_kfs, carved_vps, carved_sps, carved_pps = _carve_video_samples_complement_of_audio(
                    f, mdat_data_start, mdat_end, enclen, [x[3] for x in audio_traks], is_hevc=guess_hevc, cancel_check=cancel_check
                )
                if not stsz_list or not v_stco:
                    raise ValueError("Faststart video tables missing and mdat complement carving found 0 samples")
                vsamp = len(stsz_list)
                is_co64 = any(o > 0xFFFFFFFF for o in v_stco)
                stsc_box = _make_stsc(stsc_entries)
                stsz_box = _make_stsz(stsz_list)

    v_ts, v_delta = 15360, 512
    fps_est = (vsamp / a_sec) if a_sec > 0 else 30.0
    if abs(fps_est - 23.976) < 0.2:
        v_ts, v_delta = 24000, 1001
    elif abs(fps_est - 24.0) < 0.6:
        v_ts, v_delta = 24000, 1000
    elif abs(fps_est - 25.0) < 0.5:
        v_ts, v_delta = 12800, 512
    elif abs(fps_est - 29.97) < 0.2:
        v_ts, v_delta = 30000, 1001
    elif abs(fps_est - 60.0) < 0.5:
        v_ts, v_delta = 30720, 512

    return {
        "orig_mdat_off": orig_mdat_off,
        "ctts_box": ctts_box,
        "stsc_box": stsc_box,
        "stsc_entries": stsc_entries,
        "stsz_box": stsz_box,
        "stsz_list": stsz_list,
        "vsamp": vsamp,
        "is_co64": is_co64,
        "v_stco": v_stco,
        "trak2_raw": trak2_raw,
        "a_sec": a_sec if a_sec > 0 else (vsamp / 30.0),
        "v_ts": v_ts,
        "v_delta": v_delta,
        "carved_kfs": carved_kfs,
        "carved_vps": carved_vps,
        "carved_sps": carved_sps,
        "carved_pps": carved_pps,
    }


def _probe_faststart_mini_mp4(
    src_path: str,
    osize: int,
    layout: dict,
    codec_box: bytes,
    width: int,
    height: int,
    is_hevc: bool,
    tmp_dir: str,
    cancel_check: Callable[[], bool] | None = None,
) -> bool:
    """대용량 mdat 전체 복사 전, 선두 1-GOP(~2MB) 미니 MP4로 디코딩 가능 여부를 초고속 검증한다."""
    _check_cancel(cancel_check)
    v_stco = layout["v_stco"]
    stsc_entries = layout["stsc_entries"]
    stsz_list = layout["stsz_list"]
    if not v_stco or not stsc_entries or not stsz_list:
        return False

    samples = _get_samples_in_chunks(stsc_entries, stsz_list, v_stco, max_off=osize, max_samples=24)
    if not samples:
        return False

    sample_payloads = bytearray()
    mini_sizes: list[int] = []
    with open(src_path, "rb") as f:
        for _, off, ssz in samples:
            if off < 0 or off + ssz > osize or len(sample_payloads) + ssz > 4 * 1024 * 1024:
                break
            f.seek(off)
            chunk = f.read(ssz)
            if len(chunk) != ssz:
                break
            sample_payloads.extend(chunk)
            mini_sizes.append(ssz)

    if not mini_sizes:
        return False

    v_ts, v_delta = layout["v_ts"], layout["v_delta"]
    dur_v = len(mini_sizes) * v_delta
    stsd_box = _make_stsd_hvc1(width, height, codec_box) if is_hevc else _make_stsd_avc1(width, height, codec_box)
    brand = b"isom\x00\x00\x02\x00isomiso2hvc1mp41" if is_hevc else b"isom\x00\x00\x02\x00isomiso2avc1mp41"
    ftyp = _box(b"ftyp", brand)

    def make_mini_moov(mdat_data_off: int) -> bytes:
        stbl = _box(
            b"stbl",
            stsd_box
            + _make_stts([(len(mini_sizes), v_delta)])
            + _make_stss([1])
            + _make_stsc([(1, len(mini_sizes), 1)])
            + _make_stsz(mini_sizes)
            + _make_stco([mdat_data_off]),
        )
        minf = _box(b"minf", _make_vmhd() + _make_dinf() + stbl)
        mdia = _box(b"mdia", _make_mdhd(v_ts, dur_v) + _make_hdlr(b"vide") + minf)
        trak = _box(b"trak", _make_tkhd(1, max(1, int(round(dur_v * 1000 / v_ts))), width, height) + mdia)
        return _box(b"moov", _make_mvhd(1000, max(1, int(round(dur_v * 1000 / v_ts))), 2) + trak)

    moov0 = make_mini_moov(0)
    data_off = len(ftyp) + len(moov0) + 8
    moov1 = make_mini_moov(data_off)
    if len(moov1) != len(moov0):
        data_off = len(ftyp) + len(moov1) + 8
        moov1 = make_mini_moov(data_off)

    mini_path = os.path.join(tmp_dir, f".mini_probe_{width}x{height}_{'hevc' if is_hevc else 'avc'}.mp4")
    try:
        with open(mini_path, "wb") as mf:
            mf.write(ftyp + moov1 + _box(b"mdat", bytes(sample_payloads)))
        r = _run_ffmpeg(
            ["ffmpeg", "-v", "error", "-xerror", "-i", mini_path, "-frames:v", "1", "-f", "null", "-"],
            timeout=15,
            cancel_check=cancel_check,
        )
        return r.returncode == 0 and not r.stderr.strip()
    except JobCancelledError:
        raise
    except Exception:
        return False
    finally:
        if os.path.exists(mini_path):
            try:
                os.remove(mini_path)
            except OSError:
                pass


def _recover_faststart_with_avcc(
    src_path: str,
    tmp_out: str,
    osize: int,
    enclen: int,
    avcc_box: bytes,
    width: int,
    height: int,
    is_hevc: bool = False,
    cancel_check: Callable[[], bool] | None = None,
    layout: dict | None = None,
    codec_tag: bytes | None = None,
) -> str:
    if layout is None:
        layout = _extract_faststart_layout(src_path, osize, enclen, cancel_check=cancel_check)
    orig_mdat_off = layout["orig_mdat_off"]
    ctts_box = layout["ctts_box"]
    stsc_box = layout["stsc_box"]
    stsc_entries = layout["stsc_entries"]
    stsz_box = layout["stsz_box"]
    stsz_list = layout["stsz_list"]
    vsamp = layout["vsamp"]
    is_co64 = layout["is_co64"]
    v_stco = layout["v_stco"]
    trak2_raw = layout["trak2_raw"]
    a_sec = layout["a_sec"]
    v_ts, v_delta = layout["v_ts"], layout["v_delta"]

    dur_v = vsamp * v_delta
    mvhd_ts = 1000
    dur_m = int(round(max(dur_v / v_ts, a_sec) * mvhd_ts))
    tag = codec_tag or (b"hvc1" if is_hevc else b"avc1")
    stsd_box = _make_stsd_video(tag, width, height, avcc_box)
    brand = b"isom\x00\x00\x02\x00isomiso2hvc1mp41" if is_hevc else b"isom\x00\x00\x02\x00isomiso2avc1mp41"

    with open(src_path, "rb") as f:
        kfs = layout.get("carved_kfs") or _scan_keyframes_in_mdat(f, stsc_entries, stsz_list, v_stco, is_hevc=is_hevc)
        if not kfs:
            kfs = [1]

        def build_moov_for_delta(delta: int):
            shifted_v = [o + delta for o in v_stco]
            shifted_t2 = _shift_stco_box(trak2_raw, delta) if trak2_raw else b""
            offset_box = _make_co64(shifted_v) if is_co64 else _make_stco(shifted_v)
            stbl1 = _box(
                b"stbl",
                stsd_box
                + _make_stts([(vsamp, v_delta)])
                + ctts_box
                + _make_stss(kfs)
                + stsc_box
                + stsz_box
                + offset_box,
            )
            minf1 = _box(b"minf", _make_vmhd() + _make_dinf() + stbl1)
            mdia1 = _box(b"mdia", _make_mdhd(v_ts, dur_v) + _make_hdlr(b"vide") + minf1)
            trak1 = _box(b"trak", _make_tkhd(1, int(round(dur_v * mvhd_ts / v_ts)), width, height) + mdia1)
            next_tid = 3 if trak2_raw else 2
            return _box(b"moov", _make_mvhd(mvhd_ts, dur_m, next_tid) + trak1 + shifted_t2)

        ftyp = _box(b"ftyp", brand)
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
            _copy_range(f, dst, osize - orig_mdat_off, cancel_check=cancel_check)
    return f"faststart_sibling_{'hvc1' if is_hevc else 'avcc'}({width}x{height}, kfs={len(kfs)})"


def _recover_faststart_inband_aud(
    src_path: str,
    tmp_out: str,
    osize: int,
    enclen: int,
    cancel_check: Callable[[], bool] | None = None,
) -> str:
    with open(src_path, "rb") as f:
        f.seek(enclen)
        hb = f.read(min(32 * 1024 * 1024, max(0, osize - enclen)))
        mdat_idx = hb.find(b"mdat")
        if mdat_idx < 4:
            raise ValueError("mdat not found in faststart inband head")
        orig_mdat_off = enclen + mdat_idx - 4
        stco_pos = hb.find(b"stco", 0, mdat_idx)
        is_co64 = False
        if stco_pos < 4:
            stco_pos = hb.find(b"co64", 0, mdat_idx)
            is_co64 = True
        if stco_pos < 4:
            raise ValueError("stco/co64 not found for faststart inband")
        stco_p = stco_pos - 4
        vchunks = struct.unpack(">I", hb[stco_p + 12:stco_p + 16])[0]
        fmt_ch = "Q" if is_co64 else "I"
        v_stco = list(struct.unpack(f">{vchunks}{fmt_ch}", hb[stco_p + 16:stco_p + 16 + (8 if is_co64 else 4) * vchunks]))
        trak2_raw = b""
        a_info: dict = {"stco": []}
        a_sec = 0.0
        trak2_idx = hb.find(b"trak", stco_p, mdat_idx)
        if trak2_idx >= 4:
            trak2_p = trak2_idx - 4
            trak2_sz = struct.unpack(">I", hb[trak2_p:trak2_p + 4])[0]
            if trak2_p + trak2_sz <= mdat_idx and trak2_sz >= 8:
                trak2_raw = hb[trak2_p:trak2_p + trak2_sz]
                a_info = _parse_trak_timing_and_stco(trak2_raw)
                a_sec = (a_info["dur"] / a_info["ts"]) if a_info.get("ts") else 0.0

        all_pts = sorted([(o, 1, idx) for idx, o in enumerate(v_stco)] + [(o, 2, idx) for idx, o in enumerate(a_info.get("stco", []))])
        all_pts.append((osize, 0, -1))
        chunk_ends = {}
        for k in range(len(all_pts) - 1):
            if all_pts[k][1] == 1:
                chunk_ends[all_pts[k][2]] = all_pts[k + 1][0]

        # Streaming chunk/NAL boundary scan (constant O(1) RAM even on 16GB+ 4K videos)
        v_sizes, v_stsc, v_stss = [], [], []
        sps = pps = None

        for ci, coff in enumerate(v_stco):
            if ci % 256 == 0:
                _check_cancel(cancel_check)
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
            _copy_range(f, dst, osize - orig_mdat_off, cancel_check=cancel_check)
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


def _build_hvcc(
    vps: bytes,
    sps: bytes,
    pps: bytes,
    chroma_format_idc: int = 1,
    bit_depth_luma_m8: int = 0,
    bit_depth_chroma_m8: int = 0,
) -> bytes:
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
    hdr.extend([
        0xFC,
        0xFC | (chroma_format_idc & 0x03),
        0xF8 | (bit_depth_luma_m8 & 0x07),
        0xF8 | (bit_depth_chroma_m8 & 0x07),
    ])
    hdr.extend(struct.pack(">H", 0))
    hdr.append((1 << 3) | (1 << 2) | 3)
    hdr.append(3)
    for ntype, nalu in [(32, vps), (33, sps), (34, pps)]:
        hdr.append(0x80 | ntype)
        hdr.extend(struct.pack(">HH", 1, len(nalu)))
        hdr.extend(nalu)
    return bytes(hdr)


class _BitReader:
    """ISO/IEC 비트스트림 & Exp-Golomb(ue) 안전 파서."""

    def __init__(self, data: bytes | bytearray):
        self.data = data
        self.pos = 0
        self.total_bits = len(data) * 8

    def read_bits(self, n: int) -> int:
        val = 0
        for _ in range(n):
            if self.pos >= self.total_bits:
                return val
            bit = (self.data[self.pos >> 3] >> (7 - (self.pos & 7))) & 1
            val = (val << 1) | bit
            self.pos += 1
        return val

    def read_ue(self) -> int:
        zeros = 0
        while self.pos < self.total_bits and self.read_bits(1) == 0:
            zeros += 1
            if zeros > 31:
                return 0
        return ((1 << zeros) - 1) + self.read_bits(zeros)


def _parse_hevc_sps_info(sps: bytes) -> tuple[int, int, int, int, int]:
    """HEVC SPS에서 크롭 반영 해상도와 크로마/비트심도 메타데이터를 파싱한다."""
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
        br = _BitReader(rbsp)
        br.read_bits(4)  # sps_video_parameter_set_id
        max_sub_layers_m1 = br.read_bits(3)
        br.read_bits(1)  # sps_temporal_id_nesting_flag
        br.read_bits(88)
        br.read_bits(8)
        if max_sub_layers_m1 > 0:
            sub_flags = [(br.read_bits(1), br.read_bits(1)) for _ in range(max_sub_layers_m1)]
            for _ in range(8 - max_sub_layers_m1):
                br.read_bits(2)
            for p_flag, l_flag in sub_flags:
                if p_flag:
                    br.read_bits(88)
                if l_flag:
                    br.read_bits(8)
        br.read_ue()  # sps_seq_parameter_set_id
        chroma_format_idc = min(3, br.read_ue())
        if chroma_format_idc == 3:
            br.read_bits(1)
        width = br.read_ue()
        height = br.read_ue()
        if br.read_bits(1):  # conformance_window_flag
            left = br.read_ue()
            right = br.read_ue()
            top = br.read_ue()
            bottom = br.read_ue()
            sub_w = 2 if chroma_format_idc in (1, 2) else 1
            sub_h = 2 if chroma_format_idc == 1 else 1
            width = max(16, width - sub_w * (left + right))
            height = max(16, height - sub_h * (top + bottom))
        bd_luma_m8 = min(6, br.read_ue())
        bd_chroma_m8 = min(6, br.read_ue())
        if 64 <= width <= 8192 and 64 <= height <= 8192:
            return width, height, chroma_format_idc, bd_luma_m8, bd_chroma_m8
    except Exception:
        pass
    return 1920, 1080, 1, 0, 0


def _parse_hevc_sps_wh(sps: bytes) -> tuple[int, int]:
    """HEVC SPS에서 크롭 반영 해상도(width, height)만 반환한다."""
    w, h, _, _, _ = _parse_hevc_sps_info(sps)
    return w, h


def _guess_resolutions_from_filename(filename_hint: str = "") -> list[tuple[int, int]]:
    """파일명 힌트(1080p/2160p/720p)를 최우선 배치하고 블루레이 크롭 비율을 포함한 해상도 후보를 반환한다."""
    low = (filename_hint or "").lower()
    ordered: list[tuple[int, int]] = []
    if any(k in low for k in ("2160p", "4k", "uhd")):
        ordered += [(3840, 2160), (3840, 1600), (3840, 1608), (3840, 2076)]
    if any(k in low for k in ("1080p", "fhd", "bluray", "bdrip", "web-dl", "webrip", "brrip")):
        ordered += [(1920, 1080), (1920, 800), (1920, 804), (1920, 808), (1920, 816), (1920, 1036), (1920, 1040), (1440, 1080)]
    if any(k in low for k in ("720p", "hd")):
        ordered += [(1280, 720), (1280, 536), (1280, 534), (1280, 544), (1280, 692)]
    if any(k in low for k in ("480p", "dvd")):
        ordered += [(854, 480), (720, 480), (640, 480)]
    defaults = [
        (1920, 1080), (1920, 800), (1920, 804), (1920, 808), (1920, 816), (1920, 1040),
        (1280, 720), (1280, 544), (1280, 536), (1280, 534), (1440, 1080), (3840, 2160), (3840, 1600),
    ]
    seen: set[tuple[int, int]] = set()
    res: list[tuple[int, int]] = []
    for pair in ordered + defaults:
        if pair not in seen:
            seen.add(pair)
            res.append(pair)
    return res


def _iter_len4_nals(buf: bytes) -> list[bytes]:
    """4바이트 빅엔디언 길이 프리픽스(HVCC/AVCC) NAL 체인을 안전하게 파싱한다."""
    nals: list[bytes] = []
    pos = 0
    n = len(buf)
    while pos + 4 <= n:
        nl = struct.unpack(">I", buf[pos:pos + 4])[0]
        if nl <= 0 or pos + 4 + nl > n:
            break
        nals.append(buf[pos + 4:pos + 4 + nl])
        pos += 4 + nl
    if nals and pos == n:
        return nals
    if nals and (nals[0][0] & 0x80) == 0:
        h264_t = nals[0][0] & 0x1F
        hevc_t = (nals[0][0] >> 1) & 0x3F
        if (hevc_t in (32, 33, 34, 35, 39, 19, 20, 21) and len(nals[0]) >= 2 and (nals[0][1] & 0x07) != 0) or h264_t in (5, 6, 7, 8, 9):
            return nals
    return []


def _detect_video_codec_from_nals(
    payload_or_samples: bytes | list[bytes],
    filename_hint: str = "",
) -> tuple[str, bytes | None, int, int]:
    """Annex-B 및 4바이트 길이 프리픽스(HVCC/AVCC) NAL + SEI/파일명 힌트로 H.264/HEVC 코덱과 해상도를 판별한다."""
    samples = [bytes(payload_or_samples)] if isinstance(payload_or_samples, (bytes, bytearray)) else list(payload_or_samples or [])
    sps_h264 = pps_h264 = None
    vps = sps_hevc = pps_hevc = None
    hevc_vcl = False
    h264_vcl = False
    sei_text = ""

    def scan_nals(nal_list: list[bytes]) -> None:
        nonlocal sps_h264, pps_h264, vps, sps_hevc, pps_hevc, hevc_vcl, h264_vcl, sei_text
        for n in nal_list:
            if not n:
                continue
            b0 = n[0]
            if (b0 & 0x80) != 0:
                continue
            hevc_t = (b0 >> 1) & 0x3F
            hevc_tid_ok = len(n) >= 2 and (n[1] & 0x07) != 0
            h264_t = b0 & 0x1F
            if hevc_tid_ok:
                if hevc_t == 32 and vps is None:
                    vps = n
                elif hevc_t == 33 and sps_hevc is None:
                    sps_hevc = n
                elif hevc_t == 34 and pps_hevc is None:
                    pps_hevc = n
                elif 0 <= hevc_t <= 31:
                    hevc_vcl = True
            if h264_t == 7 and sps_h264 is None:
                sps_h264 = n
            elif h264_t == 8 and pps_h264 is None:
                pps_h264 = n
            elif 1 <= h264_t <= 5:
                h264_vcl = True
            if b"x264 - core" in n or b"x265" in n:
                sei_text += n.decode("ascii", errors="ignore")

    for payload in samples:
        if not payload:
            continue
        len4 = _iter_len4_nals(payload)
        if len4:
            scan_nals(len4)
        elif b"\x00\x00\x01" in payload[:1024]:
            parts = [p for p in payload.split(b"\x00\x00\x01") if p]
            scan_nals([p[:-1] if p.endswith(b"\x00") else p for p in parts])

    if vps and sps_hevc and pps_hevc and len(sps_hevc) >= 6:
        try:
            w, h, cf, bdl, bdc = _parse_hevc_sps_info(sps_hevc)
            if 16 <= w <= 8192 and 16 <= h <= 8192:
                return "hevc", bytes(_build_hvcc(vps, sps_hevc, pps_hevc, cf, bdl, bdc)), w, h
        except Exception:
            pass
    if (
        sps_h264
        and pps_h264
        and len(sps_h264) >= 5
        and len(pps_h264) >= 3
        and sps_h264[1] in (66, 77, 88, 100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134)
    ):
        try:
            w, h = _parse_sps_wh(sps_h264)
            avcc = _make_avcc_from_sps_pps(sps_h264, pps_h264)
            return "avc", avcc[8:], w, h
        except Exception:
            pass

    res_hint = _guess_resolutions_from_filename(filename_hint)[0]
    low = (filename_hint or "").lower()
    if "x265" in sei_text.lower() or (hevc_vcl and ("x265" in low or "hevc" in low or "h265" in low or not h264_vcl)):
        return "hevc", None, res_hint[0], res_hint[1]
    if "x264" in sei_text.lower() or h264_vcl or any(k in low for k in ("x264", "h264", "avc")):
        return "avc", None, res_hint[0], res_hint[1]
    return "unknown", None, 1920, 1080


def _unwrap_mkv_first_frame(payload: bytes, flags: int) -> bytes:
    """Matroska SimpleBlock/BlockGroup의 Xiph/Fixed/EBML Lacing 헤더를 건너뛰고 첫 프레임을 반환한다."""
    lacing = flags & 0x06
    if lacing == 0 or len(payload) < 2:
        return payload
    num_m1 = payload[0]
    pos = 1
    if lacing == 0x04:  # Fixed-size lacing
        return payload[pos:]
    if lacing == 0x02:  # Xiph lacing
        for _ in range(num_m1):
            while pos < len(payload) and payload[pos] == 255:
                pos += 1
            if pos < len(payload):
                pos += 1
        return payload[pos:]
    # EBML lacing
    if pos < len(payload):
        _, w0 = _read_vint(payload, pos, is_id=False)
        pos += w0
        for _ in range(max(0, num_m1 - 1)):
            if pos >= len(payload):
                break
            _, wk = _read_vint(payload, pos, is_id=False)
            pos += max(1, wk)
    return payload[pos:]


def _mkv_header_strip_encoding(stripped_bytes: bytes) -> bytes:
    """Build MKV ContentEncodings(0x6D80) element for Header Stripping Compression (algo=3)."""
    return _mkv_elem(
        "6d80",
        _mkv_elem(
            "6240",
            _mkv_elem("5034", _mkv_uint("4254", 3) + _mkv_elem("4255", stripped_bytes)),
        ),
    )


def _match_ac3_or_eac3_frame(frame: bytes) -> dict | None:
    """Verify whether `frame` starting with 0x0B77 matches an exact AC-3 or E-AC-3 frame boundary."""
    if len(frame) < 7 or frame[:2] != b"\x0b\x77":
        return None
    bsid = frame[5] >> 3
    if bsid <= 10:
        from app.engines.avi_engine import _parse_ac3_frame_header
        info = _parse_ac3_frame_header(frame)
        if not info:
            return None
        fscod = (frame[4] >> 6) & 0x03
        frmsizecod = frame[4] & 0x3F
        kbps = (info["avg_bytes_per_sec"] * 8) // 1000
        if fscod == 0:  # 48kHz
            fb = 4 * kbps
        elif fscod == 2:  # 32kHz
            fb = 6 * kbps
        else:  # 44.1kHz (fscod == 1)
            fb = 2 * ((kbps * 96000) // 44100 + (frmsizecod & 1))
        if len(frame) == fb or (fb > 0 and len(frame) % fb == 0):
            return {"codec_id": "A_AC3", "sample_rate": info["sample_rate"], "channels": info["channels"]}
        return None
    if 10 < bsid <= 16:
        frmsiz = ((frame[2] & 0x07) << 8) | frame[3]
        fb = (frmsiz + 1) * 2
        fscod = (frame[4] >> 6) & 3
        if fscod < 3 and fb >= 8 and (len(frame) == fb or len(frame) % fb == 0):
            sr = (48000, 44100, 32000)[fscod]
            acmod = (frame[4] >> 1) & 7
            lfe = frame[4] & 1
            ch_map = (2, 1, 2, 3, 3, 4, 4, 5)
            chans = ch_map[acmod] + lfe
            return {"codec_id": "A_EAC3", "sample_rate": sr, "channels": chans}
    return None


def _detect_mkv_header_stripping(samples: list[bytes], is_video: bool) -> bytes | None:
    """Detect MKV ContentCompAlgo=3 stripped leading bytes from block payloads."""
    non_empty = [bytes(s) for s in samples if s][:4]
    if not non_empty:
        return None

    if is_video:
        if any(
            _iter_len4_nals(s) or s[:4] == b"\x00\x00\x00\x01" or s[:3] == b"\x00\x00\x01"
            for s in non_empty[:2]
        ):
            return None
        for prefix in (b"\x00", b"\x00\x00"):
            matched = 0
            for s in non_empty:
                nals = _iter_len4_nals(prefix + s)
                if nals and all((n[0] & 0x80) == 0 for n in nals):
                    matched += 1
            if matched == len(non_empty):
                return prefix
        return None

    first = non_empty[0]
    head16 = first[:16]
    if (
        b"\x0b\x77" in head16
        or any(sig in head16 for sig in (b"\x7f\xfe\x80\x01", b"\x64\x58\x20\x25", b"\x1f\xff\xe8\x00", b"\xf8\x72\x6f\xba"))
        or (len(first) >= 2 and first[0] == 0x78 and first[1] in (0x9C, 0xDA, 0x01))
        or first[:2] == b"PG"
        or (len(first) >= 4 and first[0] == 0xFF and (first[1] & 0xE6) in (0xE2, 0xFA, 0xF2, 0xE3))
    ):
        return None

    ac3_matches = sum(1 for s in non_empty if _match_ac3_or_eac3_frame(b"\x0b\x77" + s) is not None)
    if ac3_matches >= min(2, len(non_empty)) and ac3_matches == len(non_empty):
        return b"\x0b\x77"
    return None


def _parse_aac_asc_info(cfg: bytes) -> tuple[int, int]:
    """Extract (sample_rate, channels) from 2+ byte AAC AudioSpecificConfig (supports 7.1ch code=7)."""
    if len(cfg) < 2:
        return 48000, 2
    srate_idx = ((cfg[0] & 0x07) << 1) | (cfg[1] >> 7)
    sr_table = (96000, 88200, 64000, 48000, 44100, 32000, 24000, 22050, 16000, 12000, 11025, 8000, 7350)
    sr = sr_table[srate_idx] if 0 <= srate_idx < len(sr_table) else 48000
    ch_cfg = (cfg[1] >> 3) & 0x0F
    ch = 8 if ch_cfg == 7 else (ch_cfg if 1 <= ch_cfg <= 6 else 2)
    return sr, ch


def _extract_mkv_configs_from_buf(buf: bytes, out: dict, seen_v: set[bytes], seen_a: set[bytes]) -> None:
    """Parse MKV Tracks (0x1654AE6B) from a header buffer using the 5-tuple _parse_ebml_elem API."""
    t_idx = buf.find(b"\x16\x54\xae\x6b")
    if t_idx == -1:
        return
    top_el = _parse_ebml_elem(buf, t_idx, len(buf))
    if not top_el:
        return
    tracks_data = buf[top_el[3] : top_el[4]]
    pos = 0
    while pos < len(tracks_data):
        el = _parse_ebml_elem(tracks_data, pos, len(tracks_data))
        if not el or el[4] <= pos:
            break
        eid, _, _, d0, d1 = el
        pos = d1
        if eid != 0xAE:  # TrackEntry
            continue
        edata = tracks_data[d0:d1]
        codec_id = ""
        c_priv = None
        pw, ph = 1920, 1080
        ep = 0
        while ep < len(edata):
            cel = _parse_ebml_elem(edata, ep, len(edata))
            if not cel or cel[4] <= ep:
                break
            ceid, _, _, cd0, cd1 = cel
            ep = cd1
            cdata = edata[cd0:cd1]
            if ceid == 0x86:
                codec_id = cdata.decode("ascii", errors="ignore").strip("\x00")
            elif ceid == 0x63A2:
                c_priv = cdata
            elif ceid == 0xE0:  # Video
                vp = 0
                while vp < len(cdata):
                    vel = _parse_ebml_elem(cdata, vp, len(cdata))
                    if not vel or vel[4] <= vp:
                        break
                    veid, _, _, vd0, vd1 = vel
                    vp = vd1
                    vdata = cdata[vd0:vd1]
                    if veid == 0xB0 and vdata:
                        pw = int.from_bytes(vdata, "big")
                    elif veid == 0xBA and vdata:
                        ph = int.from_bytes(vdata, "big")
        if c_priv and codec_id in ("V_MPEGH/ISO/HEVC", "V_MPEG4/ISO/AVC"):
            if c_priv not in seen_v:
                seen_v.add(c_priv)
                is_hevc = codec_id == "V_MPEGH/ISO/HEVC"
                box_tag = b"hvcC" if is_hevc else b"avcC"
                c_box = struct.pack(">I4s", 8 + len(c_priv), box_tag) + c_priv
                out["video"].append((c_box, pw, ph, is_hevc))
        elif c_priv and codec_id == "A_AAC":
            if c_priv not in seen_a:
                seen_a.add(c_priv)
                out["aac"].append(c_priv)


def _extract_sibling_mkv_track_configs(src_path: str, sibling_head_bytes: bytes | None = None) -> dict:
    """Scan caller buffer + same-folder + cousin-folder intact .mkv files for exact CodecPrivate (hvcC/avcC/A_AAC)."""
    out: dict = {"video": [], "aac": []}
    seen_v: set[bytes] = set()
    seen_a: set[bytes] = set()
    if sibling_head_bytes:
        _extract_mkv_configs_from_buf(sibling_head_bytes, out, seen_v, seen_a)

    try:
        parent = Path(src_path).parent
        if not parent.is_dir():
            return out
        cand_dirs: list[Path] = [parent]
        if parent.parent and parent.parent.is_dir() and parent.parent != parent:
            cand_dirs.append(parent.parent)
            try:
                for sub in sorted(parent.parent.iterdir()):
                    if sub.is_dir() and sub != parent and not sub.name.startswith(("@", "#", ".")):
                        cand_dirs.append(sub)
                        if len(cand_dirs) >= 12:
                            break
            except OSError:
                pass

        siblings: list[Path] = []
        for d in cand_dirs:
            try:
                for ent in sorted(d.iterdir()):
                    if ent.is_file() and ent.suffix.lower() == ".mkv" and ent.stat().st_size > 65536:
                        siblings.append(ent)
                        if len(siblings) >= 8:
                            break
            except OSError:
                continue
            if len(siblings) >= 8:
                break
    except Exception:
        return out

    for sib in siblings:
        try:
            with open(sib, "rb") as f:
                buf = f.read(min(262144, sib.stat().st_size))
        except OSError:
            continue
        _extract_mkv_configs_from_buf(buf, out, seen_v, seen_a)
    return out


def _probe_mkv_aac_config(
    tno: int,
    samples: list[bytes],
    tmp_dir: str,
    cancel_check: Callable[[], bool] | None = None,
    filename_hint: str = "",
    sibling_aac_privs: list[bytes] | None = None,
) -> bytes:
    """Probe common AAC AudioSpecificConfig values (2ch, 5.1ch, 7.1ch/8CH, HE-AAC) against mini MKV via ffmpeg."""
    if not shutil.which("ffmpeg") or not samples or tno >= 0x3FFF:
        return (sibling_aac_privs[0] if sibling_aac_privs else b"\x11\x90")

    low_fn = (filename_hint or "").lower()
    prefer_71 = any(k in low_fn for k in ("8ch", "7.1", "7ch"))
    prefer_51 = any(k in low_fn for k in ("6ch", "5.1", "5ch", "6.0"))
    if prefer_71:
        base_cands = [
            b"\x11\xb8",  # 48kHz 7.1 (8CH) LC (ch_cfg=7)
            b"\x12\x38",  # 44.1kHz 7.1 LC
            b"\x13\x38",  # 24kHz 7.1 LC/HE-AAC
            b"\x11\xb0",  # 48kHz 5.1 LC
            b"\x12\x30",  # 44.1kHz 5.1 LC
            b"\x11\x90",  # 48kHz stereo LC
            b"\x12\x10",  # 44.1kHz stereo LC
            b"\x2b\xb2\x08\x00",
            b"\x2b\x92\x08\x00",
        ]
    elif prefer_51:
        base_cands = [
            b"\x11\xb0",  # 48kHz 5.1 LC
            b"\x12\x30",  # 44.1kHz 5.1 LC
            b"\x11\xb8",  # 48kHz 7.1 LC
            b"\x13\x30",  # 24kHz 5.1 LC/HE-AAC
            b"\x2b\xb2\x08\x00",  # HE-AAC 24->48kHz 5.1
            b"\x11\x90",  # 48kHz stereo LC
            b"\x12\x10",  # 44.1kHz stereo LC
            b"\x2b\x92\x08\x00",  # HE-AAC 24->48kHz stereo
            b"\x11\x88",  # 48kHz mono LC
            b"\x12\x08",  # 44.1kHz mono LC
            b"\x13\x10",  # 24kHz stereo
            b"\x13\x90",  # 22.05kHz stereo
        ]
    else:
        base_cands = [
            b"\x11\x90",  # 48kHz stereo LC
            b"\x12\x10",  # 44.1kHz stereo LC
            b"\x11\xb0",  # 48kHz 5.1 LC
            b"\x11\xb8",  # 48kHz 7.1 LC
            b"\x12\x30",  # 44.1kHz 5.1 LC
            b"\x12\x38",  # 44.1kHz 7.1 LC
            b"\x13\x30",  # 24kHz 5.1 LC/HE-AAC
            b"\x2b\x92\x08\x00",  # HE-AAC 24->48kHz stereo
            b"\x2b\xb2\x08\x00",  # HE-AAC 24->48kHz 5.1
            b"\x11\x88",  # 48kHz mono LC
            b"\x12\x08",  # 44.1kHz mono LC
            b"\x13\x10",  # 24kHz stereo
            b"\x13\x90",  # 22.05kHz stereo
        ]
    candidates: list[bytes] = []
    for c in (sibling_aac_privs or []) + base_cands:
        if c and c not in candidates:
            candidates.append(c)

    ebml = _mkv_elem(
        "1a45dfa3",
        _mkv_uint("4286", 1) + _mkv_uint("42f7", 1) + _mkv_uint("42f2", 4)
        + _mkv_uint("42f3", 8) + _mkv_str("4282", "matroska")
        + _mkv_uint("4287", 4) + _mkv_uint("4285", 2),
    )
    info = _mkv_elem("1549a966", _mkv_uint("2ad7b1", 1000000) + _mkv_str("4d80", "libebml") + _mkv_str("5741", "nsm-probe"))
    seg_hdr = bytes.fromhex("1853806701ffffffffffffff")
    tno_vint = bytes([0x80 | tno]) if tno < 0x7F else bytes([0x40 | (tno >> 8), tno & 0xFF])
    # Sample up to 24 frames (including non-silent/larger frames) so 5.1ch CPE elements are exercised
    picked = sorted(samples[:64], key=len, reverse=True)[:24]
    blocks = b"".join(
        _mkv_elem("a3", tno_vint + struct.pack(">h", i * 21) + b"\x80" + s)
        for i, s in enumerate(picked) if s
    )
    if not blocks:
        return b"\x11\x90"
    cluster = _mkv_elem("1f43b675", _mkv_uint("e7", 0) + blocks)
    mini_mkv = os.path.join(tmp_dir, f".aac_probe_{tno}.mkv")
    try:
        for cfg in candidates:
            _check_cancel(cancel_check)
            sr, ch = _parse_aac_asc_info(cfg)
            trk = _mkv_elem(
                "ae",
                _mkv_uint("d7", tno) + _mkv_uint("73c5", 1000 + tno) + _mkv_uint("83", 2)
                + _mkv_str("86", "A_AAC") + _mkv_elem("63a2", cfg)
                + _mkv_elem("e1", _mkv_float("b5", float(sr)) + _mkv_uint("9f", ch)),
            )
            with open(mini_mkv, "wb") as f:
                f.write(ebml + seg_hdr + info + _mkv_elem("1654ae6b", trk) + cluster)
            rp = _run_ffmpeg(
                ["ffmpeg", "-v", "error", "-xerror", "-i", mini_mkv, "-f", "null", "-"],
                timeout=10,
                cancel_check=cancel_check,
            )
            if rp.returncode == 0 and not rp.stderr.strip():
                return cfg
    finally:
        if os.path.exists(mini_mkv):
            try:
                os.remove(mini_mkv)
            except OSError:
                pass
    return b"\x11\x90"


def _scan_mkv_multi_offset_inband_codec(
    scan: bytes,
    video_tno: int,
    cluster_ranges: list[tuple[int, int]],
    filename_hint: str = "",
    video_strip: bytes | None = None,
) -> tuple[str, bytes | None, int, int]:
    """Scan keyframes across 5-6 evenly distributed Cluster offsets for out-of-band/in-band VPS/SPS/PPS."""
    if not cluster_ranges:
        return "unknown", None, 1920, 1080
    n = len(cluster_ranges)
    idxs = sorted({0, n // 5, (2 * n) // 5, (3 * n) // 5, (4 * n) // 5, n - 1})
    collected: list[bytes] = []
    for ci in idxs:
        cs, ce = cluster_ranges[ci]
        el = _parse_ebml_elem(scan, cs, min(ce, len(scan)))
        if not el:
            continue
        cp = el[3]
        while cp + 4 < el[4]:
            cel = _parse_ebml_elem(scan, cp, el[4])
            if not cel or cel[4] <= cp:
                break
            ceid, _, _, cd0, cd1 = cel
            if ceid == 0xA3 and cd0 + 4 < cd1:
                trk, tw = _read_vint(scan, cd0)
                if trk == video_tno and cd0 + tw + 3 <= cd1:
                    flags = scan[cd0 + tw + 2]
                    if flags & 0x80:
                        raw_p = _unwrap_mkv_first_frame(scan[cd0 + tw + 3:cd1], flags)
                        if raw_p:
                            collected.append((video_strip + raw_p) if video_strip else raw_p)
            elif ceid == 0xA0 and cd0 + 4 < cd1:
                gp = cd0
                has_ref = False
                blk_range = None
                while gp + 2 < cd1:
                    gel = _parse_ebml_elem(scan, gp, cd1)
                    if not gel or gel[4] <= gp:
                        break
                    if gel[0] == 0xA1 and gel[3] + 4 < gel[4]:
                        blk_range = (gel[3], gel[4])
                    elif gel[0] == 0xFB:
                        has_ref = True
                    gp = gel[4]
                if blk_range and not has_ref:
                    trk, tw = _read_vint(scan, blk_range[0])
                    if trk == video_tno and blk_range[0] + tw + 3 <= blk_range[1]:
                        flags = scan[blk_range[0] + tw + 2]
                        raw_p = _unwrap_mkv_first_frame(scan[blk_range[0] + tw + 3:blk_range[1]], flags)
                        if raw_p:
                            collected.append((video_strip + raw_p) if video_strip else raw_p)
            cp = cd1
        if collected:
            det = _detect_video_codec_from_nals(collected, filename_hint=filename_hint)
            if det[1] is not None:
                return det
    if collected:
        return _detect_video_codec_from_nals(collected, filename_hint=filename_hint)
    return "unknown", None, 1920, 1080


def _build_mkv_aux_track_entry(
    tno: int,
    unwrapped_samples: list[bytes],
    had_block_group: bool,
    aac_priv: bytes | None = None,
) -> bytes | None:
    """비-비디오 트랙(오디오/자막)의 프레임 바이트를 분석해 MKV TrackEntry(0xAE)를 생성한다."""
    first = next((s for s in unwrapped_samples if s), b"")
    head16 = first[:16]
    # 1. AC-3 / E-AC-3 (0x0B77 syncword)
    ac3_off = head16.find(b"\x0b\x77")
    if ac3_off != -1 and ac3_off + 6 <= len(first):
        bsid = (first[ac3_off + 5] >> 3)
        codec_id = "A_EAC3" if bsid > 10 else "A_AC3"
        chans = 6 if bsid > 10 else 2
        return _mkv_elem("ae", (
            _mkv_uint("d7", tno) + _mkv_uint("73c5", 1000 + tno) + _mkv_uint("83", 2)
            + _mkv_str("86", codec_id)
            + _mkv_elem("e1", _mkv_float("b5", 48000.0) + _mkv_uint("9f", chans))
        ))
    # 1b. Header-stripped AC-3 / E-AC-3 (0x0B77 syncword stripped via ContentCompAlgo=3)
    if _detect_mkv_header_stripping(unwrapped_samples, is_video=False) == b"\x0b\x77":
        ac3_info = _match_ac3_or_eac3_frame(b"\x0b\x77" + first) or {"codec_id": "A_AC3", "sample_rate": 48000, "channels": 2}
        return _mkv_elem("ae", (
            _mkv_uint("d7", tno) + _mkv_uint("73c5", 1000 + tno) + _mkv_uint("83", 2)
            + _mkv_str("86", ac3_info["codec_id"])
            + _mkv_elem("e1", _mkv_float("b5", float(ac3_info["sample_rate"])) + _mkv_uint("9f", ac3_info["channels"]))
            + _mkv_header_strip_encoding(b"\x0b\x77")
        ))
    # 2. DTS / DTS-HD
    if any(sig in head16 for sig in (b"\x7f\xfe\x80\x01", b"\x64\x58\x20\x25", b"\x1f\xff\xe8\x00")):
        return _mkv_elem("ae", (
            _mkv_uint("d7", tno) + _mkv_uint("73c5", 1000 + tno) + _mkv_uint("83", 2)
            + _mkv_str("86", "A_DTS")
            + _mkv_elem("e1", _mkv_float("b5", 48000.0) + _mkv_uint("9f", 6))
        ))
    # 3. Dolby TrueHD
    if b"\xf8\x72\x6f\xba" in head16:
        return _mkv_elem("ae", (
            _mkv_uint("d7", tno) + _mkv_uint("73c5", 1000 + tno) + _mkv_uint("83", 2)
            + _mkv_str("86", "A_TRUEHD")
            + _mkv_elem("e1", _mkv_float("b5", 48000.0) + _mkv_uint("9f", 8))
        ))
    # 4. PGS Subtitle (zlib compressed or uncompressed PG segment)
    if len(first) >= 2 and first[0] == 0x78 and first[1] in (0x9C, 0xDA, 0x01):
        comp_zlib = _mkv_elem("6d80", _mkv_elem("6240", _mkv_elem("5034", _mkv_uint("4254", 0))))
        return _mkv_elem("ae", (
            _mkv_uint("d7", tno) + _mkv_uint("73c5", 1000 + tno) + _mkv_uint("83", 0x11)
            + _mkv_str("86", "S_HDMV/PGS") + comp_zlib
        ))
    if first[:2] == b"PG" or (had_block_group and len(first) >= 3 and first[0] in (0x14, 0x15, 0x16, 0x17, 0x80) and first[1] in (0x00, 0x01, 0x02)):
        return _mkv_elem("ae", (
            _mkv_uint("d7", tno) + _mkv_uint("73c5", 1000 + tno) + _mkv_uint("83", 0x11)
            + _mkv_str("86", "S_HDMV/PGS")
        ))
    # 5. Text / ASS Subtitles (BlockGroup, printable UTF-8 < 1KB)
    if had_block_group and 0 < len(first) < 1024 and b"\x00" not in first:
        try:
            txt = first.decode("utf-8")
            printable = sum(1 for ch in txt if ch.isprintable() or ch in "\r\n\t")
            if printable >= len(txt) * 0.85:
                sub_codec = "S_TEXT/ASS" if txt.count(",") >= 6 else "S_TEXT/UTF8"
                return _mkv_elem("ae", (
                    _mkv_uint("d7", tno) + _mkv_uint("73c5", 1000 + tno) + _mkv_uint("83", 0x11)
                    + _mkv_str("86", sub_codec)
                ))
        except UnicodeDecodeError:
            pass
    # 6. MPEG Layer 3 (MP3 syncword with Layer bits == 01, distinct from ADTS 00)
    if len(first) >= 4 and first[0] == 0xFF and (first[1] & 0xE6) in (0xE2, 0xFA, 0xF2, 0xE3):
        return _mkv_elem("ae", (
            _mkv_uint("d7", tno) + _mkv_uint("73c5", 1000 + tno) + _mkv_uint("83", 2)
            + _mkv_str("86", "A_MPEG/L3")
            + _mkv_elem("e1", _mkv_float("b5", 48000.0) + _mkv_uint("9f", 2))
        ))
    # 7. Default AAC Audio with probed or standard 48kHz stereo AudioSpecificConfig (\x11\x90)
    aac_cfg = aac_priv or b"\x11\x90"
    aac_sr, aac_ch = _parse_aac_asc_info(aac_cfg)
    return _mkv_elem("ae", (
        _mkv_uint("d7", tno) + _mkv_uint("73c5", 1000 + tno) + _mkv_uint("83", 2)
        + _mkv_str("86", "A_AAC") + _mkv_elem("63a2", aac_cfg)
        + _mkv_elem("e1", _mkv_float("b5", float(aac_sr)) + _mkv_uint("9f", aac_ch))
    ))


_H264_WIDTH_BY_MB = {
    20: (320, 240),
    30: (480, 360),
    40: (640, 480),
    45: (720, 480),
    54: (864, 480),
    60: (960, 540),
    80: (1280, 534),
    90: (1440, 810),
    120: (1920, 800),
    240: (3840, 1600),
}

_H264_HEIGHTS_BY_WIDTH = {
    3840: [2160, 2076, 1608, 1600],
    1920: [1080, 1040, 1036, 816, 808, 804, 800],
    1440: [1080, 900, 810, 600],
    1280: [720, 704, 688, 640, 544, 536, 534, 528],
    640: [480, 360],
    320: [240, 180],
}

_MB_ERR_RE = re.compile(r"MB\s+(\d+)\s+(\d+)")


class _H264BitWriter:
    """H.264 RBSP 비트스트림 및 Emulation-Prevention NAL 생성기."""

    def __init__(self) -> None:
        self.bits: list[int] = []

    def w(self, val: int, n: int) -> None:
        for i in range(n - 1, -1, -1):
            self.bits.append((val >> i) & 1)

    def ue(self, val: int) -> None:
        v = val + 1
        nb = v.bit_length()
        self.bits.extend([0] * (nb - 1))
        self.w(v, nb)

    def se(self, val: int) -> None:
        self.ue(0 if val == 0 else (2 * val - 1 if val > 0 else -2 * val))

    def rbsp_bytes(self) -> bytes:
        bits = list(self.bits) + [1]
        while len(bits) % 8:
            bits.append(0)
        raw = bytearray()
        for i in range(0, len(bits), 8):
            byte = 0
            for k in range(8):
                byte = (byte << 1) | bits[i + k]
            raw.append(byte)
        nal = bytearray()
        zeros = 0
        for b in raw:
            if zeros >= 2 and b <= 3:
                nal.append(3)
                zeros = 0
            nal.append(b)
            zeros = zeros + 1 if b == 0 else 0
        return bytes(nal)


def _strip_nal_epb(nal: bytes) -> bytes:
    """NAL 헤더 이후 payload에서 0x00 0x00 0x03 에뮬레이션 방지 바이트를 제거한다."""
    rb = bytearray()
    i = 1
    n = len(nal)
    while i < n:
        if i + 2 < n and nal[i] == 0 and nal[i + 1] == 0 and nal[i + 2] == 3:
            rb.extend(b"\x00\x00")
            i += 3
        else:
            rb.append(nal[i])
            i += 1
    return bytes(rb)


def _build_h264_sps_pps(
    w: int,
    h: int,
    prof: int = 100,
    fn_m4: int = 0,
    poc_type: int = 0,
    poc_m4: int = 2,
    init_qp: int = -3,
    refs: int = 4,
    cabac: int = 1,
    t8x8: int = 1,
    deblk: int = 1,
    wp: int = 1,
    wbp: int = 2,
    bf: int = 0,
    cqp: int = 0,
) -> tuple[bytes, bytes]:
    """파라미터 기반으로 Annex-B 호환 H.264 SPS(0x67)·PPS(0x68) NAL 유닛 쌍을 생성한다."""
    level_idc = 51 if w >= 3840 else (41 if w >= 1920 else 31)
    bw = _H264BitWriter()
    bw.w(prof, 8)
    bw.w(0, 8)
    bw.w(level_idc, 8)
    bw.ue(0)
    if prof in (100, 110, 122, 244):
        bw.ue(1)
        bw.ue(0)
        bw.ue(0)
        bw.w(0, 1)
        bw.w(0, 1)
    bw.ue(fn_m4)
    bw.ue(poc_type)
    if poc_type == 0:
        bw.ue(poc_m4)
    bw.ue(max(1, refs))
    bw.w(0, 1)
    mw = max(1, (w + 15) // 16)
    mh = max(1, (h + 15) // 16)
    bw.ue(mw - 1)
    bw.ue(mh - 1)
    bw.w(1, 1)
    bw.w(1, 1)
    cb = (mh * 16 - h) // 2
    cr = (mw * 16 - w) // 2
    if cb > 0 or cr > 0:
        bw.w(1, 1)
        bw.ue(0)
        bw.ue(max(0, cr))
        bw.ue(0)
        bw.ue(max(0, cb))
    else:
        bw.w(0, 1)
    bw.w(0, 1)
    sps = b"\x67" + bw.rbsp_bytes()

    pb = _H264BitWriter()
    pb.ue(0)
    pb.ue(0)
    pb.w(cabac, 1)
    pb.w(bf, 1)
    pb.ue(0)
    pb.ue(max(0, refs - 1))
    pb.ue(0)
    pb.w(wp if prof != 66 else 0, 1)
    pb.w(wbp if prof != 66 else 0, 2)
    pb.se(init_qp)
    pb.se(0)
    pb.se(cqp)
    pb.w(deblk, 1)
    pb.w(0, 1)
    pb.w(0, 1)
    if prof == 100:
        pb.w(t8x8, 1)
        pb.w(0, 1)
        pb.se(cqp)
    pps = b"\x68" + pb.rbsp_bytes()
    return sps, pps


def _read_bits_ue(bitstr: str, pos: int) -> tuple[int | None, int]:
    z = 0
    n = len(bitstr)
    while pos < n and bitstr[pos] == "0":
        z += 1
        pos += 1
    if pos + z >= n:
        return None, pos
    return int(bitstr[pos:pos + z + 1], 2) - 1, pos + z + 1


def _read_bits_se(bitstr: str, pos: int) -> tuple[int | None, int]:
    u, pos = _read_bits_ue(bitstr, pos)
    if u is None:
        return None, pos
    return ((u + 1) // 2 if (u & 1) else -(u // 2)), pos


def _parse_sei_deblock(sei_opts: dict[str, str]) -> tuple[int | None, int | None, int | None]:
    raw_db = sei_opts.get("deblock", "")
    if not raw_db:
        return None, None, None
    parts = raw_db.split(":")
    try:
        en = int(parts[0])
        a = int(parts[1]) if len(parts) >= 2 else 0
        b = int(parts[2]) if len(parts) >= 3 else 0
        return en, a, b
    except ValueError:
        return None, None, None


def _solve_h264_idr_slice_params(
    idr_nal: bytes,
    sei_opts: dict[str, str] | None = None,
) -> list[tuple[int, int, int, int, int]]:
    """IDR 슬라이스 헤더 비트열과 정합하는 (fn_m4, poc_type, poc_m4, bf, deblk) 후보를 정렬 반환한다."""
    defaults = [(0, 0, 2, 0, 1), (0, 0, 4, 0, 1), (4, 0, 5, 0, 1), (5, 0, 6, 0, 1), (0, 2, 0, 0, 1)]
    if len(idr_nal) < 6:
        return defaults
    bitstr = "".join(f"{b:08b}" for b in _strip_nal_epb(idr_nal[:40]))
    first_mb, p0 = _read_bits_ue(bitstr, 0)
    slice_type, p0 = _read_bits_ue(bitstr, p0)
    pps_id, p0 = _read_bits_ue(bitstr, p0)
    if first_mb != 0 or slice_type not in (2, 7) or pps_id != 0:
        return defaults

    opts = sei_opts or {}
    sei_db_en, sei_a, sei_b = _parse_sei_deblock(opts)
    cabac_req = opts.get("cabac")
    best_scores: dict[tuple[int, int, int, int, int], tuple[int, ...]] = {}

    for fn_m4 in range(0, 8):
        fn_len = fn_m4 + 4
        if p0 + fn_len >= len(bitstr):
            continue
        if int(bitstr[p0:p0 + fn_len], 2) != 0:
            continue
        p1 = p0 + fn_len
        idr_id, p1 = _read_bits_ue(bitstr, p1)
        if idr_id is None or idr_id > 16:
            continue
        for pt in (0, 2):
            pm_range = (0,) if pt == 2 else range(0, 8)
            for pm in pm_range:
                p2 = p1
                if pt == 0:
                    plen = pm + 4
                    if p2 + plen >= len(bitstr) or int(bitstr[p2:p2 + plen], 2) != 0:
                        continue
                    p2 += plen
                for bf in (0, 1):
                    p3 = p2
                    if bf and pt == 0:
                        _, p3 = _read_bits_se(bitstr, p3)
                    if p3 + 2 >= len(bitstr):
                        continue
                    p3 += 2  # no_output_of_prior_pics_flag + long_term_reference_flag
                    qpd, p3 = _read_bits_se(bitstr, p3)
                    if qpd is None or abs(qpd) > 25:
                        continue
                    for db in (1, 0):
                        p4 = p3
                        didc = a = bt = None
                        if db:
                            didc, p4 = _read_bits_ue(bitstr, p4)
                            if didc is None or didc > 2:
                                continue
                            if didc != 1:
                                a, p4 = _read_bits_se(bitstr, p4)
                                bt, p4 = _read_bits_se(bitstr, p4)
                                if a is None or bt is None or abs(a) > 6 or abs(bt) > 6:
                                    continue
                        rem = (8 - (p4 % 8)) % 8
                        if p4 + rem > len(bitstr):
                            continue
                        aligned = all(c == "1" for c in bitstr[p4:p4 + rem])
                        if cabac_req == "1" and not aligned:
                            continue
                        sei_miss = 0
                        if sei_db_en is not None:
                            if sei_db_en == 0:
                                sei_miss = 0 if (db == 0 or didc == 1) else 1
                            elif db != 1 or didc != 0 or a != sei_a or bt != sei_b:
                                sei_miss = 1
                        key = (fn_m4, pt, pm, bf, db)
                        score = (
                            sei_miss,
                            0 if aligned else 1,
                            bf,
                            0 if db == 1 else 1,
                            0 if idr_id == 0 else (1 if idr_id <= 8 else 2),
                            0 if (fn_m4, pt, pm) == (0, 0, 2) else (1 if fn_m4 == 0 and pt == 0 else (2 if pt == 0 else 3)),
                            0 if (-8 <= qpd <= 4) else 1,
                            abs(qpd),
                            idr_id,
                            fn_m4,
                            pm,
                        )
                        prev = best_scores.get(key)
                        if prev is None or score < prev:
                            best_scores[key] = score

    if not best_scores:
        return defaults
    ordered = sorted(best_scores.items(), key=lambda kv: kv[1])
    return [k for k, _ in ordered[:10]]


def _extract_h264_samples_for_probe(
    probe_bytes: bytes,
    raw_samples: list[bytes] | None,
) -> tuple[bytes, list[bytes]]:
    """원본 샘플/프로브 버퍼에서 첫 IDR NAL과 프레임별 Annex-B 청크를 추출한다."""
    sample_list = [s for s in (raw_samples or []) if s]
    if not sample_list and probe_bytes:
        start_pos = 8 if len(probe_bytes) > 8 and probe_bytes[4:8] == b"mdat" else 0
        chunk = probe_bytes[start_pos:start_pos + 512 * 1024]
        nals = _iter_len4_nals(chunk)
        if nals:
            cur = bytearray()
            for n in nals:
                cur.extend(struct.pack(">I", len(n)) + n)
                if (n[0] & 0x1F) in (1, 5):
                    sample_list.append(bytes(cur))
                    cur.clear()
                    if len(sample_list) >= 2:
                        break
        elif b"\x00\x00\x01" in chunk:
            sample_list.append(chunk)

    first_idr = b""
    frame_blobs: list[bytes] = []
    for sample in sample_list[:3]:
        ann = bytearray()
        nals = _iter_len4_nals(sample)
        if nals:
            for nal in nals:
                nt = nal[0] & 0x1F
                if nt == 5 and not first_idr:
                    first_idr = nal
                if nt not in (6, 9):
                    ann.extend(b"\x00\x00\x00\x01" + nal)
        elif b"\x00\x00\x01" in sample:
            # Annex-B start codes
            parts = re.split(rb"\x00{2,3}\x01", sample)
            for part in parts:
                if not part:
                    continue
                nt = part[0] & 0x1F
                if nt == 5 and not first_idr:
                    first_idr = part
                if nt not in (6, 9):
                    ann.extend(b"\x00\x00\x00\x01" + part)
        if ann:
            frame_blobs.append(bytes(ann))
    return first_idr, frame_blobs


def _probe_h264_pipe(
    sps: bytes,
    pps: bytes,
    annexb_blob: bytes,
    frames: int = 1,
    cancel_check: Callable[[], bool] | None = None,
) -> tuple[bool, str]:
    blob = b"\x00\x00\x00\x01" + sps + b"\x00\x00\x00\x01" + pps + annexb_blob
    r = _run_ffmpeg(
        ["ffmpeg", "-v", "error", "-xerror", "-f", "h264", "-i", "pipe:0", "-frames:v", str(frames), "-f", "null", "-"],
        timeout=10,
        cancel_check=cancel_check,
        input_bytes=blob,
    )
    err = r.stderr.strip()
    return (r.returncode == 0 and not err), err


def _solve_h264_avcc_from_samples(
    raw_samples: list[bytes],
    sei_opts: dict[str, str],
    filename_hint: str,
    cancel_check: Callable[[], bool] | None = None,
) -> list[tuple[bytes, int, int, bool]]:
    """순수 파이썬 H.264 RBSP 합성 + 1프레임 파이프 디코드로 정확한 avcC와 해상도를 고속 탐색한다."""
    idr_nal, frame_blobs = _extract_h264_samples_for_probe(b"", raw_samples)
    if not idr_nal or not frame_blobs:
        return []
    f0 = frame_blobs[0]
    f01 = b"".join(frame_blobs[:2]) if len(frame_blobs) >= 2 else f0

    hdr_cands = _solve_h264_idr_slice_params(idr_nal, sei_opts)
    try:
        refs = max(1, min(16, int(sei_opts.get("ref", "16")))) if sei_opts else 16
    except ValueError:
        refs = 16
    wp = 1 if sei_opts.get("weightp", "2") != "0" else 0
    wbp = 2 if sei_opts.get("bframes", "3") != "0" else 0

    if sei_opts:
        cab = 1 if sei_opts.get("cabac", "1") != "0" else 0
        t8 = 1 if sei_opts.get("8x8dct", "1") != "0" else 0
        prof = 100 if t8 else (77 if cab else 66)
        prof_modes = [(prof, t8, cab)]
        if t8:
            prof_modes.append((100, 0, cab))
    else:
        prof_modes = [(100, 1, 1), (100, 0, 1), (77, 0, 1), (66, 0, 0)]

    res_hints = _guess_resolutions_from_filename(filename_hint)
    w_init = res_hints[0][0]
    h_probe = 1600 if w_init >= 3840 else (800 if w_init >= 1920 else (534 if w_init == 1280 else res_hints[0][1]))

    priority_qps = [0, -3, -5, -6, -4, -2, -8, -7, -1, 2, 4, 1, 3, 6, -10, -12, -9, 5, 8, -14, -16, -11, -13, -15, 7, 9, 10, 12]
    all_qps = priority_qps + [q for q in range(-26, 26) if q not in priority_qps]

    matched: tuple[tuple[int, int, int, int, int], tuple[int, int, int], int, int] | None = None
    tested: set[tuple[tuple[int, int, int, int, int], tuple[int, int, int], int, int]] = set()
    width_hints: list[tuple[int, int, tuple[int, int, int, int, int], tuple[int, int, int], int]] = []

    def _try_one(hdr: tuple[int, int, int, int, int], mode: tuple[int, int, int], iq: int, w: int, h: int) -> tuple[bool, str]:
        fn_m4, pt, pm, bf, db = hdr
        prof, t8, cab = mode
        sp, pp = _build_h264_sps_pps(w, h, prof, fn_m4, pt, pm, iq, refs, cab, t8, db, wp, wbp, bf)
        ok, err = _probe_h264_pipe(sp, pp, f0, frames=1, cancel_check=cancel_check)
        if not ok and err:
            m = _MB_ERR_RE.search(err)
            if m and m.group(2) == "0":
                mb_x = int(m.group(1))
                if mb_x in _H264_WIDTH_BY_MB and _H264_WIDTH_BY_MB[mb_x][0] != w:
                    cw, ch = _H264_WIDTH_BY_MB[mb_x]
                    width_hints.append((cw, ch, hdr, mode, iq))
        return ok, err

    # Tier 1: 상위 헤더/모드/QP 집중 순차 탐색 (대부분 1~5회 내 적중, Scarface 등 MB X 0 폭 힌트 즉시 재검증)
    tier1_qps = all_qps[:7]
    for hdr in hdr_cands[:4]:
        for mode in prof_modes[:2]:
            for iq in tier1_qps:
                _check_cancel(cancel_check)
                key = (hdr, mode, iq, w_init)
                tested.add(key)
                ok, _ = _try_one(hdr, mode, iq, w_init, h_probe)
                if ok:
                    matched = (hdr, mode, iq, w_init)
                    break
                while width_hints:
                    cw, ch, whdr, wmode, wiq = width_hints.pop(0)
                    wkey = (whdr, wmode, wiq, cw)
                    if wkey in tested:
                        continue
                    tested.add(wkey)
                    ok_w, _ = _try_one(whdr, wmode, wiq, cw, ch)
                    if ok_w:
                        matched = (whdr, wmode, wiq, cw)
                        break
                if matched:
                    break
            if matched:
                break
        if matched:
            break

    # Tier 2: 나머지 QP/헤더 조합 병렬 백업 탐색
    if not matched:
        batch_args = [
            (hdr, mode, iq)
            for hdr in hdr_cands[:6]
            for mode in prof_modes
            for iq in all_qps[:24]
            if (hdr, mode, iq, w_init) not in tested
        ]
        for start in range(0, len(batch_args), 16):
            _check_cancel(cancel_check)
            chunk = batch_args[start:start + 16]
            with ThreadPoolExecutor(max_workers=4) as ex:
                results = list(ex.map(lambda args: (args, _try_one(args[0], args[1], args[2], w_init, h_probe)), chunk))
            for args, (ok, _) in results:
                if ok:
                    matched = (args[0], args[1], args[2], w_init)
                    break
            if not matched:
                while width_hints:
                    cw, ch, whdr, wmode, wiq = width_hints.pop(0)
                    ok_w, _ = _try_one(whdr, wmode, wiq, cw, ch)
                    if ok_w:
                        matched = (whdr, wmode, wiq, cw)
                        break
            if matched:
                break

    if not matched:
        return []

    m_hdr, m_mode, m_iq, mw = matched
    fn_m4, pt, pm, bf, db = m_hdr
    prof, t8, cab = m_mode
    heights = list(_H264_HEIGHTS_BY_WIDTH.get(mw, []))
    for rw, rh in res_hints:
        if rw == mw and rh not in heights:
            heights.append(rh)
    if h_probe not in heights:
        heights.append(h_probe)

    two_frame_ok: list[tuple[bytes, int, int, bool]] = []
    one_frame_ok: list[tuple[bytes, int, int, bool]] = []
    for ch in heights:
        _check_cancel(cancel_check)
        sp, pp = _build_h264_sps_pps(mw, ch, prof, fn_m4, pt, pm, m_iq, refs, cab, t8, db, wp, wbp, bf)
        avcc_box = _make_avcc_from_sps_pps(sp, pp)
        if f01 != f0:
            ok2, _ = _probe_h264_pipe(sp, pp, f01, frames=2, cancel_check=cancel_check)
            if ok2:
                two_frame_ok.append((avcc_box, mw, ch, False))
                continue
        ok1, _ = _probe_h264_pipe(sp, pp, f0, frames=1, cancel_check=cancel_check)
        if ok1:
            one_frame_ok.append((avcc_box, mw, ch, False))
    return two_frame_ok + one_frame_ok


def _parse_x264_sei_opts(probe_bytes: bytes) -> dict[str, str]:
    opts: dict[str, str] = {}
    sei_idx = probe_bytes.find(b"x264 - core ")
    if sei_idx != -1:
        sei_end = probe_bytes.find(b"\x00", sei_idx, min(len(probe_bytes), sei_idx + 2048))
        sei_txt = probe_bytes[sei_idx:sei_end if sei_end != -1 else sei_idx + 512].decode("ascii", errors="ignore")
        if "options:" in sei_txt:
            for tok in sei_txt.split("options:", 1)[1].split():
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    opts[k.strip()] = v.strip()
    return opts


def _synthesize_codec_candidates(
    probe_bytes: bytes,
    is_hevc: bool,
    filename_hint: str,
    tmp_dir: str,
    cancel_check: Callable[[], bool] | None = None,
    limit: int = 10,
    raw_samples: list[bytes] | None = None,
) -> list[tuple[bytes, int, int, bool]]:
    """H.264/HEVC 비트스트림 정밀 분석 및 x264 SEI/해상도 프리셋 기반으로 avcC/hvcC 박스를 합성한다."""
    if not shutil.which("ffmpeg"):
        return []
    _check_cancel(cancel_check)
    opts = _parse_x264_sei_opts(probe_bytes)

    if not is_hevc:
        samples_for_probe = raw_samples
        if not samples_for_probe:
            _, frame_blobs = _extract_h264_samples_for_probe(probe_bytes, None)
            if frame_blobs:
                samples_for_probe = frame_blobs
        if samples_for_probe:
            fast_cands = _solve_h264_avcc_from_samples(
                samples_for_probe, opts, filename_hint, cancel_check=cancel_check
            )
            if fast_cands:
                return fast_cands[:limit]

    resolutions = _guess_resolutions_from_filename(filename_hint)[:limit]
    candidates: list[tuple[bytes, int, int, bool]] = []

    if is_hevc:
        # Track 7: Detect x265 SEI (10-bit vs 8-bit, ref, bframes) for accurate hvcC synthesis
        x265_idx = probe_bytes.find(b"x265 (build")
        x265_extra = "log-level=error"
        prefer_10bit = any(k in (filename_hint or "").lower() for k in ("10bit", "10-bit", "hdr", "uhd", "2160p", "4k"))
        if x265_idx != -1:
            sei_snip = probe_bytes[x265_idx : x265_idx + 1024].decode("ascii", errors="ignore")
            if "10bit" in sei_snip.lower() or "bit-depth=10" in sei_snip.lower():
                prefer_10bit = True
            m_ref = re.search(r"\bref=(\d+)", sei_snip)
            m_bf = re.search(r"\bbframes=(\d+)", sei_snip)
            eparts = ["log-level=error"]
            if m_ref:
                eparts.append(f"ref={m_ref.group(1)}")
            if m_bf:
                eparts.append(f"bframes={m_bf.group(1)}")
            x265_extra = ":".join(eparts)
        pix_fmts = ["yuv420p10le", "yuv420p"] if prefer_10bit else ["yuv420p", "yuv420p10le"]
        for pix in pix_fmts:
            for w, h in resolutions[:6]:
                _check_cancel(cancel_check)
                synth_mp4 = os.path.join(tmp_dir, f".hevc_synth_{w}x{h}_{pix}.mp4")
                try:
                    r = _run_ffmpeg(
                        [
                            "ffmpeg", "-y", "-v", "error",
                            "-f", "lavfi", "-i", f"color=c=black:s={w}x{h}:r=24:d=0.1",
                            "-frames:v", "1", "-c:v", "libx265", "-pix_fmt", pix,
                            "-x265-params", x265_extra, synth_mp4,
                        ],
                        timeout=20,
                        cancel_check=cancel_check,
                    )
                    if r.returncode == 0 and os.path.isfile(synth_mp4):
                        with open(synth_mp4, "rb") as sf:
                            raw = sf.read()
                        idx = raw.find(b"hvcC")
                        if idx >= 4:
                            bsz = struct.unpack(">I", raw[idx - 4:idx])[0]
                            hvcc_box = raw[idx - 4:idx - 4 + bsz]
                            candidates.append((hvcc_box, w, h, True))
                except JobCancelledError:
                    raise
                except Exception:
                    continue
                finally:
                    if os.path.exists(synth_mp4):
                        try:
                            os.remove(synth_mp4)
                        except OSError:
                            pass
        return candidates

    x264_params = []
    for key in ("cabac", "ref", "bframes", "b_pyramid", "deblock", "8x8dct", "weightp"):
        if key in opts:
            val = opts[key]
            if key == "deblock" and ":" in val:
                dparts = val.split(":")
                if dparts[0] == "0":
                    x264_params.append("no-deblock=1")
                elif len(dparts) >= 3:
                    x264_params.append(f"deblock={dparts[1]},{dparts[2]}")
                else:
                    x264_params.append(f"deblock={val.replace(':', ',')}")
            else:
                x264_params.append(f"{key.replace('_', '-')}={val}")
    if opts:
        profile_runs = [("high" if opts.get("8x8dct", "1") == "1" else ("main" if opts.get("cabac", "1") == "1" else "baseline"), x264_params)]
    else:
        profile_runs = [
            ("high", ["level=4.1", "ref=4", "bframes=3"]),
            ("high", []),
            ("main", []),
        ]
    for prof, run_params in profile_runs:
        for w, h in resolutions:
            _check_cancel(cancel_check)
            synth_mp4 = os.path.join(tmp_dir, f".x264_synth_{prof}_{w}x{h}.mp4")
            try:
                cmd = [
                    "ffmpeg", "-y", "-v", "error",
                    "-f", "lavfi", "-i", f"color=c=black:s={w}x{h}:r=24:d=0.1",
                    "-frames:v", "1", "-c:v", "libx264", "-profile:v", prof, "-pix_fmt", "yuv420p",
                ]
                if run_params:
                    cmd += ["-x264-params", ":".join(run_params)]
                cmd += [synth_mp4]
                r = _run_ffmpeg(cmd, timeout=15, cancel_check=cancel_check)
                if r.returncode == 0 and os.path.isfile(synth_mp4):
                    with open(synth_mp4, "rb") as sf:
                        parsed = extract_avcc_from_mp4_head(sf.read())
                    if parsed:
                        candidates.append((parsed[0], parsed[1], parsed[2], False))
            except JobCancelledError:
                raise
            except Exception:
                continue
            finally:
                if os.path.exists(synth_mp4):
                    try:
                        os.remove(synth_mp4)
                    except OSError:
                        pass
    return candidates


def _is_vcl_idr_payload(pay: bytes) -> bool:
    """4바이트 길이 프리픽스(AVCC/HVCC) 블록에 실제 IDR/IRAP 키프레임 NAL이 포함됐는지 판별한다."""
    for nal in _iter_len4_nals(pay):
        if not nal or (nal[0] & 0x80) != 0:
            continue
        h264_t = nal[0] & 0x1F
        hevc_t = (nal[0] >> 1) & 0x3F
        if h264_t == 5:
            return True
        if len(nal) >= 2 and (nal[1] & 0x07) != 0 and hevc_t in (19, 20, 21):
            return True
    return False


def _recover_mkv_dynamic(
    src_path: str,
    tmp_out: str,
    osize: int,
    enclen: int,
    cancel_check: Callable[[], bool] | None = None,
    sibling_head_bytes: bytes | None = None,
) -> str:
    """Cluster/BlockGroup/HVCC·AVCC/다중 오디오를 동적으로 탐색·조립해 MKV를 복원한다."""
    _check_cancel(cancel_check)
    fname = Path(src_path).name
    with open(src_path, "rb") as src:
        # 1. [enclen .. min(osize, enclen + 64MB)]에서 유효한 첫 Cluster(0x1F43B675) 탐색
        src.seek(enclen)
        head_scan = src.read(min(64 * 1024 * 1024, max(0, osize - enclen)))
        first_cluster_rel = -1
        pos = 0
        while True:
            idx = head_scan.find(b"\x1F\x43\xB6\x75", pos)
            if idx == -1:
                break
            el = _parse_ebml_elem(head_scan, idx, len(head_scan))
            if el and el[0] == 0x1F43B675 and 64 < el[2] < 512 * 1024 * 1024:
                # Timestamp(0xE7)이 PrevSize(0xAB)/Position(0xA7) 뒤에 올 수 있으므로 앞 64B 검사
                if b"\xe7" in head_scan[el[3]:min(el[3] + 64, el[4])]:
                    first_cluster_rel = idx
                    break
            pos = idx + 1

        if first_cluster_rel == -1:
            raise UnrecoverableFormatError("Matroska Cluster not found past encrypted header")

        cluster_start = enclen + first_cluster_rel

        # 2. 말단 Cues(0x1C53BB6B) 유효 위치 확인
        tail_read = min(16 * 1024 * 1024, osize - cluster_start)
        src.seek(osize - tail_read)
        tail_buf = src.read(tail_read)
        cues_off = osize
        c_pos = len(tail_buf)
        while c_pos > 0:
            cues_idx = tail_buf.rfind(b"\x1c\x53\xbb\x6b", 0, c_pos)
            if cues_idx == -1:
                break
            cel_top = _parse_ebml_elem(tail_buf, cues_idx, len(tail_buf))
            if cel_top and cel_top[0] == 0x1C53BB6B and tail_buf[cel_top[3]:cel_top[3] + 1] == b"\xbb":
                cues_off = osize - tail_read + cues_idx
                break
            c_pos = cues_idx

        # 3. Cluster들 순회: SimpleBlock(0xA3) + BlockGroup(0xA0->0xA1, 0xFB 부재=키프레임) 수집
        src.seek(cluster_start)
        scan = src.read(min(64 * 1024 * 1024, max(0, cues_off - cluster_start)))
        track_samples: dict[int, list[bytes]] = {}
        track_kf_samples: dict[int, list[bytes]] = {}
        track_idr_samples: dict[int, list[bytes]] = {}
        track_block_groups: dict[int, bool] = {}
        first_kf_cluster_by_track: dict[int, int] = {}
        first_idr_cluster_by_track: dict[int, int] = {}
        cluster_ranges: list[tuple[int, int]] = []
        cur_p = 0
        while cur_p + 8 < len(scan):
            _check_cancel(cancel_check)
            el = _parse_ebml_elem(scan, cur_p, len(scan))
            if not el or el[0] != 0x1F43B675 or el[4] <= cur_p:
                nxt = scan.find(b"\x1F\x43\xB6\x75", cur_p + 1)
                if nxt == -1:
                    break
                cur_p = nxt
                continue
            cluster_abs_off = cluster_start + cur_p
            cluster_ranges.append((cur_p, el[4]))
            cp = el[3]
            while cp + 4 < el[4]:
                cel = _parse_ebml_elem(scan, cp, el[4])
                if not cel or cel[4] <= cp:
                    break
                ceid, _, _, cd0, cd1 = cel
                blk_slices: list[tuple[int, int, bool, bool]] = []
                if ceid == 0xA3 and cd0 + 4 < cd1:
                    blk_slices.append((cd0, cd1, False, False))
                elif ceid == 0xA0 and cd0 + 4 < cd1:
                    gp = cd0
                    has_ref = False
                    blk_range = None
                    while gp + 2 < cd1:
                        gel = _parse_ebml_elem(scan, gp, cd1)
                        if not gel or gel[4] <= gp:
                            break
                        if gel[0] == 0xA1 and gel[3] + 4 < gel[4]:
                            blk_range = (gel[3], gel[4])
                        elif gel[0] == 0xFB:
                            has_ref = True
                        gp = gel[4]
                    if blk_range:
                        blk_slices.append((blk_range[0], blk_range[1], True, not has_ref))

                for b0, b1, is_bg, bg_kf in blk_slices:
                    trk, tw = _read_vint(scan, b0)
                    if trk and b0 + tw + 3 <= b1:
                        flags = scan[b0 + tw + 2]
                        raw_payload = scan[b0 + tw + 3:b1]
                        is_kf = bg_kf if is_bg else bool(flags & 0x80)
                        if is_bg:
                            track_block_groups[trk] = True
                        unwrapped = _unwrap_mkv_first_frame(raw_payload, flags)
                        lst = track_samples.setdefault(trk, [])
                        if len(lst) < 12:
                            lst.append(unwrapped)
                        if is_kf:
                            kf_lst = track_kf_samples.setdefault(trk, [])
                            if len(kf_lst) < 4:
                                kf_lst.append(unwrapped)
                            if trk not in first_kf_cluster_by_track:
                                first_kf_cluster_by_track[trk] = cluster_abs_off
                            if _is_vcl_idr_payload(unwrapped):
                                idr_lst = track_idr_samples.setdefault(trk, [])
                                if len(idr_lst) < 4:
                                    idr_lst.append(unwrapped)
                                if trk not in first_idr_cluster_by_track:
                                    first_idr_cluster_by_track[trk] = cluster_abs_off
                cp = cd1
            cur_p = el[4]
            if (
                cur_p > 8 * 1024 * 1024
                and all(t in first_kf_cluster_by_track for t in track_samples)
                and len(track_samples) >= 2
                and (first_idr_cluster_by_track or cur_p > 16 * 1024 * 1024)
            ):
                break

        if not track_samples:
            raise ValueError("No valid Matroska track blocks extracted from clusters")

        # 4. 비디오 트랙 자동 판별 (트랙 번호 1 고정 가정 제거 + Header Stripping + 다중 오프셋 키프레임 스캔)
        video_tno = None
        video_strip: bytes | None = None
        best_codec = ("unknown", None, 1920, 1080)
        for tno in sorted(track_samples.keys()):
            probe_list = track_kf_samples.get(tno, []) + track_samples[tno]
            detected = _detect_video_codec_from_nals(probe_list, filename_hint=fname)
            strip_cand: bytes | None = None
            if detected[0] == "unknown":
                strip_cand = _detect_mkv_header_stripping(probe_list, is_video=True)
                if strip_cand:
                    detected = _detect_video_codec_from_nals([strip_cand + s for s in probe_list], filename_hint=fname)
            if detected[0] in ("hevc", "avc"):
                if detected[1] is not None:
                    video_tno = tno
                    video_strip = strip_cand
                    best_codec = detected
                    break
                if video_tno is None:
                    video_tno = tno
                    video_strip = strip_cand
                    best_codec = detected

        if video_tno is None:
            video_tno = sorted(track_samples.keys())[0]
            probe_list = track_kf_samples.get(video_tno, []) + track_samples[video_tno]
            strip_cand = _detect_mkv_header_stripping(probe_list, is_video=True)
            if strip_cand:
                video_strip = strip_cand
                best_codec = _detect_video_codec_from_nals([strip_cand + s for s in probe_list], filename_hint=fname)
            else:
                best_codec = _detect_video_codec_from_nals(probe_list, filename_hint=fname)

        codec_kind, priv, vid_w, vid_h = best_codec
        if priv is None and video_tno is not None:
            multi = _scan_mkv_multi_offset_inband_codec(
                scan, video_tno, cluster_ranges, filename_hint=fname, video_strip=video_strip
            )
            if multi[0] in ("hevc", "avc") and (multi[1] is not None or codec_kind == "unknown"):
                codec_kind, priv, vid_w, vid_h = multi

        kf_cluster_off = first_idr_cluster_by_track.get(
            video_tno, first_kf_cluster_by_track.get(video_tno, cluster_start)
        )

        tmp_dir = os.path.dirname(tmp_out) or "/tmp"
        aux_aac_privs: dict[int, bytes] = {}
        audio_track_count = 0
        sibling_mkv = _extract_sibling_mkv_track_configs(src_path, sibling_head_bytes=sibling_head_bytes)

        # Track 7: Also pull a few mid-file (50%) Cluster samples so silent intros don't fool 5.1/7.1ch AAC probe!
        mid_off = cluster_start + max(0, (cues_off - cluster_start) // 2)
        if cues_off - mid_off > 262144:
            src.seek(mid_off)
            mid_buf = src.read(min(4 * 1024 * 1024, cues_off - mid_off))
            m_idx = mid_buf.find(b"\x1F\x43\xB6\x75")
            if m_idx != -1:
                mel = _parse_ebml_elem(mid_buf, m_idx, len(mid_buf))
                if mel and mel[0] == 0x1F43B675:
                    mp = mel[3]
                    while mp + 4 < mel[4]:
                        mcel = _parse_ebml_elem(mid_buf, mp, mel[4])
                        if not mcel or mcel[4] <= mp:
                            break
                        if mcel[0] == 0xA3 and mcel[3] + 4 < mcel[4]:
                            mtrk, mtw = _read_vint(mid_buf, mcel[3])
                            if mtrk and mtrk != video_tno and mcel[3] + mtw + 3 <= mcel[4]:
                                mflags = mid_buf[mcel[3] + mtw + 2]
                                munw = _unwrap_mkv_first_frame(mid_buf[mcel[3] + mtw + 3 : mcel[4]], mflags)
                                if munw and mtrk in track_samples and len(track_samples[mtrk]) < 48:
                                    track_samples[mtrk].append(munw)
                        mp = mcel[4]

        for tno in sorted(track_samples.keys()):
            if tno == video_tno:
                continue
            probe_aux = _build_mkv_aux_track_entry(tno, track_samples[tno], track_block_groups.get(tno, False))
            if probe_aux and b"\x83\x81\x02" in probe_aux:
                audio_track_count += 1
            if probe_aux and b"A_AAC" in probe_aux:
                aux_aac_privs[tno] = _probe_mkv_aac_config(
                    tno,
                    track_samples[tno],
                    tmp_dir,
                    cancel_check=cancel_check,
                    filename_hint=fname,
                    sibling_aac_privs=sibling_mkv.get("aac"),
                )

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
        seg_hdr = bytes.fromhex("1853806701ffffffffffffff")

        def build_mkv_header(v_kind: str, v_priv: bytes | None, vw: int, vh: int, include_aux: bool = True) -> bytes:
            t_buf = bytearray()
            for tno in sorted(track_samples.keys()):
                if tno == video_tno:
                    c_str = "V_MPEGH/ISO/HEVC" if v_kind == "hevc" else "V_MPEG4/ISO/AVC"
                    vid_elems = _mkv_uint("d7", tno) + _mkv_uint("73c5", 1000 + tno) + _mkv_uint("83", 1) + _mkv_str("86", c_str)
                    if v_priv:
                        vid_elems += _mkv_elem("63a2", v_priv)
                    vid_elems += _mkv_elem("e0", _mkv_uint("b0", vw) + _mkv_uint("ba", vh))
                    if video_strip:
                        vid_elems += _mkv_header_strip_encoding(video_strip)
                    t_buf.extend(_mkv_elem("ae", vid_elems))
                elif include_aux:
                    aux = _build_mkv_aux_track_entry(
                        tno,
                        track_samples[tno],
                        track_block_groups.get(tno, False),
                        aac_priv=aux_aac_privs.get(tno),
                    )
                    if aux:
                        t_buf.extend(aux)
            return ebml + seg_hdr + info + _mkv_elem("1654ae6b", bytes(t_buf))

        # Out-of-band CodecPrivate가 누락된 경우 SEI/프리셋 완전 Cluster 단위 미니 MKV 프로브 수행
        if priv is None and codec_kind in ("hevc", "avc"):
            kf_for_vid = track_idr_samples.get(video_tno) or track_kf_samples.get(video_tno, [])
            mkv_samples_raw = (kf_for_vid + track_samples[video_tno])[:4]
            mkv_samples = [(video_strip + s) if video_strip else s for s in mkv_samples_raw]
            probe_blob = b"".join(mkv_samples)
            cands = list(sibling_mkv.get("video") or []) + _synthesize_codec_candidates(
                probe_blob,
                is_hevc=(codec_kind == "hevc"),
                filename_hint=fname,
                tmp_dir=tmp_dir,
                cancel_check=cancel_check,
                raw_samples=mkv_samples,
            )
            rel_kf = max(0, kf_cluster_off - cluster_start)
            mini_end = min(len(scan), rel_kf + 2 * 1024 * 1024)
            for cs, ce in cluster_ranges:
                if cs >= rel_kf:
                    mini_end = ce
                    if ce - rel_kf >= 1024 * 1024:
                        break
            mini_clusters = scan[rel_kf:mini_end]
            mini_mkv = tmp_out + ".mini.mkv"
            try:
                for c_box, cw, ch, c_hevc in cands:
                    _check_cancel(cancel_check)
                    c_priv = c_box[8:]
                    with open(mini_mkv, "wb") as mmf:
                        mmf.write(build_mkv_header("hevc" if c_hevc else "avc", c_priv, cw, ch))
                        mmf.write(mini_clusters)
                    rp = _run_ffmpeg(
                        ["ffmpeg", "-v", "error", "-xerror", "-i", mini_mkv, "-map", "0:v:0", "-frames:v", "1", "-f", "null", "-"],
                        timeout=15,
                        cancel_check=cancel_check,
                    )
                    if rp.returncode == 0 and not rp.stderr.strip():
                        priv, vid_w, vid_h = c_priv, cw, ch
                        codec_kind = "hevc" if c_hevc else "avc"
                        break

                # Open-GOP MKV Cluster가 선행 비-키프레임(P/B)으로 시작해 -xerror에 걸릴 경우 단일 IDR Cluster로 정밀 검증
                if priv is None and kf_for_vid and video_tno < 0x3FFF:
                    tno_vint = bytes([0x80 | video_tno]) if video_tno < 0x7F else bytes([0x40 | (video_tno >> 8), video_tno & 0xFF])
                    mini_kf_cluster = _mkv_elem(
                        "1f43b675",
                        _mkv_uint("e7", 0) + _mkv_elem("a3", tno_vint + b"\x00\x00\x80" + kf_for_vid[0]),
                    )
                    for c_box, cw, ch, c_hevc in cands:
                        _check_cancel(cancel_check)
                        c_priv = c_box[8:]
                        with open(mini_mkv, "wb") as mmf:
                            mmf.write(build_mkv_header("hevc" if c_hevc else "avc", c_priv, cw, ch, include_aux=False))
                            mmf.write(mini_kf_cluster)
                        rp = _run_ffmpeg(
                            ["ffmpeg", "-v", "error", "-xerror", "-i", mini_mkv, "-map", "0:v:0", "-frames:v", "1", "-f", "null", "-"],
                            timeout=15,
                            cancel_check=cancel_check,
                        )
                        if rp.returncode == 0 and not rp.stderr.strip():
                            priv, vid_w, vid_h = c_priv, cw, ch
                            codec_kind = "hevc" if c_hevc else "avc"
                            break
            finally:
                if os.path.exists(mini_mkv):
                    try:
                        os.remove(mini_mkv)
                    except OSError:
                        pass

        if priv is None and codec_kind in ("hevc", "avc"):
            raise UnrecoverableFormatError(
                f"MKV 동적 복구 실패: 유효한 코덱 파라미터(CodecPrivate/{codec_kind})를 복원하지 못했습니다 (tracks={len(track_samples)}, v={video_tno})."
            )

        header_bytes = build_mkv_header(codec_kind, priv, vid_w, vid_h)
        raw_mkv = tmp_out + ".raw.mkv"
        try:
            with open(raw_mkv, "wb") as dst:
                dst.write(header_bytes)
                src.seek(kf_cluster_off)
                _copy_range(src, dst, cues_off - kf_cluster_off, cancel_check=cancel_check)

            remux_attempts = [
                ["ffmpeg", "-y", "-v", "error", "-fflags", "+genpts", "-i", raw_mkv, "-map", "0", "-c", "copy", "-f", "matroska", tmp_out],
                ["ffmpeg", "-y", "-v", "error", "-fflags", "+genpts", "-i", raw_mkv, "-map", "0:v:0", "-map", "0:a?", "-dn", "-sn", "-c", "copy", "-f", "matroska", tmp_out],
            ]
            if audio_track_count >= 2:
                for ai in range(min(audio_track_count, 4)):
                    remux_attempts.append(
                        ["ffmpeg", "-y", "-v", "error", "-fflags", "+genpts", "-i", raw_mkv, "-map", "0:v:0", "-map", f"0:a:{ai}", "-dn", "-sn", "-c", "copy", "-f", "matroska", tmp_out]
                    )
            remux_attempts.append(
                ["ffmpeg", "-y", "-v", "error", "-fflags", "+genpts", "-i", raw_mkv, "-map", "0:v:0", "-c", "copy", "-f", "matroska", tmp_out]
            )
            last_remux_err = ""
            for cmd in remux_attempts:
                r = _run_ffmpeg(cmd, timeout=900, cancel_check=cancel_check)
                if r.returncode == 0 and os.path.exists(tmp_out) and os.path.getsize(tmp_out) > 2048:
                    return f"mkv_dynamic_remux(tracks={len(track_samples)}, v={video_tno}/{codec_kind}, kf_off={kf_cluster_off})"
                if r.stderr:
                    last_remux_err = r.stderr.strip()[:120]
            if priv is not None:
                shutil.move(raw_mkv, tmp_out)
                return f"mkv_raw(tracks={len(track_samples)}, v={video_tno}/{codec_kind}, kf_off={kf_cluster_off})"
            raise RuntimeError(f"MKV remux failed and no CodecPrivate recovered (v={video_tno}/{codec_kind}): {last_remux_err}")
        finally:
            if os.path.exists(raw_mkv):
                try:
                    os.remove(raw_mkv)
                except OSError:
                    pass


def _recover_stream_salvage(
    src_path: str,
    tmp_out: str,
    osize: int,
    enclen: int,
    ext: str,
    cancel_check: Callable[[], bool] | None = None,
) -> str:
    """MPEG-TS / AVI / CCTV Raw Annex-B 스트림 꼬리 복구 엔진."""
    _check_cancel(cancel_check)
    raw_tail = tmp_out + ".tail.bin"
    try:
        with open(src_path, "rb") as src:
            src.seek(enclen)
            head = src.read(min(8 * 1024 * 1024, max(0, osize - enclen)))
            start_off = enclen
            detected_raw_fmt: str | None = None

            # 1. MPEG-TS 188B syncword (0x47)
            ts_off = head.find(b"\x47")
            while ts_off != -1 and ts_off + 376 < len(head):
                if head[ts_off + 188] == 0x47 and head[ts_off + 376] == 0x47:
                    start_off = enclen + ts_off
                    detected_raw_fmt = "mpegts"
                    break
                ts_off = head.find(b"\x47", ts_off + 1)

            # 1b. MPEG-PS Pack Header (00 00 01 BA) for .vob / .mpg / .mpeg
            if detected_raw_fmt is None and ext in (".vob", ".mpg", ".mpeg"):
                if ext == ".vob" and osize <= 65536 and b"\x00\x00\x01\xb3" not in head:
                    raise UnrecoverableFormatError(
                        f"소형 DVD NAV 패킷 전용 VOB 파일({osize:,}B) — 복구할 영상 프레임이 존재하지 않습니다."
                    )
                ps_pos = 0
                while ps_pos < min(len(head), 4 * 1024 * 1024):
                    ps_idx = head.find(b"\x00\x00\x01\xba", ps_pos)
                    if ps_idx == -1 or ps_idx + 14 >= len(head):
                        break
                    b4 = head[ps_idx + 4]
                    if (b4 & 0xC4) == 0x44 or (b4 & 0xF0) == 0x20:
                        win = head[ps_idx:ps_idx + 16384]
                        if b"\x00\x00\x01\xe0" in win or b"\x00\x00\x01\xbd" in win or b"\x00\x00\x01\xbb" in win:
                            start_off = enclen + ps_idx
                            detected_raw_fmt = "mpeg"
                            break
                    ps_pos = ps_idx + 4

            # 2. CCTV Raw Annex-B H.264/HEVC start-code fallback (e.g. 26M00S.mp4.nsm)
            if detected_raw_fmt is None:
                pos = 0
                while True:
                    idx = head.find(b"\x00\x00\x01", pos)
                    if idx == -1 or idx + 4 >= len(head):
                        break
                    sc_off = idx - 1 if idx > 0 and head[idx - 1] == 0 else idx
                    b0 = head[idx + 3]
                    b1 = head[idx + 4]
                    h264_t = b0 & 0x1F
                    hevc_t = (b0 >> 1) & 0x3F
                    if (b0 & 0x80) == 0:
                        if h264_t in (7, 8, 5) and b"\x00\x00\x01" in head[idx + 4:idx + 512]:
                            start_off = enclen + sc_off
                            detected_raw_fmt = "h264"
                            break
                        if hevc_t in (32, 33, 19, 20, 21) and (b1 & 0x07) != 0 and b"\x00\x00\x01" in head[idx + 4:idx + 512]:
                            start_off = enclen + sc_off
                            detected_raw_fmt = "hevc"
                            break
                    pos = idx + 3

            has_container_sig = (
                detected_raw_fmt == "mpegts"
                or any(sig in head[:256 * 1024] for sig in (b"RIFF", b"FLV", b"\x1a\x45\xdf\xa3", b"\x30\x26\xb2\x75", b"OggS"))
                or ext in (".avi", ".flv", ".wmv", ".asf", ".mpg", ".mpeg", ".vob", ".ts", ".m2ts")
            )
            if not has_container_sig:
                # 대용량 전체 복사 전 앞 4MB만으로 FFmpeg 인식 가능 여부 사전 확인 (비표준/가짜 Start-code 대용량 대기 차단)
                rel_off = max(0, start_off - enclen)
                with open(raw_tail, "wb") as hd:
                    hd.write(head[rel_off:rel_off + 4 * 1024 * 1024])
                probe_fmts = [detected_raw_fmt, ("hevc" if detected_raw_fmt == "h264" else "h264")] if detected_raw_fmt in ("h264", "hevc") else [None]
                valid_raw = False
                last_probe_err = ""
                for pf in probe_fmts:
                    pcmd = ["ffprobe", "-v", "error"]
                    if pf:
                        pcmd += ["-f", pf]
                    pcmd += ["-show_streams", "-of", "json", "-i", raw_tail]
                    pr_chk = _run_ffmpeg(pcmd, timeout=15, cancel_check=cancel_check)
                    if pr_chk.returncode == 0:
                        if pf is None:
                            valid_raw = True
                            break
                        try:
                            p_streams = json.loads(pr_chk.stdout or "{}").get("streams", [])
                        except Exception:
                            p_streams = []
                        if any(int(s.get("width") or 0) > 0 for s in p_streams):
                            detected_raw_fmt = pf
                            valid_raw = True
                            break
                    if pr_chk.stderr:
                        last_probe_err = pr_chk.stderr.strip()[:120]
                if not valid_raw:
                    raise UnrecoverableFormatError(
                        f"암호화 구간 이후 유효한 컨테이너/비트스트림을 찾을 수 없습니다 ({last_probe_err or 'no valid stream'})"
                    )

            with open(raw_tail, "wb") as dst:
                src.seek(start_off)
                _copy_range(src, dst, osize - start_off, cancel_check=cancel_check)

        fmt = (
            "matroska" if ext == ".mkv"
            else ("mpegts" if ext in (".ts", ".m2ts")
                  else ("vob" if ext == ".vob"
                        else ("mpeg" if ext in (".mpg", ".mpeg") else "mp4")))
        )
        attempts: list[tuple[list[str], str]] = []
        if detected_raw_fmt in ("h264", "hevc"):
            alt = "hevc" if detected_raw_fmt == "h264" else "h264"
            for raw_fmt in (detected_raw_fmt, alt):
                attempts.append((
                    ["ffmpeg", "-y", "-v", "error", "-fflags", "+genpts", "-f", raw_fmt, "-i", raw_tail, "-c", "copy", "-movflags", "+faststart", "-f", fmt, tmp_out],
                    f"stream_salvage_annexb_{raw_fmt}_{fmt}",
                ))
        else:
            attempts.append((
                ["ffmpeg", "-y", "-v", "error", "-err_detect", "ignore_err", "-i", raw_tail, "-c", "copy", "-f", fmt, tmp_out],
                f"stream_salvage_{fmt}",
            ))

        last_err = ""
        for cmd, tag in attempts:
            r = _run_ffmpeg(cmd, timeout=600, cancel_check=cancel_check)
            if r.returncode == 0 and os.path.exists(tmp_out) and os.path.getsize(tmp_out) > 4096:
                return tag
            last_err = r.stderr[:200]
        if detected_raw_fmt is None and "Invalid data found when processing input" in last_err:
            raise UnrecoverableFormatError(f"유효하지 않은 스트림 구조(복구 불가): {last_err}")
        raise RuntimeError(f"FFmpeg stream salvage failed: {last_err}")
    finally:
        if os.path.exists(raw_tail):
            try:
                os.remove(raw_tail)
            except OSError:
                pass


def verify_video_file(fpath: str, cancel_check: Callable[[], bool] | None = None) -> dict:
    """Verify video integrity via ffprobe + 3-point ffmpeg decode (start, mid, tail)."""
    _check_cancel(cancel_check)
    pr = _run_ffmpeg(
        [
            "ffprobe", "-v", "error",
            "-show_entries", "stream=index,codec_type,codec_name,width,height,r_frame_rate,channels,sample_rate",
            "-show_entries", "format=duration,size",
            "-of", "json", fpath,
        ],
        timeout=60,
        cancel_check=cancel_check,
    )
    if pr.returncode != 0:
        return {"ok": False, "detail": f"ffprobe failed: {pr.stderr.strip()[:200]}"}
    meta = json.loads(pr.stdout)
    dur = float(meta.get("format", {}).get("duration") or 0)
    streams = meta.get("streams", [])
    if dur <= 0 or not streams:
        return {"ok": False, "detail": f"Invalid duration={dur} or streams={len(streams)}"}

    has_video = any(s.get("codec_type") == "video" for s in streams)
    pts = [0.0, max(0.0, dur * 0.5), max(0.0, dur - min(15.0, dur * 0.25))]
    all_ok = True
    warns = []
    for label, ss in zip(["start", "mid", "tail"], pts):
        cmd = ["ffmpeg", "-v", "error"]
        if ss > 0:
            # 4K 10-bit HEVC 등 고부하 스트림 테일 시크 타임아웃 방지를 위해 키프레임 기반 고속 시크 사용
            cmd += ["-noaccurate_seek", "-ss", f"{ss:.2f}"]
        cmd += ["-i", fpath]
        if has_video:
            # 4K 10-bit HEVC 등 NAS 저전력 CPU 타임아웃 방지를 위해 지점당 5프레임 + 대응 오디오만 정밀 디코딩
            cmd += ["-frames:v", "5", "-map", "0:v?", "-map", "0:a?"]
        else:
            cmd += ["-t", "2", "-map", "0:a?"]
        cmd += ["-f", "null", "-"]
        dr = _run_ffmpeg(cmd, timeout=240, cancel_check=cancel_check)
        if dr.returncode != 0:
            all_ok = False
            err_hint = dr.stderr.strip().splitlines()[0][:60] if dr.stderr.strip() else ""
            warns.append(f"{label}:rc={dr.returncode}" + (f"({err_hint})" if err_hint else ""))
    vs = next((s for s in streams if s.get("codec_type") == "video"), {})
    detail = f"ffprobe {len(streams)} streams ({vs.get('codec_name')} {vs.get('width')}x{vs.get('height')} dur={dur:.1f}s), 3pt decode={'OK' if all_ok else ','.join(warns)}"
    return {"ok": all_ok, "duration": round(dur, 2), "streams": streams, "detail": detail}


def _synthesize_avcc_from_x264_sei(
    src_path: str,
    osize: int,
    enclen: int,
    tmp_dir: str,
    mdat_off: int | None = None,
    cancel_check: Callable[[], bool] | None = None,
) -> list[tuple[bytes, int, int]]:
    """Parse x264 SEI options inside mdat (starting from mdat_off) and synthesize candidate avcC boxes."""
    seek_off = mdat_off if (mdat_off is not None and mdat_off >= enclen) else enclen
    try:
        with open(src_path, "rb") as f:
            f.seek(seek_off)
            probe = f.read(min(4 * 1024 * 1024, max(0, osize - seek_off)))
    except OSError:
        return []
    if b"x264 - core " not in probe:
        return []
    cands = _synthesize_codec_candidates(
        probe, is_hevc=False, filename_hint=Path(src_path).name, tmp_dir=tmp_dir, cancel_check=cancel_check
    )
    return [(box, w, h) for box, w, h, _ in cands]


def _recover_headerless_mp4_mdat(
    src_path: str,
    tmp_out: str,
    osize: int,
    enclen: int,
    sibling_head_bytes: bytes | None = None,
    cancel_check: Callable[[], bool] | None = None,
) -> str:
    """Track 7: Carve 4B-BE length-prefixed H.264/HEVC NAL chain from headerless MP4/MOV whose entire moov was < enc_len."""
    _check_cancel(cancel_check)
    fname = Path(src_path).name
    tmp_dir = os.path.dirname(tmp_out) or "/tmp"

    with open(src_path, "rb") as f:
        f.seek(enclen)
        probe = f.read(min(8 * 1024 * 1024, max(0, osize - enclen)))

    # Locate first valid 4B-BE length-prefixed NAL chain (>=5 consecutive valid NALs with IDR/IRAP or slice)
    sync_rel = -1
    is_hevc = False
    sample_nals: list[bytes] = []
    n = len(probe)
    for cand in range(0, min(n - 32, 2 * 1024 * 1024)):
        if cand % 4096 == 0:
            _check_cancel(cancel_check)
        # Fast filter: first 4 bytes must be plausible BE length (4 .. 2MB) and byte 4 forbidden_zero_bit == 0
        if probe[cand] != 0 or probe[cand + 1] > 0x1F:
            continue
        nl0 = struct.unpack_from(">I", probe, cand)[0]
        if not (4 <= nl0 <= 2 * 1024 * 1024) or cand + 4 + nl0 + 5 > n:
            continue
        b4 = probe[cand + 4]
        if b4 & 0x80:
            continue
        h264_t = b4 & 0x1F
        hevc_t = (b4 >> 1) & 0x3F
        h264_ok = h264_t in (1, 5, 6, 7, 8, 9)
        hevc_ok = hevc_t in (0, 1, 19, 20, 21, 32, 33, 34, 35, 39) and (probe[cand + 5] & 0x07) != 0
        if not h264_ok and not hevc_ok:
            continue

        # Walk consecutive NALs to confirm genuine AVCC/HVCC bitstream
        p = cand
        cnt_h264 = 0
        cnt_hevc = 0
        has_idr = False
        collected: list[bytes] = []
        for _ in range(12):
            if p + 5 > n:
                break
            nl = struct.unpack_from(">I", probe, p)[0]
            if not (2 <= nl <= 4 * 1024 * 1024) or p + 4 + nl > n:
                break
            nb0 = probe[p + 4]
            if nb0 & 0x80:
                break
            t264 = nb0 & 0x1F
            t265 = (nb0 >> 1) & 0x3F
            if t264 in (1, 5, 6, 7, 8, 9):
                cnt_h264 += 1
                if t264 == 5:
                    has_idr = True
            if t265 in (0, 1, 19, 20, 21, 32, 33, 34, 35, 39) and p + 5 < n and (probe[p + 5] & 0x07) != 0:
                cnt_hevc += 1
                if t265 in (19, 20, 21):
                    has_idr = True
            collected.append(probe[p + 4 : p + 4 + nl])
            p += 4 + nl
        if len(collected) >= 5 and (cnt_h264 >= 4 or cnt_hevc >= 4) and has_idr:
            sync_rel = cand
            is_hevc = cnt_hevc > cnt_h264
            sample_nals = collected
            break

    if sync_rel == -1:
        raise UnrecoverableFormatError("Headerless MP4/MOV mdat 내 유효한 4B 길이 프리픽스 NAL 체인을 찾을 수 없습니다.")

    # Obtain SPS/PPS (or VPS/SPS/PPS) from in-band NALs, sibling config, or SEI/preset synthesis
    param_annexb = b""
    sps_in = [x for x in sample_nals if not is_hevc and (x[0] & 0x1F) == 7]
    pps_in = [x for x in sample_nals if not is_hevc and (x[0] & 0x1F) == 8]
    if sps_in and pps_in:
        param_annexb = b"\x00\x00\x00\x01" + sps_in[0] + b"\x00\x00\x00\x01" + pps_in[0]
    else:
        sib = find_sibling_codec_config(src_path, sibling_bytes=sibling_head_bytes)
        if sib:
            sib_tag, sib_box, _, _ = sib
            if sib_tag == b"avc1" and not is_hevc and len(sib_box) >= 16:
                sps_len = struct.unpack_from(">H", sib_box, 14)[0]
                sps_b = sib_box[16 : 16 + sps_len]
                p_off = 16 + sps_len
                if p_off + 3 <= len(sib_box):
                    pps_len = struct.unpack_from(">H", sib_box, p_off + 1)[0]
                    pps_b = sib_box[p_off + 3 : p_off + 3 + pps_len]
                    if sps_b and pps_b:
                        param_annexb = b"\x00\x00\x00\x01" + sps_b + b"\x00\x00\x00\x01" + pps_b
        if not param_annexb:
            raw_sample_blob = b"".join(struct.pack(">I", len(x)) + x for x in sample_nals[:6])
            cands = _synthesize_codec_candidates(
                probe[sync_rel : sync_rel + 2 * 1024 * 1024],
                is_hevc=is_hevc,
                filename_hint=fname,
                tmp_dir=tmp_dir,
                cancel_check=cancel_check,
                raw_samples=[raw_sample_blob],
            )
            if cands and not is_hevc:
                c_box = cands[0][0]
                if len(c_box) >= 16:
                    sps_len = struct.unpack_from(">H", c_box, 14)[0]
                    sps_b = c_box[16 : 16 + sps_len]
                    p_off = 16 + sps_len
                    if p_off + 3 <= len(c_box):
                        pps_len = struct.unpack_from(">H", c_box, p_off + 1)[0]
                        pps_b = c_box[p_off + 3 : p_off + 3 + pps_len]
                        if sps_b and pps_b:
                            param_annexb = b"\x00\x00\x00\x01" + sps_b + b"\x00\x00\x00\x01" + pps_b

    if not param_annexb:
        raise UnrecoverableFormatError("Headerless MP4/MOV SPS/PPS 파라미터를 복원할 수 없습니다.")

    # Stream-carve length-prefixed video NALs from enclen + sync_rel .. osize into Annex-B file
    annexb_tmp = tmp_out + (".carved.hevc" if is_hevc else ".carved.h264")
    nal_cnt = 0
    try:
        with open(src_path, "rb") as src, open(annexb_tmp, "wb") as dst:
            dst.write(param_annexb)
            pos = enclen + sync_rel
            src.seek(pos)
            buf = b""
            buf_pos = 0
            while pos < osize:
                _check_cancel(cancel_check)
                if len(buf) - buf_pos < 512 * 1024 and pos + (len(buf) - buf_pos) < osize:
                    rem_old = buf[buf_pos:]
                    read_n = min(4 * 1024 * 1024, osize - (pos + len(rem_old)))
                    more = src.read(read_n) if read_n > 0 else b""
                    buf = rem_old + more
                    buf_pos = 0
                if len(buf) - buf_pos < 5:
                    break
                nl = struct.unpack_from(">I", buf, buf_pos)[0]
                if 2 <= nl <= 4 * 1024 * 1024 and buf_pos + 4 + nl <= len(buf) and (buf[buf_pos + 4] & 0x80) == 0:
                    nb0 = buf[buf_pos + 4]
                    valid_nal = (
                        ((nb0 >> 1) & 0x3F) in (0, 1, 19, 20, 21, 32, 33, 34, 35, 39)
                        if is_hevc
                        else (nb0 & 0x1F) in (1, 5, 6, 7, 8, 9)
                    )
                    if valid_nal:
                        dst.write(b"\x00\x00\x00\x01")
                        dst.write(buf[buf_pos + 4 : buf_pos + 4 + nl])
                        nal_cnt += 1
                        buf_pos += 4 + nl
                        pos += 4 + nl
                        continue
                # Audio packet or gap between video chunks -> advance 1 byte to resync next valid NAL chain
                buf_pos += 1
                pos += 1

        if nal_cnt < 5:
            raise UnrecoverableFormatError(f"Headerless MP4/MOV 유효 비디오 NAL 부족({nal_cnt}개)")

        raw_fmt = "hevc" if is_hevc else "h264"
        r = _run_ffmpeg(
            ["ffmpeg", "-y", "-v", "error", "-fflags", "+genpts", "-f", raw_fmt, "-i", annexb_tmp,
             "-c:v", "copy", "-movflags", "+faststart", "-f", "mp4", tmp_out],
            timeout=600,
            cancel_check=cancel_check,
        )
        if r.returncode != 0 or not os.path.isfile(tmp_out) or os.path.getsize(tmp_out) < 4096:
            raise RuntimeError(f"Headerless MP4 remux failed: {r.stderr[:160]}")
        return f"mp4_headerless_mdat_nal_carve({raw_fmt}, nals={nal_cnt})"
    finally:
        if os.path.exists(annexb_tmp):
            try:
                os.remove(annexb_tmp)
            except OSError:
                pass


def recover_and_verify_video(
    src_nsm_path: str,
    out_path: str,
    orig_size: int,
    enc_len: int,
    orig_ext: str,
    sibling_head_bytes: bytes | None = None,
    cancel_check: Callable[[], bool] | None = None,
) -> tuple[str, dict]:
    """Recover an encrypted video container (.mp4/.mov/.mkv/.avi/.ts) and verify via FFmpeg."""
    _check_cancel(cancel_check)
    if orig_size <= enc_len + 512:
        raise UnrecoverableFormatError(f"암호화 길이({enc_len}B) 이후 유효 동영상 데이터가 부족합니다.")
    ext = orig_ext.lower()
    fname = Path(src_nsm_path).name
    tmp_dir = os.path.dirname(out_path) or "/tmp"
    method = ""

    if ext == ".mkv":
        try:
            method = _recover_mkv_dynamic(
                src_nsm_path, out_path, orig_size, enc_len,
                cancel_check=cancel_check, sibling_head_bytes=sibling_head_bytes,
            )
        except (JobCancelledError, UnrecoverableFormatError):
            raise
        except Exception:
            method = _recover_stream_salvage(src_nsm_path, out_path, orig_size, enc_len, ext, cancel_check=cancel_check)
    elif ext == ".avi":
        from app.engines.avi_engine import recover_avi_file
        try:
            method = recover_avi_file(src_nsm_path, out_path, orig_size, enc_len, cancel_check=cancel_check)
        except (JobCancelledError, UnrecoverableFormatError):
            raise
        except Exception:
            method = _recover_stream_salvage(src_nsm_path, out_path, orig_size, enc_len, ext, cancel_check=cancel_check)
    elif ext in (".wmv", ".asf"):
        from app.engines.wmv_engine import recover_wmv_file
        try:
            method = recover_wmv_file(src_nsm_path, out_path, orig_size, enc_len, cancel_check=cancel_check)
        except (JobCancelledError, UnrecoverableFormatError):
            raise
        except Exception:
            method = _recover_stream_salvage(src_nsm_path, out_path, orig_size, enc_len, ext, cancel_check=cancel_check)
    elif ext in (".mp4", ".mov", ".m4v", ".3gp"):
        with open(src_nsm_path, "rb") as f:
            f.seek(enc_len)
            probe_head = f.read(min(32 * 1024 * 1024, max(0, orig_size - enc_len)))
            is_disguised_mkv = b"\x1f\x43\xb6\x75" in probe_head[:1024 * 1024]
            is_disguised_avi = (
                not is_disguised_mkv
                and b"00dc" in probe_head[:1024 * 1024]
                and (b"01wb" in probe_head[:1024 * 1024] or b"00wb" in probe_head[:1024 * 1024])
            )
            stco_pos = probe_head.find(b"stco")
            if stco_pos == -1:
                stco_pos = probe_head.find(b"co64")
            mdat_info = _find_faststart_mdat(probe_head, enc_len, orig_size)
            mdat_pos = (mdat_info[0] - 4) if mdat_info else -1
            is_faststart = (mdat_pos >= 0 and stco_pos != -1 and stco_pos < mdat_pos)

        if is_disguised_mkv:
            method = _recover_mkv_dynamic(
                src_nsm_path, out_path, orig_size, enc_len,
                cancel_check=cancel_check, sibling_head_bytes=sibling_head_bytes,
            )
        elif is_disguised_avi:
            from app.engines.avi_engine import recover_avi_file
            method = recover_avi_file(src_nsm_path, out_path, orig_size, enc_len, cancel_check=cancel_check)
        elif not is_faststart:
            try:
                method = _recover_tail_moov(src_nsm_path, out_path, orig_size, enc_len, cancel_check=cancel_check)
            except JobCancelledError:
                raise
            except Exception:
                try:
                    method = _recover_headerless_mp4_mdat(
                        src_nsm_path, out_path, orig_size, enc_len,
                        sibling_head_bytes=sibling_head_bytes, cancel_check=cancel_check,
                    )
                except JobCancelledError:
                    raise
                except Exception:
                    method = _recover_stream_salvage(src_nsm_path, out_path, orig_size, enc_len, ext, cancel_check=cancel_check)
        else:
            layout = _extract_faststart_layout(src_nsm_path, orig_size, enc_len, cancel_check=cancel_check)
            sib = find_sibling_codec_config(src_nsm_path, sibling_bytes=sibling_head_bytes)
            sib_ok = False
            if sib:
                sib_tag, sib_box, w, h = sib
                sib_hevc = sib_tag in (b"hvc1", b"hev1")
                if sib_tag in (b"avc1", b"hvc1", b"hev1"):
                    if _probe_faststart_mini_mp4(
                        src_nsm_path, orig_size, layout, sib_box, w, h, sib_hevc, tmp_dir, cancel_check=cancel_check
                    ):
                        method = _recover_faststart_with_avcc(
                            src_nsm_path, out_path, orig_size, enc_len, sib_box, w, h,
                            is_hevc=sib_hevc, cancel_check=cancel_check, layout=layout, codec_tag=sib_tag,
                        )
                        sib_ok = True
                else:
                    method = _recover_faststart_with_avcc(
                        src_nsm_path, out_path, orig_size, enc_len, sib_box, w, h,
                        is_hevc=False, cancel_check=cancel_check, layout=layout, codec_tag=sib_tag,
                    )
                    sib_ok = True

            if not sib_ok:
                inband_ok = False
                if layout.get("carved_sps") and layout.get("carved_pps"):
                    try:
                        c_vps = layout.get("carved_vps")
                        c_sps = layout["carved_sps"]
                        c_pps = layout["carved_pps"]
                        if c_vps:
                            w, h, cf, bdl, bdc = _parse_hevc_sps_info(c_sps)
                            c_box = _box(b"hvcC", _build_hvcc(c_vps, c_sps, c_pps, cf, bdl, bdc))
                            method = _recover_faststart_with_avcc(
                                src_nsm_path, out_path, orig_size, enc_len, c_box, w, h,
                                is_hevc=True, cancel_check=cancel_check, layout=layout,
                            )
                        else:
                            w, h = _parse_sps_wh(c_sps)
                            c_box = _make_avcc_from_sps_pps(c_sps, c_pps)
                            method = _recover_faststart_with_avcc(
                                src_nsm_path, out_path, orig_size, enc_len, c_box, w, h,
                                is_hevc=False, cancel_check=cancel_check, layout=layout,
                            )
                        inband_ok = True
                    except Exception:
                        inband_ok = False

                if not inband_ok:
                    try:
                        method = _recover_faststart_inband_aud(
                            src_nsm_path, out_path, orig_size, enc_len, cancel_check=cancel_check
                        )
                        inband_ok = True
                    except JobCancelledError:
                        raise
                    except Exception:
                        inband_ok = False

                if not inband_ok:
                    # 1. mdat 첫 chunk/오프셋에서 x264 SEI 또는 4B NAL 코덱 판별
                    mdat_off = layout["orig_mdat_off"]
                    video_probe_samples: list[bytes] = []
                    with open(src_nsm_path, "rb") as mf:
                        mf.seek(mdat_off)
                        mdat_probe = mf.read(min(4 * 1024 * 1024, max(0, orig_size - mdat_off)))
                        chunk_samples = _get_samples_in_chunks(
                            layout["stsc_entries"], layout["stsz_list"], layout["v_stco"], max_samples=3
                        )
                        for _, s_off, s_len in chunk_samples:
                            if 0 < s_len <= 4 * 1024 * 1024 and s_off + s_len <= orig_size:
                                mf.seek(s_off)
                                video_probe_samples.append(mf.read(s_len))
                        if not video_probe_samples:
                            first_chunk_off = layout["v_stco"][0] if layout["v_stco"] else (mdat_off + 8)
                            mf.seek(first_chunk_off)
                            s0_sz = layout["stsz_list"][0] if layout["stsz_list"] else 65536
                            s0_bytes = mf.read(min(s0_sz, 512 * 1024))
                            if s0_bytes:
                                video_probe_samples.append(s0_bytes)
                    sample0 = video_probe_samples[0] if video_probe_samples else b""

                    det_kind, det_priv, dw, dh = _detect_video_codec_from_nals([sample0], filename_hint=fname)
                    is_hevc = (det_kind == "hevc") or any(k in fname.lower() for k in ("x265", "hevc", "h265"))
                    if det_priv is not None:
                        cands = [(
                            _box(b"hvcC" if is_hevc else b"avcC", det_priv),
                            dw, dh, is_hevc,
                        )]
                    else:
                        cands = _synthesize_codec_candidates(
                            mdat_probe,
                            is_hevc=is_hevc,
                            filename_hint=fname,
                            tmp_dir=tmp_dir,
                            cancel_check=cancel_check,
                            raw_samples=video_probe_samples,
                        )
                        if not cands and is_hevc:
                            cands = _synthesize_codec_candidates(
                                mdat_probe,
                                is_hevc=False,
                                filename_hint=fname,
                                tmp_dir=tmp_dir,
                                cancel_check=cancel_check,
                                raw_samples=video_probe_samples,
                            )

                    # 2. 대용량 복사 전 1-GOP 미니 MP4(~2MB)로 초고속 검증 후 1회만 전체 복사
                    has_sei = b"x264 - core " in mdat_probe
                    matched_tag = "faststart_x264_sei_synth" if has_sei else "faststart_preset_probe"
                    for c_box, cw, ch, c_hevc in cands:
                        if _probe_faststart_mini_mp4(
                            src_nsm_path, orig_size, layout, c_box, cw, ch, c_hevc, tmp_dir, cancel_check=cancel_check
                        ):
                            m_try = _recover_faststart_with_avcc(
                                src_nsm_path, out_path, orig_size, enc_len, c_box, cw, ch,
                                is_hevc=c_hevc, cancel_check=cancel_check, layout=layout,
                            )
                            v_try = verify_video_file(out_path, cancel_check=cancel_check)
                            if v_try.get("ok"):
                                return m_try.replace("faststart_sibling_", f"{matched_tag}_"), v_try

                    method = _recover_stream_salvage(
                        src_nsm_path, out_path, orig_size, enc_len, ext, cancel_check=cancel_check
                    )
    else:
        method = _recover_stream_salvage(src_nsm_path, out_path, orig_size, enc_len, ext, cancel_check=cancel_check)

    verify = verify_video_file(out_path, cancel_check=cancel_check)
    if not verify.get("ok"):
        raise RuntimeError(f"Video verification failed ({method}): {verify.get('detail')}")
    return method, verify
