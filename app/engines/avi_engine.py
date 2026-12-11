"""AVI (RIFF / hdrl / movi / idx1) structural carving & FFmpeg remux recovery engine."""

from __future__ import annotations

import os
import re
import shutil
import struct
from pathlib import Path
from typing import Callable

from ..harr import JobCancelledError, UnrecoverableFormatError

_AVI_CHUNK_TAGS = {b"00dc", b"00db", b"01wb", b"02wb", b"03wb", b"01dc", b"02dc", b"JUNK", b"ix00", b"ix01", b"ix02"}
_AC3_SAMPLE_RATES = {0: 48000, 1: 44100, 2: 32000}
_AC3_BITRATES = [32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384, 448, 512, 576, 640]
_AC3_CHANS_BY_ACMOD = {0: 2, 1: 1, 2: 2, 3: 3, 4: 3, 5: 4, 6: 4, 7: 5}


def _check_cancel(cancel_check: Callable[[], bool] | None) -> None:
    if cancel_check and cancel_check():
        raise JobCancelledError("사용자에 의해 작업이 취소되었습니다.")


class _AviBitReader:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0
        self.total_bits = len(data) * 8

    def u(self, n: int) -> int:
        if n <= 0:
            return 0
        if self.pos + n > self.total_bits:
            raise ValueError("EOF")
        v = 0
        for _ in range(n):
            b = (self.data[self.pos >> 3] >> (7 - (self.pos & 7))) & 1
            v = (v << 1) | b
            self.pos += 1
        return v


def _parse_mpeg4_vol_dimensions(buf: bytes) -> tuple[int, int, int, int] | None:
    """Parse ISO/IEC 14496-2 Video Object Layer (00 00 01 20..2F) for (w, h, time_inc_res, fixed_inc)."""
    pos = 0
    while True:
        idx = buf.find(b"\x00\x00\x01", pos)
        if idx == -1 or idx + 4 >= len(buf):
            return None
        sc = buf[idx + 3]
        if 0x20 <= sc <= 0x2F:
            try:
                br = _AviBitReader(buf[idx + 4:idx + 64])
                br.u(1)  # random_accessible_vol
                br.u(8)  # video_object_type_indication
                if br.u(1):  # is_object_layer_identifier
                    br.u(4)  # verid
                    br.u(3)  # priority
                aspect = br.u(4)
                if aspect == 15:
                    br.u(16)
                if br.u(1):  # vol_control_parameters
                    br.u(2)  # chroma_format
                    br.u(1)  # low_delay
                    if br.u(1):  # vbv_parameters
                        br.u(79)
                shape = br.u(2)
                if shape == 3:
                    br.u(4)
                if br.u(1) != 1:  # marker
                    pos = idx + 3
                    continue
                time_inc_res = br.u(16)
                if time_inc_res <= 0 or br.u(1) != 1:
                    pos = idx + 3
                    continue
                fixed_rate = br.u(1)
                fixed_inc = 1001
                if fixed_rate:
                    bits_need = max(1, (time_inc_res - 1).bit_length())
                    fixed_inc = max(1, br.u(bits_need))
                else:
                    # Estimate standard NTSC/PAL step when fixed_vop_rate=0
                    if time_inc_res in (24000, 30000, 60000):
                        fixed_inc = 1001
                    elif time_inc_res >= 1000:
                        fixed_inc = max(1, round(time_inc_res / 23.976))
                    else:
                        fixed_inc = 1
                if shape == 0:
                    if br.u(1) != 1:
                        pos = idx + 3
                        continue
                    w = br.u(13)
                    if br.u(1) != 1:
                        pos = idx + 3
                        continue
                    h = br.u(13)
                    if br.u(1) != 1:
                        pos = idx + 3
                        continue
                    if 16 <= w <= 8192 and 16 <= h <= 8192:
                        return w, h, time_inc_res, fixed_inc
            except ValueError:
                pass
        pos = idx + 3


def _parse_ac3_frame_header(buf: bytes) -> dict | None:
    """Parse AC-3 syncframe header (0x0B77) to extract sample_rate, channels, bitrate."""
    idx = buf[:128].find(b"\x0b\x77")
    if idx == -1 or idx + 8 > len(buf):
        return None
    fscod = (buf[idx + 4] >> 6) & 0x03
    frmsizecod = buf[idx + 4] & 0x3F
    bsid = (buf[idx + 5] >> 3) & 0x1F
    acmod = (buf[idx + 6] >> 5) & 0x07
    if fscod not in _AC3_SAMPLE_RATES or (frmsizecod // 2) >= len(_AC3_BITRATES) or bsid > 16:
        return None
    sr = _AC3_SAMPLE_RATES[fscod]
    kbps = _AC3_BITRATES[frmsizecod // 2]
    # Walk bsi bits after acmod to read lfeon accurately
    try:
        br = _AviBitReader(buf[idx + 6:idx + 8])
        br.u(3)  # acmod already read
        if (acmod & 1) and acmod != 1:
            br.u(2)  # cmixlev
        if acmod & 4:
            br.u(2)  # surmixlev
        if acmod == 2:
            br.u(2)  # dsurmod
        lfeon = br.u(1)
    except ValueError:
        lfeon = 0
    chans = _AC3_CHANS_BY_ACMOD.get(acmod, 2) + lfeon
    return {
        "format_tag": 0x2000,
        "sample_rate": sr,
        "channels": chans,
        "avg_bytes_per_sec": (kbps * 1000) // 8,
        "block_align": 1,
    }


def _parse_mp3_audio_hint(buf: bytes) -> dict | None:
    from app.engines.audio_engine import _mp3_frame_len

    for i in range(min(len(buf) - 4, 64)):
        res = _mp3_frame_len(buf, i)
        if res:
            flen, sr = res
            b2 = buf[i + 2]
            b3 = buf[i + 3]
            chans = 1 if ((b3 >> 6) & 0x03) == 3 else 2
            br_idx = (b2 >> 4) & 0x0F
            kbps = [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0][br_idx] or 128
            return {
                "format_tag": 0x0055,
                "sample_rate": sr,
                "channels": chans,
                "avg_bytes_per_sec": (kbps * 1000) // 8,
                "block_align": 1,
                "frame_size": flen,
            }
    return None


def _guess_avi_wh_from_name(fname: str) -> tuple[int, int]:
    low = (fname or "").lower()
    if any(k in low for k in ("1080p", "fhd")):
        return 1920, 1080
    if any(k in low for k in ("720p", "hd")):
        return 1280, 720
    if "dvd" in low:
        return 720, 480
    return 640, 480


def _find_avi_chunk_sync_and_streams(f, osize: int, enclen: int) -> dict:
    """Locate first valid RIFF movi chunk chain past enclen and extract video/audio stream specs."""
    f.seek(enclen)
    head = f.read(min(8 * 1024 * 1024, max(0, osize - enclen)))
    n = len(head)
    sync_rel = -1

    tag_pat = re.compile(rb"(?:0[0-3](?:dc|db|wb|tx)|JUNK|ix0[0-3])")
    for m in tag_pat.finditer(head[:min(n, 2 * 1024 * 1024)]):
        p = m.start()
        cur = p
        ok_chain = 0
        while cur + 8 <= n and ok_chain < 5:
            tag = head[cur:cur + 4]
            if tag not in _AVI_CHUNK_TAGS:
                if tag == b"LIST" and cur + 12 <= n and head[cur + 8:cur + 12] == b"rec ":
                    cur += 12
                    continue
                break
            csz = struct.unpack("<I", head[cur + 4:cur + 8])[0]
            if csz > 16 * 1024 * 1024 or cur + 8 + ((csz + 1) & ~1) > n:
                break
            ok_chain += 1
            cur += 8 + ((csz + 1) & ~1)
        if ok_chain >= 4:
            sync_rel = p
            break

    if sync_rel == -1:
        raise UnrecoverableFormatError("AVI 청크 체인(00dc/01wb) 동기화 지점을 찾을 수 없습니다.")

    # Locate trailing idx1 index so we stop movi cleanly before idx1
    tail_rd = min(16 * 1024 * 1024, max(0, osize - (enclen + sync_rel)))
    f.seek(osize - tail_rd)
    tail_buf = f.read(tail_rd)
    idx1_rel = tail_buf.rfind(b"idx1")
    movi_end = osize
    if idx1_rel != -1 and idx1_rel + 8 <= len(tail_buf):
        idx_sz = struct.unpack("<I", tail_buf[idx1_rel + 4:idx1_rel + 8])[0]
        if 16 <= idx_sz <= len(tail_buf) - idx1_rel - 8 and idx_sz % 16 == 0:
            movi_end = osize - tail_rd + idx1_rel

    # Walk synced chunks to locate first video keyframe & inspect codec parameters
    first_kf_rel = -1
    first_vid_rel = -1
    vid_chunks_seen = 0
    aud_bytes_by_trk: dict[int, int] = {}
    audio_tracks: dict[int, dict] = {}
    vol_info: tuple[int, int, int, int] | None = None
    h264_sps: bytes | None = None
    has_mpeg4_vop = False

    cur = sync_rel
    while cur + 8 <= n and (enclen + cur) < movi_end:
        tag = head[cur:cur + 4]
        if tag == b"LIST" and cur + 12 <= n and head[cur + 8:cur + 12] == b"rec ":
            cur += 12
            continue
        if tag not in _AVI_CHUNK_TAGS:
            break
        csz = struct.unpack("<I", head[cur + 4:cur + 8])[0]
        nxt = cur + 8 + ((csz + 1) & ~1)
        if csz > 16 * 1024 * 1024 or nxt > n:
            break
        payload = head[cur + 8:cur + 8 + csz]

        if tag in (b"00dc", b"00db"):
            if first_vid_rel == -1:
                first_vid_rel = cur
            vid_chunks_seen += 1
            if csz > 0:
                if vol_info is None:
                    vol_info = _parse_mpeg4_vol_dimensions(payload)
                if b"\x00\x00\x01\xb6" in payload:
                    has_mpeg4_vop = True
                    vop_i = payload.find(b"\x00\x00\x01\xb6")
                    if vop_i + 4 < len(payload) and (payload[vop_i + 4] & 0xC0) == 0x00 and first_kf_rel == -1:
                        first_kf_rel = cur
                if b"\x00\x00\x01\x67" in payload or b"\x00\x00\x01\x65" in payload:
                    if h264_sps is None and b"\x00\x00\x01\x67" in payload:
                        si = payload.find(b"\x00\x00\x01\x67") + 3
                        se = payload.find(b"\x00\x00\x01", si + 1)
                        h264_sps = payload[si:se if se != -1 else min(len(payload), si + 64)]
                    if first_kf_rel == -1:
                        first_kf_rel = cur
        elif tag in (b"01wb", b"02wb", b"03wb"):
            tno = int(chr(tag[1]))
            aud_bytes_by_trk[tno] = aud_bytes_by_trk.get(tno, 0) + csz
            if tno not in audio_tracks and csz >= 8:
                ac3 = _parse_ac3_frame_header(payload)
                if ac3:
                    audio_tracks[tno] = ac3
                else:
                    mp3 = _parse_mp3_audio_hint(payload)
                    if mp3:
                        audio_tracks[tno] = mp3
        cur = nxt

    start_rel = first_kf_rel if first_kf_rel != -1 else (first_vid_rel if first_vid_rel != -1 else sync_rel)
    movi_start = enclen + start_rel
    if movi_start >= movi_end:
        movi_start = enclen + sync_rel

    if vol_info:
        width, height, fps_num, fps_den = vol_info
        fourcc = b"XVID"
    elif h264_sps:
        from app.engines.video_engine import _parse_sps_wh
        try:
            width, height = _parse_sps_wh(h264_sps)
        except ValueError:
            width, height = _guess_avi_wh_from_name(getattr(f, "name", ""))
        fourcc = b"H264"
        fps_num, fps_den = 24000, 1001
    else:
        width, height = _guess_avi_wh_from_name(getattr(f, "name", ""))
        fourcc = b"XVID" if has_mpeg4_vop else b"DX50"
        fps_num, fps_den = 24000, 1001

    # Cross-check FPS using video frames vs audio duration when VOL didn't carry fixed increment
    if not vol_info and vid_chunks_seen >= 24 and 1 in audio_tracks:
        abps = audio_tracks[1].get("avg_bytes_per_sec", 0)
        abytes = aud_bytes_by_trk.get(1, 0)
        if abps > 0 and abytes > abps:
            a_dur = abytes / abps
            fps_est = vid_chunks_seen / a_dur
            if abs(fps_est - 23.976) < 0.8:
                fps_num, fps_den = 24000, 1001
            elif abs(fps_est - 25.0) < 0.8:
                fps_num, fps_den = 25, 1
            elif abs(fps_est - 29.97) < 0.8:
                fps_num, fps_den = 30000, 1001

    return {
        "movi_start": movi_start,
        "movi_end": movi_end,
        "width": width,
        "height": height,
        "video_fourcc": fourcc,
        "fps_num": fps_num,
        "fps_den": fps_den,
        "audio_tracks": audio_tracks,
        "vol_found": vol_info is not None,
        "h264_found": h264_sps is not None,
        "has_mpeg4_vop": has_mpeg4_vop,
    }


def _riff_chunk(tag: bytes, payload: bytes) -> bytes:
    pad = b"\x00" if (len(payload) & 1) else b""
    return tag + struct.pack("<I", len(payload)) + payload + pad


def _riff_list(list_type: bytes, payload: bytes) -> bytes:
    return _riff_chunk(b"LIST", list_type + payload)


def _build_avi_header(spec: dict, movi_data_size: int) -> bytes:
    """Build standard RIFF AVI hdrl + movi header prefix up to raw movi chunk stream."""
    w = spec["width"]
    h = spec["height"]
    fourcc = spec["video_fourcc"]
    rate = spec["fps_num"]
    scale = spec["fps_den"]
    us_per_frame = max(1000, int(round(1_000_000 * scale / max(1, rate))))
    num_streams = 1 + len(spec["audio_tracks"])

    avih = struct.pack(
        "<14I",
        us_per_frame,
        1_000_000,  # dwMaxBytesPerSec
        0,          # dwPaddingGranularity
        0x10,       # dwFlags (AVIF_HASINDEX)
        100000,     # dwTotalFrames placeholder (remuxed by ffmpeg)
        0,          # dwInitialFrames
        num_streams,
        1048576,    # dwSuggestedBufferSize
        w,
        h,
        0, 0, 0, 0,
    )

    v_strh = struct.pack(
        "<4s4sIHHIIIIIIIIhhhh",
        b"vids",
        fourcc,
        0, 0, 0, 0,
        scale,
        rate,
        0,
        100000,
        1048576,
        0xFFFFFFFF,
        0,
        0, 0, w, h,
    )
    v_strf = struct.pack(
        "<IIIHH4sIIIII",
        40,
        w,
        h,
        1,
        24,
        fourcc,
        w * h * 3,
        0, 0, 0, 0,
    )
    strl_list = [_riff_list(b"strl", _riff_chunk(b"strh", v_strh) + _riff_chunk(b"strf", v_strf))]

    for tno in sorted(spec["audio_tracks"].keys()):
        at = spec["audio_tracks"][tno]
        ftag = at["format_tag"]
        chans = at["channels"]
        sr = at["sample_rate"]
        abps = at["avg_bytes_per_sec"]
        balign = at["block_align"]
        if ftag == 0x0055:
            # MPEGLAYER3WAVEFORMAT (cbSize=12, total 30B)
            a_strf = struct.pack("<HHIIHHHHIHHHH", 0x0055, chans, sr, abps, 1, 0, 12, 1, 2, 1152, 1, 0, 0)
            a_scale, a_rate, samp_sz = 1152, sr, 0
        else:
            a_strf = struct.pack("<HHIIHHH", ftag, chans, sr, abps, balign, 0, 0)
            a_scale, a_rate, samp_sz = 1, abps, 1
        a_strh = struct.pack(
            "<4s4sIHHIIIIIIIIhhhh",
            b"auds",
            b"\x00\x00\x00\x00",
            0, 0, 0, 0,
            a_scale,
            a_rate,
            0,
            100000,
            65536,
            0xFFFFFFFF,
            samp_sz,
            0, 0, 0, 0,
        )
        strl_list.append(_riff_list(b"strl", _riff_chunk(b"strh", a_strh) + _riff_chunk(b"strf", a_strf)))

    hdrl = _riff_list(b"hdrl", _riff_chunk(b"avih", avih) + b"".join(strl_list))
    movi_hdr = b"LIST" + struct.pack("<I", 4 + movi_data_size) + b"movi"
    riff_total = 4 + len(hdrl) + len(movi_hdr) + movi_data_size
    return b"RIFF" + struct.pack("<I", min(0xFFFFFFFF, riff_total)) + b"AVI " + hdrl + movi_hdr


def recover_avi_file(
    src_path: str,
    tmp_out: str,
    osize: int,
    enclen: int,
    cancel_check: Callable[[], bool] | None = None,
) -> str:
    """Reconstruct RIFF/hdrl/movi around surviving AVI chunks past enclen and remux clean idx1."""
    from app.engines.video_engine import _copy_range, _run_ffmpeg

    _check_cancel(cancel_check)
    with open(src_path, "rb") as src:
        spec = _find_avi_chunk_sync_and_streams(src, osize, enclen)
        movi_start = spec["movi_start"]
        movi_end = spec["movi_end"]
        movi_sz = movi_end - movi_start
        if movi_sz < 128:
            raise UnrecoverableFormatError("AVI movi 페이로드가 너무 작습니다.")

        # Track 7 Fix: ALWAYS test initial FourCC/WxH with FFmpeg -xerror first (even when false VOL matched!),
        # and run full FourCC + WxH grid probe if initial spec fails decoding!
        if shutil.which("ffmpeg"):
            mini_len = min(movi_sz, 2 * 1024 * 1024)
            src.seek(movi_start)
            mini_movi = src.read(mini_len)
            mini_avi = tmp_out + ".mini.avi"
            try:
                need_probe = True
                if spec.get("vol_found") or spec.get("h264_found"):
                    with open(mini_avi, "wb") as mf:
                        mf.write(_build_avi_header(spec, len(mini_movi)))
                        mf.write(mini_movi)
                    pr0 = _run_ffmpeg(
                        ["ffmpeg", "-v", "error", "-xerror", "-i", mini_avi, "-map", "0:v:0", "-frames:v", "8", "-f", "null", "-"],
                        timeout=12,
                        cancel_check=cancel_check,
                    )
                    if pr0.returncode == 0 and not (pr0.stderr or "").strip():
                        need_probe = False

                if need_probe:
                    fourcc_cands = (
                        [b"XVID", b"DX50", b"DIVX", b"DIV3", b"MP43", b"DIV4", b"MJPG", b"WMV2", b"WMV3", b"H264"]
                        if spec.get("has_mpeg4_vop")
                        else [b"DIV3", b"MP43", b"DIV4", b"DX50", b"XVID", b"DIVX", b"MJPG", b"WMV2", b"WMV3", b"H264"]
                    )
                    wh_cands: list[tuple[int, int]] = [(spec["width"], spec["height"])]
                    for wh in (
                        (640, 480), (640, 360), (640, 352), (640, 272), (720, 480), (720, 400),
                        (704, 396), (576, 432), (512, 384), (480, 360), (352, 240), (1280, 720),
                    ):
                        if wh not in wh_cands:
                            wh_cands.append(wh)
                    found_probe = False
                    for fcc in fourcc_cands:
                        if found_probe:
                            break
                        grid = wh_cands if fcc in (b"DIV3", b"MP43", b"DIV4", b"WMV2", b"WMV3") else wh_cands[:4]
                        for cw, ch in grid:
                            _check_cancel(cancel_check)
                            probe_spec = dict(spec, video_fourcc=fcc, width=cw, height=ch)
                            with open(mini_avi, "wb") as mf:
                                mf.write(_build_avi_header(probe_spec, len(mini_movi)))
                                mf.write(mini_movi)
                            pr = _run_ffmpeg(
                                ["ffmpeg", "-v", "error", "-xerror", "-i", mini_avi, "-map", "0:v:0", "-frames:v", "8", "-f", "null", "-"],
                                timeout=12,
                                cancel_check=cancel_check,
                            )
                            if pr.returncode == 0 and not (pr.stderr or "").strip():
                                spec["video_fourcc"] = fcc
                                spec["width"] = cw
                                spec["height"] = ch
                                found_probe = True
                                break
            finally:
                if os.path.exists(mini_avi):
                    try:
                        os.remove(mini_avi)
                    except OSError:
                        pass

        hdr = _build_avi_header(spec, movi_sz)

        raw_avi = tmp_out + ".raw.avi"
        try:
            with open(raw_avi, "wb") as dst:
                dst.write(hdr)
                src.seek(movi_start)
                _copy_range(src, dst, movi_sz, cancel_check=cancel_check)

            attempts = [
                (["ffmpeg", "-y", "-v", "error", "-fflags", "+genpts", "-err_detect", "ignore_err", "-i", raw_avi, "-map", "0", "-c", "copy", "-f", "avi", tmp_out], "remux_all"),
                (["ffmpeg", "-y", "-v", "error", "-fflags", "+genpts", "-err_detect", "ignore_err", "-i", raw_avi, "-map", "0:v:0", "-map", "0:a:0?", "-c", "copy", "-f", "avi", tmp_out], "remux_va0"),
                (["ffmpeg", "-y", "-v", "error", "-fflags", "+genpts", "-err_detect", "ignore_err", "-i", raw_avi, "-map", "0:v:0", "-c", "copy", "-f", "avi", tmp_out], "remux_vonly"),
            ]
            last_err = ""
            for cmd, tag in attempts:
                r = _run_ffmpeg(cmd, timeout=600, cancel_check=cancel_check)
                if r.returncode == 0 and os.path.exists(tmp_out) and os.path.getsize(tmp_out) > 2048:
                    return f"avi_riff_{tag}({spec['video_fourcc'].decode('ascii', 'ignore')} {spec['width']}x{spec['height']}, a={len(spec['audio_tracks'])})"
                if r.stderr:
                    last_err = r.stderr.strip()[:160]
            raise RuntimeError(f"AVI remux failed: {last_err}")
        finally:
            if os.path.exists(raw_avi):
                try:
                    os.remove(raw_avi)
                except OSError:
                    pass
