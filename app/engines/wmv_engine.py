"""WMV/ASF packet-stride synchronization and Stream_Properties reconstruction engine."""
from __future__ import annotations

from collections import Counter
import os
import shutil
import struct
from typing import Callable

from app.harr import JobCancelledError, UnrecoverableFormatError

ASF_HEADER_OBJECT_GUID = bytes.fromhex("3026b2758e66cf11a6d900aa0062ce6c")
ASF_FILE_PROPERTIES_GUID = bytes.fromhex("a1dcab8c47a9cf118ee400c00c205365")
ASF_STREAM_PROPERTIES_GUID = bytes.fromhex("9107dcb7b7a9cf118ee600c00c205365")
ASF_HEADER_EXTENSION_GUID = bytes.fromhex("b503bf5f2ea9cf118ee300c00c205365")
ASF_HEADER_EXT_RESERVED1_GUID = bytes.fromhex("11d2d3abbaa9cf118ee600c00c205365")
ASF_DATA_OBJECT_GUID = bytes.fromhex("3626b2758e66cf11a6d900aa0062ce6c")
ASF_SIMPLE_INDEX_GUID = bytes.fromhex("90080033b1e5cf1189f400a0c90349cb")

ASF_AUDIO_MEDIA_GUID = bytes.fromhex("409e69f84d5bcf11a8fd00805f5c442b")
ASF_VIDEO_MEDIA_GUID = bytes.fromhex("c0ef19bc4d5bcf11a8fd00805f5c442b")
ASF_NO_ERROR_CORRECTION_GUID = bytes.fromhex("0057fb20555bcf11a8fd00805f5c442b")
ASF_AUDIO_SPREAD_GUID = bytes.fromhex("50cdb7bf555bcf11a8fd00805f5c442b")


def _check_cancel(cancel_check: Callable[[], bool] | None) -> None:
    if cancel_check and cancel_check():
        raise JobCancelledError("작업이 사용자에 의해 취소되었습니다.")


def _detect_asf_packet_stride_and_start(head_buf: bytes, base_off: int = 0) -> tuple[int, int]:
    """Detect fixed ASF data packet stride and first packet offset from 0x82 0x00 0x00 (or 0x82 0x00 / autocorrelation)."""
    occs: list[int] = []
    pos = 0
    while len(occs) < 512:
        idx = head_buf.find(b"\x82\x00\x00", pos)
        if idx == -1:
            break
        occs.append(idx)
        pos = idx + 1

    # Track 7 Fallback: Some WMV encoders set non-zero opaque byte 2 (0x82 0x00 <flags>) -> fall back to 2-byte 0x82 0x00
    if len(occs) < 3:
        occs = []
        pos = 0
        while len(occs) < 1024:
            idx = head_buf.find(b"\x82\x00", pos)
            if idx == -1:
                break
            occs.append(idx)
            pos = idx + 1

    if len(occs) < 3:
        raise UnrecoverableFormatError("ASF/WMV 고정 패킷 동기화 패턴(0x82 0x00)을 찾지 못했습니다.")

    diff_counts: Counter[int] = Counter()
    for i in range(min(len(occs), 200)):
        for j in range(i + 1, min(len(occs), i + 12)):
            d = occs[j] - occs[i]
            if 512 <= d <= 65536:
                diff_counts[d] += 1

    common_strides = [1444, 1600, 2048, 2888, 3200, 4096, 5120, 6000, 6400, 8000, 8192, 12000, 16000, 16384, 32768]
    cand_strides: list[int] = [d for d, _ in diff_counts.most_common(32)]
    for s in common_strides:
        if s not in cand_strides:
            cand_strides.append(s)

    best_score = -1
    best_stride = 0
    best_start = -1
    n = len(head_buf)
    seen_starts: set[int] = set()
    for start in occs[:160]:
        if start in seen_starts:
            continue
        seen_starts.add(start)
        for stride in cand_strides:
            if start + 2 * stride + 3 > n:
                continue
            if head_buf[start + stride:start + stride + 2] != b"\x82\x00":
                continue
            hits = 0
            k = 0
            while k < 16 and start + k * stride + 3 <= n:
                if head_buf[start + k * stride:start + k * stride + 3] == b"\x82\x00\x00":
                    hits += 1
                elif head_buf[start + k * stride:start + k * stride + 2] == b"\x82\x00":
                    hits += 1
                else:
                    break
                k += 1
            if hits >= 3:
                # Prefer more consecutive hits, and smaller fundamental stride so 2*stride never shadows stride
                score = hits * 100000 - stride - start // 4096
                if score > best_score:
                    best_score = score
                    best_stride = stride
                    best_start = start

    if best_stride <= 0 or best_start < 0:
        raise UnrecoverableFormatError("ASF/WMV 고정 패킷 크기를 판별할 수 없습니다.")

    # If ASF_Data_Object GUID survived cleanly just before best_start (50B header), align start to it
    data_idx = head_buf.rfind(ASF_DATA_OBJECT_GUID, 0, best_start + 50)
    if data_idx != -1 and data_idx + 50 <= best_start:
        delta = best_start - (data_idx + 50)
        if delta % best_stride == 0:
            best_start = data_idx + 50

    return best_stride, base_off + best_start


def _scan_surviving_asf_stream_properties(hdr_tail: bytes) -> list[dict]:
    """Scan [enclen .. pkt_start] for intact ASF_Stream_Properties_Object blocks."""
    found: dict[int, dict] = {}
    pos = 0
    n = len(hdr_tail)
    while pos + 78 <= n:
        idx = hdr_tail.find(ASF_STREAM_PROPERTIES_GUID, pos)
        if idx == -1 or idx + 78 > n:
            break
        obj_sz = struct.unpack("<Q", hdr_tail[idx + 16:idx + 24])[0]
        if 78 <= obj_sz <= 65536 and idx + obj_sz <= n:
            stype = hdr_tail[idx + 24:idx + 40]
            flags = struct.unpack("<H", hdr_tail[idx + 72:idx + 74])[0]
            snum = flags & 0x7F
            if 1 <= snum <= 127 and stype in (ASF_VIDEO_MEDIA_GUID, ASF_AUDIO_MEDIA_GUID):
                if snum not in found:
                    found[snum] = {
                        "stream_num": snum,
                        "is_video": (stype == ASF_VIDEO_MEDIA_GUID),
                        "is_audio": (stype == ASF_AUDIO_MEDIA_GUID),
                        "raw_obj": hdr_tail[idx:idx + obj_sz],
                    }
            pos = idx + int(obj_sz)
        else:
            pos = idx + 16
    return [found[k] for k in sorted(found.keys())]


def _make_synthetic_wmav2_stream_obj(
    stream_num: int = 1,
    sample_rate: int = 44100,
    channels: int = 2,
    avg_bps: int = 16000,
    block_align: int | None = None,
) -> dict:
    """Build standard ASF_Stream_Properties_Object for WMAv2 (0x0161) audio."""
    if block_align is None:
        block_align = 2973 if sample_rate == 44100 else 3072
    cb_size = 10
    extra = struct.pack("<IIH", 0x00000100, 0x0003, 0x0000)  # standard wmav2 extra bytes
    wave = struct.pack("<HHIIHH", 0x0161, channels, sample_rate, avg_bps, block_align, 16) + struct.pack("<H", cb_size) + extra
    body = (
        ASF_AUDIO_MEDIA_GUID
        + ASF_AUDIO_SPREAD_GUID
        + struct.pack("<QIIHI", 0, len(wave), 0, stream_num & 0x7F, 0)
        + wave
    )
    obj = ASF_STREAM_PROPERTIES_GUID + struct.pack("<Q", 24 + len(body)) + body
    return {"stream_num": stream_num, "is_video": False, "is_audio": True, "raw_obj": obj}


def _make_synthetic_wmv_video_stream_obj(stream_num: int = 2, width: int = 640, height: int = 480, fourcc: bytes = b"WMV2") -> dict:
    """Build fallback ASF_Stream_Properties_Object for WMV2/WMV3 video when Header < 4KB was fully encrypted."""
    bih = struct.pack("<IiiHH4sIiiii", 40, width, height, 1, 24, fourcc, width * height * 3, 0, 0, 0, 0)
    type_data = struct.pack("<IIHB", width, height, 2, len(bih)) + bih
    body = (
        ASF_VIDEO_MEDIA_GUID
        + ASF_NO_ERROR_CORRECTION_GUID
        + struct.pack("<QIIHI", 0, len(type_data), 0, stream_num & 0x7F, 0)
        + type_data
    )
    obj = ASF_STREAM_PROPERTIES_GUID + struct.pack("<Q", 24 + len(body)) + body
    return {"stream_num": stream_num, "is_video": True, "is_audio": False, "raw_obj": obj}


def _build_asf_header_and_data_prefix(
    stream_objs: list[dict],
    pkt_size: int,
    pkt_count: int,
    bitrate_bps: int = 2_000_000,
) -> bytes:
    """Assemble valid ASF_Header_Object + File_Properties + Stream_Properties + Header_Extension + ASF_Data_Object prefix."""
    file_id = b"NSMRECOVERASF001"  # 16B
    data_payload_size = pkt_count * pkt_size
    data_obj_hdr = (
        ASF_DATA_OBJECT_GUID
        + struct.pack("<Q", 50 + data_payload_size)
        + file_id
        + struct.pack("<QH", pkt_count, 0x0101)
    )
    hdr_ext = (
        ASF_HEADER_EXTENSION_GUID
        + struct.pack("<Q", 46)
        + ASF_HEADER_EXT_RESERVED1_GUID
        + struct.pack("<HI", 6, 0)
    )

    sub_objs: list[bytes] = []
    stream_raws = [bytes(s["raw_obj"]) for s in stream_objs]

    # Placeholder File_Properties (104 bytes) then patch total FileSize cleanly
    play_dur_100ns = max(10_000_000, pkt_count * 400_000)
    sub_count = 2 + len(stream_raws)
    total_sub_len = 104 + len(hdr_ext) + sum(len(x) for x in stream_raws)
    total_hdr_len = 30 + total_sub_len
    total_file_size = total_hdr_len + 50 + data_payload_size

    file_props = (
        ASF_FILE_PROPERTIES_GUID
        + struct.pack(
            "<Q16sQQQQQQIIII",
            104,
            file_id,
            total_file_size,
            0,  # CreationDate
            pkt_count,
            play_dur_100ns,
            play_dur_100ns,
            3000,  # Preroll ms
            0x02,  # Seekable
            pkt_size,
            pkt_size,
            bitrate_bps,
        )
    )
    sub_objs.append(file_props)
    sub_objs.extend(stream_raws)
    sub_objs.append(hdr_ext)

    header_obj = (
        ASF_HEADER_OBJECT_GUID
        + struct.pack("<QIBB", total_hdr_len, sub_count, 1, 2)
        + b"".join(sub_objs)
    )
    return header_obj + data_obj_hdr


def recover_wmv_file(
    src_path: str,
    tmp_out: str,
    osize: int,
    enclen: int,
    cancel_check: Callable[[], bool] | None = None,
) -> str:
    """Reconstruct ASF header & Data_Object around surviving WMV packets past enclen and remux."""
    from app.engines.video_engine import _copy_range, _run_ffmpeg

    _check_cancel(cancel_check)
    with open(src_path, "rb") as src:
        src.seek(enclen)
        head_buf = src.read(min(2 * 1024 * 1024, max(0, osize - enclen)))
        pkt_size, pkt_start = _detect_asf_packet_stride_and_start(head_buf, base_off=enclen)
        surviving = _scan_surviving_asf_stream_properties(head_buf[:max(0, pkt_start - enclen)])

        # Trim trailing Simple_Index_Object if present
        tail_scan_len = min(8 * 1024 * 1024, max(0, osize - pkt_start))
        data_end = osize
        if tail_scan_len > 64:
            src.seek(osize - tail_scan_len)
            tail_buf = src.read(tail_scan_len)
            idx_pos = tail_buf.rfind(ASF_SIMPLE_INDEX_GUID)
            if idx_pos != -1:
                cand_end = osize - tail_scan_len + idx_pos
                if cand_end > pkt_start + pkt_size:
                    data_end = cand_end

        pkt_count = (data_end - pkt_start) // pkt_size
        if pkt_count < 2:
            raise UnrecoverableFormatError("ASF/WMV 유효 데이터 패킷이 부족합니다.")

        has_video = any(s["is_video"] for s in surviving)
        has_audio = any(s["is_audio"] for s in surviving)

        import re

        mini_pkts_n = min(pkt_count, max(24, (2048 * 1024) // pkt_size))
        src.seek(pkt_start)
        mini_payload = src.read(mini_pkts_n * pkt_size)
        mini_asf = tmp_out + ".mini.wmv"

        chosen_tag = "surviving_va"
        chosen_streams: list[dict] = list(surviving)
        audio_verified = has_audio

        try:
            # 1) Determine video stream (surviving or probed preset with -frames:v 15 -xerror)
            if has_video:
                video_stream = next(s for s in surviving if s["is_video"])
                v_tag = "surviving_v"
            else:
                v_num = 2 if any(s["stream_num"] == 1 for s in surviving) else 1
                v_cands: list[tuple[str, dict]] = []
                for fourcc in (b"WMV2", b"WMV3", b"WVC1", b"WMV1", b"MP43", b"MP42", b"MP4S"):
                    for vw, vh in ((640, 480), (800, 600), (720, 480), (1024, 768), (1280, 720), (640, 360), (480, 360), (320, 240), (352, 240)):
                        v_cands.append((f"preset_{fourcc.decode()}_{vw}x{vh}", _make_synthetic_wmv_video_stream_obj(v_num, vw, vh, fourcc)))
                v_tag, video_stream = v_cands[0]
                if shutil.which("ffmpeg"):
                    # Two-pass: strict 15-frame -xerror first, then 3-frame fallback
                    matched_v = False
                    for frames_n, strict in ((15, True), (3, False)):
                        if matched_v:
                            break
                        for tag, vs in v_cands:
                            _check_cancel(cancel_check)
                            with open(mini_asf, "wb") as mf:
                                mf.write(_build_asf_header_and_data_prefix([vs], pkt_size, mini_pkts_n))
                                mf.write(mini_payload)
                            vcmd = ["ffmpeg", "-v", "error"]
                            if strict:
                                vcmd.append("-xerror")
                            vcmd += ["-i", mini_asf, "-map", "0:v:0", "-frames:v", str(frames_n), "-f", "null", "-"]
                            pr = _run_ffmpeg(vcmd, timeout=15, cancel_check=cancel_check)
                            if pr.returncode == 0 and (not strict or not pr.stderr.strip()):
                                v_tag, video_stream = tag, vs
                                matched_v = True
                                break

            # 2) Determine audio stream (surviving or dynamic block_align + WMAv2 preset probe)
            if has_audio:
                audio_stream: dict | None = next(s for s in surviving if s["is_audio"])
                a_tag = "surviving_a"
                audio_verified = True
            else:
                aud_num = 1 if video_stream["stream_num"] != 1 else 2
                audio_stream = None
                a_tag = "vonly"
                audio_verified = False
                if shutil.which("ffmpeg"):
                    # Initial probe with large block_align=5945 to discover true packet size from ffmpeg diagnostic
                    cand_aligns: list[int] = [1366, 1487, 1115, 2230, 2973, 743, 372, 768, 1536, 3072, 5945]
                    probe_a = _make_synthetic_wmav2_stream_obj(aud_num, 44100, 2, 16000, block_align=5945)
                    with open(mini_asf, "wb") as mf:
                        mf.write(_build_asf_header_and_data_prefix([probe_a, video_stream], pkt_size, mini_pkts_n))
                        mf.write(mini_payload)
                    pr0 = _run_ffmpeg(
                        ["ffmpeg", "-v", "error", "-i", mini_asf, "-map", "0:a:0", "-t", "1", "-f", "null", "-"],
                        timeout=12,
                        cancel_check=cancel_check,
                    )
                    m_ba = re.search(r"Input packet size too small \((\d+)\s*<", pr0.stderr or "")
                    if m_ba:
                        detected_ba = int(m_ba.group(1))
                        if 128 <= detected_ba <= 16384:
                            cand_aligns = [detected_ba] + [x for x in cand_aligns if x != detected_ba]

                    # Probe (block_align, sample_rate, channels) with strict -xerror
                    sr_ch_grid = (
                        (44100, 2), (44100, 1), (32000, 2), (32000, 1),
                        (22050, 2), (22050, 1), (48000, 2), (16000, 1),
                    )
                    for ba in cand_aligns[:6]:
                        if audio_verified:
                            break
                        for sr, ch in sr_ch_grid:
                            _check_cancel(cancel_check)
                            est_bps = max(4000, int(ba * sr / 2048))
                            a_cand = _make_synthetic_wmav2_stream_obj(aud_num, sr, ch, est_bps, block_align=ba)
                            with open(mini_asf, "wb") as mf:
                                mf.write(_build_asf_header_and_data_prefix([a_cand, video_stream], pkt_size, mini_pkts_n))
                                mf.write(mini_payload)
                            pa = _run_ffmpeg(
                                ["ffmpeg", "-v", "error", "-xerror", "-i", mini_asf, "-map", "0:a:0", "-t", "2", "-f", "null", "-"],
                                timeout=12,
                                cancel_check=cancel_check,
                            )
                            if pa.returncode == 0 and not (pa.stderr or "").strip():
                                audio_stream = a_cand
                                a_tag = f"wmav2_{sr}hz_{ch}ch_ba{ba}"
                                audio_verified = True
                                break

            chosen_streams = ([audio_stream] if audio_stream is not None else []) + [video_stream]
            chosen_tag = f"{v_tag}_{a_tag}"
        finally:
            if os.path.exists(mini_asf):
                try:
                    os.remove(mini_asf)
                except OSError:
                    pass

        raw_asf = tmp_out + ".raw.wmv"
        try:
            with open(raw_asf, "wb") as dst:
                dst.write(_build_asf_header_and_data_prefix(chosen_streams, pkt_size, pkt_count))
                src.seek(pkt_start)
                _copy_range(src, dst, pkt_count * pkt_size, cancel_check=cancel_check)

            attempts = []
            if audio_verified:
                attempts.append((["ffmpeg", "-y", "-v", "error", "-fflags", "+genpts", "-err_detect", "ignore_err", "-i", raw_asf, "-map", "0:v:0", "-map", "0:a:0?", "-c", "copy", "-f", "asf", tmp_out], "remux_va"))
            attempts.append((["ffmpeg", "-y", "-v", "error", "-fflags", "+genpts", "-err_detect", "ignore_err", "-i", raw_asf, "-map", "0:v:0", "-c", "copy", "-f", "asf", tmp_out], "remux_vonly"))
            last_err = ""
            for cmd, rtag in attempts:
                r = _run_ffmpeg(cmd, timeout=600, cancel_check=cancel_check)
                if r.returncode == 0 and os.path.exists(tmp_out) and os.path.getsize(tmp_out) > 2048:
                    return f"wmv_asf_{chosen_tag}_{rtag}(pkt={pkt_size}, pkts={pkt_count})"
                if r.stderr:
                    last_err = r.stderr.strip()[:160]
            raise RuntimeError(f"WMV remux failed: {last_err}")
        finally:
            if os.path.exists(raw_asf):
                try:
                    os.remove(raw_asf)
                except OSError:
                    pass
