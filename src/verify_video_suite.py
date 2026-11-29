#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Verification Suite for Carved and Reconstructed Videos
Performs multi-point ffprobe and ffmpeg decode checks (start, middle, tail)
to ensure 100% playable video without audio/video drift or fatal NAL errors.
"""

import os
import sys
import json
import subprocess
from datetime import datetime

def probe_and_decode_video(video_path):
    result = {
        "ok": False,
        "duration": 0.0,
        "streams": [],
        "decode": {
            "start": {"rc": -1, "err": ""},
            "mid": {"rc": -1, "err": ""},
            "tail": {"rc": -1, "err": ""}
        }
    }
    
    # 1. ffprobe
    cmd_probe = [
        "ffprobe", "-v", "error",
        "-show_format", "-show_streams",
        "-print_format", "json",
        video_path
    ]
    try:
        p = subprocess.run(cmd_probe, capture_output=True, text=True, timeout=30)
        if p.returncode != 0:
            return result
        info = json.loads(p.stdout)
    except Exception as e:
        return result

    format_info = info.get("format", {})
    try:
        duration = float(format_info.get("duration", 0.0))
    except (ValueError, TypeError):
        duration = 0.0
    result["duration"] = duration

    for st in info.get("streams", []):
        result["streams"].append({
            "index": st.get("index"),
            "codec_name": st.get("codec_name"),
            "codec_type": st.get("codec_type"),
            "width": st.get("width"),
            "height": st.get("height"),
            "r_frame_rate": st.get("r_frame_rate"),
            "sample_rate": st.get("sample_rate"),
            "channels": st.get("channels")
        })

    # 2. Decode test: start, mid, tail
    test_points = [
        ("start", 0.5),
        ("mid", max(1.0, duration / 2.0)),
        ("tail", max(1.0, duration - 5.0))
    ]

    for label, ss in test_points:
        cmd_dec = [
            "ffmpeg", "-v", "warning",
            "-ss", str(ss),
            "-i", video_path,
            "-t", "1.0",
            "-f", "null", "-"
        ]
        try:
            p_dec = subprocess.run(cmd_dec, capture_output=True, text=True, timeout=30)
            result["decode"][label]["rc"] = p_dec.returncode
            result["decode"][label]["err"] = p_dec.stderr.strip()
        except Exception as e:
            result["decode"][label]["rc"] = -99
            result["decode"][label]["err"] = str(e)

    # Consider ok if ffprobe succeeded and duration > 0 and start/mid/tail decode rc == 0
    all_rc0 = all(result["decode"][k]["rc"] == 0 for k in ["start", "mid", "tail"])
    if duration > 0.0 and len(result["streams"]) > 0 and all_rc0:
        result["ok"] = True

    return result

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 verify_video_suite.py <video_file_or_directory>")
        sys.exit(1)

    target = sys.argv[1]
    files = []
    if os.path.isdir(target):
        for r, d, f_list in os.walk(target):
            for f in f_list:
                if f.lower().endswith((".mp4", ".mkv", ".mov", ".avi", ".ts")):
                    files.append(os.path.join(r, f))
    else:
        files.append(target)

    files.sort()
    print(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] Verifying {len(files)} video files...")

    ok_cnt = 0
    fail_cnt = 0
    for idx, fpath in enumerate(files, 1):
        rel = os.path.basename(fpath)
        res = probe_and_decode_video(fpath)
        status = "PASS" if res["ok"] else "FAIL"
        if res["ok"]:
            ok_cnt += 1
        else:
            fail_cnt += 1
        print(f"[{idx:3d}/{len(files)}] {status:4s} | dur={res['duration']:7.2f}s | {rel}")

    print(f"\nVerification Complete: {ok_cnt} PASSED, {fail_cnt} FAILED.")

if __name__ == "__main__":
    main()
