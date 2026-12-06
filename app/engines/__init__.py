"""Unified Gemini Carbon multi-format NSM recovery & verification dispatcher."""

from __future__ import annotations

import os
from typing import Callable

from app.harr import HarrInfo, JobCancelledError, UnrecoverableFormatError, resolve_recovered_name
from app.engines.video_engine import recover_and_verify_video
from app.engines.audio_engine import recover_and_verify_audio
from app.engines.archive_engine import recover_and_verify_archive
from app.engines.image_engine import recover_and_verify_image, find_synology_eadir_thumb
from app.engines.pdf_engine import recover_and_verify_pdf
from app.engines.hwp_engine import recover_and_verify_hwp_or_ole
from app.engines.text_engine import recover_and_verify_text
from app.engines.iso_engine import recover_and_verify_iso
from app.engines.exe_engine import recover_and_verify_exe
from app.engines.heic_engine import recover_and_verify_heic


def recover_and_verify_file(
    src_nsm_path: str,
    out_path: str,
    harr: HarrInfo,
    sibling_head_bytes: bytes | None = None,
    cancel_check: Callable[[], bool] | None = None,
) -> tuple[str, dict]:
    """Dispatch an NSM file to the matching Carbon format recovery & verification engine.

    Returns (method_name, verify_dict) on verified success; raises on unrecoverable/failure.
    """
    if cancel_check and cancel_check():
        raise JobCancelledError("사용자에 의해 작업이 취소되었습니다.")

    orig_name, ext = resolve_recovered_name(os.path.basename(src_nsm_path), harr.orig_ext)
    cat = harr.category
    orig_size = harr.orig_size or os.path.getsize(src_nsm_path)
    enc_len = harr.enc_len or 4096

    # Handle small-file unrecoverable boundary cleanly unless @eaDir thumbnail exists for image
    if not harr.harr_valid:
        raise UnrecoverableFormatError(f"Valid HARR footer missing: {harr.recover_reason}")

    if orig_size <= enc_len:
        if cat != "image" or find_synology_eadir_thumb(src_nsm_path, orig_name, verify_pixels=False) is None:
            raise UnrecoverableFormatError(harr.recover_reason or f"Unrecoverable size ({orig_size} <= {enc_len})")

    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    tmp_out = out_path + f".staging{ext}"
    if os.path.exists(tmp_out):
        os.remove(tmp_out)

    try:
        if cat == "video":
            method, verify = recover_and_verify_video(
                src_nsm_path, tmp_out, orig_size, enc_len, ext,
                sibling_head_bytes=sibling_head_bytes, cancel_check=cancel_check,
            )
        elif cat == "audio":
            method, verify = recover_and_verify_audio(
                src_nsm_path, tmp_out, orig_size, enc_len, ext, cancel_check=cancel_check,
            )
        elif cat in ("archive", "office"):
            method, verify = recover_and_verify_archive(
                src_nsm_path, tmp_out, orig_size, enc_len, ext, cancel_check=cancel_check,
            )
        elif cat == "hwp":
            method, verify = recover_and_verify_hwp_or_ole(
                src_nsm_path, tmp_out, orig_size, enc_len, ext, cancel_check=cancel_check,
            )
        elif cat in ("subtitle", "text"):
            method, verify = recover_and_verify_text(
                src_nsm_path, tmp_out, orig_size, enc_len, ext, cancel_check=cancel_check,
            )
        elif cat == "image":
            method, verify = recover_and_verify_image(
                src_nsm_path, tmp_out, orig_size, enc_len, ext, orig_name,
                sibling_head_bytes=sibling_head_bytes, cancel_check=cancel_check,
            )
        elif cat == "heic":
            method, verify = recover_and_verify_heic(
                src_nsm_path, tmp_out, orig_size, enc_len, orig_name, cancel_check=cancel_check,
            )
        elif cat == "iso":
            method, verify = recover_and_verify_iso(
                src_nsm_path, tmp_out, orig_size, enc_len, cancel_check=cancel_check,
            )
        elif cat == "exe":
            method, verify = recover_and_verify_exe(
                src_nsm_path, tmp_out, orig_size, enc_len, cancel_check=cancel_check,
            )
        elif cat == "pdf":
            method, verify = recover_and_verify_pdf(
                src_nsm_path, tmp_out, orig_size, enc_len, cancel_check=cancel_check,
            )
        else:
            raise UnrecoverableFormatError(f"Unsupported extension category '{cat}' ({ext})")

        os.replace(tmp_out, out_path)
        return method, verify
    except Exception:
        if os.path.exists(tmp_out):
            try:
                os.remove(tmp_out)
            except OSError:
                pass
        raise
