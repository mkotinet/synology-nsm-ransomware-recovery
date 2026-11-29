"""Unified Gemini Carbon multi-format NSM recovery & verification dispatcher."""

from __future__ import annotations

import os
from app.harr import HarrInfo, resolve_recovered_name
from app.engines.video_engine import recover_and_verify_video
from app.engines.audio_engine import recover_and_verify_audio
from app.engines.archive_engine import recover_and_verify_archive
from app.engines.image_engine import recover_and_verify_image, find_synology_eadir_thumb
from app.engines.pdf_engine import recover_and_verify_pdf


def recover_and_verify_file(
    src_nsm_path: str,
    out_path: str,
    harr: HarrInfo,
    sibling_head_bytes: bytes | None = None,
) -> tuple[str, dict]:
    """Dispatch an NSM file to the matching Carbon format recovery & verification engine.

    Returns (method_name, verify_dict) on verified success; raises on unrecoverable/failure.
    """
    orig_name, ext = resolve_recovered_name(os.path.basename(src_nsm_path), harr.orig_ext)
    cat = harr.category
    orig_size = harr.orig_size or os.path.getsize(src_nsm_path)
    enc_len = harr.enc_len or 4096

    # Handle small-file unrecoverable boundary cleanly unless @eaDir thumbnail exists for image
    if not harr.harr_valid:
        raise ValueError(f"Valid HARR footer missing: {harr.recover_reason}")

    if orig_size <= enc_len:
        if cat == "image":
            thumb = find_synology_eadir_thumb(src_nsm_path, orig_name)
            if thumb is not None:
                return recover_and_verify_image(
                    src_nsm_path, out_path, orig_size, enc_len, ext, orig_name, sibling_head_bytes
                )
        raise ValueError(harr.recover_reason or f"Unrecoverable size ({orig_size} <= {enc_len})")

    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    tmp_out = out_path + f".staging{ext}"
    if os.path.exists(tmp_out):
        os.remove(tmp_out)

    try:
        if cat == "video":
            method, verify = recover_and_verify_video(
                src_nsm_path, tmp_out, orig_size, enc_len, ext, sibling_head_bytes=sibling_head_bytes
            )
        elif cat == "audio":
            method, verify = recover_and_verify_audio(src_nsm_path, tmp_out, orig_size, enc_len, ext)
        elif cat in ("archive", "office"):
            method, verify = recover_and_verify_archive(src_nsm_path, tmp_out, orig_size, enc_len, ext)
        elif cat == "image":
            method, verify = recover_and_verify_image(
                src_nsm_path, tmp_out, orig_size, enc_len, ext, orig_name, sibling_head_bytes=sibling_head_bytes
            )
        elif cat == "pdf":
            method, verify = recover_and_verify_pdf(src_nsm_path, tmp_out, orig_size, enc_len)
        else:
            raise ValueError(f"Unsupported extension category '{cat}' ({ext})")

        os.replace(tmp_out, out_path)
        return method, verify
    except Exception:
        if os.path.exists(tmp_out):
            try:
                os.remove(tmp_out)
            except OSError:
                pass
        raise
