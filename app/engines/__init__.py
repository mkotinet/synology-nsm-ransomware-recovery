"""Unified Gemini Carbon multi-format NSM recovery & verification dispatcher (including Track 10 Footerless .nsm)."""

from __future__ import annotations

import os
import shutil
from typing import Callable

from app.harr import (
    HarrInfo,
    JobCancelledError,
    UnrecoverableFormatError,
    classify_extension,
    resolve_recovered_name,
    shannon_entropy,
)
from app.engines.video_engine import recover_and_verify_video, verify_video_file
from app.engines.audio_engine import recover_and_verify_audio, verify_audio_file, _mp3_frame_len
from app.engines.archive_engine import recover_and_verify_archive
from app.engines.image_engine import recover_and_verify_image, find_synology_eadir_thumb, verify_image_file
from app.engines.pdf_engine import recover_and_verify_pdf
from app.engines.hwp_engine import recover_and_verify_hwp_or_ole
from app.engines.text_engine import recover_and_verify_text
from app.engines.iso_engine import recover_and_verify_iso
from app.engines.nintendo_engine import recover_and_verify_nintendo
from app.engines.exe_engine import recover_and_verify_exe
from app.engines.heic_engine import recover_and_verify_heic


def _detect_intact_magic(head: bytes, file_size: int) -> tuple[str, str] | None:
    """Detect byte-0 intact (unencrypted) file magic -> (ext, category)."""
    if len(head) >= 12 and head[4:8] == b"ftyp":
        brand = head[8:12]
        if brand in (b"M4A ", b"M4B "):
            return ".m4a", "audio"
        if brand in (b"qt  ",):
            return ".mov", "video"
        if brand in (b"heic", b"mif1", b"msf1"):
            return ".heic", "heic"
        return ".mp4", "video"
    if head.startswith(b"\x1a\x45\xdf\xa3"):
        return ".mkv", "video"
    if head.startswith(b"RIFF") and len(head) >= 12:
        if head[8:12] == b"WAVE":
            return ".wav", "audio"
        if head[8:12] == b"AVI ":
            return ".avi", "video"
    if head.startswith(b"\x30\x26\xb2\x75"):
        return ".wmv", "video"
    if head.startswith(b"%PDF-"):
        return ".pdf", "pdf"
    if head.startswith(b"PK\x03\x04"):
        if b"word/" in head:
            return ".docx", "office"
        if b"xl/" in head:
            return ".xlsx", "office"
        if b"ppt/" in head:
            return ".pptx", "office"
        if b"application/epub+zip" in head:
            return ".epub", "archive"
        if b"AndroidManifest.xml" in head:
            return ".apk", "archive"
        return ".zip", "archive"
    if head.startswith(b"fLaC"):
        return ".flac", "audio"
    if head.startswith(b"ID3"):
        return ".mp3", "audio"
    if head.startswith(b"\xff\xd8\xff"):
        return ".jpg", "image"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png", "image"
    if head.startswith(b"Rar!"):
        return ".rar", "archive"
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return ".7z", "archive"
    if head.startswith(b"\xd0\xcf\x11\xe0"):
        return ".hwp", "hwp"
    if head.startswith(b"{\\rtf"):
        return ".rtf", "text"
    if head.startswith(b"PFS0"):
        return ".nsp", "nintendo"
    if head.startswith(b"HFS0"):
        return ".xci", "nintendo"
    return None


def _recover_footerless_nsm(
    src_nsm_path: str,
    out_path: str,
    harr: HarrInfo,
    sibling_head_bytes: bytes | None = None,
    cancel_check: Callable[[], bool] | None = None,
) -> tuple[str, dict]:
    """Track 10: Recover footerless .nsm files (e.g. truncated/missing HARR footer) via byte-0 magic or post-enc signature."""
    file_size = os.path.getsize(src_nsm_path)
    if file_size < 64:
        raise UnrecoverableFormatError(f"Valid HARR footer missing (소형 파일 {file_size}B)")

    with open(src_nsm_path, "rb") as f:
        head = f.read(min(file_size, 32768))
        tail_rd = min(file_size, 2 * 1024 * 1024)
        f.seek(file_size - tail_rd)
        tail = f.read(tail_rd)

    # 1) Byte-0 intact file (not encrypted at all — just renamed to .nsm without HARR footer)
    intact = _detect_intact_magic(head, file_size)
    if intact:
        det_ext, det_cat = intact
        tmp_out = out_path + f".staging{det_ext}"
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        shutil.copy2(src_nsm_path, tmp_out)
        try:
            ver: dict = {"ok": True, "detail": f"Footerless byte-0 intact magic ({det_ext})"}
            if det_cat == "video":
                ver = verify_video_file(tmp_out, cancel_check=cancel_check)
            elif det_cat == "audio":
                ver = verify_audio_file(tmp_out, cancel_check=cancel_check)
            elif det_cat == "image":
                ver = verify_image_file(tmp_out)
            elif det_cat == "pdf":
                from pypdf import PdfReader
                pc = len(PdfReader(tmp_out, strict=False).pages)
                ver = {"ok": pc >= 1, "pages": pc, "detail": f"Footerless intact PDF ({pc} pages)"}
            elif det_ext in (".zip", ".docx", ".xlsx", ".pptx", ".epub", ".apk"):
                import zipfile
                with zipfile.ZipFile(tmp_out, "r") as zc:
                    ver = {"ok": zc.testzip() is None, "detail": f"Footerless intact ZIP ({len(zc.infolist())} entries)"}
            if ver.get("ok"):
                os.replace(tmp_out, out_path)
                ver["promoted_ext"] = det_ext
                ver["inferred_category"] = det_cat
                return f"footerless_intact_copy({det_ext})", ver
        except JobCancelledError:
            raise
        except Exception:
            pass
        finally:
            if os.path.exists(tmp_out):
                try:
                    os.remove(tmp_out)
                except OSError:
                    pass

    # 2) Infer encryption boundary (4KB vs 256KB) and internal container/stream signature
    inferred_enc = 262144 if file_size >= 512 * 1024 * 1024 else 4096
    # Check if 4KB..8KB is already plaintext/structured even for medium files
    if inferred_enc == 262144 and file_size > 270000:
        with open(src_nsm_path, "rb") as f:
            f.seek(262144)
            post256 = f.read(min(16384, file_size - 262144))
    else:
        post256 = b""

    post4k = head[4096:16384] if len(head) > 4096 else b""
    probe_all = post4k + post256 + tail

    guessed_ext = harr.orig_ext or ""
    if not guessed_ext:
        if b"moov" in tail or b"mdat" in post4k or b"mdat" in post256:
            guessed_ext = ".mp4"
        elif b"\x1f\x43\xb6\x75" in probe_all:
            guessed_ext = ".mkv"
        elif b"00dc" in probe_all and (b"01wb" in probe_all or b"idx1" in tail):
            guessed_ext = ".avi"
        elif b"PK\x05\x06" in tail:
            if b"word/" in tail:
                guessed_ext = ".docx"
            elif b"xl/" in tail:
                guessed_ext = ".xlsx"
            elif b"ppt/" in tail:
                guessed_ext = ".pptx"
            elif b"AndroidManifest.xml" in tail:
                guessed_ext = ".apk"
            else:
                guessed_ext = ".zip"
        elif b"%%EOF" in tail or b"endobj" in tail:
            guessed_ext = ".pdf"
        elif b"fLaC" in probe_all:
            guessed_ext = ".flac"
        elif b"koly" in tail[-1024:]:
            guessed_ext = ".dmg"
        elif b"HFS0" in probe_all:
            guessed_ext = ".xci"
        else:
            # Check 3 consecutive MP3 frames past 4KB
            for i in range(max(0, len(post4k) - 16)):
                f1 = _mp3_frame_len(post4k, i)
                if f1 and _mp3_frame_len(post4k, i + f1[0]):
                    guessed_ext = ".mp3"
                    break
            if not guessed_ext and len(post4k) >= 256 and shannon_entropy(post4k[:4096]) < 6.5:
                printable = sum(1 for b in post4k[:1024] if b in (9, 10, 13) or 32 <= b <= 126 or b >= 0x80)
                if printable / min(len(post4k), 1024) > 0.90:
                    guessed_ext = ".txt"

    if not guessed_ext:
        raise UnrecoverableFormatError(f"푸터 누락 .nsm 내부에서 복구 가능한 포맷 시그니처를 찾지 못했습니다 ({harr.recover_reason}).")

    guessed_cat = classify_extension(guessed_ext)
    if guessed_cat == "other":
        raise UnrecoverableFormatError(f"푸터 누락 .nsm 추론 확장자({guessed_ext}) 미지원")

    # Try inferred enc_len first (and 4096 fallback if 262144 failed on a >=512MB v0x15 file!)
    enc_candidates = [inferred_enc] + ([4096] if inferred_enc != 4096 else [262144] if file_size > 300000 else [])
    last_err: Exception | None = None
    for cand_enc in enc_candidates:
        if file_size <= cand_enc:
            continue
        virtual_harr = HarrInfo(
            harr_valid=True,
            file_size=file_size,
            orig_ext=guessed_ext,
            orig_size=file_size,
            enc_len=cand_enc,
            category=guessed_cat,
            recoverable=True,
            recover_reason=f"footerless_inferred({guessed_ext}, enc={cand_enc})",
        )
        try:
            method, ver = recover_and_verify_file(
                src_nsm_path,
                out_path,
                virtual_harr,
                sibling_head_bytes=sibling_head_bytes,
                cancel_check=cancel_check,
            )
            ver.setdefault("promoted_ext", guessed_ext)
            ver["inferred_category"] = guessed_cat
            ver["detail"] = f"[푸터누락 자동추론 {guessed_ext}] " + ver.get("detail", "")
            return f"footerless_{method}", ver
        except JobCancelledError:
            raise
        except Exception as exc:
            last_err = exc
            continue

    raise UnrecoverableFormatError(f"푸터 누락 .nsm({guessed_ext}) 포렌식 복구 실패: {last_err}")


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

    # Track 10: Footerless .nsm forensic recovery path
    if not harr.harr_valid:
        return _recover_footerless_nsm(
            src_nsm_path, out_path, harr, sibling_head_bytes=sibling_head_bytes, cancel_check=cancel_check
        )

    orig_name, ext = resolve_recovered_name(os.path.basename(src_nsm_path), harr.orig_ext)
    cat = harr.category
    orig_size = harr.orig_size or os.path.getsize(src_nsm_path)
    enc_len = harr.enc_len or 4096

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
                src_nsm_path, tmp_out, orig_size, enc_len, cancel_check=cancel_check, orig_ext=ext,
            )
        elif cat == "nintendo":
            method, verify = recover_and_verify_nintendo(
                src_nsm_path, tmp_out, orig_size, enc_len, orig_ext=ext, cancel_check=cancel_check,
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
