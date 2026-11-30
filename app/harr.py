"""HARR footer binary parser and file recoverability classifier."""

from __future__ import annotations

from dataclasses import dataclass, asdict
import os
import struct

VIDEO_EXTS = {
    ".mp4", ".mov", ".m4v", ".3gp", ".mkv", ".webm",
    ".avi", ".ts", ".m2ts", ".mpg", ".mpeg", ".wmv", ".flv",
}
AUDIO_EXTS = {
    ".mp3", ".flac", ".m4a", ".aac", ".wav", ".ogg", ".wma", ".opus",
}
ARCHIVE_EXTS = {".zip", ".cbz", ".epub"}
OFFICE_EXTS = {".docx", ".xlsx", ".pptx", ".hwpx"}
JPEG_IMAGE_EXTS = {".jpg", ".jpeg"}
NON_JPEG_IMAGE_EXTS = {".png", ".webp", ".gif", ".bmp"}
IMAGE_EXTS = JPEG_IMAGE_EXTS | NON_JPEG_IMAGE_EXTS
PDF_EXTS = {".pdf"}

KNOWN_RECOVERABLE_EXTS = (
    VIDEO_EXTS | AUDIO_EXTS | ARCHIVE_EXTS | OFFICE_EXTS | IMAGE_EXTS | PDF_EXTS
)


class UnrecoverableFormatError(ValueError):
    """데이터 영역이 암호화 구간 안에 갇혀 있거나 필수 복구 메타데이터가 소실되어 복구 불가능한 경우 발생"""


class JobCancelledError(RuntimeError):
    """사용자가 실행 중인 작업을 취소했을 때 즉시 중단하기 위한 예외"""


@dataclass
class HarrInfo:
    """Parsed metadata from an NSM (HARR) encrypted file footer."""

    harr_valid: bool
    file_size: int
    orig_ext: str = ""
    orig_size: int = 0
    enc_len: int = 0
    version: int = 0
    nonce_hex: str = ""
    category: str = "other"
    recoverable: bool = False
    recover_reason: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def normalize_ext(raw_ext: str) -> str:
    """Normalize an extension string into lowercase '.ext' or ''."""
    cleaned = (raw_ext or "").strip().lower().lstrip(".")
    if not cleaned:
        return ""
    # Filter null/control chars
    cleaned = "".join(ch for ch in cleaned if ch.isalnum() or ch in ("_", "-"))
    return f".{cleaned}" if cleaned else ""


def classify_extension(ext: str) -> str:
    """Classify normalized extension into recovery engine category."""
    e = normalize_ext(ext)
    if e in VIDEO_EXTS:
        return "video"
    if e in AUDIO_EXTS:
        return "audio"
    if e in OFFICE_EXTS:
        return "office"
    if e in ARCHIVE_EXTS:
        return "archive"
    if e in IMAGE_EXTS:
        return "image"
    if e in PDF_EXTS:
        return "pdf"
    return "other"


def resolve_recovered_name(nsm_filename: str, harr_orig_ext: str) -> tuple[str, str]:
    """Derive clean recovered filename and authoritative extension.

    Handles:
      - stripped extensions (e.g. 'Movie.2022.720p-HANRel.nsm' with harr='.mkv' -> 'Movie.2022.720p-HANRel.mkv')
      - preserved extensions with dot quirks (e.g. '2025_11_07 20_14..nsm' + '.mp4' -> '2025_11_07 20_14.mp4')
      - CCTV temp extension quirks ('03M00S.mp4.nsm' with harr='.tmp' -> keep '.mp4')
    """
    base = nsm_filename[:-4] if nsm_filename.lower().endswith(".nsm") else nsm_filename
    base_clean = base.rstrip(".")
    norm_harr = normalize_ext(harr_orig_ext)
    base_tail_ext = os.path.splitext(base_clean)[1].lower()

    # If HARR says .tmp or empty, but filename already preserves a known media extension
    if norm_harr in ("", ".tmp") and base_tail_ext in KNOWN_RECOVERABLE_EXTS:
        return base_clean, base_tail_ext

    # If base already ends with the authoritative extension (case-insensitive)
    if norm_harr and base_clean.lower().endswith(norm_harr):
        return base_clean, norm_harr

    if norm_harr:
        return f"{base_clean}{norm_harr}", norm_harr

    if base_tail_ext:
        return base_clean, base_tail_ext

    return f"{base_clean}.bin", ".bin"


def parse_harr_footer_bytes(tail_bytes: bytes, total_file_size: int, filename: str = "") -> HarrInfo:
    """Parse HARR footer from the last <=128 bytes of an .nsm file.

    Layout: [orig_ext_bytes][ext_len:1B][b'HARR'][ver:1B][24B nonce]
            [orig_size:8B BE][enc_len:4B BE][zero:4B][b'HARR']
    """
    info = HarrInfo(harr_valid=False, file_size=total_file_size)
    if total_file_size < 50 or len(tail_bytes) < 50:
        info.recover_reason = "파일 크기가 HARR 푸터(50B)보다 작습니다."
        return info

    if not (tail_bytes.endswith(b"HARR") and tail_bytes[-49:-45] == b"HARR"):
        # Fallback: determine by filename if available
        if filename:
            recovered_name, guessed_ext = resolve_recovered_name(filename, "")
            info.orig_ext = guessed_ext
            info.category = classify_extension(guessed_ext)
        info.recover_reason = "표준 HARR 푸터 마커를 찾을 수 없습니다."
        return info

    ext_len = tail_bytes[-50]
    ver = tail_bytes[-45]
    nonce = tail_bytes[-44:-20]
    orig_size = struct.unpack(">Q", tail_bytes[-20:-12])[0]
    enc_len = struct.unpack(">I", tail_bytes[-12:-8])[0]

    raw_ext = ""
    if 0 < ext_len <= 32 and len(tail_bytes) >= 50 + ext_len:
        raw_ext = tail_bytes[-50 - ext_len:-50].decode("utf-8", errors="replace")

    _, authoritative_ext = resolve_recovered_name(filename or f"file{raw_ext}.nsm", raw_ext)
    cat = classify_extension(authoritative_ext)

    info.harr_valid = True
    info.orig_ext = authoritative_ext
    info.orig_size = orig_size
    info.enc_len = enc_len
    info.version = ver
    info.nonce_hex = nonce.hex()
    info.category = cat

    # Determine theoretical payload truncation offset
    footer_len = 50 + (ext_len if 0 < ext_len <= 32 else 0)
    if orig_size == 0 or total_file_size <= footer_len:
        info.recoverable = False
        info.recover_reason = "원본 크기가 0바이트입니다."
    elif orig_size <= enc_len:
        info.recoverable = False
        info.recover_reason = (
            f"원본 크기({orig_size:,}B)가 암호화 길이({enc_len:,}B) 이하로 평문이 남지 않았습니다."
        )
    elif cat == "image" and authoritative_ext in NON_JPEG_IMAGE_EXTS:
        info.recoverable = False
        info.recover_reason = (
            f"비-JPEG 이미지({authoritative_ext}) — NAS @eaDir 썸네일 존재 시에만 구출 가능"
        )
    elif cat in ("video", "audio", "archive", "office", "image", "pdf"):
        info.recoverable = True
        info.recover_reason = f"평문 {orig_size - enc_len:,}B 생존 — {cat} 복구 엔진 지원"
    else:
        info.recoverable = False
        info.recover_reason = f"지원되지 않는 확장자({authoritative_ext or 'unknown'}) — 평문 {orig_size - enc_len:,}B"

    return info


def parse_harr_footer_file(path: str | os.PathLike, known_size: int | None = None) -> HarrInfo:
    """Read tail of local .nsm file cleanly and return HarrInfo."""
    sz = known_size if known_size is not None else os.path.getsize(path)
    if sz < 50:
        return parse_harr_footer_bytes(b"", sz, os.path.basename(str(path)))
    read_n = min(sz, 128)
    with open(path, "rb") as f:
        f.seek(sz - read_n)
        tail = f.read(read_n)
    return parse_harr_footer_bytes(tail, sz, os.path.basename(str(path)))
