"""HARR footer binary parser and file recoverability classifier."""

from __future__ import annotations

from dataclasses import dataclass, asdict
import math
import os
import re
import struct

VIDEO_EXTS = {
    ".mp4", ".mov", ".m4v", ".3gp", ".mkv", ".webm",
    ".avi", ".ts", ".m2ts", ".mpg", ".mpeg", ".vob", ".m2v", ".wmv", ".asf", ".flv",
}
AUDIO_EXTS = {
    ".mp3", ".flac", ".m4a", ".aac", ".wav", ".ogg", ".wma", ".opus",
}
ARCHIVE_EXTS = {
    ".zip", ".cbz", ".epub", ".epub_comic", ".7z", ".rar",
    ".apk", ".xapk", ".apks", ".apkm", ".egg", ".sdocx",
}
OFFICE_EXTS = {
    ".docx", ".xlsx", ".pptx", ".hwpx",
    ".xlsm", ".xlsb", ".docm", ".pptm", ".ppsx",
    ".odt", ".ods", ".odp",
}
HWP_OLE_EXTS = {".hwp", ".doc", ".xls", ".ppt"}
SUBTITLE_EXTS = {".srt", ".smi", ".ass", ".ssa", ".vtt"}
TEXT_EXTS = {
    ".txt", ".csv", ".md", ".m3u", ".m3u8", ".nfo", ".ini", ".json", ".xml", ".yaml", ".yml",
    ".rtf", ".moti", ".html", ".htm", ".mht", ".mhtml", ".js", ".css", ".log", ".reg", ".cfg", ".py",
}
JPEG_IMAGE_EXTS = {".jpg", ".jpeg", ".jfif"}
TIFF_IMAGE_EXTS = {".tif", ".tiff"}
NON_JPEG_IMAGE_EXTS = {".png", ".webp", ".gif", ".bmp"}
IMAGE_EXTS = JPEG_IMAGE_EXTS | TIFF_IMAGE_EXTS | NON_JPEG_IMAGE_EXTS
HEIC_EXTS = {".heic", ".heif"}
ISO_EXTS = {".iso", ".img", ".udf", ".dmg"}
NINTENDO_EXTS = {".nsp", ".xci", ".nsz", ".xcz"}
EXE_EXTS = {".exe"}
PDF_EXTS = {".pdf"}

KNOWN_RECOVERABLE_EXTS = (
    VIDEO_EXTS | AUDIO_EXTS | ARCHIVE_EXTS | OFFICE_EXTS | HWP_OLE_EXTS
    | SUBTITLE_EXTS | TEXT_EXTS | IMAGE_EXTS | HEIC_EXTS | ISO_EXTS | NINTENDO_EXTS | EXE_EXTS | PDF_EXTS
)

_SAFE_TAIL_EXT_RE = re.compile(r"^\.[a-z0-9]{1,10}$")


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy (0.0 .. 8.0 bits/byte) for cipher-vs-plaintext detection."""
    n = len(data)
    if n == 0:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return ent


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
    enc_param: int = 0
    version: int = 0
    nonce_hex: str = ""
    category: str = "other"
    recoverable: bool = False
    recover_reason: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def normalize_ext(raw_ext: str) -> str:
    """Normalize an extension string into lowercase '.ext' or '' (handles Korean copy suffixes like '.jpg의사본')."""
    cleaned = (raw_ext or "").strip().lower().lstrip(".")
    if not cleaned:
        return ""
    if cleaned.endswith("의사본") and len(cleaned) > 3:
        cleaned = cleaned[:-3].strip()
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
    if e in HWP_OLE_EXTS:
        return "hwp"
    if e in SUBTITLE_EXTS:
        return "subtitle"
    if e in TEXT_EXTS:
        return "text"
    if e in ARCHIVE_EXTS:
        return "archive"
    if e in IMAGE_EXTS:
        return "image"
    if e in HEIC_EXTS:
        return "heic"
    if e in ISO_EXTS:
        return "iso"
    if e in NINTENDO_EXTS:
        return "nintendo"
    if e in EXE_EXTS:
        return "exe"
    if e in PDF_EXTS:
        return "pdf"
    return "other"


def resolve_recovered_name(nsm_filename: str, harr_orig_ext: str) -> tuple[str, str]:
    """Derive clean recovered filename and authoritative extension.

    Handles:
      - stripped extensions (e.g. 'Movie.2022.720p-HANRel.nsm' with harr='.mkv' -> 'Movie.2022.720p-HANRel.mkv')
      - preserved extensions with dot quirks (e.g. '2025_11_07 20_14..nsm' + '.mp4' -> '2025_11_07 20_14.mp4')
      - CCTV temp extension quirks ('03M00S.mp4.nsm' with harr='.tmp' -> keep '.mp4')
      - Korean sentences containing dots without real extension ('Lecture 03. 동명사의 발생 배경.nsm' -> '.bin')
    """
    base = nsm_filename[:-4] if nsm_filename.lower().endswith(".nsm") else nsm_filename
    base_clean = base.rstrip(".")
    norm_harr = normalize_ext(harr_orig_ext)
    raw_tail_ext = os.path.splitext(base_clean)[1].lower()
    base_tail_ext = raw_tail_ext if _SAFE_TAIL_EXT_RE.match(raw_tail_ext) else ""

    # If HARR says .tmp or empty, but filename already preserves a known media/doc extension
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

    Handles both standard (50 + ext_len) HARR footers and 42-byte HARR v1 empty-file stubs.
    """
    info = HarrInfo(harr_valid=False, file_size=total_file_size)

    # 42-byte HARR v1 empty-file stub: b"HARR" + ver(1B) + nonce/pad + b"HARR"
    if (
        total_file_size == 42
        and len(tail_bytes) >= 42
        and tail_bytes[:4] == b"HARR"
        and tail_bytes[-4:] == b"HARR"
    ):
        info.harr_valid = True
        info.version = tail_bytes[4]
        info.orig_ext = ""
        info.orig_size = 0
        info.enc_len = 0
        info.category = "other"
        info.recoverable = False
        info.recover_reason = "HARR 0바이트 빈 파일 스텁 (복구 대상 없음)"
        return info

    if total_file_size < 50 or len(tail_bytes) < 50:
        info.recover_reason = "파일 크기가 HARR 푸터(50B)보다 작습니다."
        return info

    if not (tail_bytes.endswith(b"HARR") and tail_bytes[-49:-45] == b"HARR"):
        if filename:
            _, guessed_ext = resolve_recovered_name(filename, "")
            if guessed_ext != ".bin":
                info.orig_ext = guessed_ext
                info.category = classify_extension(guessed_ext)
        info.recover_reason = "표준 HARR 푸터 마커를 찾을 수 없습니다."
        return info

    ext_len = tail_bytes[-50]
    ver = tail_bytes[-45]
    nonce = tail_bytes[-44:-20]
    orig_size = struct.unpack(">Q", tail_bytes[-20:-12])[0]
    enc_len = struct.unpack(">I", tail_bytes[-12:-8])[0]
    enc_param = struct.unpack(">I", tail_bytes[-8:-4])[0]

    raw_ext = ""
    if 0 < ext_len <= 32 and len(tail_bytes) >= 50 + ext_len:
        raw_ext = tail_bytes[-50 - ext_len:-50].decode("utf-8", errors="replace")

    if ext_len == 0 and not raw_ext:
        authoritative_ext = ""
    else:
        _, resolved_ext = resolve_recovered_name(filename or f"file{raw_ext}.nsm", raw_ext)
        authoritative_ext = "" if (not raw_ext and resolved_ext == ".bin") else resolved_ext
    cat = classify_extension(authoritative_ext) if authoritative_ext else "other"

    info.harr_valid = True
    info.orig_ext = authoritative_ext
    info.orig_size = orig_size
    info.enc_len = enc_len
    info.enc_param = enc_param
    info.version = ver
    info.nonce_hex = nonce.hex()
    info.category = cat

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
    elif cat == "exe":
        info.recoverable = False
        info.recover_reason = (
            f"실행파일({authoritative_ext}) — PyInstaller/SFX 내장 아카이브 존재 시에만 구출 가능"
        )
    elif cat in ("video", "audio", "archive", "office", "hwp", "subtitle", "text", "image", "heic", "iso", "nintendo", "pdf"):
        info.recoverable = True
        info.recover_reason = f"평문 {orig_size - enc_len:,}B 생존 — {cat} 복구 엔진 지원"
    else:
        info.recoverable = False
        info.recover_reason = f"지원되지 않는 확장자({authoritative_ext or 'unknown'}) — 평문 {orig_size - enc_len:,}B"

    return info


_KNOWN_PLAINTEXT_SIGS = (
    b"%PDF", b"PK\x03\x04", b"moov", b"mdat", b"ftyp",
    b"\x1f\x43\xb6\x75", b"00dc", b"01wb", b"fLaC", b"Rar!", b"7z\xbc\xaf",
    b"HFS0", b"PFS0", b"BEA01", b"NSR02", b"NSR03", b"koly", b"{\\rtf", b"EGGA",
)


def parse_harr_footer_file(path: str | os.PathLike, known_size: int | None = None) -> HarrInfo:
    """Read tail of local .nsm file cleanly and guard against HARR v0x17 <1MB full-cipher files."""
    sz = known_size if known_size is not None else os.path.getsize(path)
    if sz < 42:
        return parse_harr_footer_bytes(b"", sz, os.path.basename(str(path)))
    read_n = min(sz, 128)
    with open(path, "rb") as f:
        f.seek(sz - read_n)
        tail = f.read(read_n)
        info = parse_harr_footer_bytes(tail, sz, os.path.basename(str(path)))
        if (
            info.harr_valid
            and info.recoverable
            and info.version == 0x17
            and info.enc_param >= 4
            and info.orig_size < info.enc_len * info.enc_param
        ):
            probe_len = min(4096, max(0, info.orig_size - info.enc_len))
            if probe_len >= 512:
                f.seek(info.enc_len)
                sample = f.read(probe_len)
                ent = shannon_entropy(sample)
                if ent >= 7.90 and sample.count(0) < 40 and not any(sig in sample[:256] for sig in _KNOWN_PLAINTEXT_SIGS):
                    info.recoverable = False
                    info.recover_reason = (
                        f"HARR v0x17 전구간 암호화 파일 (크기 {info.orig_size:,}B < {info.enc_len * info.enc_param:,}B, 평문 0B, ent={ent:.2f})"
                    )
        if info.harr_valid and info.category == "exe" and info.orig_size > info.enc_len:
            try:
                from .engines.exe_engine import probe_exe_salvage_kind
                kind = probe_exe_salvage_kind(str(path), info.orig_size, info.enc_len)
                if kind:
                    info.recoverable = True
                    info.recover_reason = f"내장 아카이브({kind}) 감지 — exe 복구 엔진 지원"
            except Exception:
                pass
    return info
