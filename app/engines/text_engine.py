"""Subtitle & plaintext recovery engine (.srt, .smi, .ass, .ssa, .vtt, .txt, .csv, .m3u, etc.)."""
from __future__ import annotations

import os
import re
from typing import Callable

from app.harr import JobCancelledError, UnrecoverableFormatError, shannon_entropy

_SAMI_HEAD = (
    "<SAMI>\n"
    "<HEAD>\n"
    "<TITLE>Recovered</TITLE>\n"
    '<STYLE TYPE="text/css"><!-- P { font-family: "맑은 고딕", sans-serif; } --></STYLE>\n'
    "</HEAD>\n"
    "<BODY>\n"
)

_ASS_HEAD = (
    "[Script Info]\n"
    "ScriptType: v4.00+\n"
    "WrapStyle: 0\n"
    "PlayResX: 1280\n"
    "PlayResY: 720\n\n"
    "[V4+ Styles]\n"
    "Format: Name, Fontname, Fontsize, PrimaryColour, SecondaryColour, OutlineColour, BackColour, "
    "Bold, Italic, Underline, StrikeOut, ScaleX, ScaleY, Spacing, Angle, BorderStyle, Outline, Shadow, "
    "Alignment, MarginL, MarginR, MarginV, Encoding\n"
    "Style: Default,맑은 고딕,48,&H00FFFFFF,&H000000FF,&H00000000,&H64000000,0,0,0,0,100,100,0,0,1,2,1,2,10,10,18,1\n\n"
    "[Events]\n"
    "Format: Layer, Start, End, Style, Name, MarginL, MarginR, MarginV, Effect, Text\n"
)


def _check_cancel(cancel_check: Callable[[], bool] | None) -> None:
    if cancel_check and cancel_check():
        raise JobCancelledError("작업이 사용자에 의해 취소되었습니다.")


def _printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    good = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
    return good / len(text)


def _decode_text_smart(tail: bytes) -> tuple[str, str]:
    """Decode tail bytes past enc_len cleanly across UTF-8 / UTF-16 / CP949 with boundary-byte resync."""
    if not tail:
        raise UnrecoverableFormatError("복구할 텍스트 바이트가 비어 있습니다.")

    # Check UTF-16LE/BE if NUL cadence is high
    null_even = tail[0::2].count(0)
    null_odd = tail[1::2].count(0)
    n = len(tail)
    if n >= 8 and (null_odd > n * 0.25 or null_even > n * 0.25):
        enc_pref = "utf-16-le" if null_odd >= null_even else "utf-16-be"
        for skip in (0, 1):
            sub = tail[skip:]
            if len(sub) & 1:
                sub = sub[:-1]
            try:
                txt = sub.decode(enc_pref)
                if _printable_ratio(txt) >= 0.70:
                    return txt.lstrip("\ufeff"), enc_pref
            except UnicodeDecodeError:
                pass

    # Try strict UTF-8 then CP949 across 0..3 byte boundary cuts (enc_len splitting a multi-byte char)
    for enc in ("utf-8-sig", "cp949"):
        for skip in range(0, min(4, n)):
            try:
                txt = tail[skip:].decode(enc)
                if _printable_ratio(txt) >= 0.70:
                    return txt, enc
            except UnicodeDecodeError:
                continue

    # Last chance if high-entropy isn't cipher noise (e.g. a few corrupted bytes near boundary)
    ent = shannon_entropy(tail[:min(n, 65536)])
    if ent < 7.90:
        for enc in ("utf-8", "cp949"):
            txt = tail.decode(enc, errors="ignore")
            if len(txt) >= 8 and _printable_ratio(txt) >= 0.75:
                return txt, f"{enc}-lossy"

    raise UnrecoverableFormatError(
        f"암호화/손상 데이터(entropy={ent:.2f})로 유효한 텍스트 인코딩을 복구할 수 없습니다."
    )


def recover_and_verify_text(
    src_nsm_path: str,
    out_path: str,
    orig_size: int,
    enc_len: int,
    orig_ext: str,
    cancel_check: Callable[[], bool] | None = None,
) -> tuple[str, dict]:
    """Recover encrypted subtitle/text files (.srt/.smi/.ass/.vtt/.txt/.csv/.m3u) and verify integrity."""
    _check_cancel(cancel_check)
    ext = orig_ext.lower()
    if orig_size <= enc_len:
        raise UnrecoverableFormatError(f"텍스트 데이터가 암호화 길이({enc_len}B) 내부에 완전히 잠겨 있습니다.")

    read_len = min(orig_size - enc_len, 32 * 1024 * 1024)
    with open(src_nsm_path, "rb") as src:
        src.seek(enc_len)
        tail = src.read(read_len)

    ent = shannon_entropy(tail[:min(len(tail), 65536)])
    decoded, enc_used = _decode_text_smart(tail)
    if ent >= 7.90 and _printable_ratio(decoded) < 0.70:
        raise UnrecoverableFormatError(f"고엔트로피 암호화 텍스트(entropy={ent:.2f})로 복구 불가입니다.")

    # Normalize CRLF -> LF temporarily for structural alignment, strip trailing NULs
    norm = decoded.replace("\x00", "").replace("\r\n", "\n").replace("\r", "\n")

    if ext == ".srt":
        m = re.search(r"(?:^|\n)(\d+\n\d{2}:\d{2}:\d{2}[,\.]\d{3}\s*-->[^\n]*\n)", norm)
        if not m:
            raise UnrecoverableFormatError(".srt 타임코드 큐 블록을 찾을 수 없습니다.")
        out_text = norm[m.start(1):].lstrip("\n")
        if "-->" not in out_text:
            raise UnrecoverableFormatError(".srt 유효 타임코드가 부족합니다.")
    elif ext == ".smi":
        m_sync = re.search(r"<SYNC\s+Start\s*=\s*\d+", norm, re.IGNORECASE)
        if not m_sync:
            raise UnrecoverableFormatError(".smi <SYNC Start=...> 자막 태그를 찾을 수 없습니다.")
        if "<sami" in norm.lower() and "<body" in norm.lower():
            out_text = norm
        else:
            body_part = norm[m_sync.start():].rstrip()
            out_text = _SAMI_HEAD + body_part + ("\n" if not body_part.endswith("\n") else "")
        if "</body>" not in out_text.lower():
            out_text += "</BODY>\n"
        if "</sami>" not in out_text.lower():
            out_text += "</SAMI>\n"
    elif ext in (".ass", ".ssa"):
        if "[Events]" in norm and "Dialogue:" in norm:
            out_text = norm
        else:
            m_dlg = re.search(r"^Dialogue:\s*", norm, re.MULTILINE)
            if not m_dlg:
                raise UnrecoverableFormatError(f"{ext} Dialogue 라인을 찾을 수 없습니다.")
            out_text = _ASS_HEAD + norm[m_dlg.start():]
    elif ext == ".vtt":
        if norm.lstrip().startswith("WEBVTT"):
            out_text = norm
        else:
            m_cue = re.search(r"(?:^|\n)((?:\d+\n)?\d{2}:\d{2}[:\.]\d{2,3}[^\n]*-->)", norm)
            if not m_cue:
                raise UnrecoverableFormatError(".vtt 타임코드 블록을 찾을 수 없습니다.")
            out_text = "WEBVTT\n\n" + norm[m_cue.start(1):]
    elif ext == ".rtf":
        if norm.lstrip().startswith("{\\rtf"):
            out_text = norm
        else:
            m_rtf = re.search(r"\\(?:pard|par|sect|fs\d+|f\d+|u-?\d+|'[0-9a-fA-F]{2}|[a-z]{2,12}\b)", norm)
            if not m_rtf:
                raise UnrecoverableFormatError(".rtf 제어어(\\\\par/\\\\pard 등)를 찾을 수 없습니다.")
            body = norm[m_rtf.start():]
            out_text = (
                "{\\rtf1\\ansi\\ansicpg949\\deff0"
                "{\\fonttbl{\\f0\\fnil\\fcharset129 Malgun Gothic;}}"
                "\\viewkind4\\uc1\\pard " + body
            )
        # Balance unescaped braces cleanly so Word / WordPad / TextEdit opens without syntax errors
        depth = 0
        balanced = []
        i_ch = 0
        n_ch = len(out_text)
        while i_ch < n_ch:
            ch = out_text[i_ch]
            if ch == "\\" and i_ch + 1 < n_ch:
                balanced.append(out_text[i_ch : i_ch + 2])
                i_ch += 2
                continue
            if ch == "{":
                depth += 1
                balanced.append(ch)
            elif ch == "}":
                if depth > 1:
                    depth -= 1
                    balanced.append(ch)
                elif depth == 1 and i_ch >= n_ch - 4:
                    depth -= 1
                    balanced.append(ch)
                # Drop unmatched extra closing brace in the middle of carved body
            else:
                balanced.append(ch)
            i_ch += 1
        if depth > 0:
            balanced.append("}" * depth)
        out_text = "".join(balanced)
    elif ext in (".mht", ".mhtml"):
        if "MIME-Version:" in norm[:512] and "Content-Type:" in norm[:1024]:
            out_text = norm
        else:
            m_b = re.search(r"^--([A-Za-z0-9_=\.\-]{6,70})\s*$", norm, re.MULTILINE)
            if m_b:
                boundary = m_b.group(1)
                out_text = (
                    "MIME-Version: 1.0\n"
                    f'Content-Type: multipart/related; boundary="{boundary}"\n\n'
                    + norm[m_b.start():]
                )
            else:
                m_h = re.search(r"<(?:html|body|div|table|p)\b", norm, re.IGNORECASE)
                out_text = norm[m_h.start():] if m_h else norm
    elif ext in (".html", ".htm"):
        low_n = norm.lower()
        if "<html" in low_n[:2048] or "<!doctype" in low_n[:2048]:
            out_text = norm
        else:
            m_tag = re.search(r"<[a-zA-Z!][a-zA-Z0-9]*[\s>]", norm)
            body = norm[m_tag.start():] if m_tag else norm
            out_text = '<!DOCTYPE html><html><head><meta charset="utf-8"></head><body>\n' + body
            if "</body>" not in out_text.lower():
                out_text += "\n</body></html>\n"
    elif ext == ".moti":
        if norm.lstrip().startswith("<?xml") or norm.lstrip().startswith("<ozml"):
            out_text = norm
        else:
            m_tag = re.search(r"<[A-Za-z_][A-Za-z0-9_:-]*[\s>]", norm)
            body = norm[m_tag.start():] if m_tag else norm
            out_text = '<?xml version="1.0" encoding="UTF-8"?>\n<ozml version="5.0">\n' + body
            if "</ozml>" not in out_text.lower():
                out_text += "\n</ozml>\n"
    else:
        # Generic plaintext (.txt, .csv, .md, .m3u, .m3u8, .nfo, .ini, .json, .xml, .yaml, .yml, .log, .js, .css, .reg, .cfg, .py)
        # Trim incomplete partial first line only if enc_len > 0 and multi-line content follows cleanly
        lines = norm.split("\n")
        if enc_len > 0 and len(lines) > 1 and ext not in (".json", ".xml"):
            first = lines[0]
            # Drop only clearly broken leading fragment (short or control-heavy); keep readable lines
            if len(first) == 0 or _printable_ratio(first) < 0.80:
                lines = lines[1:]
        out_text = "\n".join(lines).strip("\n") + "\n"

    if len(out_text.strip()) < 2 or _printable_ratio(out_text) < 0.70:
        raise UnrecoverableFormatError("추출된 텍스트 내용이 너무 적거나 손상되었습니다.")

    with open(out_path, "w", encoding="utf-8") as dst:
        dst.write(out_text)

    # Re-read check
    with open(out_path, "r", encoding="utf-8") as vf:
        ver = vf.read()
    if len(ver.strip()) < 2:
        raise RuntimeError("Recovered text file verification failed (empty output)")

    line_cnt = ver.count("\n") + 1
    detail = f"Text OK ({enc_used} -> utf-8): {line_cnt} lines, {len(ver)} chars"
    return f"text_decode_{enc_used}({ext})", {
        "ok": True,
        "encoding": enc_used,
        "lines": line_cnt,
        "detail": detail,
    }
