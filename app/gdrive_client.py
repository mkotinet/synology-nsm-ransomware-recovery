"""Google Drive client powered by rclone OAuth config + Drive REST v3 (Personal & Shared Drives)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import configparser
from datetime import datetime, timezone
import hashlib
import json
import math
import os
import re
import subprocess
import threading
import time
from collections import Counter
from pathlib import Path
from typing import Callable

import requests

from app.config import RCLONE_BIN, RCLONE_CONF, get_kst_now_str
from app.db import Database
from app.harr import (
    HarrInfo,
    JobCancelledError,
    NON_JPEG_IMAGE_EXTS,
    classify_extension,
    parse_harr_footer_bytes,
    resolve_recovered_name,
)


class RateLimitCooldownError(RuntimeError):
    """Raised when Google Drive API hits per-minute/daily quota and enters safe cooldown."""


class GoogleDriveClient:
    """Thread-safe Google Drive API + rclone token manager with 65s minute-quota circuit breaker."""

    DRIVE_API = "https://www.googleapis.com/drive/v3"
    UPLOAD_API = "https://www.googleapis.com/upload/drive/v3/files"

    def __init__(self, db: Database, conf_path: Path | None = None):
        self.db = db
        self.conf_path = conf_path or RCLONE_CONF
        self._lock = threading.Lock()
        self._rate_lock = threading.Lock()
        self._last_refresh_ts = 0.0
        self._last_req_ts = 0.0
        self._cooldown_until_ts = 0.0
        self._cooldown_reason = ""
        self._cfg_cache_mtime: int = -1
        self._cfg_cache_val: dict | None = None
        self._session_local = threading.local()

    def _get_session(self) -> requests.Session:
        sess = getattr(self._session_local, "session", None)
        if sess is None:
            sess = requests.Session()
            sess.headers.update({"User-Agent": "rclone/v1.73.2"})
            self._session_local.session = sess
        return sess

    def get_config_status(self) -> dict:
        """Inspect rclone.conf safely with mtime caching, without returning any secret tokens."""
        cd_rem = max(0, int(self._cooldown_until_ts - time.time()))
        cd_reason = self._cooldown_reason if cd_rem > 0 else ""

        if not self.conf_path.is_file():
            return {
                "configured": False,
                "remotes": [],
                "has_custom_client_id": False,
                "cooldown_remaining_sec": cd_rem,
                "cooldown_reason": cd_reason,
            }

        try:
            mtime_ns = self.conf_path.stat().st_mtime_ns
        except OSError:
            mtime_ns = -1

        if self._cfg_cache_val is not None and mtime_ns == self._cfg_cache_mtime:
            return {
                **self._cfg_cache_val,
                "cooldown_remaining_sec": cd_rem,
                "cooldown_reason": cd_reason,
            }

        cp = configparser.ConfigParser(interpolation=None)
        cp.optionxform = str
        try:
            cp.read(str(self.conf_path), encoding="utf-8")
        except Exception as e:
            return {"configured": False, "error": str(e), "remotes": []}

        drive_remotes = []
        has_custom_cid = False
        for sec in cp.sections():
            if cp[sec].get("type") == "drive":
                cid = (cp[sec].get("client_id") or "").strip()
                if cid and not cid.startswith("202264815644"):
                    has_custom_cid = True
                drive_remotes.append({
                    "name": sec,
                    "team_drive": cp[sec].get("team_drive", ""),
                    "has_custom_client_id": bool(cid),
                })

        base_cfg = {
            "configured": bool(drive_remotes),
            "remotes": drive_remotes,
            "has_custom_client_id": has_custom_cid,
        }
        self._cfg_cache_mtime = mtime_ns
        self._cfg_cache_val = base_cfg
        return {
            **base_cfg,
            "cooldown_remaining_sec": cd_rem,
            "cooldown_reason": cd_reason,
        }

    def update_custom_oauth_client(self, client_id: str, client_secret: str) -> dict:
        """Update custom Google OAuth client_id & client_secret in rclone.conf safely with backup."""
        cid = client_id.strip()
        csec = client_secret.strip()
        if not cid or not csec:
            raise ValueError("client_id와 client_secret을 모두 입력해야 합니다.")
        if not self.conf_path.is_file():
            raise FileNotFoundError(f"rclone 설정 파일을 찾을 수 없습니다: {self.conf_path}")

        with self._lock:
            import shutil as _shutil
            bak_path = Path(str(self.conf_path) + ".bak")
            _shutil.copy2(self.conf_path, bak_path)
            os.chmod(bak_path, 0o600)

            cp = configparser.ConfigParser(interpolation=None)
            cp.optionxform = str
            cp.read(str(self.conf_path), encoding="utf-8")
            updated = 0
            for sec in cp.sections():
                if cp[sec].get("type") == "drive":
                    cp[sec]["client_id"] = cid
                    cp[sec]["client_secret"] = csec
                    updated += 1
            if updated == 0:
                raise ValueError("rclone.conf에 Google Drive 리모트가 없습니다.")
            tmp = Path(str(self.conf_path) + ".tmp")
            with open(tmp, "w", encoding="utf-8") as f:
                cp.write(f)
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.conf_path)
            self._last_refresh_ts = 0.0
            self._cfg_cache_mtime = -1
            self._cfg_cache_val = None
        return {"updated_remotes": updated, "backup": str(bak_path)}

    @staticmethod
    def _token_expiry_remaining_sec(tok: dict) -> float:
        """Parse RFC3339 token expiry (including Go 9-digit nanoseconds) and return seconds remaining."""
        exp = str(tok.get("expiry") or "").strip()
        if not exp:
            return -1.0
        # Trim sub-second precision to 6 digits for Python <3.11 compatibility and normalize trailing Z
        exp_norm = re.sub(r"\.(\d{6})\d+", r".\1", exp)
        if exp_norm.endswith("Z"):
            exp_norm = exp_norm[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(exp_norm)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.timestamp() - time.time()
        except Exception:
            return -1.0

    def _get_access_token(self, force_refresh: bool = False) -> str:
        """Read valid access_token from rclone.conf using expiry check first, invoking fast rclone refresh only when expired."""
        with self._lock:
            if not self.conf_path.is_file():
                raise RuntimeError(f"rclone.conf 없음: {self.conf_path}")

            cp = configparser.ConfigParser(interpolation=None)
            cp.optionxform = str
            cp.read(str(self.conf_path), encoding="utf-8")
            sec_name = next((s for s in ("gdrive_personal", "gdrive_shared") if s in cp), None)
            if not sec_name:
                sec_name = next((s for s in cp.sections() if cp[s].get("type") == "drive"), None)
            if not sec_name:
                raise RuntimeError("rclone.conf에 Google Drive 섹션이 없습니다.")

            need_refresh = force_refresh
            if not need_refresh:
                try:
                    tok = json.loads(cp[sec_name].get("token", "{}"))
                    if not tok.get("access_token"):
                        need_refresh = True
                    else:
                        rem_sec = self._token_expiry_remaining_sec(tok)
                        if rem_sec >= 120.0:
                            # Token is provably valid in rclone.conf -> avoid 30s subprocess stall on cold start!
                            self._last_refresh_ts = time.time()
                            return tok["access_token"]
                        elif rem_sec >= 0.0:
                            need_refresh = True
                        elif time.time() - self._last_refresh_ts > 2400:
                            need_refresh = True
                except Exception:
                    need_refresh = True

            if need_refresh:
                cmd = [
                    RCLONE_BIN, "about", f"{sec_name}:",
                    "--config", str(self.conf_path),
                    "--retries", "1",
                    "--low-level-retries", "1",
                    "--timeout", "10s",
                    "--contimeout", "8s",
                ]
                try:
                    subprocess.run(cmd, capture_output=True, text=True, timeout=18)
                    cp.read(str(self.conf_path), encoding="utf-8")
                    self._last_refresh_ts = time.time()
                except (FileNotFoundError, subprocess.TimeoutExpired):
                    self._last_refresh_ts = time.time()

            tok_raw = cp[sec_name].get("token", "{}")
            tok = json.loads(tok_raw)
            token = tok.get("access_token", "")
            if not token:
                raise RuntimeError("Google Drive OAuth access_token을 얻을 수 없습니다.")
            return token

    def _effective_tps_limit(self) -> float:
        settings = self.db.get_settings()
        raw_tps = float(settings.get("gdrive_tps_limit", 1.2) or 1.2)
        has_custom = bool(self.get_config_status().get("has_custom_client_id"))
        if has_custom and raw_tps <= 1.5:
            return 8.0
        return max(0.3, min(20.0, raw_tps))

    @staticmethod
    def _sleep_cancelable(sec: float, cancel_event: threading.Event | None = None) -> None:
        if sec <= 0:
            return
        if cancel_event is not None:
            if cancel_event.wait(timeout=sec):
                raise JobCancelledError("사용자에 의해 작업이 취소되었습니다.")
        else:
            time.sleep(sec)

    @staticmethod
    def _shannon_entropy(data: bytes) -> float:
        if not data:
            return 0.0
        n = len(data)
        counts = Counter(data)
        ent = 0.0
        for c in counts.values():
            p = c / n
            ent -= p * math.log2(p)
        return ent

    def _throttle(self, cancel_event: threading.Event | None = None) -> None:
        if cancel_event is not None and cancel_event.is_set():
            raise JobCancelledError("사용자에 의해 작업이 취소되었습니다.")
        tps = self._effective_tps_limit()
        min_gap = 1.0 / tps
        wait_for = 0.0
        with self._rate_lock:
            now = time.time()
            if self._cooldown_until_ts > now:
                wait_s = int(self._cooldown_until_ts - now)
                raise RateLimitCooldownError(
                    f"Google Drive API 쿼터 보호 대기 중 ({wait_s}초 남음: {self._cooldown_reason})"
                )
            target_ts = max(now, self._last_req_ts + min_gap)
            wait_for = target_ts - now
            self._last_req_ts = target_ts
        if wait_for > 0:
            self._sleep_cancelable(wait_for, cancel_event)

    def _request(
        self,
        method: str,
        url: str,
        *,
        params: dict | None = None,
        headers: dict | None = None,
        json_body: dict | None = None,
        data=None,
        stream: bool = False,
        timeout: int = 45,
        auto_wait_cooldown: bool = False,
        cancel_event: threading.Event | None = None,
    ) -> requests.Response:
        """Execute Google API HTTP call with 401 refresh, 5xx retry, 403/429 cooldown & cancel_event."""
        last_err: Exception | None = None
        for attempt in range(5):
            if cancel_event is not None and cancel_event.is_set():
                raise JobCancelledError("사용자에 의해 작업이 취소되었습니다.")
            try:
                self._throttle(cancel_event=cancel_event)
            except RateLimitCooldownError:
                if auto_wait_cooldown:
                    sleep_s = max(1.0, self._cooldown_until_ts - time.time() + 1.0)
                    self._sleep_cancelable(min(sleep_s, 90.0), cancel_event)
                else:
                    raise

            token = self._get_access_token(force_refresh=(attempt == 1))
            hdrs = {"Authorization": f"Bearer {token}"}
            if headers:
                hdrs.update(headers)

            try:
                resp = self._get_session().request(
                    method,
                    url,
                    params=params,
                    headers=hdrs,
                    json=json_body,
                    data=data,
                    stream=stream,
                    timeout=timeout,
                )
            except requests.exceptions.RequestException as rexc:
                last_err = rexc
                if attempt < 4:
                    self._sleep_cancelable(min(12.0, 2.0 * (attempt + 1)), cancel_event)
                    continue
                raise

            if resp.status_code == 401 and attempt == 0:
                self._get_access_token(force_refresh=True)
                continue

            if resp.status_code in (500, 502, 503, 504):
                last_err = requests.HTTPError(f"HTTP {resp.status_code} transient error", response=resp)
                if attempt < 4:
                    self._sleep_cancelable(min(15.0, 2.0 * (2 ** attempt)), cancel_event)
                    continue
                resp.raise_for_status()

            if resp.status_code in (403, 429):
                body_text = resp.text[:400] if not stream else ""
                is_minute_quota = "Queries" in body_text or "Requests per minute" in body_text or resp.status_code == 429
                wait_sec = 65 if is_minute_quota else (15 * (2 ** attempt))
                self._cooldown_until_ts = time.time() + wait_sec
                self._cooldown_reason = (
                    "공용 OAuth 분당 요청 한도 초과(65초 쿨다운)" if is_minute_quota else f"Google API {resp.status_code}"
                )
                if auto_wait_cooldown and attempt < 3:
                    self._sleep_cancelable(wait_sec, cancel_event)
                    continue
                raise RateLimitCooldownError(
                    f"Google API {resp.status_code} 제한 — {wait_sec}초 대기 필요: {body_text[:180]}"
                )

            resp.raise_for_status()
            return resp
        if last_err is not None:
            raise last_err
        raise RuntimeError("Google Drive API 요청 재시도 한도 초과")

    def get_account_and_drives(self) -> dict:
        """Fetch logged-in Google Drive user profile, storage quota, and all Shared Drives."""
        about = self._request(
            "GET",
            f"{self.DRIVE_API}/about",
            params={"fields": "user(displayName,emailAddress),storageQuota"},
        ).json()

        drives_res = self._request(
            "GET",
            f"{self.DRIVE_API}/drives",
            params={"pageSize": "50", "fields": "drives(id,name)"},
        ).json()

        shared_drives = drives_res.get("drives", [])
        return {
            "user": about.get("user", {}),
            "quota": about.get("storageQuota", {}),
            "drives": [
                {"id": "", "name": f"내 드라이브 ({about.get('user', {}).get('emailAddress', 'plex001')})", "type": "personal"},
                *[{"id": d["id"], "name": f"공유드라이브: {d['name']}", "type": "shared"} for d in shared_drives],
            ],
        }

    def list_folders(self, drive_id: str = "", parent_id: str = "root") -> list[dict]:
        """List direct child folders inside Personal Drive or a Shared Drive."""
        if drive_id and (not parent_id or parent_id == "root"):
            pid = drive_id
        else:
            pid = parent_id or "root"
        q = f"'{pid}' in parents and mimeType = 'application/vnd.google-apps.folder' and trashed = false"
        params = {
            "q": q,
            "pageSize": "200",
            "orderBy": "name",
            "includeItemsFromAllDrives": "true",
            "supportsAllDrives": "true",
            "fields": "files(id,name,parents,modifiedTime)",
        }
        if drive_id:
            params["corpora"] = "drive"
            params["driveId"] = drive_id
        else:
            params["corpora"] = "user"
        res = self._request("GET", f"{self.DRIVE_API}/files", params=params).json()
        return res.get("files", [])

    def resolve_folder_path(self, folder_id: str, cache_ttl_sec: int = 86400) -> str:
        """Resolve human-readable folder path using SQLite persistent cache."""
        if not folder_id:
            return "/"
        parts = []
        cur = folder_id
        seen = set()
        now = time.time()
        while cur and cur not in seen and len(parts) < 10:
            seen.add(cur)
            cached = self.db.get_cached_folder(cur)
            if cached and (now - cached["updated_ts"] < cache_ttl_sec):
                if cached["full_path"]:
                    prefix = cached["full_path"].rstrip("/")
                    return prefix + ("/" + "/".join(reversed(parts)) if parts else "")
            try:
                meta = self._request(
                    "GET",
                    f"{self.DRIVE_API}/files/{cur}",
                    params={"supportsAllDrives": "true", "fields": "id,name,parents"},
                    auto_wait_cooldown=True,
                ).json()
            except Exception:
                parts.append(cur)
                break
            name = meta.get("name", cur)
            parents = meta.get("parents") or []
            if not parents:
                # Reached My Drive or Shared Drive root
                self.db.set_cached_folder(cur, name, "", name, now)
                parts.append(name)
                break
            parts.append(name)
            pid = parents[0]
            # Cache leaf increment lazily after full chain resolves
            cur = pid

        full = "/".join(reversed(parts))
        if folder_id and parts:
            self.db.set_cached_folder(folder_id, parts[0], "", full, now)
        return full

    def _range_get(
        self,
        file_id: str,
        start: int,
        end: int,
        *,
        cancel_event: threading.Event | None = None,
    ) -> bytes:
        """Fetch an inclusive byte range from a Drive file safely."""
        if start < 0 or end < start:
            return b""
        resp = self._request(
            "GET",
            f"{self.DRIVE_API}/files/{file_id}",
            params={"alt": "media", "supportsAllDrives": "true"},
            headers={"Range": f"bytes={start}-{end}"},
            auto_wait_cooldown=True,
            cancel_event=cancel_event,
        )
        return resp.content

    def peek_harr_footer(
        self,
        file_id: str,
        file_size: int,
        filename: str,
        *,
        cancel_event: threading.Event | None = None,
    ) -> HarrInfo:
        """Use HTTP Range header to inspect ONLY the last 128 bytes of a remote Drive file."""
        if file_size < 50:
            return parse_harr_footer_bytes(b"", file_size, filename)
        start = max(0, file_size - 128)
        content = self._range_get(file_id, start, file_size - 1, cancel_event=cancel_event)
        return parse_harr_footer_bytes(content, file_size, filename)

    def probe_footerless_magic(
        self,
        file_id: str,
        file_size: int,
        *,
        cancel_event: threading.Event | None = None,
    ) -> tuple[bool, str]:
        """Lightweight 16KB head + 16KB tail Range probe for footerless .nsm files before full download."""
        if file_size < 512:
            return False, "푸터 누락 소형 파일(<512B)"
        try:
            head = self._range_get(file_id, 0, min(file_size - 1, 16383), cancel_event=cancel_event)
        except JobCancelledError:
            raise
        except Exception:
            return True, "사전 프로브 생략(다운로드 후 판정)"

        # Byte-0 intact file magic (not encrypted at all)
        intact_magics = (
            b"\x1a\x45\xdf\xa3",  # MKV
            b"RIFF",               # AVI / WAV
            b"%PDF-",              # PDF
            b"PK\x03\x04",         # ZIP / Office / APK / EPUB
            b"fLaC",               # FLAC
            b"ID3",                # MP3
            b"\xff\xd8\xff",       # JPEG
            b"\x89PNG\r\n\x1a\n",  # PNG
            b"Rar!",               # RAR
            b"7z\xbc\xaf\x27\x1c", # 7z
            b"\xd0\xcf\x11\xe0",   # OLE2
            b"{\\rtf",             # RTF
            b"PFS0",               # NSP
            b"HFS0",               # XCI
            b"\x30\x26\xb2\x75",   # WMV/ASF
        )
        if (len(head) >= 12 and head[4:8] == b"ftyp") or any(head.startswith(m) for m in intact_magics):
            return True, "바이트0 무손상 매직 감지"

        tail_start = max(0, file_size - 16384)
        try:
            tail = self._range_get(file_id, tail_start, file_size - 1, cancel_event=cancel_event) if tail_start > 0 else b""
        except JobCancelledError:
            raise
        except Exception:
            tail = b""

        mid_probe = b""
        if file_size >= 512 * 1024 * 1024:
            try:
                mid_probe = self._range_get(file_id, 262144, min(file_size - 1, 262144 + 16383), cancel_event=cancel_event)
            except JobCancelledError:
                raise
            except Exception:
                mid_probe = b""

        haystack = head[4096:] + mid_probe + tail
        markers = (
            b"moov", b"mdat", b"mvhd", b"PK\x05\x06", b"PK\x01\x02",
            b"%%EOF", b"endobj", b"fLaC", b"koly", b"EFI PART",
            b"HFS0", b"idx1", b"\x1f\x43\xb6\x75", b"PFS0",
        )
        if any(m in haystack for m in markers):
            return True, "푸터 누락 .nsm 내부 포맷 시그니처 감지"
        # Check MP3 sync frames or printable UTF-8 text past 4KB
        post4k = head[4096:8192]
        if len(post4k) >= 256:
            printable = sum(1 for b in post4k if b in (9, 10, 13) or 32 <= b <= 126 or b >= 0x80)
            if printable / len(post4k) > 0.90 and self._shannon_entropy(post4k) < 6.8:
                return True, "푸터 누락 .nsm 텍스트/자막 평문 감지"
        return False, "푸터 누락 .nsm 사전 프로브: 복구 가능한 포맷 시그니처 미검출(전체 암호화 추정)"

    def preprobe_gdrive_recoverable(
        self,
        file_id: str,
        file_size: int,
        harr: HarrInfo,
        *,
        cancel_event: threading.Event | None = None,
    ) -> tuple[bool, str]:
        """Track 1 & Track 3: Fast Range pre-probe to avoid downloading guaranteed-unrecoverable GDrive files."""
        ext = (harr.orig_ext or "").lower()
        orig_sz = harr.orig_size if harr.orig_size > 0 else max(0, file_size - 54)
        enc_len = harr.enc_len

        if ext == ".dwg":
            return False, "AutoCAD DWG 파일은 선두 헤더/테이블 암호화로 복구 불가"

        # 1) Nintendo Switch large NSP/NSZ (>100MB): reject early if first NCA starts inside encrypted region
        if ext in (".nsp", ".nsz") and file_size > 100 * 1024 * 1024 and enc_len > 0 and orig_sz > enc_len + 4096:
            try:
                head_after = self._range_get(
                    file_id, enc_len, min(orig_sz - 1, enc_len + 65535), cancel_event=cancel_event
                )
                tail_chunk = self._range_get(
                    file_id, max(enc_len, orig_sz - 65536), orig_sz - 1, cancel_event=cancel_event
                )
            except JobCancelledError:
                raise
            except Exception:
                return True, "NSP 사전 프로브 생략"
            head_markers = (b"PFS0", b"Root-CA00000003", b"<ContentMeta", b"<?xml", b"NCA3", b"NCZSECTN")
            if enc_len >= 262144:
                if not any(m in head_after for m in head_markers):
                    return False, f"대용량 NSP({file_size / (1024**3):.2f}GB) 선두 256KB 구간에 PFS0·첫 NCA 헤더가 암호화되어 복구 불가"
            else:
                if not any(m in head_after for m in head_markers) and not any(
                    m in tail_chunk for m in (b"<ContentMeta", b"Root-CA00000003")
                ):
                    return False, f"대용량 NSP({file_size / (1024**3):.2f}GB) 메타데이터/NCA 경계 미검출(첫 NCA 암호화)"

        # 2) HARR v0x17 < 1MB full-cipher check (format-specific zero-false-positive guard)
        if harr.version == 0x17 and 0 < orig_sz < 1048576 and enc_len > 0 and orig_sz > enc_len + 2048:
            try:
                post_enc = self._range_get(
                    file_id, enc_len, min(orig_sz - 1, enc_len + 4095), cancel_event=cancel_event
                )
                tail_4k = self._range_get(
                    file_id, max(enc_len, orig_sz - 4096), orig_sz - 1, cancel_event=cancel_event
                )
            except JobCancelledError:
                raise
            except Exception:
                return True, "v0x17 프로브 생략"

            ent_post = self._shannon_entropy(post_enc)
            ent_tail = self._shannon_entropy(tail_4k)
            zip_exts = {
                ".zip", ".docx", ".xlsx", ".pptx", ".xlsm", ".xlsb", ".docm", ".pptm",
                ".ppsx", ".apk", ".epub", ".cbz", ".odt", ".ods", ".odp", ".hwpx",
            }
            if ext in zip_exts and ent_tail >= 7.90 and (b"PK\x05\x06" not in tail_4k and b"PK\x01\x02" not in tail_4k):
                return False, f"HARR v0x17 소형 파일(<1MB) 전체 암호화 감지(EOCD 부재, entropy={ent_tail:.2f})"
            if ext == ".pdf" and ent_post >= 7.90 and ent_tail >= 7.90 and not any(
                m in tail_4k for m in (b"%%EOF", b"endobj", b"xref", b"startxref")
            ):
                return False, f"HARR v0x17 소형 PDF 전체 암호화 감지(entropy={ent_tail:.2f})"
            if harr.category in ("text", "subtitle") and ent_post >= 7.80:
                return False, f"HARR v0x17 소형 텍스트/자막 전체 암호화 감지(entropy={ent_post:.2f})"
            if ext in (".hwp", ".doc", ".xls", ".ppt") and ent_post >= 7.92 and ent_tail >= 7.92:
                return False, f"HARR v0x17 소형 OLE2/HWP 전체 암호화 감지(entropy={ent_post:.2f})"

        return True, "preprobe ok"

    def _prefetch_all_folders(
        self,
        drive_id: str = "",
        max_pages: int = 40,
        cancel_check: Callable[[], bool] | None = None,
    ) -> tuple[dict[str, dict], dict[str, list[str]], dict[str, str]]:
        """Bulk-fetch all folders in a Drive to build path map & child tree without per-file API calls."""
        folders: dict[str, dict] = {}
        children_map: dict[str, list[str]] = {}
        pt = None
        for _ in range(max_pages):
            if cancel_check and cancel_check():
                raise JobCancelledError("사용자에 의해 스캔이 취소되었습니다.")
            params = {
                "q": "mimeType = 'application/vnd.google-apps.folder' and trashed = false",
                "includeItemsFromAllDrives": "true",
                "supportsAllDrives": "true",
                "pageSize": "1000",
                "fields": "nextPageToken,files(id,name,parents)",
            }
            if drive_id:
                params["corpora"] = "drive"
                params["driveId"] = drive_id
            else:
                params["corpora"] = "user"
            if pt:
                params["pageToken"] = pt
            try:
                res = self._request("GET", f"{self.DRIVE_API}/files", params=params, auto_wait_cooldown=True).json()
            except Exception:
                break
            for f in res.get("files", []):
                fid = f["id"]
                pid = (f.get("parents") or [""])[0]
                folders[fid] = {"name": f.get("name", fid), "parent_id": pid}
                if pid:
                    children_map.setdefault(pid, []).append(fid)
            pt = res.get("nextPageToken")
            if not pt:
                break

        # Compute full paths in-memory and persist to SQLite cache in a single transaction
        now = time.time()
        resolved_cache: dict[str, str] = {}

        def _build_path(fid: str) -> str:
            if fid in resolved_cache:
                return resolved_cache[fid]
            parts = []
            cur = fid
            seen = set()
            while cur and cur not in seen and len(parts) < 16:
                seen.add(cur)
                meta = folders.get(cur)
                if not meta:
                    break
                parts.append(meta["name"])
                cur = meta["parent_id"]
            full = "/".join(reversed(parts)) if parts else "/"
            resolved_cache[fid] = full
            return full

        bulk_rows = []
        for fid, meta in folders.items():
            full = _build_path(fid)
            bulk_rows.append((fid, meta["name"], meta["parent_id"], full, now))
        if bulk_rows:
            self.db.set_cached_folders_bulk(bulk_rows)
        return folders, children_map, resolved_cache

    def _collect_descendant_folder_ids(
        self, root_folder_id: str, drive_id: str = "", max_folders: int = 5000, children_map: dict[str, list[str]] | None = None
    ) -> list[str]:
        """Collect all descendant folder IDs using prefetched tree (0 extra API calls) or fallback BFS."""
        if children_map is not None:
            queue_ids = [root_folder_id]
            collected: list[str] = []
            seen = {root_folder_id}
            while queue_ids and len(collected) < max_folders:
                cur = queue_ids.pop(0)
                collected.append(cur)
                for ch_id in children_map.get(cur, []):
                    if ch_id not in seen:
                        seen.add(ch_id)
                        queue_ids.append(ch_id)
            return collected

        queue_ids = [root_folder_id]
        collected = []
        while queue_ids and len(collected) < min(max_folders, 300):
            cur = queue_ids.pop(0)
            collected.append(cur)
            try:
                children = self.list_folders(drive_id=drive_id, parent_id=cur)
                for ch in children:
                    if ch["id"] not in collected:
                        queue_ids.append(ch["id"])
            except Exception:
                continue
        return collected

    @staticmethod
    def _estimate_harr_fast(filename: str, file_size: int) -> HarrInfo:
        """Fast-scan heuristic classification without Range HTTP call (exact HARR footer read at recovery time)."""
        _, guessed_ext = resolve_recovered_name(filename, "")
        ext = "" if guessed_ext == ".bin" else guessed_ext
        cat = classify_extension(ext) if ext else "other"
        est_orig = max(0, file_size - 54)
        est_enc = 262144 if file_size >= 512 * 1024 * 1024 else 4096
        info = HarrInfo(
            harr_valid=False,
            file_size=file_size,
            orig_ext=ext,
            orig_size=est_orig,
            enc_len=est_enc,
            category=cat,
            recoverable=False,
            recover_reason="",
        )
        if file_size <= 50:
            info.recover_reason = "소형/빈 스텁(≤50B) — 복구 대상 없음"
        elif est_orig <= 4096:
            info.recover_reason = f"고속 스캔: 4KB 이하 소형 파일({file_size:,}B) — 복구 불가 추정"
        elif ext in NON_JPEG_IMAGE_EXTS:
            info.recover_reason = f"고속 스캔: 비-JPEG 이미지({ext}) — 복구 불가 추정"
        elif ext and cat == "other":
            info.recover_reason = f"고속 스캔: 미지원 확장자({ext}) — 복구 불가 추정"
        else:
            info.recoverable = True
            info.recover_reason = (
                f"고속 스캔 후보 ({file_size:,}B, {ext or '확장자 미표기'}) — 복구 실행 시 HARR 푸터 자동 판독"
            )
        return info

    def scan_nsm_files(
        self,
        drive_id: str = "",
        folder_id: str = "",
        peek_harr: bool = True,
        max_items: int = 500,
        progress_cb: Callable[[str], None] | None = None,
        cancel_check: Callable[[], bool] | None = None,
        status_cb: Callable[[int, int, str], None] | None = None,
    ) -> list[dict]:
        """Search Google Drive (.nsm files) in Personal or Shared Drive with fast mode or 8-thread parallel footer peek."""
        nsm_rows: list[dict] = []
        if progress_cb:
            progress_cb("Google Drive 폴더 트리 벌크 캐싱 중...")
        if status_cb:
            status_cb(0, 0, "Google Drive 폴더 트리 벌크 캐싱 중...")
        _, children_map, resolved_paths = self._prefetch_all_folders(drive_id=drive_id, cancel_check=cancel_check)

        target_parent_set: set[str] | None = None
        if folder_id and folder_id != "root" and folder_id != drive_id:
            target_parent_set = set(
                self._collect_descendant_folder_ids(folder_id, drive_id=drive_id, children_map=children_map)
            )

        pt = None
        page_no = 0
        while len(nsm_rows) < max_items:
            if cancel_check and cancel_check():
                raise JobCancelledError("사용자에 의해 스캔이 취소되었습니다.")
            page_no += 1
            params = {
                "q": "name contains '.nsm' and trashed = false and mimeType != 'application/vnd.google-apps.folder'",
                "includeItemsFromAllDrives": "true",
                "supportsAllDrives": "true",
                "pageSize": "1000",
                "fields": "nextPageToken,files(id,name,size,mimeType,parents,driveId,modifiedTime)",
            }
            if drive_id:
                params["corpora"] = "drive"
                params["driveId"] = drive_id
            else:
                params["corpora"] = "user"
            if pt:
                params["pageToken"] = pt

            res = self._request("GET", f"{self.DRIVE_API}/files", params=params, auto_wait_cooldown=True).json()
            for f in res.get("files", []):
                if not f.get("name", "").lower().endswith(".nsm"):
                    continue
                if target_parent_set is not None:
                    f_parents = set(f.get("parents") or [])
                    if not (f_parents & target_parent_set):
                        continue
                nsm_rows.append(f)
                if len(nsm_rows) >= max_items:
                    break
            if status_cb:
                status_cb(len(nsm_rows), len(nsm_rows), f"Google Drive .nsm 목록 탐색 중 ({len(nsm_rows):,}건 발견, 페이지 {page_no})...")
            pt = res.get("nextPageToken")
            if not pt:
                break

        total_found = len(nsm_rows)
        if progress_cb:
            mode_lbl = "8스레드 병렬 HARR 푸터 분석" if peek_harr else "고속 목록 정리"
            progress_cb(f"Google Drive .nsm 후보 {total_found:,}개 탐색 완료 — {mode_lbl} 중...")
        if status_cb:
            status_cb(0, total_found, f".nsm {total_found:,}개 발견 — {'병렬 HARR 푸터 분석' if peek_harr else '고속 목록 정리'} 중...")

        def _fast_folder_path(pid: str) -> str:
            if not pid:
                return "/"
            if pid in resolved_paths:
                return resolved_paths[pid]
            if not peek_harr:
                cached = self.db.get_cached_folder(pid)
                if cached and cached.get("full_path"):
                    resolved_paths[pid] = cached["full_path"]
                    return cached["full_path"]
                return "/"
            return self.resolve_folder_path(pid)

        def _build_entry(f: dict) -> dict:
            if cancel_check and cancel_check():
                raise JobCancelledError("사용자에 의해 스캔이 취소되었습니다.")
            sz = int(f.get("size", 0) or 0)
            pid = (f.get("parents") or [""])[0]
            folder_path = _fast_folder_path(pid)
            if peek_harr and sz >= 50:
                try:
                    harr = self.peek_harr_footer(f["id"], sz, f["name"])
                except JobCancelledError:
                    raise
                except Exception as e:
                    harr = parse_harr_footer_bytes(b"", sz, f["name"])
                    harr.recover_reason = f"푸터 조회 실패: {str(e)[:80]}"
            elif not peek_harr:
                harr = self._estimate_harr_fast(f["name"], sz)
            else:
                harr = parse_harr_footer_bytes(b"", sz, f["name"])

            return {
                "source_type": "gdrive",
                "file_id": f["id"],
                "drive_id": drive_id or f.get("driveId", ""),
                "parent_id": pid,
                "folder_path": folder_path,
                "name": f["name"],
                "path": f"{folder_path}/{f['name']}".lstrip("/"),
                "size": sz,
                "modified_time": f.get("modifiedTime", ""),
                "harr": harr.to_dict(),
            }

        if not peek_harr or total_found <= 1:
            results = [_build_entry(f) for f in nsm_rows]
            if status_cb:
                status_cb(total_found, total_found, f"고속 스캔 완료 ({total_found:,}건)")
            return results

        # Parallel Range HARR footer peeking (8 workers with custom client_id, 2 workers on shared)
        workers = 8 if self.get_config_status().get("has_custom_client_id") else 2
        results_by_idx: list[dict | None] = [None] * total_found
        done_cnt = 0
        with ThreadPoolExecutor(max_workers=workers) as ex:
            fut_map = {ex.submit(_build_entry, f): i for i, f in enumerate(nsm_rows)}
            for fut in as_completed(fut_map):
                if cancel_check and cancel_check():
                    for pending in fut_map:
                        pending.cancel()
                    raise JobCancelledError("사용자에 의해 스캔이 취소되었습니다.")
                idx = fut_map[fut]
                results_by_idx[idx] = fut.result()
                done_cnt += 1
                if done_cnt % 25 == 0 or done_cnt == total_found:
                    pct = (done_cnt / total_found) * 100.0 if total_found else 100.0
                    msg = f"Google Drive 병렬 푸터 분석 {done_cnt:,}/{total_found:,} ({pct:.1f}%)..."
                    if progress_cb:
                        progress_cb(msg)
                    if status_cb:
                        status_cb(done_cnt, total_found, msg)
        return [r for r in results_by_idx if r is not None]

    def _fetch_sibling_from_folder(
        self,
        folder_id: str,
        drive_id: str,
        extensions: tuple[str, ...],
        *,
        include_tail: bool = False,
        cancel_event: threading.Event | None = None,
    ) -> bytes | None:
        q = f"'{folder_id}' in parents and trashed = false and mimeType != 'application/vnd.google-apps.folder'"
        params = {
            "q": q,
            "pageSize": "50",
            "includeItemsFromAllDrives": "true",
            "supportsAllDrives": "true",
            "fields": "files(id,name,size)",
        }
        if drive_id:
            params["corpora"] = "drive"
            params["driveId"] = drive_id
        res = self._request(
            "GET", f"{self.DRIVE_API}/files", params=params, auto_wait_cooldown=True, cancel_event=cancel_event
        ).json()
        for f in res.get("files", []):
            name_l = f["name"].lower()
            sz = int(f.get("size", 0) or 0)
            if any(name_l.endswith(ext) for ext in extensions) and sz > 4096:
                end_b = min(sz - 1, 524287)
                head = self._range_get(f["id"], 0, end_b, cancel_event=cancel_event)
                if include_tail and sz > 524288 and b"moov" not in head:
                    tail_len = min(8 * 1024 * 1024, sz - 524288)
                    tail_start = max(524288, sz - tail_len)
                    try:
                        tail = self._range_get(f["id"], tail_start, sz - 1, cancel_event=cancel_event)
                        if tail:
                            return head + tail
                    except JobCancelledError:
                        raise
                    except Exception:
                        pass
                return head
        return None

    def find_sibling_head(
        self,
        parent_id: str,
        drive_id: str,
        extensions: tuple[str, ...],
        *,
        include_tail: bool = False,
        search_cousins: bool = False,
        cancel_event: threading.Event | None = None,
    ) -> bytes | None:
        """Fetch intact sibling head (+ optional tail-8MB moov or cousin-folder JPEG search) via HTTP Range."""
        if not parent_id:
            return None
        direct = self._fetch_sibling_from_folder(
            parent_id, drive_id, extensions, include_tail=include_tail, cancel_event=cancel_event
        )
        if direct is not None or not search_cousins:
            return direct

        # Track 9: Search parent folder and up to 20 cousin folders for an intact JPEG reference
        try:
            cached = self.db.get_cached_folder(parent_id)
            grandparent_id = (cached or {}).get("parent_id") or ""
            if not grandparent_id:
                meta = self._request(
                    "GET",
                    f"{self.DRIVE_API}/files/{parent_id}",
                    params={"supportsAllDrives": "true", "fields": "id,parents"},
                    auto_wait_cooldown=True,
                    cancel_event=cancel_event,
                ).json()
                parents = meta.get("parents") or []
                grandparent_id = parents[0] if parents else ""
            if not grandparent_id:
                return None

            cand_folders = [grandparent_id]
            try:
                for cf in self.list_folders(drive_id=drive_id, parent_id=grandparent_id):
                    cid = cf.get("id", "")
                    if cid and cid != parent_id and cid not in cand_folders:
                        cand_folders.append(cid)
                        if len(cand_folders) >= 21:
                            break
            except JobCancelledError:
                raise
            except Exception:
                pass

            for fid in cand_folders[:21]:
                if cancel_event is not None and cancel_event.is_set():
                    raise JobCancelledError("사용자에 의해 작업이 취소되었습니다.")
                found = self._fetch_sibling_from_folder(
                    fid, drive_id, extensions, include_tail=False, cancel_event=cancel_event
                )
                if found is not None:
                    return found
        except JobCancelledError:
            raise
        except Exception:
            return None
        return None

    def get_file_size(self, file_id: str) -> int:
        """Fetch live byte size of a Google Drive file by file_id."""
        if not file_id:
            return 0
        try:
            res = self._request(
                "GET",
                f"{self.DRIVE_API}/files/{file_id}",
                params={"supportsAllDrives": "true", "fields": "id,size,trashed"},
                auto_wait_cooldown=True,
            ).json()
            if res.get("trashed"):
                return 0
            return int(res.get("size", 0) or 0)
        except Exception:
            return 0

    def download_file(
        self,
        file_id: str,
        dest_path: Path,
        expected_size: int = 0,
        progress_cb: Callable[[int, int], None] | None = None,
        cancel_check: Callable[[], bool] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> None:
        """Stream-download file from Google Drive with automatic Range resume, exact size verification & cancel support."""
        def _is_cancelled() -> bool:
            return bool((cancel_check and cancel_check()) or (cancel_event is not None and cancel_event.is_set()))

        if _is_cancelled():
            raise JobCancelledError("사용자에 의해 작업이 취소되었습니다.")
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        downloaded = dest_path.stat().st_size if dest_path.is_file() else 0
        if expected_size > 0 and downloaded == expected_size:
            return
        if expected_size > 0 and downloaded > expected_size:
            downloaded = 0

        max_resume_attempts = 5
        last_err: Exception | None = None
        for attempt in range(max_resume_attempts):
            if _is_cancelled():
                raise JobCancelledError("사용자에 의해 작업이 취소되었습니다.")
            headers = {}
            want_resume = downloaded > 0 and (expected_size <= 0 or downloaded < expected_size)
            if want_resume:
                headers["Range"] = f"bytes={downloaded}-"

            resp = None
            try:
                resp = self._request(
                    "GET",
                    f"{self.DRIVE_API}/files/{file_id}",
                    params={"alt": "media", "supportsAllDrives": "true"},
                    headers=headers,
                    stream=True,
                    timeout=180,
                    auto_wait_cooldown=True,
                    cancel_event=cancel_event,
                )
                if want_resume and resp.status_code == 206:
                    mode = "ab"
                else:
                    mode = "wb"
                    downloaded = 0
                with open(dest_path, mode) as out:
                    for chunk in resp.iter_content(chunk_size=1024 * 1024):
                        if _is_cancelled():
                            raise JobCancelledError("사용자에 의해 작업이 취소되었습니다.")
                        if chunk:
                            out.write(chunk)
                            downloaded += len(chunk)
                            if progress_cb:
                                progress_cb(downloaded, expected_size)
            except JobCancelledError:
                raise
            except (requests.exceptions.RequestException, OSError) as exc:
                last_err = exc
                if attempt + 1 < max_resume_attempts:
                    self._sleep_cancelable(min(10.0, 2.0 * (attempt + 1)), cancel_event)
                    continue
                raise
            finally:
                if resp is not None:
                    try:
                        resp.close()
                    except Exception:
                        pass

            if expected_size <= 0 or downloaded >= expected_size:
                break
            # Track 1 Fix: Detect silent stream truncation and resume via Range
            last_err = RuntimeError(f"Google Drive 다운로드 조기 중단({downloaded:,}/{expected_size:,}B)")
            if attempt + 1 < max_resume_attempts:
                self._sleep_cancelable(min(8.0, 2.0 * (attempt + 1)), cancel_event)

        if expected_size > 0:
            actual_sz = dest_path.stat().st_size if dest_path.is_file() else 0
            if actual_sz != expected_size:
                raise RuntimeError(
                    f"Google Drive 다운로드 크기 불일치({actual_sz:,}/{expected_size:,}B — 자동 이어받기 {max_resume_attempts}회 실패)"
                    + (f": {last_err}" if last_err else "")
                )

    def find_existing_file_in_parent(self, parent_id: str, target_name: str, drive_id: str = "") -> dict | None:
        """Check if a non-trashed file with identical name already exists in target Drive folder."""
        if not parent_id or not target_name:
            return None
        esc_name = target_name.replace("\\", "\\\\").replace("'", "\\'")
        q = f"'{parent_id}' in parents and name = '{esc_name}' and trashed = false"
        params = {
            "q": q,
            "pageSize": "5",
            "includeItemsFromAllDrives": "true",
            "supportsAllDrives": "true",
            "fields": "files(id,name,size,md5Checksum,parents)",
        }
        if drive_id:
            params["corpora"] = "drive"
            params["driveId"] = drive_id
        try:
            res = self._request("GET", f"{self.DRIVE_API}/files", params=params, auto_wait_cooldown=True).json()
            files = res.get("files", [])
            return files[0] if files else None
        except Exception:
            return None

    def upload_recovered_file(
        self,
        local_path: Path,
        target_name: str,
        parent_id: str,
        *,
        drive_id: str = "",
        progress_cb: Callable[[int, int], None] | None = None,
        cancel_check: Callable[[], bool] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> dict:
        """Resumable upload of clean recovered file into Google Drive folder with duplicate prevention & MD5 verify."""
        def _is_cancelled() -> bool:
            return bool((cancel_check and cancel_check()) or (cancel_event is not None and cancel_event.is_set()))

        if _is_cancelled():
            raise JobCancelledError("사용자에 의해 작업이 취소되었습니다.")
        file_size = local_path.stat().st_size
        md5_h = hashlib.md5()
        with open(local_path, "rb") as f:
            while True:
                if _is_cancelled():
                    raise JobCancelledError("사용자에 의해 작업이 취소되었습니다.")
                b = f.read(4 * 1024 * 1024)
                if not b:
                    break
                md5_h.update(b)
        local_md5 = md5_h.hexdigest()

        # Prevent duplicate files in Google Drive folder (skip if exact MD5+size exists; PATCH if broken/stale)
        existing = self.find_existing_file_in_parent(parent_id, target_name, drive_id=drive_id)
        existing_id = ""
        if existing:
            ex_sz = int(existing.get("size", 0) or 0)
            ex_md5 = existing.get("md5Checksum", "")
            if ex_sz == file_size and ex_md5 and ex_md5 == local_md5:
                if progress_cb:
                    progress_cb(file_size, file_size)
                return {**existing, "deduplicated": True}
            existing_id = existing.get("id", "")

        if existing_id:
            init_resp = self._request(
                "PATCH",
                f"{self.UPLOAD_API}/{existing_id}",
                params={
                    "uploadType": "resumable",
                    "supportsAllDrives": "true",
                    "fields": "id,name,size,md5Checksum,parents",
                },
                headers={"X-Upload-Content-Length": str(file_size)},
                json_body={"name": target_name},
                auto_wait_cooldown=True,
                cancel_event=cancel_event,
            )
        else:
            meta: dict = {"name": target_name}
            if parent_id:
                meta["parents"] = [parent_id]
            init_resp = self._request(
                "POST",
                self.UPLOAD_API,
                params={
                    "uploadType": "resumable",
                    "supportsAllDrives": "true",
                    "fields": "id,name,size,md5Checksum,parents",
                },
                headers={"X-Upload-Content-Length": str(file_size)},
                json_body=meta,
                auto_wait_cooldown=True,
                cancel_event=cancel_event,
            )
        upload_url = init_resp.headers["Location"]

        chunk_size = 16 * 1024 * 1024  # 16MB aligned (multiple of 256KB)
        uploaded = 0
        final_json = None
        with open(local_path, "rb") as f:
            while uploaded < file_size:
                if _is_cancelled():
                    raise JobCancelledError("사용자에 의해 작업이 취소되었습니다.")
                f.seek(uploaded)
                chunk = f.read(chunk_size)
                end_pos = uploaded + len(chunk) - 1
                hdrs = {
                    "Content-Length": str(len(chunk)),
                    "Content-Range": f"bytes {uploaded}-{end_pos}/{file_size}",
                }
                r = None
                for up_try in range(3):
                    if _is_cancelled():
                        raise JobCancelledError("사용자에 의해 작업이 취소되었습니다.")
                    try:
                        r = self._get_session().put(upload_url, data=chunk, headers=hdrs, timeout=300)
                        if r.status_code in (500, 502, 503, 504) and up_try < 2:
                            self._sleep_cancelable(3.0 * (up_try + 1), cancel_event)
                            continue
                        break
                    except requests.exceptions.RequestException:
                        if up_try < 2:
                            self._sleep_cancelable(3.0 * (up_try + 1), cancel_event)
                            continue
                        raise
                assert r is not None
                if r.status_code in (200, 201):
                    final_json = r.json()
                    uploaded += len(chunk)
                    if progress_cb:
                        progress_cb(uploaded, file_size)
                    break
                elif r.status_code == 308:
                    uploaded += len(chunk)
                    if progress_cb:
                        progress_cb(uploaded, file_size)
                else:
                    r.raise_for_status()

        if not final_json:
            raise RuntimeError("Google Drive upload finished without file metadata confirmation")

        remote_sz = int(final_json.get("size", 0) or 0)
        remote_md5 = final_json.get("md5Checksum", "")
        if remote_sz != file_size:
            raise RuntimeError(f"Drive upload size mismatch: {remote_sz} != {file_size}")
        if remote_md5 and remote_md5 != local_md5:
            raise RuntimeError(f"Drive upload MD5 mismatch: {remote_md5} != {local_md5}")
        return final_json

    def trash_or_delete_nsm(self, file_id: str, mode: str = "trash") -> None:
        """Safely trash (default, 30-day undo safety) or permanently delete verified .nsm file on Google Drive."""
        if mode == "keep":
            return
        if mode == "delete":
            self._request(
                "DELETE",
                f"{self.DRIVE_API}/files/{file_id}",
                params={"supportsAllDrives": "true"},
                auto_wait_cooldown=True,
            )
            return
        # Default safe mode: move to Trash
        self._request(
            "PATCH",
            f"{self.DRIVE_API}/files/{file_id}",
            params={"supportsAllDrives": "true"},
            json_body={"trashed": True},
            auto_wait_cooldown=True,
        )
