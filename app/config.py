"""Configuration, NAS volume paths, KST helpers, and path validation."""

from __future__ import annotations

import os
from datetime import datetime, timezone, timedelta
from pathlib import Path

KST = timezone(timedelta(hours=9))

APP_PORT = int(os.environ.get("PORT", "8099"))
BASE_DIR = Path(os.environ.get("APP_ROOT", Path(__file__).resolve().parent.parent))
PUBLIC_DIR = BASE_DIR / "public"
DATA_DIR = Path(os.environ.get("DATA_DIR", str(BASE_DIR / "data")))

NAS_VOLUME1 = Path(os.environ.get("NAS_VOLUME1", "/nas/volume1"))
NAS_VOLUME2 = Path(os.environ.get("NAS_VOLUME2", "/nas/volume2"))
RCLONE_CONF = Path(os.environ.get("RCLONE_CONFIG", "/config/rclone/rclone.conf"))
RCLONE_BIN = os.environ.get("RCLONE_BIN", "rclone")

SYNOLOGY_UID = int(os.environ.get("SYNOLOGY_UID", "1026"))
SYNOLOGY_GID = int(os.environ.get("SYNOLOGY_GID", "100"))

ADMIN_PIN = os.environ.get("ADMIN_PIN", "danmin2026")

SKIP_SYSTEM_DIRS = {
    "@eaDir",
    "#snapshot",
    "#recycle",
    "@tmp",
    "@appdata",
    "@appstore",
    "@database",
    "@docker",
    "@sharesnap",
    "@synologydrive",
    "@S2S",
    "@SynoFinder-log",
    "@SynoFinder-etc-volume",
    "@ActiveBackup",
    "@cloudsync",
    "@LogCenter",
    "@quarantine",
    "@coredump",
    "@img_bkp_cache",
    "node_modules",
    ".git",
    ".takeout_staging",
    ".nsm_recovery_staging",
    ".nsm_quarantine",
    "_rescued_min_extracted",
    "rclone_cache",
    "PlexMediaServer",
    "_ransom_nsm_archive",
    "recovered_carved",
    "recovered_drive",
}


def should_skip_nas_dir(dir_name: str, full_path: str = "") -> bool:
    """Return True if a NAS directory is a system/cache/backup vault that should be skipped during scans."""
    if dir_name in SKIP_SYSTEM_DIRS or dir_name.startswith("@") or dir_name.lower().endswith(".hbk"):
        return True
    norm = full_path.replace("\\", "/")
    if "/immich_data/library/thumbs" in norm or "/immich_data/library/encoded-video" in norm:
        return True
    return False

RANSOM_NOTES_NAMES = {
    "READ_ME_UNLOCK_FILES.txt",
    "READ_ME_UNLOCK_FILES_2.txt",
    "READ_ME_UNLOCK_FILES_3.txt",
    "READ_ME_TO_UNLOCK.html",
    "READ_ME_TO_UNLOCK_2.html",
    "READ_ME_TO_UNLOCK_3.html",
    "README_FOR_DECRYPT.txt",
}


def kst_now() -> datetime:
    """Return timezone-aware datetime in KST (Asia/Seoul)."""
    return datetime.now(KST)


def get_kst_now_str(ts: float | None = None) -> str:
    """Format timestamp or current time as 'YYYY-MM-DD HH:MM:SS KST'."""
    dt = datetime.fromtimestamp(ts, tz=KST) if ts is not None else kst_now()
    return dt.strftime("%Y-%m-%d %H:%M:%S KST")


def get_kst_date_str(ts: float | None = None) -> str:
    """Format timestamp or current date as 'YYYY-MM-DD' in KST."""
    dt = datetime.fromtimestamp(ts, tz=KST) if ts is not None else kst_now()
    return dt.strftime("%Y-%m-%d")


def get_nas_roots() -> list[tuple[str, Path]]:
    """Return available NAS root mount pairs [(label, Path), ...]."""
    roots = []
    if NAS_VOLUME1.is_dir():
        roots.append(("volume1", NAS_VOLUME1))
    if NAS_VOLUME2.is_dir():
        roots.append(("volume2", NAS_VOLUME2))
    return roots


def resolve_nas_path(rel_or_abs: str) -> Path:
    """Safely resolve a user-specified NAS path under configured volume roots.

    Accepts forms like 'volume1/Download', '/volume1/Download', or '/nas/volume1/Download'.
    Raises ValueError on directory traversal or out-of-root paths.
    """
    raw = (rel_or_abs or "").strip().replace("\\", "/")
    if not raw or "\x00" in raw:
        raise ValueError("유효하지 않은 NAS 경로입니다.")

    vol1_real = NAS_VOLUME1.resolve()
    vol2_real = NAS_VOLUME2.resolve()

    clean = raw.lstrip("/")
    if clean.startswith("nas/volume1/"):
        clean = clean[4:]
    elif clean == "nas/volume1":
        clean = "volume1"
    elif clean.startswith("nas/volume2/"):
        clean = clean[4:]
    elif clean == "nas/volume2":
        clean = "volume2"

    if clean == "volume1" or clean.startswith("volume1/"):
        sub = clean[len("volume1"):].lstrip("/")
        candidate = (vol1_real / sub).resolve()
        if candidate != vol1_real and vol1_real not in candidate.parents:
            raise ValueError("경로 이탈 시도가 차단되었습니다 (volume1).")
        return candidate

    if clean == "volume2" or clean.startswith("volume2/"):
        sub = clean[len("volume2"):].lstrip("/")
        candidate = (vol2_real / sub).resolve()
        if candidate != vol2_real and vol2_real not in candidate.parents:
            raise ValueError("경로 이탈 시도가 차단되었습니다 (volume2).")
        return candidate

    raise ValueError("허용된 NAS 루트(volume1, volume2) 하위 경로만 지정할 수 있습니다.")


def to_display_nas_path(p: Path) -> str:
    """Convert container path (/nas/volume1/foo) to user-facing NAS path (/volume1/foo)."""
    resolved = p.resolve()
    for lbl, root in [("volume1", NAS_VOLUME1), ("volume2", NAS_VOLUME2)]:
        try:
            r_root = root.resolve()
            if resolved == r_root:
                return f"/{lbl}"
            rel = resolved.relative_to(r_root)
            return f"/{lbl}/{rel.as_posix()}"
        except ValueError:
            continue
    return str(p)


def get_staging_dir_for_nas_target(target_path: Path) -> Path:
    """Pick same-volume staging directory so promotion uses O(1) atomic os.replace()."""
    try:
        r_target = target_path.resolve()
        for root in (NAS_VOLUME1, NAS_VOLUME2):
            r_root = root.resolve()
            if r_target == r_root or r_root in r_target.parents:
                st = r_root / ".nsm_recovery_staging"
                st.mkdir(parents=True, exist_ok=True)
                return st
    except Exception:
        pass
    st = DATA_DIR / "staging" / "nas"
    st.mkdir(parents=True, exist_ok=True)
    return st


def get_gdrive_staging_dir() -> Path:
    """Return staging directory for Google Drive downloads/carving with ample disk space."""
    if NAS_VOLUME1.is_dir():
        st = NAS_VOLUME1 / ".nsm_recovery_staging" / "gdrive"
    else:
        st = DATA_DIR / "staging" / "gdrive"
    st.mkdir(parents=True, exist_ok=True)
    return st
