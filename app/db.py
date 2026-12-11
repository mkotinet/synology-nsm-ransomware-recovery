"""Thread-safe SQLite persistence layer for scans, jobs, settings, cache, and auth."""

from __future__ import annotations

from contextlib import contextmanager
import json
import sqlite3
import threading
from pathlib import Path
from typing import Any, Iterator

from app.config import DATA_DIR, get_kst_now_str


DEFAULT_SETTINGS: dict[str, Any] = {
    "nas_cleanup_mode": "delete",          # 'delete' | 'quarantine' | 'keep'
    "nas_auto_promote": True,
    "nas_overwrite_existing": False,       # Protect existing intact files from blind overwrite
    "gdrive_cleanup_mode": "trash",        # 'trash' | 'delete' | 'keep'
    "gdrive_tps_limit": 1.2,
    "gdrive_bwlimit": "10M",
    "watch_enabled": False,
    "watch_interval_min": 360,
    "watch_nas_paths": [],
    "watch_gdrive_targets": [],
}


class Database:
    """Thread-safe SQLite datastore backed by WAL journal mode with strict connection closing."""

    def __init__(self, db_path: Path | None = None):
        self.db_path = db_path or (DATA_DIR / "recovery_hub.db")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=30, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS sessions (
                    token TEXT PRIMARY KEY,
                    username TEXT NOT NULL,
                    role TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_ts REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts_kst TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL,
                    status TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    ua TEXT NOT NULL,
                    detail TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS scans (
                    id TEXT PRIMARY KEY,
                    source_type TEXT NOT NULL,     -- 'nas' | 'gdrive'
                    target TEXT NOT NULL,
                    drive_id TEXT DEFAULT '',
                    status TEXT NOT NULL,          -- 'running' | 'completed' | 'failed'
                    started_kst TEXT NOT NULL,
                    finished_kst TEXT DEFAULT '',
                    total_nsm INTEGER DEFAULT 0,
                    total_bytes INTEGER DEFAULT 0,
                    recoverable_cnt INTEGER DEFAULT 0,
                    unrecoverable_cnt INTEGER DEFAULT 0,
                    summary_json TEXT DEFAULT '{}',
                    items_json TEXT DEFAULT '[]',
                    error TEXT DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS jobs (
                    id TEXT PRIMARY KEY,
                    source_type TEXT NOT NULL,     -- 'nas' | 'gdrive'
                    target TEXT NOT NULL,
                    drive_id TEXT DEFAULT '',
                    mode TEXT NOT NULL,            -- 'recover_promote' | 'recover_only'
                    cleanup_mode TEXT NOT NULL,    -- 'delete' | 'quarantine' | 'trash' | 'keep'
                    status TEXT NOT NULL,          -- 'queued' | 'running' | 'completed' | 'failed' | 'cancelled'
                    created_kst TEXT NOT NULL,
                    started_kst TEXT DEFAULT '',
                    finished_kst TEXT DEFAULT '',
                    total_items INTEGER DEFAULT 0,
                    processed_items INTEGER DEFAULT 0,
                    ok_items INTEGER DEFAULT 0,
                    fail_items INTEGER DEFAULT 0,
                    unrecoverable_items INTEGER DEFAULT 0,
                    promoted_items INTEGER DEFAULT 0,
                    recovered_bytes INTEGER DEFAULT 0,
                    current_file TEXT DEFAULT '',
                    current_stage TEXT DEFAULT '',
                    error TEXT DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS job_items (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    job_id TEXT NOT NULL,
                    source_path TEXT NOT NULL,
                    file_id TEXT DEFAULT '',
                    parent_id TEXT DEFAULT '',
                    orig_name TEXT NOT NULL,
                    category TEXT NOT NULL,
                    orig_size INTEGER DEFAULT 0,
                    nsm_size INTEGER DEFAULT 0,
                    enc_len INTEGER DEFAULT 0,
                    status TEXT NOT NULL,          -- 'ok' | 'unrecoverable' | 'failed'
                    method TEXT DEFAULT '',
                    verify_detail TEXT DEFAULT '',
                    promoted INTEGER DEFAULT 0,
                    cleaned INTEGER DEFAULT 0,
                    error TEXT DEFAULT '',
                    updated_kst TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_job_items_job ON job_items(job_id);

                CREATE TABLE IF NOT EXISTS gdrive_folder_cache (
                    folder_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    parent_id TEXT DEFAULT '',
                    full_path TEXT NOT NULL,
                    updated_ts REAL NOT NULL
                );
                """
            )
            cols = {r[1] for r in conn.execute("PRAGMA table_info(job_items)").fetchall()}
            if "nsm_size" not in cols:
                conn.execute("ALTER TABLE job_items ADD COLUMN nsm_size INTEGER DEFAULT 0")
            job_cols = {r[1] for r in conn.execute("PRAGMA table_info(jobs)").fetchall()}
            if "remaining_items_json" not in job_cols:
                conn.execute("ALTER TABLE jobs ADD COLUMN remaining_items_json TEXT DEFAULT ''")
            if "remaining_count" not in job_cols:
                conn.execute("ALTER TABLE jobs ADD COLUMN remaining_count INTEGER DEFAULT 0")
            now = get_kst_now_str()
            for k, v in DEFAULT_SETTINGS.items():
                conn.execute(
                    "INSERT OR IGNORE INTO settings (key, value_json, updated_at) VALUES (?, ?, ?)",
                    (k, json.dumps(v, ensure_ascii=False), now),
                )

    # --- Settings ---
    def get_settings(self) -> dict[str, Any]:
        result = dict(DEFAULT_SETTINGS)
        with self._lock, self._connect() as conn:
            for row in conn.execute("SELECT key, value_json FROM settings"):
                try:
                    result[row["key"]] = json.loads(row["value_json"])
                except Exception:
                    pass
        return result

    def update_settings(self, patch: dict[str, Any]) -> dict[str, Any]:
        now = get_kst_now_str()
        with self._lock, self._connect() as conn:
            for k, v in patch.items():
                if k in DEFAULT_SETTINGS:
                    conn.execute(
                        "INSERT OR REPLACE INTO settings (key, value_json, updated_at) VALUES (?, ?, ?)",
                        (k, json.dumps(v, ensure_ascii=False), now),
                    )
        return self.get_settings()

    # --- Sessions & Audit ---
    def save_session(self, token: str, username: str, role: str, expires_ts: float) -> None:
        now = get_kst_now_str()
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM sessions WHERE expires_ts < ?", (expires_ts - 86400 * 31,))
            conn.execute(
                "INSERT OR REPLACE INTO sessions (token, username, role, created_at, expires_ts) VALUES (?, ?, ?, ?, ?)",
                (token, username, role, now, expires_ts),
            )

    def get_session(self, token: str, now_ts: float) -> dict | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT token, username, role, created_at, expires_ts FROM sessions WHERE token = ?",
                (token,),
            ).fetchone()
            if not row:
                return None
            if row["expires_ts"] < now_ts:
                conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
                return None
            return dict(row)

    def delete_session(self, token: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM sessions WHERE token = ?", (token,))

    def add_audit(self, action: str, target: str, status: str, ip: str, ua: str, detail: str = "") -> None:
        now = get_kst_now_str()
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO audit_logs (ts_kst, action, target, status, ip, ua, detail) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (now, action, target[:200], status, ip[:64], ua[:200], detail[:300]),
            )
            # Rotate max 500 audit rows
            conn.execute(
                "DELETE FROM audit_logs WHERE id NOT IN (SELECT id FROM audit_logs ORDER BY id DESC LIMIT 500)"
            )

    def list_audits(self, limit: int = 80) -> list[dict]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT id, ts_kst, action, target, status, ip, detail FROM audit_logs ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    # --- Scans ---
    def create_scan(self, scan_id: str, source_type: str, target: str, drive_id: str = "") -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO scans (id, source_type, target, drive_id, status, started_kst)
                VALUES (?, ?, ?, ?, 'running', ?)
                """,
                (scan_id, source_type, target, drive_id, get_kst_now_str()),
            )

    def update_scan_progress(
        self,
        scan_id: str,
        total_nsm: int = 0,
        total_bytes: int = 0,
        recoverable_cnt: int = 0,
        unrecoverable_cnt: int = 0,
        summary: dict | None = None,
    ) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE scans SET total_nsm=?, total_bytes=?, recoverable_cnt=?, unrecoverable_cnt=?, summary_json=?
                WHERE id=? AND status='running'
                """,
                (
                    total_nsm,
                    total_bytes,
                    recoverable_cnt,
                    unrecoverable_cnt,
                    json.dumps(summary or {}, ensure_ascii=False),
                    scan_id,
                ),
            )

    def finish_scan(
        self,
        scan_id: str,
        status: str,
        total_nsm: int = 0,
        total_bytes: int = 0,
        recoverable_cnt: int = 0,
        unrecoverable_cnt: int = 0,
        summary: dict | None = None,
        items: list | None = None,
        error: str = "",
    ) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE scans SET status=?, finished_kst=?, total_nsm=?, total_bytes=?,
                    recoverable_cnt=?, unrecoverable_cnt=?, summary_json=?, items_json=?, error=?
                WHERE id=?
                """,
                (
                    status,
                    get_kst_now_str(),
                    total_nsm,
                    total_bytes,
                    recoverable_cnt,
                    unrecoverable_cnt,
                    json.dumps(summary or {}, ensure_ascii=False),
                    json.dumps(items or [], ensure_ascii=False),
                    error[:500],
                    scan_id,
                ),
            )
            conn.execute(
                "DELETE FROM scans WHERE id NOT IN (SELECT id FROM scans ORDER BY rowid DESC LIMIT 40)"
            )

    def get_scan(self, scan_id: str) -> dict | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
            if not row:
                return None
            d = dict(row)
            d["summary"] = json.loads(d.pop("summary_json") or "{}")
            d["items"] = json.loads(d.pop("items_json") or "[]")
            return d

    def list_scans(self, limit: int = 20) -> list[dict]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, source_type, target, drive_id, status, started_kst, finished_kst,
                       total_nsm, total_bytes, recoverable_cnt, unrecoverable_cnt, summary_json, error
                FROM scans ORDER BY rowid DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["summary"] = json.loads(d.pop("summary_json") or "{}")
                out.append(d)
            return out

    # --- Jobs ---
    def create_job(
        self,
        job_id: str,
        source_type: str,
        target: str,
        drive_id: str,
        mode: str,
        cleanup_mode: str,
        total_items: int = 0,
        remaining_items: list[dict] | None = None,
    ) -> None:
        rem_list = remaining_items if remaining_items is not None else []
        rem_json = json.dumps(rem_list, ensure_ascii=False) if rem_list else ""
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO jobs (
                    id, source_type, target, drive_id, mode, cleanup_mode, status, created_kst,
                    total_items, remaining_items_json, remaining_count
                ) VALUES (?, ?, ?, ?, ?, ?, 'queued', ?, ?, ?, ?)
                """,
                (
                    job_id, source_type, target, drive_id, mode, cleanup_mode,
                    get_kst_now_str(), total_items, rem_json, len(rem_list),
                ),
            )

    def save_job_remaining_items(self, job_id: str, remaining_items: list[dict]) -> None:
        rem_json = json.dumps(remaining_items, ensure_ascii=False) if remaining_items else ""
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE jobs SET remaining_items_json = ?, remaining_count = ? WHERE id = ?",
                (rem_json, len(remaining_items), job_id),
            )

    def get_job_remaining_items(self, job_id: str) -> list[dict]:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT remaining_items_json FROM jobs WHERE id = ?", (job_id,)).fetchone()
            if not row or not row["remaining_items_json"]:
                return []
            try:
                data = json.loads(row["remaining_items_json"])
                return data if isinstance(data, list) else []
            except Exception:
                return []

    def list_active_or_queued_job_ids(self) -> list[str]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT id FROM jobs WHERE status IN ('running', 'queued') ORDER BY rowid ASC"
            ).fetchall()
            return [r["id"] for r in rows]

    def update_job(self, job_id: str, **fields: Any) -> None:
        if not fields:
            return
        cols = ", ".join(f"{k} = ?" for k in fields)
        vals = list(fields.values()) + [job_id]
        with self._lock, self._connect() as conn:
            conn.execute(f"UPDATE jobs SET {cols} WHERE id = ?", vals)

    def add_job_item(self, job_id: str, item: dict[str, Any]) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO job_items (
                    job_id, source_path, file_id, parent_id, orig_name, category,
                    orig_size, nsm_size, enc_len, status, method, verify_detail, promoted, cleaned, error, updated_kst
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    job_id,
                    item.get("source_path", ""),
                    item.get("file_id", ""),
                    item.get("parent_id", ""),
                    item.get("orig_name", ""),
                    item.get("category", "other"),
                    int(item.get("orig_size", 0) or 0),
                    int(item.get("nsm_size", 0) or 0),
                    int(item.get("enc_len", 0) or 0),
                    item.get("status", "failed"),
                    item.get("method", ""),
                    item.get("verify_detail", "")[:400],
                    1 if item.get("promoted") else 0,
                    1 if item.get("cleaned") else 0,
                    (item.get("error") or "")[:400],
                    get_kst_now_str(),
                ),
            )

    def list_jobs(self, limit: int = 30) -> list[dict]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, source_type, target, drive_id, mode, cleanup_mode, status,
                       created_kst, started_kst, finished_kst, total_items, processed_items,
                       ok_items, fail_items, unrecoverable_items, promoted_items, recovered_bytes,
                       current_file, current_stage, error, remaining_count
                FROM jobs ORDER BY rowid DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_job(self, job_id: str, item_limit: int = 1000, item_status: str | None = None) -> dict | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT id, source_type, target, drive_id, mode, cleanup_mode, status,
                       created_kst, started_kst, finished_kst, total_items, processed_items,
                       ok_items, fail_items, unrecoverable_items, promoted_items, recovered_bytes,
                       current_file, current_stage, error, remaining_count
                FROM jobs WHERE id = ?
                """,
                (job_id,),
            ).fetchone()
            if not row:
                return None
            d = dict(row)
            if item_status in ("ok", "failed", "unrecoverable"):
                items = conn.execute(
                    "SELECT * FROM job_items WHERE job_id = ? AND status = ? ORDER BY id DESC LIMIT ?",
                    (job_id, item_status, item_limit),
                ).fetchall()
            else:
                items = conn.execute(
                    "SELECT * FROM job_items WHERE job_id = ? ORDER BY id DESC LIMIT ?",
                    (job_id, item_limit),
                ).fetchall()
            d["items"] = [dict(i) for i in items]
            return d

    # --- Google Drive Folder Cache ---
    def get_cached_folder(self, folder_id: str) -> dict | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT folder_id, name, parent_id, full_path, updated_ts FROM gdrive_folder_cache WHERE folder_id = ?",
                (folder_id,),
            ).fetchone()
            return dict(row) if row else None

    def set_cached_folder(self, folder_id: str, name: str, parent_id: str, full_path: str, ts: float) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO gdrive_folder_cache (folder_id, name, parent_id, full_path, updated_ts) VALUES (?, ?, ?, ?, ?)",
                (folder_id, name, parent_id, full_path, ts),
            )

    def set_cached_folders_bulk(self, rows: list[tuple[str, str, str, str, float]]) -> None:
        if not rows:
            return
        with self._lock, self._connect() as conn:
            conn.executemany(
                "INSERT OR REPLACE INTO gdrive_folder_cache (folder_id, name, parent_id, full_path, updated_ts) VALUES (?, ?, ?, ?, ?)",
                rows,
            )

    def get_job_items(self, job_id: str, status: str | None = None, limit: int = 20000) -> list[dict]:
        with self._lock, self._connect() as conn:
            if status:
                rows = conn.execute(
                    "SELECT * FROM job_items WHERE job_id = ? AND status = ? ORDER BY id ASC LIMIT ?",
                    (job_id, status, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM job_items WHERE job_id = ? ORDER BY id ASC LIMIT ?",
                    (job_id, limit),
                ).fetchall()
            return [dict(r) for r in rows]

    def reconcile_interrupted_on_boot(self) -> dict[str, int]:
        """Mark any leftover 'running'/'queued' jobs or scans from a prior container restart as failed."""
        now = get_kst_now_str()
        msg = "서버 재기동으로 작업이 중단되었습니다. 재시도해 주세요."
        with self._lock, self._connect() as conn:
            cur_j = conn.execute(
                "UPDATE jobs SET status='failed', finished_kst=?, current_stage='interrupted', error=? WHERE status IN ('running', 'queued')",
                (now, msg),
            )
            cur_s = conn.execute(
                "UPDATE scans SET status='failed', finished_kst=?, error=? WHERE status = 'running'",
                (now, msg),
            )
            return {"jobs_reconciled": cur_j.rowcount, "scans_reconciled": cur_s.rowcount}
