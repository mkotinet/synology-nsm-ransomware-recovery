"""Background recovery worker, NAS scanner, Google Drive coordinator, and auto-watch scheduler."""

from __future__ import annotations

from collections import Counter
import json
import os
import queue
import shutil
import threading
import time
import uuid
from pathlib import Path

from app.config import (
    DATA_DIR,
    NAS_VOLUME1,
    NAS_VOLUME2,
    RANSOM_NOTES_NAMES,
    SKIP_SYSTEM_DIRS,
    SYNOLOGY_GID,
    SYNOLOGY_UID,
    get_gdrive_staging_dir,
    get_kst_now_str,
    get_nas_roots,
    get_staging_dir_for_nas_target,
    resolve_nas_path,
    should_skip_nas_dir,
    to_display_nas_path,
)
from app.db import Database
from app.engines import recover_and_verify_file
from app.engines.image_engine import find_synology_eadir_thumb
from app.gdrive_client import GoogleDriveClient
from app.harr import (
    HarrInfo,
    JobCancelledError,
    UnrecoverableFormatError,
    classify_extension,
    parse_harr_footer_file,
    resolve_recovered_name,
)


def _get_remote_or_fuse_mount_paths() -> set[str]:
    """Read /proc/self/mountinfo (Linux) to find FUSE/rclone/network mount paths to never traverse."""
    mounts: set[str] = set()
    try:
        with open("/proc/self/mountinfo", "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                parts = line.split(" - ", 1)
                if len(parts) != 2:
                    continue
                left = parts[0].split()
                right = parts[1].split()
                if len(left) < 5 or not right:
                    continue
                mp = left[4].replace("\\040", " ")
                fstype = right[0].lower()
                if fstype.startswith("fuse") or fstype in ("cifs", "nfs", "nfs4", "smb3", "davfs", "sshfs"):
                    mounts.add(os.path.realpath(mp))
                    mounts.add(os.path.abspath(mp))
    except OSError:
        pass
    return mounts


class RecoveryWorker:
    """Thread-backed background execution queue for NAS & Google Drive scans and recovery jobs."""

    def __init__(self, db: Database, gdrive: GoogleDriveClient):
        self.db = db
        self.gdrive = gdrive
        self._q: queue.Queue[dict] = queue.Queue()
        self._scan_q: queue.Queue[dict] = queue.Queue()
        self._stop = threading.Event()
        self._log_lock = threading.Lock()
        self._cancel_lock = threading.Lock()
        self._cancel_jobs: set[str] = set()
        self._cancel_scans: set[str] = set()
        self._job_cancel_events: dict[str, threading.Event] = {}
        self._scan_cancel_events: dict[str, threading.Event] = {}
        self._active_job_id: str | None = None
        self._active_scan_id: str | None = None
        self._last_watch_ts = 0.0
        self._nas_root_cache: dict | None = None
        self._nas_root_cache_ts = 0.0
        self.log_path = DATA_DIR / "worker.log"
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._thread = threading.Thread(target=self._run_loop, name="NSMRecoveryWorker", daemon=True)
        self._scan_thread = threading.Thread(target=self._scan_loop, name="NSMScanWorker", daemon=True)

    def _cleanup_stale_staging(self) -> None:
        for base in (NAS_VOLUME1, NAS_VOLUME2, DATA_DIR / "staging"):
            st = (base / ".nsm_recovery_staging") if base in (NAS_VOLUME1, NAS_VOLUME2) else base
            if not st.is_dir():
                continue
            try:
                for ent in st.iterdir():
                    if ent.is_dir() and ent.name.startswith("job_"):
                        shutil.rmtree(ent, ignore_errors=True)
                    elif ent.is_dir() and ent.name == "gdrive":
                        for g_ent in ent.iterdir():
                            if g_ent.is_dir() and g_ent.name.startswith("job_"):
                                shutil.rmtree(g_ent, ignore_errors=True)
            except OSError:
                pass

    def start(self) -> None:
        rec = self.db.reconcile_interrupted_on_boot()
        if rec["jobs_reconciled"] or rec["scans_reconciled"]:
            self.log(
                f"[Boot Reconcile] 이전 비정상 종료 작업 정리: jobs={rec['jobs_reconciled']}, scans={rec['scans_reconciled']}"
            )
        self._cleanup_stale_staging()
        if not self._thread.is_alive():
            self._thread.start()
        if not self._scan_thread.is_alive():
            self._scan_thread.start()

    def stop(self) -> None:
        self._stop.set()

    def log(self, msg: str) -> None:
        line = f"[{get_kst_now_str()}] {msg}"
        with self._log_lock:
            try:
                if self.log_path.is_file() and self.log_path.stat().st_size > 5 * 1024 * 1024:
                    bak = Path(str(self.log_path) + ".1")
                    if bak.exists():
                        bak.unlink()
                    self.log_path.replace(bak)
                with open(self.log_path, "a", encoding="utf-8") as f:
                    f.write(line + "\n")
            except Exception:
                pass

    def read_logs(self, max_lines: int = 120) -> list[str]:
        if not self.log_path.is_file():
            return ["[Info] 워커 대기 중 — 스캔 또는 복구 작업을 시작하면 실시간 로그가 표시됩니다."]
        with self._log_lock:
            try:
                size = self.log_path.stat().st_size
                with open(self.log_path, "rb") as f:
                    if size > 32768:
                        f.seek(size - 32768)
                        raw = f.read()
                        nl = raw.find(b"\n")
                        if nl != -1:
                            raw = raw[nl + 1:]
                    else:
                        raw = f.read()
                lines = [ln.strip() for ln in raw.decode("utf-8", errors="replace").splitlines() if ln.strip()]
                return lines[-max_lines:]
            except Exception as e:
                return [f"[LogError] {e}"]

    def list_nas_directories(self, path_str: str = "", force_refresh: bool = False) -> dict:
        """Browse Synology NAS volumes and folders safely (60s TTL cache on root volume summary)."""
        if not path_str.strip():
            now = time.time()
            if not force_refresh and self._nas_root_cache is not None and (now - self._nas_root_cache_ts) < 60.0:
                return self._nas_root_cache
            roots = []
            for lbl, root_p in get_nas_roots():
                du = shutil.disk_usage(root_p)
                dirs = []
                try:
                    for ent in sorted(os.scandir(root_p), key=lambda e: e.name.lower()):
                        if ent.is_dir(follow_symlinks=False) and not ent.name.startswith("@") and not ent.name.startswith("."):
                            dirs.append({"name": ent.name, "path": f"/{lbl}/{ent.name}"})
                except Exception:
                    pass
                roots.append({
                    "name": f"/{lbl}",
                    "path": f"/{lbl}",
                    "total_gb": round(du.total / (1024 ** 3), 1),
                    "free_gb": round(du.free / (1024 ** 3), 1),
                    "used_pct": round((du.used / du.total) * 100, 1) if du.total else 0,
                    "dirs": dirs,
                })
            res = {"current": "/", "roots": roots, "dirs": []}
            self._nas_root_cache = res
            self._nas_root_cache_ts = now
            return res

        target = resolve_nas_path(path_str)
        if not target.is_dir():
            raise ValueError(f"디렉토리가 존재하지 않습니다: {path_str}")
        dirs = []
        nsm_direct = 0
        try:
            for ent in sorted(os.scandir(target), key=lambda e: e.name.lower()):
                if ent.is_dir(follow_symlinks=False):
                    if ent.name not in SKIP_SYSTEM_DIRS and not ent.name.startswith("@"):
                        dirs.append({"name": ent.name, "path": to_display_nas_path(Path(ent.path))})
                elif ent.is_file(follow_symlinks=False) and ent.name.lower().endswith(".nsm"):
                    nsm_direct += 1
        except Exception:
            pass
        return {"current": to_display_nas_path(target), "dirs": dirs, "direct_nsm_count": nsm_direct}

    def scan_nas_sync(
        self, target_path: str, decode_harr: bool = True, max_items: int = 3000, existing_scan_id: str | None = None
    ) -> dict:
        """Scan a NAS share/folder via os.scandir, inspect HARR footers & @eaDir rescue availability."""
        target = resolve_nas_path(target_path)
        if not target.is_dir():
            raise ValueError(f"대상 경로가 없습니다: {target_path}")

        scan_id = existing_scan_id or f"scan_nas_{uuid.uuid4().hex[:10]}"
        disp_target = to_display_nas_path(target)
        if not existing_scan_id:
            self.db.create_scan(scan_id, "nas", disp_target)
        if scan_id in self._cancel_scans:
            self.db.finish_scan(scan_id, "cancelled", error="사용자에 의해 스캔이 취소되었습니다.")
            self._cancel_scans.discard(scan_id)
            return self.db.get_scan(scan_id) or {}
        self._active_scan_id = scan_id
        self.log(f"[NAS Scan] 시작: {disp_target}")

        items = []
        cat_counts: Counter = Counter()
        ext_counts: Counter = Counter()
        total_bytes = 0
        rec_cnt = 0
        unrec_cnt = 0
        ransom_notes = 0
        scanned_dirs = 0
        skipped_mounts: list[str] = []
        last_prog_ts = time.time()
        remote_mounts = _get_remote_or_fuse_mount_paths()
        is_vol_root = disp_target in ("/volume1", "/volume2")
        stack = [target]

        try:
            while stack and len(items) < max_items:
                if scan_id in self._cancel_scans:
                    raise JobCancelledError("사용자에 의해 NAS 스캔이 중지되었습니다.")
                cur = stack.pop()
                scanned_dirs += 1
                try:
                    cur_dev = os.stat(cur, follow_symlinks=False).st_dev
                except OSError:
                    cur_dev = None
                try:
                    with os.scandir(cur) as it:
                        entries = sorted(it, key=lambda e: e.name)
                except OSError:
                    continue

                sub_dirs: list[Path] = []
                for ent in entries:
                    if scan_id in self._cancel_scans:
                        raise JobCancelledError("사용자에 의해 NAS 스캔이 중지되었습니다.")
                    if ent.is_dir(follow_symlinks=False):
                        if should_skip_nas_dir(ent.name, ent.path):
                            continue
                        try:
                            real_p = os.path.realpath(ent.path)
                            abs_p = os.path.abspath(ent.path)
                            if real_p in remote_mounts or abs_p in remote_mounts:
                                skipped_mounts.append(to_display_nas_path(Path(ent.path)))
                                continue
                            # Synology BTRFS shared folders directly under /volume1 or /volume2 have unique subvolume st_dev;
                            # inside any share (cur != target or non-volume-root), any st_dev change indicates an external mount.
                            if cur_dev is not None and not (is_vol_root and cur == target):
                                if os.stat(ent.path, follow_symlinks=False).st_dev != cur_dev:
                                    skipped_mounts.append(to_display_nas_path(Path(ent.path)))
                                    continue
                        except OSError:
                            continue
                        sub_dirs.append(Path(ent.path))
                    elif ent.is_file(follow_symlinks=False):
                        if ent.name in RANSOM_NOTES_NAMES:
                            ransom_notes += 1
                        elif ent.name.lower().endswith(".nsm"):
                            try:
                                sz = ent.stat(follow_symlinks=False).st_size
                            except OSError:
                                continue
                            total_bytes += sz
                            if decode_harr:
                                harr = parse_harr_footer_file(ent.path, known_size=sz)
                                if harr.category == "image" and not harr.recoverable:
                                    orig_name, _ = resolve_recovered_name(ent.name, harr.orig_ext)
                                    thumb = find_synology_eadir_thumb(ent.path, orig_name, verify_pixels=False)
                                    if thumb is not None:
                                        harr.recoverable = True
                                        harr.recover_reason = f"Synology @eaDir 썸네일 생존({thumb.name}) — 구출 가능"
                            else:
                                harr = HarrInfo(harr_valid=False, file_size=sz)
                            if harr.recoverable:
                                rec_cnt += 1
                            else:
                                unrec_cnt += 1
                            cat_counts[harr.category] += 1
                            ext_counts[harr.orig_ext or "(unknown)"] += 1
                            items.append({
                                "source_type": "nas",
                                "path": to_display_nas_path(Path(ent.path)),
                                "name": ent.name,
                                "size": sz,
                                "harr": harr.to_dict(),
                            })
                            if len(items) >= max_items:
                                break
                if sub_dirs:
                    stack.extend(reversed(sub_dirs))

                now_ts = time.time()
                if now_ts - last_prog_ts >= 1.5:
                    last_prog_ts = now_ts
                    self.db.update_scan_progress(
                        scan_id,
                        len(items),
                        total_bytes,
                        rec_cnt,
                        unrec_cnt,
                        summary={"scanned_dirs": scanned_dirs, "categories": dict(cat_counts)},
                    )

            summary = {
                "categories": dict(cat_counts),
                "top_exts": dict(ext_counts.most_common(20)),
                "ransom_notes": ransom_notes,
                "scanned_dirs": scanned_dirs,
                "skipped_mounts": skipped_mounts[:20],
                "truncated": len(items) >= max_items,
            }
            self.db.finish_scan(
                scan_id, "completed", len(items), total_bytes, rec_cnt, unrec_cnt, summary=summary, items=items
            )
            self.log(
                f"[NAS Scan] 완료: {disp_target} -> {scanned_dirs}개 폴더, 총 {len(items)}개 (.nsm), 복구가능 {rec_cnt}개, 불가 {unrec_cnt}개 ({total_bytes / (1024**3):.2f} GB)"
            )
            return self.db.get_scan(scan_id) or {}
        except JobCancelledError:
            partial_summary = {
                "categories": dict(cat_counts),
                "top_exts": dict(ext_counts.most_common(20)),
                "ransom_notes": ransom_notes,
                "scanned_dirs": scanned_dirs,
                "skipped_mounts": skipped_mounts[:20],
                "cancelled": True,
            }
            self.db.finish_scan(
                scan_id,
                "cancelled",
                len(items),
                total_bytes,
                rec_cnt,
                unrec_cnt,
                summary=partial_summary,
                items=items,
                error="사용자에 의해 NAS 스캔이 중지되었습니다.",
            )
            self.log(f"[NAS Scan] 취소됨: {disp_target} (중단 시점 {len(items)}개 발견)")
            return self.db.get_scan(scan_id) or {}
        except Exception as e:
            self.db.finish_scan(scan_id, "failed", error=str(e))
            self.log(f"[NAS Scan Error] {disp_target}: {e}")
            raise
        finally:
            if self._active_scan_id == scan_id:
                self._active_scan_id = None
            with self._cancel_lock:
                self._cancel_scans.discard(scan_id)
                self._scan_cancel_events.pop(scan_id, None)

    def enqueue_nas_scan(self, target_path: str, decode_harr: bool = True, max_items: int = 3000) -> str:
        target = resolve_nas_path(target_path)
        if not target.is_dir():
            raise ValueError(f"대상 경로가 없습니다: {target_path}")
        scan_id = f"scan_nas_{uuid.uuid4().hex[:10]}"
        disp_target = to_display_nas_path(target)
        self.db.create_scan(scan_id, "nas", disp_target)
        self._scan_q.put({
            "kind": "nas_scan",
            "scan_id": scan_id,
            "target_path": disp_target,
            "decode_harr": decode_harr,
            "max_items": max_items,
        })
        return scan_id

    def enqueue_gdrive_scan(
        self,
        drive_id: str = "",
        folder_id: str = "",
        folder_name: str = "/",
        peek_harr: bool = True,
        max_items: int = 500,
    ) -> str:
        scan_id = f"scan_gd_{uuid.uuid4().hex[:10]}"
        label = folder_name or ("개인 드라이브 (plex001)" if not drive_id else f"공유드라이브 ({drive_id})")
        self.db.create_scan(scan_id, "gdrive", label, drive_id=drive_id)
        self._scan_q.put({
            "kind": "gdrive_scan",
            "scan_id": scan_id,
            "drive_id": drive_id,
            "folder_id": folder_id,
            "peek_harr": peek_harr,
            "max_items": max_items,
        })
        return scan_id

    def _get_job_cancel_event(self, job_id: str) -> threading.Event:
        with self._cancel_lock:
            ev = self._job_cancel_events.get(job_id)
            if ev is None:
                ev = threading.Event()
                if job_id in self._cancel_jobs:
                    ev.set()
                self._job_cancel_events[job_id] = ev
            return ev

    def _get_scan_cancel_event(self, scan_id: str) -> threading.Event:
        with self._cancel_lock:
            ev = self._scan_cancel_events.get(scan_id)
            if ev is None:
                ev = threading.Event()
                if scan_id in self._cancel_scans:
                    ev.set()
                self._scan_cancel_events[scan_id] = ev
            return ev

    def enqueue_recovery_job(
        self,
        source_type: str,
        target: str,
        items: list[dict],
        *,
        drive_id: str = "",
        mode: str = "recover_promote",
        cleanup_mode: str = "delete",
    ) -> str:
        job_id = f"job_{source_type}_{uuid.uuid4().hex[:10]}"
        self.db.create_job(
            job_id,
            source_type,
            target,
            drive_id,
            mode,
            cleanup_mode,
            total_items=len(items),
            remaining_items=items,
        )
        self._get_job_cancel_event(job_id)
        self._q.put({
            "kind": "recovery_job",
            "job_id": job_id,
            "source_type": source_type,
            "target": target,
            "drive_id": drive_id,
            "items": items,
            "mode": mode,
            "cleanup_mode": cleanup_mode,
        })
        return job_id

    def cancel_job(self, job_id: str) -> dict:
        with self._cancel_lock:
            self._cancel_jobs.add(job_id)
            ev = self._job_cancel_events.get(job_id)
            if ev is None:
                ev = threading.Event()
                self._job_cancel_events[job_id] = ev
            ev.set()
        if self._active_job_id == job_id:
            self.db.update_job(job_id, current_stage="cancelling")
            self.log(f"[Job Cancel Requested] {job_id} — 즉시 중지 시그널 발송")
            return {"job_id": job_id, "state": "cancelling"}
        self.db.update_job(
            job_id,
            status="cancelled",
            current_stage="cancelled",
            finished_kst=get_kst_now_str(),
        )
        self.log(f"[Job Cancelled] {job_id} (대기열에서 즉시 취소)")
        return {"job_id": job_id, "state": "cancelled"}

    def cancel_all_jobs(self) -> dict:
        ids = self.db.list_active_or_queued_job_ids()
        if self._active_job_id and self._active_job_id not in ids:
            ids.insert(0, self._active_job_id)
        results = []
        for jid in ids:
            results.append(self.cancel_job(jid))
        return {"cancelled_ids": ids, "count": len(ids), "results": results}

    def resume_job(self, job_id: str) -> dict:
        jb = self.db.get_job(job_id, item_limit=1)
        if not jb:
            raise ValueError("작업을 찾을 수 없습니다.")
        if jb.get("status") in ("running", "queued"):
            raise ValueError("실행 중이거나 대기 중인 작업은 이어하기할 수 없습니다.")
        rem = self.db.get_job_remaining_items(job_id)
        if not rem:
            raise ValueError("이어하기할 잔여 미처리 항목이 없습니다.")

        # Filter out any item already recorded in job_items for this job_id
        done_rows = self.db.get_job_items(job_id, limit=50000)
        done_keys = set()
        for dr in done_rows:
            if dr.get("file_id"):
                done_keys.add(("fid", dr["file_id"]))
            if dr.get("source_path"):
                done_keys.add(("path", dr["source_path"]))

        src_type = jb.get("source_type", "nas")
        filtered: list[dict] = []
        skipped_done = 0
        for it in rem:
            fid = it.get("file_id", "")
            sp = it.get("path", "")
            if (fid and ("fid", fid) in done_keys) or (sp and ("path", sp) in done_keys):
                skipped_done += 1
                continue
            if src_type == "nas" and len(rem) <= 500 and sp and not resolve_nas_path(sp).is_file():
                skipped_done += 1
                continue
            filtered.append(it)

        if not filtered:
            self.db.save_job_remaining_items(job_id, [])
            raise ValueError(f"남은 항목이 이미 모두 처리되었거나 정리되었습니다 (제외 {skipped_done}건).")

        orig_target = jb.get("target", "")
        if not orig_target.startswith("이어하기("):
            new_target = f"이어하기({job_id}): {orig_target}"
        else:
            new_target = orig_target
        new_id = self.enqueue_recovery_job(
            src_type,
            new_target,
            filtered,
            drive_id=jb.get("drive_id", ""),
            mode=jb.get("mode", "recover_promote"),
            cleanup_mode=jb.get("cleanup_mode", "keep"),
        )
        self.db.save_job_remaining_items(job_id, [])
        return {"job_id": new_id, "queued_items": len(filtered), "skipped_already_done": skipped_done}

    def cancel_scan(self, scan_id: str) -> None:
        with self._cancel_lock:
            self._cancel_scans.add(scan_id)
            ev = self._scan_cancel_events.get(scan_id)
            if ev is None:
                ev = threading.Event()
                self._scan_cancel_events[scan_id] = ev
            ev.set()
        if self._active_scan_id != scan_id:
            self.db.finish_scan(scan_id, "cancelled", error="사용자에 의해 스캔이 취소되었습니다.")

    def get_queue_status(self) -> dict:
        settings = self.db.get_settings()
        with self._cancel_lock:
            cancelling_jobs = sorted(self._cancel_jobs)
        return {
            "active_job_id": self._active_job_id,
            "active_scan_id": self._active_scan_id,
            "cancelling_jobs": cancelling_jobs,
            "queued_tasks": self._q.qsize(),
            "watch_enabled": bool(settings.get("watch_enabled")),
            "watch_interval_min": int(settings.get("watch_interval_min", 360)),
            "rate_limit": self.gdrive.get_config_status(),
            "logs": self.read_logs(80),
        }

    def _scan_loop(self) -> None:
        while not self._stop.is_set():
            try:
                task = self._scan_q.get(timeout=1.5)
            except queue.Empty:
                continue
            try:
                kind = task.get("kind")
                if kind == "nas_scan":
                    self.scan_nas_sync(
                        task["target_path"],
                        decode_harr=bool(task.get("decode_harr", True)),
                        max_items=int(task.get("max_items", 3000)),
                        existing_scan_id=task["scan_id"],
                    )
                elif kind == "gdrive_scan":
                    self._exec_gdrive_scan(task)
            except Exception as e:
                self.log(f"[ScanWorker Error] {e}")
            finally:
                self._scan_q.task_done()

    def _run_loop(self) -> None:
        while not self._stop.is_set():
            try:
                task = self._q.get(timeout=2.0)
            except queue.Empty:
                self._maybe_run_auto_watch()
                continue

            try:
                kind = task.get("kind")
                if kind == "gdrive_scan":
                    self._exec_gdrive_scan(task)
                elif kind == "recovery_job":
                    self._exec_recovery_job(task)
            except Exception as e:
                self.log(f"[Worker Fatal Error] {e}")
            finally:
                self._q.task_done()

    def _maybe_run_auto_watch(self) -> None:
        if self._active_job_id or not self._q.empty():
            return
        settings = self.db.get_settings()
        if not settings.get("watch_enabled"):
            return
        interval_sec = max(10, int(settings.get("watch_interval_min", 360))) * 60
        if time.time() - self._last_watch_ts < interval_sec:
            return
        self._last_watch_ts = time.time()
        nas_paths = settings.get("watch_nas_paths") or []
        if not nas_paths:
            return
        self.log(f"[AutoWatch] 예약 감시 실행 ({len(nas_paths)}개 NAS 경로)")
        for p in nas_paths:
            try:
                scan = self.scan_nas_sync(p, decode_harr=True, max_items=1000)
                rec_items = [it for it in scan.get("items", []) if it.get("harr", {}).get("recoverable")]
                if rec_items:
                    self.enqueue_recovery_job(
                        "nas",
                        p,
                        rec_items,
                        mode="recover_promote" if settings.get("nas_auto_promote", True) else "recover_only",
                        cleanup_mode=settings.get("nas_cleanup_mode", "delete"),
                    )
            except Exception as e:
                self.log(f"[AutoWatch Error] {p}: {e}")

    def _exec_gdrive_scan(self, task: dict) -> None:
        scan_id = task["scan_id"]
        if scan_id in self._cancel_scans:
            self.db.finish_scan(scan_id, "cancelled", error="사용자에 의해 스캔이 취소되었습니다.")
            return
        self._active_scan_id = scan_id
        drive_id = task.get("drive_id", "")
        folder_id = task.get("folder_id", "")
        peek_harr = bool(task.get("peek_harr", False))
        max_items = int(task.get("max_items", 500) or 500)
        mode_str = "정밀푸터(병렬)" if peek_harr else "고속목록"
        self.log(f"[GDrive Scan] 시작({mode_str}): driveId={drive_id or 'personal'} folderId={folder_id or 'root'} max={max_items}")
        try:
            def _on_status(done: int, total: int, stage: str) -> None:
                self.db.update_scan_progress(
                    scan_id,
                    total_nsm=total,
                    summary={"stage": stage, "done": done, "total": total, "peek_harr": peek_harr},
                )

            items = self.gdrive.scan_nsm_files(
                drive_id=drive_id,
                folder_id=folder_id,
                peek_harr=peek_harr,
                max_items=max_items,
                progress_cb=lambda m: self.log(f"[GDrive Scan] {m}"),
                cancel_check=lambda: scan_id in self._cancel_scans,
                status_cb=_on_status,
            )
            cat_counts: Counter = Counter()
            ext_counts: Counter = Counter()
            rec_cnt = unrec_cnt = total_bytes = 0
            for it in items:
                h = it.get("harr", {})
                total_bytes += int(it.get("size", 0) or 0)
                if h.get("recoverable"):
                    rec_cnt += 1
                else:
                    unrec_cnt += 1
                cat_counts[h.get("category", "other")] += 1
                ext_counts[h.get("orig_ext") or "(unknown)"] += 1

            summary = {
                "categories": dict(cat_counts),
                "top_exts": dict(ext_counts.most_common(20)),
                "peek_harr": peek_harr,
                "truncated": len(items) >= max_items,
            }
            self.db.finish_scan(
                scan_id, "completed", len(items), total_bytes, rec_cnt, unrec_cnt, summary=summary, items=items
            )
            self.log(f"[GDrive Scan] 완료({mode_str}): 총 {len(items)}개 (.nsm), 복구가능 {rec_cnt}개, 불가 {unrec_cnt}개")
        except JobCancelledError:
            self.db.finish_scan(scan_id, "cancelled", error="사용자에 의해 스캔이 취소되었습니다.")
            self.log(f"[GDrive Scan] 취소됨: {scan_id}")
        except Exception as e:
            self.db.finish_scan(scan_id, "failed", error=str(e))
            self.log(f"[GDrive Scan Error] {e}")
        finally:
            if self._active_scan_id == scan_id:
                self._active_scan_id = None
            self._cancel_scans.discard(scan_id)

    def _fix_nas_owner(self, path: Path, is_dir: bool = False, mtime: float | None = None) -> None:
        try:
            os.chown(path, SYNOLOGY_UID, SYNOLOGY_GID)
            os.chmod(path, 0o755 if is_dir else 0o644)
            if not is_dir and mtime is not None:
                os.utime(path, (mtime, mtime))
        except Exception:
            pass

    def _cleanup_job_staging(self, job_id: str) -> None:
        for base in (NAS_VOLUME1, NAS_VOLUME2, DATA_DIR / "staging"):
            st = (base / ".nsm_recovery_staging") if base in (NAS_VOLUME1, NAS_VOLUME2) else base
            for cand in (st / job_id, st / "gdrive" / job_id):
                if cand.is_dir():
                    shutil.rmtree(cand, ignore_errors=True)

    def _exec_recovery_job(self, task: dict) -> None:
        job_id = task["job_id"]
        items = task["items"]
        if job_id in self._cancel_jobs:
            self.db.save_job_remaining_items(job_id, items)
            self.db.update_job(job_id, status="cancelled", current_stage="cancelled", finished_kst=get_kst_now_str())
            return

        self._active_job_id = job_id
        cancel_ev = self._get_job_cancel_event(job_id)
        source_type = task["source_type"]
        mode = task["mode"]
        cleanup_mode = task["cleanup_mode"]

        self.db.update_job(job_id, status="running", started_kst=get_kst_now_str(), total_items=len(items))
        self.log(f"[Job Start] {job_id} ({source_type}, {len(items)}개, mode={mode}, cleanup={cleanup_mode})")

        settings = self.db.get_settings()
        overwrite_existing = bool(settings.get("nas_overwrite_existing", False))
        sibling_cache: dict[tuple[str, str], bytes | None] = {}
        recovered_jpeg_pool: list[bytes] = []

        ok_cnt = fail_cnt = unrec_cnt = promo_cnt = rec_bytes = processed = 0
        cur_idx = 0
        try:
            for idx, item in enumerate(items):
                cur_idx = idx
                if job_id in self._cancel_jobs or cancel_ev.is_set():
                    remaining = items[idx:]
                    self.db.save_job_remaining_items(job_id, remaining)
                    self.db.update_job(
                        job_id,
                        status="cancelled",
                        current_stage="cancelled",
                        finished_kst=get_kst_now_str(),
                    )
                    self.log(f"[Job Cancelled] {job_id} (잔여 {len(remaining)}건 이어하기 보존)")
                    return

                if source_type == "nas":
                    res = self._process_single_nas_item(
                        job_id,
                        item,
                        mode,
                        cleanup_mode,
                        overwrite_existing=overwrite_existing,
                        recovered_jpeg_pool=recovered_jpeg_pool,
                    )
                else:
                    res = self._process_single_gdrive_item(
                        job_id,
                        item,
                        mode,
                        cleanup_mode,
                        sibling_cache=sibling_cache,
                        cancel_event=cancel_ev,
                        recovered_jpeg_pool=recovered_jpeg_pool,
                    )

                processed += 1
                cur_idx = idx + 1
                self.db.add_job_item(job_id, res)
                st = res["status"]
                if st == "ok":
                    ok_cnt += 1
                    rec_bytes += int(res.get("orig_size", 0) or 0)
                    if res.get("promoted"):
                        promo_cnt += 1
                elif st == "unrecoverable":
                    unrec_cnt += 1
                else:
                    fail_cnt += 1

                self.db.update_job(
                    job_id,
                    processed_items=processed,
                    ok_items=ok_cnt,
                    fail_items=fail_cnt,
                    unrecoverable_items=unrec_cnt,
                    promoted_items=promo_cnt,
                    recovered_bytes=rec_bytes,
                    current_file=res.get("orig_name", ""),
                    current_stage="cancelling" if (job_id in self._cancel_jobs or cancel_ev.is_set()) else st,
                )
                if processed % 50 == 0:
                    self.db.save_job_remaining_items(job_id, items[cur_idx:])

            self.db.save_job_remaining_items(job_id, [])
            self.db.update_job(
                job_id,
                status="completed",
                finished_kst=get_kst_now_str(),
                current_stage="done",
            )
            self.log(
                f"[Job Complete] {job_id}: 성공={ok_cnt}, 원본복귀={promo_cnt}, 불가={unrec_cnt}, 실패={fail_cnt} ({rec_bytes/(1024**2):.1f} MB)"
            )
        except JobCancelledError:
            remaining = items[cur_idx:]
            self.db.save_job_remaining_items(job_id, remaining)
            self.db.update_job(
                job_id,
                status="cancelled",
                finished_kst=get_kst_now_str(),
                current_stage="cancelled",
            )
            self.log(f"[Job Cancelled] {job_id} (즉시 중단, 잔여 {len(remaining)}건 이어하기 보존)")
        except Exception as e:
            remaining = items[cur_idx:]
            self.db.save_job_remaining_items(job_id, remaining)
            self.db.update_job(
                job_id,
                status="failed",
                error=str(e)[:400],
                current_stage="failed",
                finished_kst=get_kst_now_str(),
            )
            self.log(f"[Job Failed] {job_id}: {e} (잔여 {len(remaining)}건 이어하기 보존)")
        finally:
            self._cleanup_job_staging(job_id)
            with self._cancel_lock:
                self._cancel_jobs.discard(job_id)
                self._job_cancel_events.pop(job_id, None)
            self._active_job_id = None

    def _get_quarantine_dest(self, src_path: Path, staging_root: Path) -> Path:
        """Preserve relative directory hierarchy inside .nsm_quarantine to prevent filename collisions."""
        r_src = src_path.resolve()
        vol_root = None
        for root in (NAS_VOLUME1, NAS_VOLUME2):
            try:
                r_root = root.resolve()
                if r_root in r_src.parents:
                    vol_root = r_root
                    break
            except Exception:
                continue
        if vol_root is not None:
            rel = r_src.relative_to(vol_root)
            q_dest = vol_root / ".nsm_quarantine" / rel
        else:
            q_dest = staging_root.parent / ".nsm_quarantine" / src_path.name
        if q_dest.exists():
            q_dest = q_dest.with_name(f"{q_dest.stem}_{int(time.time())}{q_dest.suffix}")
        q_dest.parent.mkdir(parents=True, exist_ok=True)
        return q_dest

    def _process_single_nas_item(
        self,
        job_id: str,
        item: dict,
        mode: str,
        cleanup_mode: str,
        *,
        overwrite_existing: bool = False,
        recovered_jpeg_pool: list[bytes] | None = None,
    ) -> dict:
        nsm_disp = item.get("path", "")
        src_path = resolve_nas_path(nsm_disp)
        harr_dict = item.get("harr") or {}
        if src_path.is_file():
            harr = parse_harr_footer_file(src_path)
            nsm_size = src_path.stat().st_size
        else:
            ext_fb = str(harr_dict.get("orig_ext") or "")
            cat_fb = str(harr_dict.get("category") or (classify_extension(ext_fb) if ext_fb else "other"))
            harr = HarrInfo(
                False,
                int(item.get("size") or harr_dict.get("orig_size") or 0),
                orig_ext=ext_fb,
                enc_len=int(harr_dict.get("enc_len") or 0),
                category=cat_fb,
            )
            nsm_size = int(item.get("size") or 0)

        orig_name, _ = resolve_recovered_name(src_path.name, harr.orig_ext)
        base_rec = {
            "source_path": nsm_disp,
            "orig_name": orig_name,
            "category": harr.category,
            "orig_size": harr.orig_size,
            "nsm_size": nsm_size,
            "enc_len": harr.enc_len,
            "status": "failed",
            "promoted": False,
            "cleaned": False,
        }
        if not src_path.is_file():
            base_rec["error"] = "원본 .nsm 파일을 찾을 수 없습니다."
            return base_rec

        allow_footerless = (not harr.harr_valid) and nsm_size >= 512
        if not harr.recoverable and not (harr.category == "image") and not allow_footerless:
            base_rec["status"] = "unrecoverable"
            base_rec["error"] = harr.recover_reason
            return base_rec

        self.db.update_job(job_id, current_file=orig_name, current_stage="recovering_and_verifying")
        staging_root = get_staging_dir_for_nas_target(src_path)
        job_stage = staging_root / job_id
        job_stage.mkdir(parents=True, exist_ok=True)
        staged_out = job_stage / orig_name

        try:
            src_mtime = src_path.stat().st_mtime
            cancel_fn = lambda: job_id in self._cancel_jobs
            fallback_sib = None
            if harr.category == "image" and recovered_jpeg_pool:
                fallback_sib = recovered_jpeg_pool[-1]
            method, verify = recover_and_verify_file(
                str(src_path), str(staged_out), harr, sibling_head_bytes=fallback_sib, cancel_check=cancel_fn
            )
            promoted_ext = str(verify.get("promoted_ext") or "").strip()
            if promoted_ext and not orig_name.lower().endswith(promoted_ext.lower()):
                new_orig_name = str(Path(orig_name).with_suffix(promoted_ext))
                new_staged = staged_out.with_name(new_orig_name)
                os.replace(staged_out, new_staged)
                staged_out = new_staged
                orig_name = new_orig_name
                base_rec["orig_name"] = orig_name
            if verify.get("inferred_category"):
                base_rec["category"] = str(verify["inferred_category"])
            out_sz = staged_out.stat().st_size
            if out_sz <= 0:
                raise RuntimeError("복구 출력 파일 크기가 0바이트입니다.")
            if (
                recovered_jpeg_pool is not None
                and orig_name.lower().endswith((".jpg", ".jpeg"))
                and len(recovered_jpeg_pool) < 12
                and out_sz > 4096
            ):
                try:
                    with open(staged_out, "rb") as jf:
                        jhead = jf.read(min(65536, out_sz))
                    if jhead.startswith(b"\xff\xd8\xff"):
                        recovered_jpeg_pool.append(jhead)
                except OSError:
                    pass

            base_rec.update({
                "status": "ok",
                "method": method,
                "verify_detail": verify.get("detail", "Verified OK"),
                "orig_size": out_sz,
            })

            if mode == "recover_promote":
                self.db.update_job(job_id, current_file=orig_name, current_stage="promoting_to_original_folder")
                final_dest = src_path.parent / orig_name
                protected_collision = False
                if final_dest.exists() and final_dest.stat().st_size > 0 and not overwrite_existing:
                    # Never overwrite an existing clean file blindly; place side-by-side & keep .nsm safe
                    protected_collision = True
                    final_dest = src_path.parent / f"{final_dest.stem}_recovered{final_dest.suffix}"
                    if final_dest.exists():
                        final_dest = src_path.parent / f"{final_dest.stem}_{int(time.time())}{final_dest.suffix}"

                tmp_dest = src_path.parent / f".{final_dest.name}.recover_tmp"
                if tmp_dest.exists():
                    tmp_dest.unlink()
                try:
                    try:
                        os.replace(staged_out, tmp_dest)
                    except OSError:
                        shutil.copy2(staged_out, tmp_dest)
                    if tmp_dest.stat().st_size != out_sz:
                        raise RuntimeError("대상 폴더 복사 크기 불일치")
                    os.replace(tmp_dest, final_dest)
                    self._fix_nas_owner(final_dest, is_dir=False, mtime=src_mtime)
                    base_rec["promoted"] = True

                    if protected_collision:
                        base_rec["verify_detail"] += f" | 동일 이름 파일 보호 → {final_dest.name} 저장(.nsm 보존)"
                    elif cleanup_mode == "delete":
                        src_path.unlink()
                        base_rec["cleaned"] = True
                    elif cleanup_mode == "quarantine":
                        q_dest = self._get_quarantine_dest(src_path, staging_root)
                        try:
                            os.replace(src_path, q_dest)
                        except OSError:
                            shutil.move(str(src_path), str(q_dest))
                        base_rec["cleaned"] = True
                finally:
                    if tmp_dest.exists():
                        tmp_dest.unlink()

            self.log(f"[NAS OK] {orig_name} | {method} | {base_rec['verify_detail']} | promoted={base_rec['promoted']} cleaned={base_rec['cleaned']}")
            return base_rec
        except JobCancelledError:
            raise
        except UnrecoverableFormatError as ufe:
            base_rec["status"] = "unrecoverable"
            base_rec["error"] = str(ufe)
            self.log(f"[NAS Unrecoverable] {src_path.name}: {ufe}")
            return base_rec
        except ValueError as ve:
            if "Unrecoverable" in str(ve) or "평문" in str(ve) or "HARR" in str(ve) or "No intact sibling" in str(ve):
                base_rec["status"] = "unrecoverable"
            else:
                base_rec["status"] = "failed"
            base_rec["error"] = str(ve)
            self.log(f"[NAS Skip/Fail] {src_path.name}: {ve}")
            return base_rec
        except Exception as e:
            base_rec["status"] = "failed"
            base_rec["error"] = str(e)
            self.log(f"[NAS Error] {src_path.name}: {e}")
            return base_rec
        finally:
            if staged_out.exists():
                try:
                    staged_out.unlink()
                except OSError:
                    pass
            try:
                if job_stage.exists() and not any(job_stage.iterdir()):
                    job_stage.rmdir()
            except OSError:
                pass

    def _process_single_gdrive_item(
        self,
        job_id: str,
        item: dict,
        mode: str,
        cleanup_mode: str,
        *,
        sibling_cache: dict[tuple[str, str], bytes | None] | None = None,
        cancel_event: threading.Event | None = None,
        recovered_jpeg_pool: list[bytes] | None = None,
    ) -> dict:
        file_id = item.get("file_id", "")
        drive_id = item.get("drive_id", "")
        parent_id = item.get("parent_id", "")
        nsm_name = item.get("name", "")
        src_disp = item.get("path", nsm_name)
        file_size = int(item.get("size", 0) or 0)
        cancel_fn = lambda: (job_id in self._cancel_jobs) or (cancel_event is not None and cancel_event.is_set())

        harr_dict = item.get("harr") or {}
        init_orig, _ = resolve_recovered_name(nsm_name, str(harr_dict.get("orig_ext") or ""))
        base_rec = {
            "source_path": src_disp,
            "file_id": file_id,
            "parent_id": parent_id,
            "orig_name": init_orig,
            "category": str(harr_dict.get("category") or "other"),
            "orig_size": int(harr_dict.get("orig_size") or 0),
            "nsm_size": file_size,
            "enc_len": int(harr_dict.get("enc_len") or 0),
            "status": "failed",
            "promoted": False,
            "cleaned": False,
        }

        if not file_id:
            base_rec["error"] = "Google Drive file_id 누락"
            return base_rec

        stage_dir = get_gdrive_staging_dir() / job_id / file_id
        orig_name = init_orig
        last_cb_ts = [0.0]

        def _make_transfer_cb(label: str):
            def _cb(done_b: int, tot_b: int):
                now = time.time()
                if now - last_cb_ts[0] < 2.0 and done_b < tot_b:
                    return
                last_cb_ts[0] = now
                pct = int((done_b / tot_b) * 100) if tot_b > 0 else 0
                self.db.update_job(
                    job_id,
                    current_file=orig_name,
                    current_stage=f"{label} {done_b / (1024**2):.1f}/{tot_b / (1024**2):.1f} MB ({pct}%)",
                )
            return _cb

        try:
            if cancel_fn():
                raise JobCancelledError("사용자에 의해 작업이 취소되었습니다.")

            if not harr_dict.get("harr_valid") and file_size >= 50:
                try:
                    harr = self.gdrive.peek_harr_footer(file_id, file_size, nsm_name, cancel_event=cancel_event)
                except TypeError:
                    harr = self.gdrive.peek_harr_footer(file_id, file_size, nsm_name)
            else:
                harr = HarrInfo(**harr_dict) if harr_dict else HarrInfo(False, file_size)

            orig_name, _ = resolve_recovered_name(nsm_name, harr.orig_ext)
            base_rec.update({
                "orig_name": orig_name,
                "category": harr.category,
                "orig_size": harr.orig_size,
                "enc_len": harr.enc_len,
            })

            # Track 1/3/10: Pre-download Range probe to avoid downloading unrecoverable files (v0x17 <1MB, 96GB NSP/XCI, footerless noise)
            allow_footerless = False
            if not harr.harr_valid and file_size >= 4096:
                if hasattr(self.gdrive, "probe_footerless_magic"):
                    fl_ok, fl_reason = self.gdrive.probe_footerless_magic(
                        file_id, file_size, cancel_event=cancel_event
                    )
                    if fl_ok:
                        allow_footerless = True
                    else:
                        base_rec["status"] = "unrecoverable"
                        base_rec["error"] = fl_reason
                        return base_rec

            if not harr.recoverable and not allow_footerless:
                base_rec["status"] = "unrecoverable"
                base_rec["error"] = harr.recover_reason
                return base_rec

            if harr.harr_valid and harr.recoverable and hasattr(self.gdrive, "preprobe_gdrive_recoverable"):
                ok_probe, probe_reason = self.gdrive.preprobe_gdrive_recoverable(
                    file_id, file_size, harr, cancel_event=cancel_event
                )
                if not ok_probe:
                    base_rec["status"] = "unrecoverable"
                    base_rec["error"] = probe_reason
                    self.log(f"[GDrive PreProbe Skip] {orig_name}: {probe_reason}")
                    return base_rec

            stage_dir.mkdir(parents=True, exist_ok=True)
            local_nsm = stage_dir / nsm_name
            local_out = stage_dir / orig_name

            self.db.update_job(job_id, current_file=orig_name, current_stage="gdrive_downloading")
            try:
                self.gdrive.download_file(
                    file_id,
                    local_nsm,
                    expected_size=file_size,
                    progress_cb=_make_transfer_cb("다운로드 중"),
                    cancel_check=cancel_fn,
                    cancel_event=cancel_event,
                )
            except TypeError:
                self.gdrive.download_file(
                    file_id,
                    local_nsm,
                    expected_size=file_size,
                    progress_cb=_make_transfer_cb("다운로드 중"),
                )

            sibling_head = None
            if harr.category in ("video", "image"):
                ext_tag = ".mkv" if harr.orig_ext == ".mkv" else ""
                cache_key = (parent_id, f"{harr.category}{ext_tag}")
                if sibling_cache is not None and cache_key in sibling_cache:
                    sibling_head = sibling_cache[cache_key]
                else:
                    if harr.category == "image":
                        exts = (".jpg", ".jpeg")
                    elif harr.orig_ext == ".mkv":
                        exts = (".mkv",)
                    else:
                        exts = (".mp4", ".mov", ".m4v")
                    try:
                        sibling_head = self.gdrive.find_sibling_head(
                            parent_id,
                            drive_id,
                            exts,
                            include_tail=(harr.category == "video" and harr.orig_ext != ".mkv"),
                            search_cousins=(harr.category == "image" or harr.orig_ext == ".mkv"),
                            cancel_event=cancel_event,
                        )
                    except TypeError:
                        sibling_head = self.gdrive.find_sibling_head(parent_id, drive_id, exts)
                    if sibling_cache is not None:
                        sibling_cache[cache_key] = sibling_head
                if sibling_head is None and harr.category == "image" and recovered_jpeg_pool:
                    sibling_head = recovered_jpeg_pool[-1]

            self.db.update_job(job_id, current_file=orig_name, current_stage="recovering_and_verifying")
            method, verify = recover_and_verify_file(
                str(local_nsm), str(local_out), harr, sibling_head_bytes=sibling_head, cancel_check=cancel_fn
            )
            promoted_ext = str(verify.get("promoted_ext") or "").strip()
            if promoted_ext and not orig_name.lower().endswith(promoted_ext.lower()):
                new_orig_name = str(Path(orig_name).with_suffix(promoted_ext))
                new_local_out = local_out.with_name(new_orig_name)
                os.replace(local_out, new_local_out)
                local_out = new_local_out
                orig_name = new_orig_name
                base_rec["orig_name"] = orig_name
            if verify.get("inferred_category"):
                base_rec["category"] = str(verify["inferred_category"])
            out_sz = local_out.stat().st_size

            if (
                recovered_jpeg_pool is not None
                and orig_name.lower().endswith((".jpg", ".jpeg"))
                and len(recovered_jpeg_pool) < 12
                and out_sz > 4096
            ):
                try:
                    with open(local_out, "rb") as jf:
                        jhead = jf.read(min(65536, out_sz))
                    if jhead.startswith(b"\xff\xd8\xff"):
                        recovered_jpeg_pool.append(jhead)
                except OSError:
                    pass

            base_rec.update({
                "status": "ok",
                "method": method,
                "verify_detail": verify.get("detail", "Verified OK"),
                "orig_size": out_sz,
            })

            if mode == "recover_promote":
                self.db.update_job(job_id, current_file=orig_name, current_stage="gdrive_uploading_verifying")
                try:
                    uploaded = self.gdrive.upload_recovered_file(
                        local_out,
                        orig_name,
                        parent_id,
                        drive_id=drive_id,
                        progress_cb=_make_transfer_cb("업로드 중"),
                        cancel_check=cancel_fn,
                        cancel_event=cancel_event,
                    )
                except TypeError:
                    uploaded = self.gdrive.upload_recovered_file(local_out, orig_name, parent_id)
                base_rec["promoted"] = True
                dedup_tag = " [중복 생략]" if uploaded.get("deduplicated") else ""
                base_rec["verify_detail"] += f" | Drive ID={uploaded.get('id')} MD5={uploaded.get('md5Checksum', 'ok')}{dedup_tag}"

                if cleanup_mode != "keep":
                    self.gdrive.trash_or_delete_nsm(file_id, mode=cleanup_mode)
                    base_rec["cleaned"] = True

            self.log(f"[GDrive OK] {orig_name} | {method} | {base_rec['verify_detail']}")
            return base_rec
        except JobCancelledError:
            raise
        except UnrecoverableFormatError as ufe:
            base_rec["status"] = "unrecoverable"
            base_rec["error"] = str(ufe)
            self.log(f"[GDrive Unrecoverable] {nsm_name}: {ufe}")
            return base_rec
        except ValueError as ve:
            base_rec["status"] = "unrecoverable" if "Unrecoverable" in str(ve) or "평문" in str(ve) else "failed"
            base_rec["error"] = str(ve)
            self.log(f"[GDrive Skip/Fail] {nsm_name}: {ve}")
            return base_rec
        except Exception as e:
            base_rec["status"] = "failed"
            base_rec["error"] = str(e)
            self.log(f"[GDrive Error] {nsm_name}: {e}")
            return base_rec
        finally:
            try:
                shutil.rmtree(stage_dir, ignore_errors=True)
            except Exception:
                pass
