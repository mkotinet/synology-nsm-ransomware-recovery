"""FastAPI backend server for Synology NAS & Google Drive NSM Recovery Hub."""

from __future__ import annotations

import csv
import io
import json
import os
import shutil
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Optional

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

from app import __version__
from app.auth import (
    SlidingRateLimiter,
    authenticate_request,
    extract_token,
    get_client_ip,
    issue_session_token,
    verify_admin_credentials,
)
from app.config import APP_PORT, BASE_DIR, PUBLIC_DIR, get_kst_date_str, get_kst_now_str, resolve_nas_path
from app.db import Database
from app.gdrive_client import GoogleDriveClient, RateLimitCooldownError
from app.icons import ensure_pwa_icons
from app.worker import RecoveryWorker

CSP_HEADER = "; ".join([
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: blob:",
    "font-src 'self' data:",
    "connect-src 'self'",
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "form-action 'self'",
])


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)


class NasScanRequest(BaseModel):
    target_path: str = Field(..., min_length=1, max_length=500)
    decode_harr: bool = True
    max_items: int = Field(default=3000, ge=1, le=50000)
    async_mode: bool = False


class GdriveScanRequest(BaseModel):
    drive_id: str = ""
    folder_id: str = ""
    folder_name: str = "/"
    peek_harr: bool = False
    max_items: int = Field(default=500, ge=1, le=50000)


class RecoverStartRequest(BaseModel):
    source_type: str = Field(..., pattern="^(nas|gdrive)$")
    scan_id: str = ""
    target: str = ""
    drive_id: str = ""
    mode: str = Field(default="recover_promote", pattern="^(recover_promote|recover_only)$")
    cleanup_mode: str = Field(default="delete", pattern="^(delete|quarantine|trash|keep)$")
    selected_paths: Optional[list[str]] = None
    selected_indices: Optional[list[int]] = None
    include_categories: Optional[list[str]] = None
    only_recoverable: bool = True


class SettingsPatchRequest(BaseModel):
    nas_cleanup_mode: Optional[str] = Field(default=None, pattern="^(delete|quarantine|keep)$")
    nas_auto_promote: Optional[bool] = None
    nas_overwrite_existing: Optional[bool] = None
    gdrive_cleanup_mode: Optional[str] = Field(default=None, pattern="^(trash|delete|keep)$")
    gdrive_tps_limit: Optional[float] = Field(default=None, ge=0.3, le=20.0)
    gdrive_bwlimit: Optional[str] = None
    watch_enabled: Optional[bool] = None
    watch_interval_min: Optional[int] = Field(default=None, ge=10, le=10080)
    watch_nas_paths: Optional[list[str]] = None
    watch_gdrive_targets: Optional[list[dict]] = None


class OAuthClientPatchRequest(BaseModel):
    client_id: str = Field(..., min_length=10, max_length=200)
    client_secret: str = Field(..., min_length=6, max_length=200)


def _apply_security_headers(resp: Response) -> Response:
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    resp.headers["Content-Security-Policy"] = CSP_HEADER
    return resp


def _load_version_meta() -> dict[str, Any]:
    vp = BASE_DIR / "version.json"
    try:
        return json.loads(vp.read_text(encoding="utf-8"))
    except Exception:
        return {"version": __version__, "build": "dev", "name": "NSM Recovery Hub", "features": []}


def create_app(
    db: Database | None = None,
    gdrive: GoogleDriveClient | None = None,
    worker: RecoveryWorker | None = None,
    start_worker: bool = True,
) -> FastAPI:
    """Application factory enabling isolated unit & integration tests."""
    db_inst = db or Database()
    gdrive_inst = gdrive or GoogleDriveClient(db_inst)
    worker_inst = worker or RecoveryWorker(db_inst, gdrive_inst)

    ensure_pwa_icons(PUBLIC_DIR / "static" / "icons")
    auth_limiter = SlidingRateLimiter(30, 60.0)
    action_limiter = SlidingRateLimiter(30, 60.0)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if start_worker:
            worker_inst.start()
        yield
        worker_inst.stop()

    app = FastAPI(title="NSM Recovery Hub", version=__version__, lifespan=lifespan)
    app.state.db = db_inst
    app.state.gdrive = gdrive_inst
    app.state.worker = worker_inst

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next):
        resp = await call_next(request)
        return _apply_security_headers(resp)

    def require_auth(request: Request) -> dict:
        sess = authenticate_request(request, db_inst)
        if not sess:
            raise HTTPException(status_code=401, detail="로그인이 필요한 비공개 서비스입니다.")
        return sess

    # --- 1) Public Health, Version, PWA & Static Routes ---
    @app.get("/api/healthz")
    @app.head("/api/healthz")
    def healthz():
        return JSONResponse(
            {
                "status": "ok",
                "version": __version__,
                "kst": get_kst_now_str(),
                "kst_date": get_kst_date_str(),
            },
            headers={"Cache-Control": "no-cache, no-store, must-revalidate"},
        )

    @app.get("/api/version")
    @app.get("/version.json")
    @app.head("/api/version")
    def version_endpoint():
        return JSONResponse(
            _load_version_meta(),
            headers={"Cache-Control": "no-cache, no-store, must-revalidate"},
        )

    @app.get("/manifest.json")
    @app.head("/manifest.json")
    def manifest_file():
        return FileResponse(
            PUBLIC_DIR / "manifest.json",
            media_type="application/manifest+json",
            headers={"Cache-Control": "no-cache, no-store, must-revalidate"},
        )

    @app.get("/sw.js")
    @app.head("/sw.js")
    def service_worker_file():
        return FileResponse(
            PUBLIC_DIR / "sw.js",
            media_type="application/javascript; charset=utf-8",
            headers={
                "Cache-Control": "no-cache, no-store, must-revalidate",
                "Service-Worker-Allowed": "/",
            },
        )

    @app.get("/")
    @app.get("/index.html")
    @app.head("/")
    def index_file():
        return FileResponse(
            PUBLIC_DIR / "index.html",
            media_type="text/html; charset=utf-8",
            headers={"Cache-Control": "no-cache, no-store, must-revalidate"},
        )

    @app.get("/static/{rel_path:path}")
    def static_file(rel_path: str):
        base = (PUBLIC_DIR / "static").resolve()
        target = (base / rel_path).resolve()
        if not str(target).startswith(str(base)) or not target.is_file():
            raise HTTPException(status_code=404, detail="Not Found")
        is_icon = target.suffix.lower() in (".png", ".ico")
        cc = "public, max-age=604800" if is_icon else "no-cache, must-revalidate"
        return FileResponse(target, headers={"Cache-Control": cc})

    # --- 2) Auth Endpoints ---
    @app.post("/api/auth/login")
    def login(body: LoginRequest, request: Request):
        ip = get_client_ip(request)
        ua = request.headers.get("user-agent", "")
        if not auth_limiter.allow(ip):
            raise HTTPException(status_code=429, detail="로그인 시도가 너무 많습니다. 1분 후 다시 시도하세요.")
        if not verify_admin_credentials(body.username, body.password):
            db_inst.add_audit("LOGIN_FAIL", body.username, "DENIED", ip, ua)
            raise HTTPException(status_code=401, detail="아이디 또는 비밀번호가 일치하지 않습니다.")
        token, exp = issue_session_token(db_inst, body.username.strip())
        db_inst.add_audit("LOGIN_SUCCESS", body.username.strip(), "OK", ip, ua)
        return {
            "ok": True,
            "token": token,
            "expires_ts": exp,
            "user": {"username": body.username.strip(), "role": "admin"},
        }

    @app.get("/api/auth/me")
    def auth_me(sess: dict = Depends(require_auth)):
        return {"ok": True, "user": sess}

    @app.post("/api/auth/logout")
    def auth_logout(request: Request):
        tok = extract_token(request)
        if tok:
            db_inst.delete_session(tok)
        return {"ok": True}

    # --- 3) Protected Hub Dashboard Status ---
    @app.get("/api/status")
    def hub_status(_sess: dict = Depends(require_auth)):
        q = worker_inst.get_queue_status()
        nas = worker_inst.list_nas_directories("")
        scans = db_inst.list_scans(limit=12)
        jobs = db_inst.list_jobs(limit=15)
        active_job = db_inst.get_job(q["active_job_id"], item_limit=20) if q["active_job_id"] else None
        return {
            "ok": True,
            "kst": get_kst_now_str(),
            "queue": q,
            "nas_roots": nas.get("roots", []),
            "active_job": active_job,
            "recent_scans": scans,
            "recent_jobs": jobs,
        }

    # --- 4) Synology NAS APIs ---
    @app.get("/api/nas/browse")
    def nas_browse(path: str = "", _sess: dict = Depends(require_auth)):
        try:
            return worker_inst.list_nas_directories(path)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.post("/api/nas/scan")
    def nas_scan(body: NasScanRequest, request: Request, _sess: dict = Depends(require_auth)):
        ip = get_client_ip(request)
        if not action_limiter.allow(ip):
            raise HTTPException(status_code=429, detail="요청이 너무 많습니다.")
        try:
            if body.async_mode:
                scan_id = worker_inst.enqueue_nas_scan(
                    body.target_path, decode_harr=body.decode_harr, max_items=body.max_items
                )
                db_inst.add_audit("NAS_SCAN_QUEUED", body.target_path, "OK", ip, request.headers.get("user-agent", ""), f"scan={scan_id}")
                return {"ok": True, "scan_id": scan_id, "async": True}
            scan = worker_inst.scan_nas_sync(body.target_path, decode_harr=body.decode_harr, max_items=body.max_items)
            db_inst.add_audit("NAS_SCAN", body.target_path, "OK", ip, request.headers.get("user-agent", ""), f"nsm={scan.get('total_nsm', 0)}")
            return {"ok": True, "scan": scan}
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    # --- 5) Google Drive (plex001) APIs ---
    @app.get("/api/gdrive/drives")
    def gdrive_drives(_sess: dict = Depends(require_auth)):
        cfg = gdrive_inst.get_config_status()
        if not cfg.get("configured"):
            return {"ok": False, "configured": False, "config": cfg, "drives": []}
        try:
            info = gdrive_inst.get_account_and_drives()
            return {"ok": True, "configured": True, "config": cfg, **info}
        except RateLimitCooldownError as e:
            return {"ok": False, "configured": True, "rate_limited": True, "error": str(e), "config": gdrive_inst.get_config_status(), "drives": []}
        except Exception as e:
            raise HTTPException(status_code=502, detail=f"Google Drive 조회 오류: {e}")

    @app.get("/api/gdrive/folders")
    def gdrive_folders(drive_id: str = "", parent_id: str = "root", _sess: dict = Depends(require_auth)):
        try:
            folders = gdrive_inst.list_folders(drive_id=drive_id, parent_id=parent_id)
            return {"ok": True, "folders": folders}
        except RateLimitCooldownError as e:
            raise HTTPException(status_code=429, detail=str(e))
        except Exception as e:
            raise HTTPException(status_code=502, detail=str(e))

    @app.post("/api/gdrive/scan")
    def gdrive_scan(body: GdriveScanRequest, request: Request, _sess: dict = Depends(require_auth)):
        ip = get_client_ip(request)
        if not action_limiter.allow(ip):
            raise HTTPException(status_code=429, detail="요청이 너무 많습니다.")
        scan_id = worker_inst.enqueue_gdrive_scan(
            drive_id=body.drive_id,
            folder_id=body.folder_id,
            folder_name=body.folder_name,
            peek_harr=body.peek_harr,
            max_items=body.max_items,
        )
        db_inst.add_audit("GDRIVE_SCAN_QUEUED", f"{body.drive_id or 'personal'}:{body.folder_name}", "OK", ip, request.headers.get("user-agent", ""))
        return {"ok": True, "scan_id": scan_id}

    # --- 6) Scans, Jobs & Recovery Triggers ---
    @app.get("/api/scans/{scan_id}")
    def get_scan(scan_id: str, _sess: dict = Depends(require_auth)):
        sc = db_inst.get_scan(scan_id)
        if not sc:
            raise HTTPException(status_code=404, detail="스캔 기록을 찾을 수 없습니다.")
        return {"ok": True, "scan": sc}

    @app.post("/api/scans/{scan_id}/cancel")
    def cancel_scan(scan_id: str, request: Request, _sess: dict = Depends(require_auth)):
        worker_inst.cancel_scan(scan_id)
        db_inst.add_audit("SCAN_CANCELLED", scan_id, "OK", get_client_ip(request), request.headers.get("user-agent", ""))
        return {"ok": True}

    @app.post("/api/recover/start")
    def start_recovery(body: RecoverStartRequest, request: Request, _sess: dict = Depends(require_auth)):
        ip = get_client_ip(request)
        if not action_limiter.allow(ip):
            raise HTTPException(status_code=429, detail="요청이 너무 많습니다.")

        items: list[dict] = []
        target_label = body.target
        drive_id = body.drive_id

        if body.scan_id:
            sc = db_inst.get_scan(body.scan_id)
            if not sc:
                raise HTTPException(status_code=404, detail="스캔 기록을 찾을 수 없습니다.")
            items = sc.get("items", [])
            target_label = target_label or sc.get("target", "")
            drive_id = drive_id or sc.get("drive_id", "")
        elif body.source_type == "nas" and body.target:
            sc = worker_inst.scan_nas_sync(body.target, decode_harr=True)
            items = sc.get("items", [])
            target_label = sc.get("target", body.target)
        else:
            raise HTTPException(status_code=400, detail="scan_id 또는 NAS target 경로가 필요합니다.")

        if body.selected_indices is not None:
            idx_set = {i for i in body.selected_indices if 0 <= i < len(items)}
            items = [items[i] for i in sorted(idx_set)]
        elif body.selected_paths:
            sel = set(body.selected_paths)
            items = [it for it in items if it.get("path") in sel or it.get("file_id") in sel]
        elif body.only_recoverable:
            items = [it for it in items if (it.get("harr") or {}).get("recoverable")]

        if body.include_categories:
            cats = set(body.include_categories)
            items = [it for it in items if (it.get("harr") or {}).get("category") in cats]

        skipped_already_done = 0
        if body.source_type == "nas" and len(items) <= 500:
            existing_items = []
            for it in items:
                if resolve_nas_path(it.get("path", "")).is_file():
                    existing_items.append(it)
                else:
                    skipped_already_done += 1
            items = existing_items

        if not items:
            msg = (
                f"선택한 {skipped_already_done}개 항목의 원본 .nsm 파일이 이미 복구·정리되어 남은 작업이 없습니다."
                if skipped_already_done > 0
                else "복구 가능한 대상 파일이 없습니다."
            )
            raise HTTPException(status_code=400, detail=msg)

        job_id = worker_inst.enqueue_recovery_job(
            body.source_type,
            target_label,
            items,
            drive_id=drive_id,
            mode=body.mode,
            cleanup_mode=body.cleanup_mode,
        )
        db_inst.add_audit(
            "RECOVERY_JOB_START",
            f"{body.source_type}:{target_label}",
            "OK",
            ip,
            request.headers.get("user-agent", ""),
            f"job={job_id}, count={len(items)}, skipped={skipped_already_done}, mode={body.mode}, cleanup={body.cleanup_mode}",
        )
        return {"ok": True, "job_id": job_id, "queued_items": len(items), "skipped_already_done": skipped_already_done}

    @app.get("/api/jobs")
    def list_jobs(_sess: dict = Depends(require_auth)):
        return {"ok": True, "jobs": db_inst.list_jobs(limit=30)}

    @app.get("/api/jobs/{job_id}")
    def get_job(job_id: str, status: Optional[str] = None, limit: int = 1000, _sess: dict = Depends(require_auth)):
        clamped_limit = max(1, min(limit, 5000))
        jb = db_inst.get_job(job_id, item_limit=clamped_limit, item_status=status)
        if not jb:
            raise HTTPException(status_code=404, detail="작업을 찾을 수 없습니다.")
        return {"ok": True, "job": jb}

    @app.post("/api/jobs/cancel-all")
    def cancel_all_jobs(request: Request, _sess: dict = Depends(require_auth)):
        res = worker_inst.cancel_all_jobs()
        db_inst.add_audit(
            "JOBS_CANCEL_ALL",
            f"count={res.get('count', 0)}",
            "OK",
            get_client_ip(request),
            request.headers.get("user-agent", ""),
            ",".join(res.get("cancelled_ids") or [])[:250],
        )
        return {"ok": True, **res}

    @app.post("/api/jobs/{job_id}/cancel")
    def cancel_job(job_id: str, request: Request, _sess: dict = Depends(require_auth)):
        res = worker_inst.cancel_job(job_id)
        db_inst.add_audit("JOB_CANCELLED", job_id, "OK", get_client_ip(request), request.headers.get("user-agent", ""), res.get("state", ""))
        return {"ok": True, **res}

    @app.post("/api/jobs/{job_id}/resume")
    def resume_job(job_id: str, request: Request, _sess: dict = Depends(require_auth)):
        ip = get_client_ip(request)
        if not action_limiter.allow(ip):
            raise HTTPException(status_code=429, detail="요청이 너무 많습니다.")
        try:
            res = worker_inst.resume_job(job_id)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        db_inst.add_audit(
            "JOB_RESUMED",
            job_id,
            "OK",
            ip,
            request.headers.get("user-agent", ""),
            f"new_job={res['job_id']}, count={res['queued_items']}, skipped={res['skipped_already_done']}",
        )
        return {"ok": True, **res}

    @app.get("/api/jobs/{job_id}/export.csv")
    def export_job_csv(job_id: str, _sess: dict = Depends(require_auth)):
        jb = db_inst.get_job(job_id, item_limit=1)
        if not jb:
            raise HTTPException(status_code=404, detail="작업을 찾을 수 없습니다.")
        items = db_inst.get_job_items(job_id)
        buf = io.StringIO()
        buf.write("\ufeff")  # UTF-8 BOM for Excel Korean compatibility
        writer = csv.writer(buf)
        writer.writerow([
            "source_path", "orig_name", "category", "orig_size", "enc_len",
            "status", "method", "verify_detail", "promoted", "cleaned", "error", "updated_kst",
        ])
        for it in items:
            writer.writerow([
                it.get("source_path", ""),
                it.get("orig_name", ""),
                it.get("category", ""),
                it.get("orig_size", 0),
                it.get("enc_len", 0),
                it.get("status", ""),
                it.get("method", ""),
                it.get("verify_detail", ""),
                "Y" if it.get("promoted") else "N",
                "Y" if it.get("cleaned") else "N",
                it.get("error", ""),
                it.get("updated_kst", ""),
            ])
        safe_id = "".join(c for c in job_id if c.isalnum() or c in ("_", "-")) or "job"
        return Response(
            content=buf.getvalue().encode("utf-8"),
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="nsm_{safe_id}.csv"',
                "Cache-Control": "no-cache, no-store, must-revalidate",
            },
        )

    @app.post("/api/jobs/{job_id}/retry-failed")
    def retry_failed_job(job_id: str, request: Request, _sess: dict = Depends(require_auth)):
        ip = get_client_ip(request)
        if not action_limiter.allow(ip):
            raise HTTPException(status_code=429, detail="요청이 너무 많습니다.")
        jb = db_inst.get_job(job_id, item_limit=1)
        if not jb:
            raise HTTPException(status_code=404, detail="작업을 찾을 수 없습니다.")
        failed = db_inst.get_job_items(job_id, status="failed")
        if not failed:
            raise HTTPException(status_code=400, detail="재시도할 실패 항목이 없습니다.")
        src_type = jb.get("source_type", "nas")
        drive_id = jb.get("drive_id", "")
        skipped_missing = 0
        retry_items = []
        for f in failed:
            err_txt = f.get("error") or ""
            if "원본 .nsm 파일을 찾을 수 없습니다" in err_txt:
                skipped_missing += 1
                continue
            harr_hint = {
                "orig_ext": os.path.splitext(f.get("orig_name", ""))[1].lower(),
                "category": f.get("category", "other"),
                "orig_size": int(f.get("orig_size") or 0),
                "enc_len": int(f.get("enc_len") or 0),
            }
            if src_type == "nas":
                if not resolve_nas_path(f.get("source_path", "")).is_file():
                    skipped_missing += 1
                    continue
                retry_items.append({
                    "source_type": "nas",
                    "path": f["source_path"],
                    "name": os.path.basename(f["source_path"]),
                    "harr": harr_hint,
                })
            else:
                fid = f.get("file_id", "")
                nsm_sz = int(f.get("nsm_size") or 0)
                if nsm_sz <= 0 and fid:
                    nsm_sz = gdrive_inst.get_file_size(fid)
                if nsm_sz <= 0:
                    skipped_missing += 1
                    continue
                retry_items.append({
                    "source_type": "gdrive",
                    "file_id": fid,
                    "drive_id": drive_id,
                    "parent_id": f.get("parent_id", ""),
                    "name": os.path.basename(f.get("source_path") or f.get("orig_name") or ""),
                    "path": f.get("source_path", ""),
                    "size": nsm_sz,
                    "harr": harr_hint,
                })

        if not retry_items:
            raise HTTPException(
                status_code=400,
                detail=f"재시도 가능한 항목이 없습니다 (원본 .nsm 누락·삭제 {skipped_missing}건 제외됨).",
            )

        new_id = worker_inst.enqueue_recovery_job(
            src_type,
            f"재시도({job_id}): {jb.get('target', '')}",
            retry_items,
            drive_id=drive_id,
            mode=jb.get("mode", "recover_promote"),
            cleanup_mode=jb.get("cleanup_mode", "keep"),
        )
        db_inst.add_audit(
            "JOB_RETRY_FAILED",
            job_id,
            "OK",
            ip,
            request.headers.get("user-agent", ""),
            f"new_job={new_id}, count={len(retry_items)}, skipped_missing={skipped_missing}",
        )
        return {"ok": True, "job_id": new_id, "queued_items": len(retry_items), "skipped_missing": skipped_missing}

    # --- 7) Settings, Google OAuth Upgrade & Audit Logs ---
    @app.get("/api/settings")
    def get_settings(_sess: dict = Depends(require_auth)):
        return {
            "ok": True,
            "settings": db_inst.get_settings(),
            "gdrive_config": gdrive_inst.get_config_status(),
        }

    @app.put("/api/settings")
    def put_settings(body: SettingsPatchRequest, request: Request, _sess: dict = Depends(require_auth)):
        patch = {k: v for k, v in body.model_dump().items() if v is not None}
        updated = db_inst.update_settings(patch)
        db_inst.add_audit("SETTINGS_UPDATED", "hub", "OK", get_client_ip(request), request.headers.get("user-agent", ""), json.dumps(patch, ensure_ascii=False))
        return {"ok": True, "settings": updated}

    @app.put("/api/settings/gdrive-oauth")
    def put_gdrive_oauth(body: OAuthClientPatchRequest, request: Request, _sess: dict = Depends(require_auth)):
        try:
            res = gdrive_inst.update_custom_oauth_client(body.client_id, body.client_secret)
            db_inst.add_audit("GDRIVE_OAUTH_UPDATED", "rclone.conf", "OK", get_client_ip(request), request.headers.get("user-agent", ""))
            return {"ok": True, **res}
        except Exception as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.get("/api/audit")
    def list_audit(_sess: dict = Depends(require_auth)):
        return {"ok": True, "logs": db_inst.list_audits(100), "kst": get_kst_now_str()}

    return app


app = create_app()

if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=APP_PORT)
