"""API security, Auth Gate, Strict CSP, PWA, and NAS worker integration tests."""

from __future__ import annotations

import os
import shutil
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from tests.test_harr_and_engines import make_harr_nsm


class TestServerAndAuth(unittest.TestCase):
    def setUp(self):
        try:
            from fastapi.testclient import TestClient  # noqa: F401
        except (ImportError, RuntimeError):
            self.skipTest("fastapi/httpx not installed in this runtime")

        self.tmp = Path(tempfile.mkdtemp(prefix="nsm_api_test_"))
        self.vol1 = self.tmp / "volume1"
        self.vol2 = self.tmp / "volume2"
        self.data_dir = self.tmp / "data"
        (self.vol1 / "Download" / "Comics").mkdir(parents=True, exist_ok=True)
        (self.vol2 / "docker").mkdir(parents=True, exist_ok=True)
        self.data_dir.mkdir(parents=True, exist_ok=True)

        # Put valid encrypted archive inside /volume1/Download/Comics
        cbz = self.tmp / "ch1.zip"
        with zipfile.ZipFile(cbz, "w", compression=zipfile.ZIP_DEFLATED) as z:
            z.writestr("000_pad.txt", "A" * 5000, compress_type=zipfile.ZIP_STORED)
            z.writestr("001_page.txt", "Clean manga page intact!")
        nsm_file = self.vol1 / "Download" / "Comics" / "ch1.nsm"
        nsm_file.write_bytes(make_harr_nsm(cbz.read_bytes(), "zip", enc_len=4096))

        # Patch config paths safely inside isolated test
        import app.config as cfg
        self.orig_v1, self.orig_v2, self.orig_dd = cfg.NAS_VOLUME1, cfg.NAS_VOLUME2, cfg.DATA_DIR
        cfg.NAS_VOLUME1 = self.vol1
        cfg.NAS_VOLUME2 = self.vol2
        cfg.DATA_DIR = self.data_dir

        import app.worker as wk
        wk.NAS_VOLUME1 = self.vol1
        wk.NAS_VOLUME2 = self.vol2
        wk.DATA_DIR = self.data_dir

        from app.db import Database
        from app.gdrive_client import GoogleDriveClient
        from app.main import create_app
        from fastapi.testclient import TestClient

        self.db = Database(self.data_dir / "test.db")
        self.gd = GoogleDriveClient(self.db, conf_path=self.tmp / "missing_rclone.conf")
        self.worker = wk.RecoveryWorker(self.db, self.gd)
        self.app = create_app(db=self.db, gdrive=self.gd, worker=self.worker, start_worker=False)
        self.client = TestClient(self.app)

    def tearDown(self):
        import app.config as cfg
        import app.worker as wk
        cfg.NAS_VOLUME1, cfg.NAS_VOLUME2, cfg.DATA_DIR = self.orig_v1, self.orig_v2, self.orig_dd
        wk.NAS_VOLUME1, wk.NAS_VOLUME2, wk.DATA_DIR = self.orig_v1, self.orig_v2, self.orig_dd
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_public_pwa_headers_and_zero_inline_scripts(self):
        r_health = self.client.get("/api/healthz")
        self.assertEqual(r_health.status_code, 200)
        self.assertIn("script-src 'self'", r_health.headers.get("Content-Security-Policy", ""))
        self.assertEqual(r_health.headers.get("X-Frame-Options"), "DENY")

        r_ver = self.client.get("/api/version")
        self.assertEqual(r_ver.status_code, 200)
        self.assertIn("no-store", r_ver.headers.get("Cache-Control", ""))

        r_sw = self.client.get("/sw.js")
        self.assertEqual(r_sw.status_code, 200)
        self.assertEqual(r_sw.headers.get("Service-Worker-Allowed"), "/")

        r_idx = self.client.get("/")
        self.assertEqual(r_idx.status_code, 200)
        self.assertNotIn("onclick=", r_idx.text)

    def test_unauthenticated_blocked_401(self):
        for ep in ("/api/status", "/api/nas/browse", "/api/gdrive/drives", "/api/jobs", "/api/settings", "/api/audit"):
            res = self.client.get(ep)
            self.assertEqual(res.status_code, 401, f"Expected 401 on {ep}, got {res.status_code}")

    def test_auth_login_and_nas_scan_promote_lifecycle(self):
        # Bad password fails
        bad = self.client.post("/api/auth/login", json={"username": "mvkotinet", "password": "wrong_password"})
        self.assertEqual(bad.status_code, 401)

        # Valid ADMIN_PIN or password logs in cleanly
        ok = self.client.post("/api/auth/login", json={"username": "mvkotinet", "password": os.environ.get("ADMIN_PIN", "danmin2026")})
        self.assertEqual(ok.status_code, 200)
        tok = ok.json()["token"]
        hdrs = {"Authorization": f"Bearer {tok}"}

        # Path traversal blocked
        trav = self.client.get("/api/nas/browse?path=/volume1/../../etc", headers=hdrs)
        self.assertEqual(trav.status_code, 400)

        # Valid scan discovers ch1.nsm -> orig_ext .zip -> recoverable=True
        sc = self.client.post("/api/nas/scan", json={"target_path": "/volume1/Download/Comics"}, headers=hdrs)
        self.assertEqual(sc.status_code, 200)
        scan = sc.json()["scan"]
        self.assertEqual(scan["total_nsm"], 1)
        self.assertEqual(scan["recoverable_cnt"], 1)

        # Execute worker item directly in-process to verify recovery + promote + delete .nsm
        res = self.worker._process_single_nas_item("job_test_1", scan["items"][0], "recover_promote", "delete")
        self.assertEqual(res["status"], "ok")
        self.assertTrue(res["promoted"])
        self.assertTrue(res["cleaned"])
        self.assertTrue((self.vol1 / "Download" / "Comics" / "ch1.zip").is_file())
        self.assertFalse((self.vol1 / "Download" / "Comics" / "ch1.nsm").exists())

    def test_gdrive_recovery_promote_lifecycle(self):
        # Build synthetic encrypted XLSX stored remotely
        xlsx_orig = self.tmp / "sheet.xlsx"
        with zipfile.ZipFile(xlsx_orig, "w", compression=zipfile.ZIP_DEFLATED) as z:
            z.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>')
            z.writestr("_rels/.rels", '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>')
            z.writestr("pad.bin", "Z" * 5000, compress_type=zipfile.ZIP_STORED)
            z.writestr("xl/workbook.xml", '<?xml version="1.0" encoding="UTF-8"?><workbook/>')
        nsm_bytes = make_harr_nsm(xlsx_orig.read_bytes(), "xlsx", enc_len=4096)

        from app.harr import parse_harr_footer_bytes
        harr = parse_harr_footer_bytes(nsm_bytes[-128:], len(nsm_bytes), "sheet.nsm")

        uploaded_records = []
        cleaned_ids = []

        def fake_download(file_id, dest_path, expected_size=0, progress_cb=None):
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            dest_path.write_bytes(nsm_bytes)

        def fake_upload(local_path, target_name, parent_id):
            uploaded_records.append((target_name, parent_id, local_path.stat().st_size))
            return {"id": "new_clean_id", "md5Checksum": "ok"}

        def fake_trash(file_id, mode="trash"):
            cleaned_ids.append((file_id, mode))

        item = {
            "source_type": "gdrive",
            "file_id": "remote_nsm_123",
            "drive_id": "",
            "parent_id": "folder_parent_99",
            "name": "sheet.nsm",
            "path": "plex001/sheet.nsm",
            "size": len(nsm_bytes),
            "harr": harr.to_dict(),
        }
        self.db.create_job("job_gd_test", "gdrive", "plex001", "", "recover_promote", "trash", total_items=1)
        with patch.object(self.gd, "download_file", side_effect=fake_download), \
             patch.object(self.gd, "upload_recovered_file", side_effect=fake_upload), \
             patch.object(self.gd, "trash_or_delete_nsm", side_effect=fake_trash):
            res = self.worker._process_single_gdrive_item("job_gd_test", item, "recover_promote", "trash")

        self.assertEqual(res["status"], "ok")
        self.assertTrue(res["promoted"])
        self.assertTrue(res["cleaned"])
        self.assertEqual(uploaded_records[0][0], "sheet.xlsx")
        self.assertEqual(uploaded_records[0][1], "folder_parent_99")
        self.assertEqual(cleaned_ids, [("remote_nsm_123", "trash")])

    def test_quarantine_preserves_subfolders_and_overwrite_protection(self):
        # Create two different folders containing identically named 'doc.nsm'
        for sub in ("A", "B"):
            d = self.vol1 / "Download" / sub
            d.mkdir(parents=True, exist_ok=True)
            zp = self.tmp / f"doc_{sub}.zip"
            with zipfile.ZipFile(zp, "w", compression=zipfile.ZIP_DEFLATED) as z:
                z.writestr("000_pad.txt", "P" * 5000, compress_type=zipfile.ZIP_STORED)
                z.writestr("body.txt", f"folder-{sub}")
            (d / "doc.nsm").write_bytes(make_harr_nsm(zp.read_bytes(), "zip", enc_len=4096))

        r1 = self.worker._process_single_nas_item("job_q", {"path": "/volume1/Download/A/doc.nsm"}, "recover_promote", "quarantine")
        r2 = self.worker._process_single_nas_item("job_q", {"path": "/volume1/Download/B/doc.nsm"}, "recover_promote", "quarantine")
        self.assertEqual(r1["status"], "ok")
        self.assertEqual(r2["status"], "ok")
        self.assertTrue((self.vol1 / ".nsm_quarantine" / "Download" / "A" / "doc.nsm").is_file())
        self.assertTrue((self.vol1 / ".nsm_quarantine" / "Download" / "B" / "doc.nsm").is_file())

        # Overwrite protection when an intact clean file already exists
        existing_dir = self.vol1 / "Download" / "Protect"
        existing_dir.mkdir(parents=True, exist_ok=True)
        existing_clean = existing_dir / "keepme.zip"
        existing_clean.write_bytes(b"ORIGINAL_CLEAN_CONTENT")
        zp_p = self.tmp / "keepme_src.zip"
        with zipfile.ZipFile(zp_p, "w", compression=zipfile.ZIP_DEFLATED) as z:
            z.writestr("000_pad.txt", "P" * 5000, compress_type=zipfile.ZIP_STORED)
            z.writestr("hello.txt", "world")
        (existing_dir / "keepme.nsm").write_bytes(make_harr_nsm(zp_p.read_bytes(), "zip", enc_len=4096))

        rp = self.worker._process_single_nas_item(
            "job_p", {"path": "/volume1/Download/Protect/keepme.nsm"}, "recover_promote", "delete", overwrite_existing=False
        )
        self.assertEqual(rp["status"], "ok")
        self.assertEqual(existing_clean.read_bytes(), b"ORIGINAL_CLEAN_CONTENT")
        self.assertTrue((existing_dir / "keepme_recovered.zip").is_file())
        self.assertTrue((existing_dir / "keepme.nsm").is_file())

    def test_gdrive_duplicate_upload_skip_by_md5(self):
        import hashlib
        sample = self.tmp / "clean.bin"
        sample.write_bytes(b"verified-recovered-payload-12345")
        expected_md5 = hashlib.md5(sample.read_bytes()).hexdigest()
        existing_meta = {
            "id": "existing_drive_id_77",
            "name": "clean.bin",
            "size": str(sample.stat().st_size),
            "md5Checksum": expected_md5,
        }
        with patch.object(self.gd, "find_existing_file_in_parent", return_value=existing_meta), \
             patch.object(self.gd, "_request") as mock_req:
            out = self.gd.upload_recovered_file(sample, "clean.bin", "parent_1")
        self.assertTrue(out.get("deduplicated"))
        self.assertEqual(out["id"], "existing_drive_id_77")
        mock_req.assert_not_called()

    def test_only_recoverable_filter_csv_export_and_retry_failed(self):
        ok = self.client.post("/api/auth/login", json={"username": "mvkotinet", "password": os.environ.get("ADMIN_PIN", "danmin2026")})
        hdrs = {"Authorization": f"Bearer {ok.json()['token']}"}

        # Add an unrecoverable small PDF alongside ch1.nsm
        (self.vol1 / "Download" / "Comics" / "tiny.nsm").write_bytes(make_harr_nsm(b"%PDF-tiny", "pdf", enc_len=4096))
        sc = self.client.post("/api/nas/scan", json={"target_path": "/volume1/Download/Comics"}, headers=hdrs).json()["scan"]
        self.assertEqual(sc["total_nsm"], 2)
        self.assertEqual(sc["recoverable_cnt"], 1)

        # only_recoverable=True queues ONLY the 1 recoverable zip, skipping tiny.nsm
        st = self.client.post(
            "/api/recover/start",
            json={"source_type": "nas", "scan_id": sc["id"], "mode": "recover_only", "cleanup_mode": "keep", "only_recoverable": True},
            headers=hdrs,
        )
        self.assertEqual(st.status_code, 200)
        self.assertEqual(st.json()["queued_items"], 1)

        # Seed a completed job with 1 ok, 1 real failed, 1 missing failed, 1 unrecoverable
        (self.vol1 / "Download" / "Comics" / "broken.nsm").write_bytes(make_harr_nsm(b"X" * 9000, "mp4", enc_len=4096))
        self.db.create_job("job_csv_1", "nas", "/volume1/Download", "", "recover_only", "keep", total_items=4)
        self.db.add_job_item("job_csv_1", {"source_path": "/volume1/Download/Comics/ch1.nsm", "orig_name": "ch1.zip", "category": "archive", "status": "ok", "method": "zip_cd_carving"})
        self.db.add_job_item("job_csv_1", {"source_path": "/volume1/Download/Comics/broken.nsm", "orig_name": "broken.mp4", "category": "video", "orig_size": 9000, "nsm_size": 9060, "enc_len": 4096, "status": "failed", "error": "temp IO error"})
        self.db.add_job_item("job_csv_1", {"source_path": "/volume1/Download/Comics/already_gone.nsm", "orig_name": "gone.mp4", "category": "video", "status": "failed", "error": "temp error"})
        self.db.add_job_item("job_csv_1", {"source_path": "/volume1/Download/Comics/tiny.nsm", "orig_name": "tiny.pdf", "category": "pdf", "status": "unrecoverable", "error": "Unrecoverable size"})

        csv_res = self.client.get("/api/jobs/job_csv_1/export.csv", headers=hdrs)
        self.assertEqual(csv_res.status_code, 200)
        self.assertIn("text/csv", csv_res.headers.get("content-type", ""))
        self.assertTrue(csv_res.text.startswith("\ufeff"))
        self.assertIn("ch1.zip", csv_res.text)
        self.assertIn("broken.mp4", csv_res.text)

        # Verify status filtering on GET /api/jobs/{job_id}?status=...
        det_fail = self.client.get("/api/jobs/job_csv_1?status=failed", headers=hdrs).json()["job"]
        self.assertEqual(len(det_fail["items"]), 2)
        self.assertTrue(all(it["status"] == "failed" for it in det_fail["items"]))

        retry_res = self.client.post("/api/jobs/job_csv_1/retry-failed", headers=hdrs)
        self.assertEqual(retry_res.status_code, 200)
        self.assertEqual(retry_res.json()["queued_items"], 1)
        self.assertEqual(retry_res.json()["skipped_missing"], 1)

    def test_pwa_version_consistency_and_boot_reconcile(self):
        import json
        from app import __version__
        from app.config import BASE_DIR, PUBLIC_DIR

        ver_meta = json.loads((BASE_DIR / "version.json").read_text(encoding="utf-8"))
        idx_html = (PUBLIC_DIR / "index.html").read_text(encoding="utf-8")
        sw_js = (PUBLIC_DIR / "sw.js").read_text(encoding="utf-8")

        self.assertEqual(ver_meta["version"], __version__)
        self.assertIn(f'content="{__version__}"', idx_html)
        self.assertIn(f"style.css?v={__version__}", idx_html)
        self.assertIn(f"app.js?v={__version__}", idx_html)
        self.assertIn(f"nsm-recovery-hub-v{__version__}", sw_js)

        # Boot reconciliation cleans leftover running/queued tasks
        self.db.create_job("job_zombie", "nas", "/volume1/Download", "", "recover_only", "keep", total_items=5)
        self.db.update_job("job_zombie", status="running")
        self.db.create_scan("scan_zombie", "nas", "/volume1/Download")
        rec = self.db.reconcile_interrupted_on_boot()
        self.assertEqual(rec["jobs_reconciled"], 1)
        self.assertEqual(rec["scans_reconciled"], 1)
        self.assertEqual(self.db.get_job("job_zombie")["status"], "failed")
        self.assertEqual(self.db.get_scan("scan_zombie")["status"], "failed")

    def test_recover_start_skips_deleted_nas_and_gdrive_retry_nsm_size(self):
        ok = self.client.post("/api/auth/login", json={"username": "mvkotinet", "password": os.environ.get("ADMIN_PIN", "danmin2026")})
        hdrs = {"Authorization": f"Bearer {ok.json()['token']}"}

        # Scan folder with 2 valid zips, then delete 1 before starting recovery
        z_buf = make_harr_nsm(b"PK\x03\x04" + (b"A" * 6000), "zip", enc_len=4096)
        (self.vol1 / "Download" / "Comics" / "ch2.nsm").write_bytes(z_buf)
        sc = self.client.post("/api/nas/scan", json={"target_path": "/volume1/Download/Comics"}, headers=hdrs).json()["scan"]
        (self.vol1 / "Download" / "Comics" / "ch2.nsm").unlink()

        st = self.client.post(
            "/api/recover/start",
            json={"source_type": "nas", "scan_id": sc["id"], "mode": "recover_only", "cleanup_mode": "keep", "only_recoverable": True},
            headers=hdrs,
        )
        self.assertEqual(st.status_code, 200)
        self.assertEqual(st.json()["queued_items"], 1)
        self.assertEqual(st.json()["skipped_already_done"], 1)

        # Missing NAS item preserves fallback extension from harr metadata instead of misparsing release tags
        ghost = {
            "source_type": "nas",
            "path": "/volume1/Download/Movie.2022.x265-RARBG.nsm",
            "harr": {"orig_ext": ".mkv", "category": "video", "orig_size": 500000, "enc_len": 262144},
        }
        rec = self.worker._process_single_nas_item("job_ghost", ghost, "recover_only", "keep")
        self.assertEqual(rec["status"], "failed")
        self.assertEqual(rec["orig_name"], "Movie.2022.x265-RARBG.mkv")
        self.assertEqual(rec["category"], "video")

        # GDrive retry uses exact stored nsm_size (not orig_size + 128)
        self.db.create_job("job_gd_1", "gdrive", "/", "drv1", "recover_only", "keep", total_items=1)
        self.db.add_job_item("job_gd_1", {
            "source_path": "/Movies/clip.mp4.nsm",
            "file_id": "fid_123",
            "parent_id": "pid_1",
            "orig_name": "clip.mp4",
            "category": "video",
            "orig_size": 1000000,
            "nsm_size": 1000077,
            "enc_len": 4096,
            "status": "failed",
            "error": "network timeout",
        })
        from unittest.mock import patch
        with patch.object(self.worker, "enqueue_recovery_job", return_value="job_gd_retry") as mock_enq:
            r = self.client.post("/api/jobs/job_gd_1/retry-failed", headers=hdrs)
            self.assertEqual(r.status_code, 200)
            passed_items = mock_enq.call_args[0][2]
            self.assertEqual(len(passed_items), 1)
            self.assertEqual(passed_items[0]["size"], 1000077)

        # ConfigParser with % in secret + thread-local session check
        conf_p = self.tmp / "rclone_pct.conf"
        conf_p.write_text('[gdrive_personal]\ntype = drive\nclient_id = cid\nclient_secret = sec%25with%percent\ntoken = {"access_token":"tok123"}\n', encoding="utf-8")
        from app.gdrive_client import GoogleDriveClient
        gd = GoogleDriveClient(self.db, conf_path=conf_p)
        self.assertEqual(gd._get_access_token(force_refresh=False), "tok123")
        self.assertIsNotNone(gd._get_session())

    def test_large_selection_indices_and_fast_enqueue_past_500_items(self):
        tok = self.client.post(
            "/api/auth/login",
            json={"username": "mvkotinet", "password": os.environ.get("ADMIN_PIN", "danmin2026")},
        ).json()["token"]
        hdrs = {"Authorization": f"Bearer {tok}"}
        bulk_items = [
            {
                "source_type": "nas",
                "path": f"/volume1/bulk/f_{i}.mp4.nsm",
                "name": f"f_{i}.mp4.nsm",
                "size": 10000,
                "harr": {"recoverable": True, "category": "video", "orig_ext": ".mp4"},
            }
            for i in range(600)
        ]
        self.db.create_scan("scan_bulk_600", "nas", "/volume1/bulk")
        self.db.finish_scan("scan_bulk_600", "completed", 600, 6000000, 600, 0, summary={}, items=bulk_items)

        from unittest.mock import patch
        with patch.object(self.worker, "enqueue_recovery_job", return_value="job_bulk_1") as mock_enq:
            r = self.client.post(
                "/api/recover/start",
                headers=hdrs,
                json={
                    "source_type": "nas",
                    "scan_id": "scan_bulk_600",
                    "target": "/volume1/bulk",
                    "selected_indices": list(range(550)),
                    "only_recoverable": False,
                },
            )
            self.assertEqual(r.status_code, 200, r.text)
            self.assertEqual(r.json()["queued_items"], 550)
            self.assertEqual(len(mock_enq.call_args[0][2]), 550)


if __name__ == "__main__":
    unittest.main()
