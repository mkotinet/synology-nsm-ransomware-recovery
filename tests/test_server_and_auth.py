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
        except ImportError:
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


if __name__ == "__main__":
    unittest.main()
