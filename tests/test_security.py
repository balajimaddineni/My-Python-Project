import http.cookiejar
import json
import re
import sqlite3
import sys
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
import uuid
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import app


class TrustVaultSecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tempdir = tempfile.TemporaryDirectory(prefix="trustvault-tests-")
        cls.original_paths = (app.DATA_DIR, app.FILES_DIR, app.DATABASE)
        app.DATA_DIR = Path(cls.tempdir.name)
        app.FILES_DIR = app.DATA_DIR / "files"
        app.DATABASE = app.DATA_DIR / "test.sqlite3"
        app.initialize()
        cls.server = app.ThreadingHTTPServer(("127.0.0.1", 0), app.TrustVaultHandler)
        cls.server.daemon_threads = False
        cls.server_thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.server_thread.start()
        cls.base_url = "http://127.0.0.1:{}".format(cls.server.server_address[1])

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.server_thread.join(timeout=5)
        cls.tempdir.cleanup()
        app.DATA_DIR, app.FILES_DIR, app.DATABASE = cls.original_paths

    def client(self):
        jar = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
        return opener

    def request(self, client, path, data=None, headers=None):
        request = urllib.request.Request(
            self.base_url + path, data=data, headers=headers or {}
        )
        try:
            with client.open(request) as response:
                return response.status, response.read(), response.headers
        except urllib.error.HTTPError as error:
            try:
                body = error.read()
                headers = error.headers
                status = error.code
            finally:
                error.close()
            return status, body, headers

    def get(self, client, path):
        return self.request(client, path)

    def post_form(self, client, path, values):
        return self.request(
            client,
            path,
            urllib.parse.urlencode(values).encode("utf-8"),
            {"Content-Type": "application/x-www-form-urlencoded"},
        )

    def csrf(self, client):
        status, body, _ = self.get(client, "/")
        self.assertEqual(status, 200)
        match = re.search(rb'name="csrf" value="([^"]+)"', body)
        self.assertIsNotNone(match, "authenticated form must contain CSRF token")
        return match.group(1).decode("ascii")

    def signup(self):
        client = self.client()
        status, body, _ = self.get(client, "/signup")
        self.assertEqual(status, 200)
        token = re.search(rb'name="csrf" value="([^"]+)"', body).group(1).decode("ascii")
        email = "{}@example.test".format(uuid.uuid4().hex)
        status, _, _ = self.post_form(
            client,
            "/signup",
            {
                "csrf": token,
                "email": email,
                "password": "correct horse battery staple",
            },
        )
        self.assertEqual(status, 200)
        return client, email

    def upload(self, owner, filename="private.txt", content=b"confidential test data"):
        token = self.csrf(owner)
        boundary = "----TrustVaultBoundary{}".format(uuid.uuid4().hex)
        body = (
            "--{}\r\nContent-Disposition: form-data; name=\"csrf\"\r\n\r\n{}\r\n".format(
                boundary, token
            ).encode("ascii")
            + "--{}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{}\"\r\n"
            "Content-Type: text/plain\r\n\r\n".format(boundary, filename).encode("ascii")
            + content
            + b"\r\n--" + boundary.encode("ascii") + b"--\r\n"
        )
        status, _, _ = self.request(
            owner,
            "/upload",
            body,
            {"Content-Type": "multipart/form-data; boundary={}".format(boundary)},
        )
        self.assertEqual(status, 200)
        _, dashboard, _ = self.get(owner, "/")
        match = re.search(rb'href="/doc/([0-9a-f]{32})/view"', dashboard)
        self.assertIsNotNone(match, "uploaded document should appear in owner list")
        return match.group(1).decode("ascii")

    def share(self, owner, document_id, recipient_email, permission):
        return self.post_form(
            owner,
            "/share",
            {
                "csrf": self.csrf(owner),
                "document_id": document_id,
                "email": recipient_email,
                "permission": permission,
            },
        )

    def test_unshared_file_and_owner_controls_are_server_enforced(self):
        owner, _ = self.signup()
        other, _ = self.signup()
        recipient, recipient_email = self.signup()
        document_id = self.upload(owner)

        for action in ("view", "download"):
            status, _, _ = self.get(other, "/doc/{}/{}".format(document_id, action))
            self.assertEqual(status, 403)

        for action, values in (
            (
                "/share",
                {
                    "csrf": self.csrf(other),
                    "document_id": document_id,
                    "email": recipient_email,
                    "permission": "download",
                },
            ),
            (
                "/revoke",
                {
                    "csrf": self.csrf(other),
                    "document_id": document_id,
                    "email": recipient_email,
                },
            ),
        ):
            status, _, _ = self.post_form(other, action, values)
            self.assertEqual(status, 404, "non-owners cannot change grants")

        status, _, _ = self.get(other, "/audit/{}".format(document_id))
        self.assertEqual(status, 403)

        with app.db_session() as db:
            db.execute("UPDATE users SET role = 'admin' WHERE email = ?", (recipient_email,))
        status, _, _ = self.get(recipient, "/audit/{}".format(document_id))
        self.assertEqual(status, 200, "admins can inspect audit trails")
        status, _, _ = self.get(recipient, "/doc/{}/view".format(document_id))
        self.assertEqual(status, 403, "admin role does not grant document-content access")
        status, _, _ = self.post_form(
            recipient,
            "/share",
            {
                "csrf": self.csrf(recipient),
                "document_id": document_id,
                "email": recipient_email,
                "permission": "download",
            },
        )
        self.assertEqual(status, 404, "admin role does not grant grant-management rights")

    def test_view_grant_cannot_download_and_revocation_invalidates_old_urls(self):
        owner, _ = self.signup()
        viewer, viewer_email = self.signup()
        document_id = self.upload(owner)
        self.assertEqual(self.share(owner, document_id, viewer_email, "view")[0], 200)

        view_url = "/doc/{}/view".format(document_id)
        download_url = "/doc/{}/download".format(document_id)
        status, body, _ = self.get(viewer, view_url)
        self.assertEqual(status, 200)
        self.assertEqual(body, b"confidential test data")
        self.assertEqual(self.get(viewer, download_url)[0], 403)
        status, audit, _ = self.get(owner, "/audit/{}".format(document_id))
        self.assertEqual(status, 200)
        self.assertIn(b"denied_download", audit)

        status, _, _ = self.post_form(
            owner,
            "/revoke",
            {
                "csrf": self.csrf(owner),
                "document_id": document_id,
                "email": viewer_email,
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(self.get(viewer, view_url)[0], 403)
        self.assertEqual(self.get(viewer, download_url)[0], 403)
        status, audit, _ = self.get(owner, "/audit/{}".format(document_id))
        self.assertEqual(status, 200)
        self.assertIn(b"revoke", audit)

    def test_download_grant_allows_both_access_modes_and_records_events(self):
        owner, _ = self.signup()
        recipient, recipient_email = self.signup()
        document_id = self.upload(owner)
        self.assertEqual(self.share(owner, document_id, recipient_email, "download")[0], 200)

        self.assertEqual(self.get(recipient, "/doc/{}/view".format(document_id))[0], 200)
        status, body, headers = self.get(
            recipient, "/doc/{}/download".format(document_id)
        )
        self.assertEqual(status, 200)
        self.assertEqual(body, b"confidential test data")
        self.assertTrue(headers["Content-Disposition"].startswith("attachment;"))

        status, audit, _ = self.get(owner, "/audit/{}".format(document_id))
        self.assertEqual(status, 200)
        for action in (b"upload", b"share", b"view", b"download"):
            self.assertIn(action, audit)

    def test_login_and_failed_login_appear_in_the_audit_trail(self):
        owner, email = self.signup()
        document_id = self.upload(owner)

        login_client = self.client()
        login_form = self.get(login_client, "/login")[1]
        login_token = re.search(
            rb'name="csrf" value="([^"]+)"', login_form
        ).group(1).decode("ascii")
        status, _, _ = self.post_form(
            login_client,
            "/login",
            {
                "csrf": login_token,
                "email": email,
                "password": "correct horse battery staple",
            },
        )
        self.assertEqual(status, 200)

        failed_client = self.client()
        failed_form = self.get(failed_client, "/login")[1]
        failed_token = re.search(
            rb'name="csrf" value="([^"]+)"', failed_form
        ).group(1).decode("ascii")
        status, _, _ = self.post_form(
            failed_client,
            "/login",
            {"csrf": failed_token, "email": email, "password": "incorrect password"},
        )
        self.assertEqual(status, 400)

        status, audit, _ = self.get(owner, "/audit/{}".format(document_id))
        self.assertEqual(status, 200)
        self.assertIn(b"login", audit)
        self.assertIn(b"login_failed", audit)

    def test_migrations_are_versioned_and_idempotent(self):
        app.initialize()
        with app.db_session() as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 2)

    def test_migration_anchors_existing_audit_history(self):
        current_database = app.DATABASE
        legacy_database = app.DATA_DIR / "legacy.sqlite3"
        app.DATABASE = legacy_database
        try:
            with app.db_session() as db:
                migration = (ROOT / "migrations" / "001_initial.sql").read_text(
                    encoding="utf-8"
                )
                db.executescript(migration)
                actor = "legacy@example.test"
                action = "login"
                occurred_at = app.utc_now()
                details = json.dumps("", separators=(",", ":"))
                entry_hash = app.audit_hash(
                    actor, action, None, occurred_at, details, "0" * 64
                )
                db.execute(
                    """INSERT INTO audit_log
                       (actor, action, document_id, occurred_at, details, previous_hash, entry_hash)
                       VALUES (?, ?, NULL, ?, ?, ?, ?)""",
                    (actor, action, occurred_at, details, "0" * 64, entry_hash),
                )

            app.initialize()
            with app.db_session() as db:
                rows = db.execute("SELECT * FROM audit_log ORDER BY id").fetchall()
                head = db.execute(
                    "SELECT head_hash FROM audit_state WHERE singleton = 1"
                ).fetchone()["head_hash"]
                self.assertTrue(app.verify_audit_chain(rows, head))
                self.assertEqual(head, entry_hash)
        finally:
            app.DATABASE = current_database

    def test_audit_is_append_only_and_detects_database_tampering(self):
        owner, _ = self.signup()
        document_id = self.upload(owner)
        status, _, _ = self.get(owner, "/audit/{}".format(document_id))
        self.assertEqual(status, 200)

        with app.db_session() as db:
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute("UPDATE audit_log SET action = 'edited' WHERE id = 1")
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute("DELETE FROM audit_log WHERE id = 1")
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute(
                    "UPDATE audit_state SET head_hash = ? WHERE singleton = 1",
                    ("f" * 64,),
                )
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute("DELETE FROM audit_state WHERE singleton = 1")

        with app.db_session() as db:
            row = db.execute(
                "SELECT id, details FROM audit_log ORDER BY id LIMIT 1"
            ).fetchone()
            original_details = row["details"]
            db.execute("DROP TRIGGER audit_no_update")
            db.execute(
                "UPDATE audit_log SET details = ? WHERE id = ?",
                ('{"changed":true}', row["id"]),
            )
            tampered = db.execute("SELECT * FROM audit_log ORDER BY id").fetchall()
            self.assertFalse(app.verify_audit_chain(tampered))

        status, _, _ = self.get(owner, "/audit/{}".format(document_id))
        self.assertEqual(status, 500, "tampered audit history must not be presented as valid")

        with app.db_session() as db:
            db.execute(
                "UPDATE audit_log SET details = ? WHERE id = ?",
                (original_details, row["id"]),
            )
            db.execute(
                """CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_log BEGIN
                   SELECT RAISE(ABORT, 'audit records are append-only'); END"""
            )
            repaired = db.execute("SELECT * FROM audit_log ORDER BY id").fetchall()
            state = db.execute(
                "SELECT head_hash FROM audit_state WHERE singleton = 1"
            ).fetchone()
            self.assertTrue(app.verify_audit_chain(repaired, state["head_hash"]))

            last_row = db.execute(
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT 1"
            ).fetchone()
            saved_last_row = tuple(last_row)
            db.execute("DROP TRIGGER audit_no_delete")
            db.execute("DELETE FROM audit_log WHERE id = ?", (last_row["id"],))
            truncated = db.execute("SELECT * FROM audit_log ORDER BY id").fetchall()
            self.assertFalse(app.verify_audit_chain(truncated, state["head_hash"]))

        status, _, _ = self.get(owner, "/audit/{}".format(document_id))
        self.assertEqual(status, 500, "truncating the audit tail must be detected")

        with app.db_session() as db:
            db.execute(
                """INSERT INTO audit_log
                   (id, actor, action, document_id, occurred_at, details, previous_hash, entry_hash)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                saved_last_row,
            )
            db.execute(
                """CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_log BEGIN
                   SELECT RAISE(ABORT, 'audit records are append-only'); END"""
            )
            repaired = db.execute("SELECT * FROM audit_log ORDER BY id").fetchall()
            state = db.execute(
                "SELECT head_hash FROM audit_state WHERE singleton = 1"
            ).fetchone()
            self.assertTrue(app.verify_audit_chain(repaired, state["head_hash"]))
        status, _, _ = self.get(owner, "/audit/{}".format(document_id))
        self.assertEqual(status, 200)


if __name__ == "__main__":
    unittest.main()
