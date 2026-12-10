#!/usr/bin/env python3
"""TrustVault: a small, dependency-free document-sharing application."""

import hashlib
import html
import http.cookies
import json
import mimetypes
import os
import re
import secrets
import sqlite3
import sys
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, urlsplit


ROOT = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("TRUSTVAULT_DATA_DIR", str(ROOT / "trustvault-data"))).resolve()
FILES_DIR = DATA_DIR / "files"
DATABASE = DATA_DIR / "trustvault.sqlite3"
HOST = os.environ.get("TRUSTVAULT_HOST", "127.0.0.1")
PORT = int(os.environ.get("TRUSTVAULT_PORT", "8000"))
MAX_UPLOAD_BYTES = 20 * 1024 * 1024
MAX_REQUEST_BYTES = MAX_UPLOAD_BYTES + 1024 * 1024
SESSION_SECONDS = 12 * 60 * 60
PBKDF2_ITERATIONS = 310_000
COOKIE_SECURE = os.environ.get("TRUSTVAULT_COOKIE_SECURE", "").lower() in ("1", "true", "yes")
ADMIN_EMAIL = os.environ.get("TRUSTVAULT_ADMIN_EMAIL", "").strip().casefold()
ADMIN_BOOTSTRAP_PASSWORD = os.environ.get("TRUSTVAULT_ADMIN_BOOTSTRAP_PASSWORD", "")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{2,}$")
DOC_ID_RE = re.compile(r"^[0-9a-f]{32}$")
SAFE_INLINE_TYPES = {
    "application/pdf",
    "image/gif",
    "image/jpeg",
    "image/png",
    "image/webp",
    "text/plain",
    "text/csv",
}


def connect_db():
    connection = sqlite3.connect(DATABASE, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 10000")
    return connection


@contextmanager
def db_session():
    connection = connect_db()
    try:
        with connection:
            yield connection
    finally:
        connection.close()


def initialize():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    FILES_DIR.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(DATA_DIR, 0o700)
        os.chmod(FILES_DIR, 0o700)
    except OSError:
        pass
    migration_dir = ROOT / "migrations"
    with db_session() as db:
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if version > 2:
            raise RuntimeError("Database schema version {} is newer than this app.".format(version))
        for migration_version in range(version + 1, 3):
            migration = (
                migration_dir / "{:03d}_{}.sql".format(
                    migration_version,
                    "initial" if migration_version == 1 else "audit_head",
                )
            ).read_text(encoding="utf-8")
            db.executescript(migration)


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def audit_hash(actor, action, document_id, occurred_at, details, previous_hash):
    payload = json.dumps(
        [actor, action, document_id, occurred_at, details, previous_hash],
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def record_audit(db, actor, action, document_id=None, details=""):
    if not db.in_transaction:
        db.execute("BEGIN IMMEDIATE")
    rows = db.execute("SELECT * FROM audit_log ORDER BY id").fetchall()
    state = db.execute(
        "SELECT head_hash FROM audit_state WHERE singleton = 1"
    ).fetchone()
    if not state or not verify_audit_chain(rows, state["head_hash"]):
        raise RuntimeError("Audit history failed integrity verification; refusing to append.")
    details = json.dumps(details, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    occurred_at = utc_now()
    previous_hash = state["head_hash"]
    entry_hash = audit_hash(actor, action, document_id, occurred_at, details, previous_hash)
    db.execute(
        """INSERT INTO audit_log
           (actor, action, document_id, occurred_at, details, previous_hash, entry_hash)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (actor, action, document_id, occurred_at, details, previous_hash, entry_hash),
    )
    db.execute(
           "UPDATE audit_state SET head_hash = ? WHERE singleton = 1",
           (entry_hash,),
    )


def verify_audit_chain(rows, expected_head=None):
    previous_hash = "0" * 64
    for row in rows:
        expected = audit_hash(
            row["actor"],
            row["action"],
            row["document_id"],
            row["occurred_at"],
            row["details"],
            previous_hash,
        )
        if row["previous_hash"] != previous_hash or not secrets.compare_digest(
            row["entry_hash"], expected
        ):
            return False
        previous_hash = row["entry_hash"]
    return expected_head is None or secrets.compare_digest(previous_hash, expected_head)


def password_hash(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    value = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
    )
    return "pbkdf2_sha256${}${}${}".format(
        PBKDF2_ITERATIONS, salt.hex(), value.hex()
    )


def password_matches(password, encoded):
    try:
        scheme, iterations, salt_hex, digest_hex = encoded.split("$")
        if scheme != "pbkdf2_sha256":
            return False
        calculated = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iterations)
        )
        return secrets.compare_digest(calculated.hex(), digest_hex)
    except (ValueError, TypeError):
        return False


def e(value):
    return html.escape(str(value), quote=True)


def page(title, content):
    return """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{}</title>
<style>
:root{{color-scheme:light;--ink:#17243a;--muted:#607089;--line:#dce4ef;--blue:#2459d3;--bg:#f4f7fb}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}}
header{{background:#101d35;color:white;padding:18px max(24px,calc((100% - 1120px)/2));display:flex;align-items:center;justify-content:space-between;gap:20px}}
header a{{color:white;text-decoration:none}}.brand{{font-size:20px;font-weight:750;letter-spacing:.2px}}nav{{display:flex;align-items:center;gap:16px}}nav form{{margin:0}}
main{{max-width:1120px;margin:34px auto;padding:0 24px}}h1{{font-size:30px;margin:0 0 6px}}h2{{font-size:19px;margin:0 0 14px}}h3{{font-size:15px;margin:0 0 12px}}p{{margin:8px 0;color:var(--muted)}}a{{color:var(--blue)}}
.grid{{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:18px;margin-top:24px}}.card{{background:white;border:1px solid var(--line);border-radius:12px;padding:20px;box-shadow:0 4px 16px #13274b08}}
.wide{{grid-column:1/-1}}.muted{{color:var(--muted)}}.small{{font-size:13px}}.notice,.error{{padding:12px 14px;border-radius:8px;margin:16px 0}}.notice{{background:#e8f4ec;color:#1c6134}}.error{{background:#fff0ee;color:#8f2d25}}
label{{display:block;font-weight:650;margin:12px 0 5px}}input,select{{width:100%;padding:10px 11px;border:1px solid #c8d3e2;border-radius:7px;background:white;font:inherit}}input[type=file]{{padding:8px}}button,.button{{display:inline-block;background:var(--blue);color:white;border:0;border-radius:7px;padding:9px 14px;font:inherit;font-weight:650;text-decoration:none;cursor:pointer}}button.secondary,.button.secondary{{background:#e9eef8;color:#213b69}}button.danger{{background:#a53b35}}form.inline{{display:inline-flex;gap:6px;align-items:center;margin:0}}form.inline select{{width:auto;padding:6px 8px}}form.inline button{{padding:7px 10px}}
.row{{padding:12px 0;border-top:1px solid var(--line);display:flex;justify-content:space-between;align-items:center;gap:14px}}.row:first-of-type{{border-top:0}}.row-title{{font-weight:680;overflow-wrap:anywhere}}.actions{{display:flex;align-items:center;gap:8px;flex-wrap:wrap;justify-content:flex-end}}
table{{width:100%;border-collapse:collapse;font-size:14px}}th,td{{text-align:left;padding:10px 9px;border-bottom:1px solid var(--line);vertical-align:top}}th{{color:var(--muted);font-weight:650}}td{{overflow-wrap:anywhere}}
.auth{{max-width:430px;margin:50px auto}}.auth .card{{padding:26px}}.empty{{padding:16px 0;color:var(--muted)}}footer{{max-width:1120px;margin:20px auto;padding:0 24px 28px;color:var(--muted);font-size:12px}}
@media(max-width:720px){{.grid{{grid-template-columns:1fr}}.wide{{grid-column:auto}}header{{padding:16px 20px;align-items:flex-start}}main{{margin:24px auto;padding:0 16px}}.row{{align-items:flex-start;flex-direction:column}}.actions{{justify-content:flex-start}}}}
</style>
</head>
<body>{}</body></html>""".format(e(title), content)


class TrustVaultHandler(BaseHTTPRequestHandler):
    server_version = "TrustVault/1.0"

    def log_message(self, fmt, *args):
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def send_body(self, status, body, content_type="text/html; charset=utf-8", headers=None):
        encoded = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        )
        if headers:
            for name, value in headers:
                self.send_header(name, value)
        self.end_headers()
        self.wfile.write(encoded)

    def redirect(self, location, cookie=None, clear_cookie=False, clear_preauth=False):
        self.send_response(303)
        self.send_header("Location", location)
        self.send_header("Cache-Control", "no-store")
        if cookie:
            value = "tv_session={}; Path=/; HttpOnly; SameSite=Lax".format(cookie)
            if COOKIE_SECURE:
                value += "; Secure"
            self.send_header("Set-Cookie", value)
        elif clear_cookie:
            self.send_header(
                "Set-Cookie",
                "tv_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"
                + ("; Secure" if COOKIE_SECURE else ""),
            )
        if clear_preauth:
            self.send_header(
                "Set-Cookie",
                "tv_preauth=; Path=/; SameSite=Lax; Max-Age=0"
                + ("; Secure" if COOKIE_SECURE else ""),
            )
        self.send_header("Content-Length", "0")
        self.end_headers()

    def error_page(self, status, message):
        body = page(
            "TrustVault",
            '<main><section class="card"><h1>{}</h1><p>{}</p><p><a href="/">Return to TrustVault</a></p></section></main>'.format(
                status, e(message)
            ),
        )
        self.send_body(status, body)

    def session_context(self):
        cookie = http.cookies.SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
        except http.cookies.CookieError:
            return None
        morsel = cookie.get("tv_session")
        if not morsel:
            return None
        token_hash = hashlib.sha256(morsel.value.encode("ascii", "ignore")).hexdigest()
        with db_session() as db:
            row = db.execute(
                """SELECT users.id, users.email, users.role, sessions.csrf_token
                   FROM sessions JOIN users ON users.id = sessions.user_id
                   WHERE sessions.token_hash = ? AND sessions.expires_at > ?""",
                (token_hash, int(time.time())),
            ).fetchone()
        return dict(row) if row else None

    def new_session(self, user_id):
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
        expires = int(time.time()) + SESSION_SECONDS
        with db_session() as db:
            db.execute("DELETE FROM sessions WHERE expires_at <= ?", (int(time.time()),))
            db.execute(
                "INSERT INTO sessions(token_hash, user_id, csrf_token, expires_at) VALUES (?, ?, ?, ?)",
                (token_hash, user_id, csrf, expires),
            )
        return token

    def require_csrf(self, ctx, form):
        supplied = form.get("csrf", "")
        if not secrets.compare_digest(supplied, ctx["csrf_token"]):
            self.error_page(403, "The form expired or could not be verified. Reload and try again.")
            return False
        return True

    def require_preauth_csrf(self, form):
        cookie = http.cookies.SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
        except http.cookies.CookieError:
            cookie = http.cookies.SimpleCookie()
        morsel = cookie.get("tv_preauth")
        supplied = form.get("csrf", "")
        if not morsel or not secrets.compare_digest(supplied, morsel.value):
            self.error_page(403, "The form expired or could not be verified. Reload and try again.")
            return False
        return True

    def read_body(self):
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self.error_page(411, "A valid Content-Length header is required.")
            return None
        if length < 0 or length > MAX_REQUEST_BYTES:
            self.error_page(413, "The request is too large.")
            return None
        body = self.rfile.read(length)
        if len(body) != length:
            self.error_page(400, "The request body was incomplete.")
            return None
        return body

    def parse_form(self, body):
        content_type = self.headers.get("Content-Type", "")
        if content_type.lower().startswith("multipart/form-data"):
            message = BytesParser(policy=policy.default).parsebytes(
                b"Content-Type: "
                + content_type.encode("ascii", "strict")
                + b"\r\nMIME-Version: 1.0\r\n\r\n"
                + body
            )
            result = {}
            for part in message.iter_parts():
                disposition = part.get_content_disposition()
                name = part.get_param("name", header="content-disposition")
                if not name:
                    continue
                payload = part.get_payload(decode=True) or b""
                if disposition == "form-data" and part.get_filename() is not None:
                    result[name] = (part.get_filename(), payload)
                elif disposition == "form-data":
                    charset = part.get_content_charset() or "utf-8"
                    result[name] = payload.decode(charset, "replace")
            return result
        if content_type.lower().startswith("application/x-www-form-urlencoded"):
            parsed = parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True)
            return {key: values[-1] for key, values in parsed.items()}
        return {}

    def respond_form_error(self, message, status=400, path="/"):
        self.send_body(
            status,
            page(
                "TrustVault",
                '<main><div class="error">{}</div><p><a href="{}">Return</a></p></main>'.format(
                    e(message), e(path)
                ),
            ),
        )

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/signup":
            self.auth_page("signup")
        elif path == "/login":
            self.auth_page("login")
        elif path == "/":
            self.dashboard()
        elif path == "/logout":
            self.redirect("/")
        else:
            match = re.fullmatch(r"/doc/([0-9a-f]{32})/(view|download)", path)
            audit_match = re.fullmatch(r"/audit/([0-9a-f]{32})", path)
            if match:
                self.document_access(match.group(1), match.group(2))
            elif audit_match:
                self.audit_page(audit_match.group(1))
            else:
                self.error_page(404, "That page does not exist.")

    def do_POST(self):
        path = urlsplit(self.path).path
        body = self.read_body()
        if body is None:
            return
        try:
            form = self.parse_form(body)
        except (UnicodeError, ValueError):
            self.error_page(400, "The submitted form could not be read.")
            return
        if path == "/signup":
            if self.require_preauth_csrf(form):
                self.signup(form)
        elif path == "/login":
            if self.require_preauth_csrf(form):
                self.login(form)
        elif path in ("/logout", "/upload", "/share", "/revoke"):
            ctx = self.session_context()
            if not ctx:
                self.redirect("/login")
                return
            if not self.require_csrf(ctx, form):
                return
            if path == "/logout":
                self.logout(ctx)
            elif path == "/upload":
                self.upload(ctx, form)
            elif path == "/share":
                self.share(ctx, form)
            else:
                self.revoke(ctx, form)
        else:
            self.error_page(404, "That page does not exist.")

    def auth_page(self, mode, error=None):
        signup = mode == "signup"
        csrf_token = secrets.token_urlsafe(32)
        title = "Create your account" if signup else "Sign in"
        path = "/signup" if signup else "/login"
        fields = (
            '<input type="hidden" name="csrf" value="{}">'
            '<label for="email">Email</label><input id="email" name="email" type="email" '
            'autocomplete="email" maxlength="254" required>'
            '<label for="password">Password</label><input id="password" name="password" '
            'type="password" autocomplete="{}" minlength="12" required>'
        ).format(e(csrf_token), "new-password" if signup else "current-password")
        if signup:
            fields += (
                '<label for="admin_bootstrap_password">Admin setup key</label>'
                '<input id="admin_bootstrap_password" name="admin_bootstrap_password" '
                'type="password" autocomplete="off">'
                '<p class="small">Only required for the configured admin email.</p>'
            )
        form = (
            '<main class="auth"><section class="card"><h1>{}</h1>'
            '<p>{}</p>{}<form method="post" action="{}">{}</form>'
            '<p class="small">{}</p></section></main>'
        ).format(
            e(title),
            "Use your work email to access shared documents." if signup else "Your documents are protected by your account.",
            '<div class="error">{}</div>'.format(e(error)) if error else "",
            path,
            fields
            + '<button type="submit" style="margin-top:16px">{}</button>'.format(
                "Create account" if signup else "Sign in"
            ),
            'Already registered? <a href="/login">Sign in</a>.'
            if signup
            else 'New to TrustVault? <a href="/signup">Create an account</a>.',
        )
        preauth_cookie = "tv_preauth={}; Path=/; HttpOnly; SameSite=Lax; Max-Age=900".format(
            csrf_token
        )
        if COOKIE_SECURE:
            preauth_cookie += "; Secure"
        self.send_body(
            200 if not error else 400,
            page("TrustVault - " + title, form),
            headers=[("Set-Cookie", preauth_cookie)],
        )

    def signup(self, form):
        email = form.get("email", "").strip().casefold()
        password = form.get("password", "")
        if not EMAIL_RE.fullmatch(email) or len(password) < 12 or len(password) > 1024:
            self.auth_page("signup", "Enter a valid email address and a password of at least 12 characters.")
            return
        role = "user"
        if ADMIN_EMAIL and email == ADMIN_EMAIL:
            bootstrap = form.get("admin_bootstrap_password", "")
            if not ADMIN_BOOTSTRAP_PASSWORD or not secrets.compare_digest(
                bootstrap, ADMIN_BOOTSTRAP_PASSWORD
            ):
                self.auth_page(
                    "signup",
                    "Admin account setup requires the configured bootstrap password.",
                )
                return
            role = "admin"
        try:
            with db_session() as db:
                cursor = db.execute(
                    "INSERT INTO users(email, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
                    (email, password_hash(password), role, utc_now()),
                )
                user_id = cursor.lastrowid
                record_audit(db, email, "login", details={"method": "signup"})
        except sqlite3.IntegrityError:
            self.auth_page("signup", "An account with that email already exists.")
            return
        self.redirect("/", self.new_session(user_id), clear_preauth=True)

    def login(self, form):
        email = form.get("email", "").strip().casefold()
        password = form.get("password", "")
        with db_session() as db:
            user = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        if not user or not password_matches(password, user["password_hash"]):
            with db_session() as db:
                record_audit(db, email or "anonymous", "login_failed")
            self.auth_page("login", "The email or password was not recognized.")
            return
        with db_session() as db:
            record_audit(db, user["email"], "login")
        self.redirect("/", self.new_session(user["id"]), clear_preauth=True)

    def logout(self, ctx):
        cookie = http.cookies.SimpleCookie()
        cookie.load(self.headers.get("Cookie", ""))
        morsel = cookie.get("tv_session")
        if morsel:
            token_hash = hashlib.sha256(morsel.value.encode("ascii", "ignore")).hexdigest()
            with db_session() as db:
                db.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
                record_audit(db, ctx["email"], "logout")
        self.redirect("/login", clear_cookie=True, clear_preauth=True)

    def dashboard(self):
        ctx = self.session_context()
        if not ctx:
            self.redirect("/login")
            return
        query = parse_qs(urlsplit(self.path).query)
        notice = query.get("notice", [""])[0]
        with db_session() as db:
            owned = db.execute(
                """SELECT d.*, (SELECT COUNT(*) FROM grants g WHERE g.document_id = d.id) AS share_count
                   FROM documents d WHERE d.owner_id = ? ORDER BY d.created_at DESC""",
                (ctx["id"],),
            ).fetchall()
            shared = db.execute(
                """SELECT d.*, u.email AS owner_email, g.permission
                   FROM grants g JOIN documents d ON d.id = g.document_id
                   JOIN users u ON u.id = d.owner_id
                   WHERE g.user_id = ? ORDER BY d.created_at DESC""",
                (ctx["id"],),
            ).fetchall()
            grant_rows = db.execute(
                """SELECT g.document_id, u.email, g.permission FROM grants g
                   JOIN users u ON u.id = g.user_id JOIN documents d ON d.id = g.document_id
                   WHERE d.owner_id = ? ORDER BY u.email""",
                (ctx["id"],),
            ).fetchall()
        grants = {}
        for grant in grant_rows:
            grants.setdefault(grant["document_id"], []).append(grant)

        header = self.header(ctx)
        notification = '<div class="notice">{}</div>'.format(e(notice)) if notice else ""
        upload_form = (
            '<section class="card"><h2>Upload a document</h2>'
            '<p>New uploads are private to you. Maximum file size: 20 MB.</p>'
            '<form method="post" action="/upload" enctype="multipart/form-data">'
            '<input type="hidden" name="csrf" value="{}">'
            '<label for="file">Choose a document</label>'
            '<input id="file" name="file" type="file" required>'
            '<button type="submit" style="margin-top:14px">Upload privately</button></form></section>'
        ).format(e(ctx["csrf_token"]))
        owned_rows = []
        for doc in owned:
            share_items = []
            for grant in grants.get(doc["id"], []):
                share_items.append(
                    '<div class="row"><span>{} <span class="muted small">({})</span></span>'
                    '<form class="inline" method="post" action="/revoke">'
                    '<input type="hidden" name="csrf" value="{}"><input type="hidden" name="document_id" value="{}">'
                    '<input type="hidden" name="email" value="{}"><button class="danger" type="submit">Revoke</button></form></div>'.format(
                        e(grant["email"]),
                        e(grant["permission"]),
                        e(ctx["csrf_token"]),
                        e(doc["id"]),
                        e(grant["email"]),
                    )
                )
            if not share_items:
                share_items.append('<p class="small muted">Private - no one else has access.</p>')
            share_form = (
                '<form method="post" action="/share"><input type="hidden" name="csrf" value="{}">'
                '<input type="hidden" name="document_id" value="{}"><label>Share with email</label>'
                '<input name="email" type="email" maxlength="254" required placeholder="colleague@example.com">'
                '<label>Permission</label><select name="permission"><option value="view">View</option>'
                '<option value="download">Download</option></select>'
                '<button type="submit" style="margin-top:10px">Share access</button></form>'
            ).format(e(ctx["csrf_token"]), e(doc["id"]))
            owned_rows.append(
                '<div class="row"><div><div class="row-title">{}</div>'
                '<div class="small muted">{} · {} bytes</div></div><div class="actions">'
                '<a class="button secondary" href="/doc/{}/view">View</a>'
                '<a class="button secondary" href="/doc/{}/download">Download</a>'
                '<a class="button secondary" href="/audit/{}">Audit trail</a></div></div>'
                '<div class="grid"><section>{}<h3>Current access</h3>{}</section></div>'.format(
                    e(doc["display_name"]),
                    e(doc["created_at"]),
                    doc["size"],
                    e(doc["id"]),
                    e(doc["id"]),
                    e(doc["id"]),
                    share_form,
                    "".join(share_items),
                )
            )
        if not owned_rows:
            owned_rows.append('<div class="empty">You have not uploaded any documents yet.</div>')
        shared_rows = []
        for doc in shared:
            shared_rows.append(
                '<div class="row"><div><div class="row-title">{}</div>'
                '<div class="small muted">Shared by {} · {} access</div></div><div class="actions">'
                '<a class="button secondary" href="/doc/{}/view">View</a>{}</div></div>'.format(
                    e(doc["display_name"]),
                    e(doc["owner_email"]),
                    e(doc["permission"]),
                    e(doc["id"]),
                    '<a class="button secondary" href="/doc/{}/download">Download</a>'.format(
                        e(doc["id"])
                    )
                    if doc["permission"] == "download"
                    else "",
                )
            )
        if not shared_rows:
            shared_rows.append('<div class="empty">Documents shared with you will appear here.</div>')
        content = (
            header
            + '<main><h1>Your documents</h1><p>Private by default. Access is checked on every request.</p>'
            + notification
            + '<div class="grid">{}</div><section class="card" style="margin-top:18px"><h2>Owned by you</h2>{}</section>'
            + '<section class="card" style="margin-top:18px"><h2>Shared with you</h2>{}</section>'
            + "</main><footer>Access is enforced on the server. Revocation blocks future requests immediately.</footer>"
        ).format(upload_form, "".join(owned_rows), "".join(shared_rows))
        self.send_body(200, page("TrustVault - Your documents", content))

    def header(self, ctx):
        return (
            '<header><a class="brand" href="/">TrustVault</a><nav><span>{}</span>'
            '<form method="post" action="/logout"><input type="hidden" name="csrf" value="{}">'
            '<button class="secondary" type="submit">Sign out</button></form></nav></header>'
        ).format(e(ctx["email"]), e(ctx["csrf_token"]))

    def upload(self, ctx, form):
        upload = form.get("file")
        if not isinstance(upload, tuple):
            self.respond_form_error("Choose a document to upload.")
            return
        original_name, content = upload
        display_name = Path(original_name.replace("\\", "/")).name
        display_name = "".join(ch for ch in display_name if ch >= " " and ch != "\x7f").strip()
        if not display_name or len(display_name) > 255 or len(content) > MAX_UPLOAD_BYTES:
            self.respond_form_error("The filename is invalid or the file exceeds the 20 MB limit.")
            return
        doc_id = uuid.uuid4().hex
        stored_name = uuid.uuid4().hex
        file_path = FILES_DIR / stored_name
        try:
            with file_path.open("xb") as output:
                output.write(content)
            os.chmod(file_path, 0o600)
            with db_session() as db:
                db.execute(
                    """INSERT INTO documents(id, owner_id, display_name, stored_name, size, created_at)
                       VALUES (?, ?, ?, ?, ?, ?)""",
                    (doc_id, ctx["id"], display_name, stored_name, len(content), utc_now()),
                )
                record_audit(
                    db,
                    ctx["email"],
                    "upload",
                    doc_id,
                    {"filename": display_name, "size": len(content)},
                )
        except OSError:
            if file_path.exists():
                file_path.unlink()
            self.error_page(500, "The document could not be stored.")
            return
        except sqlite3.Error:
            if file_path.exists():
                file_path.unlink()
            self.error_page(500, "The document record could not be saved.")
            return
        self.redirect("/?notice=Document%20uploaded%20privately")

    def share(self, ctx, form):
        doc_id = form.get("document_id", "")
        email = form.get("email", "").strip().casefold()
        permission = form.get("permission", "")
        if not DOC_ID_RE.fullmatch(doc_id) or not EMAIL_RE.fullmatch(email) or permission not in ("view", "download"):
            self.respond_form_error("Enter a valid user and permission.")
            return
        with db_session() as db:
            document = db.execute(
                "SELECT id FROM documents WHERE id = ? AND owner_id = ?", (doc_id, ctx["id"])
            ).fetchone()
            user = db.execute("SELECT id, email FROM users WHERE email = ?", (email,)).fetchone()
            if not document:
                self.error_page(404, "Document not found.")
                return
            if not user:
                self.respond_form_error("That user does not have a TrustVault account.")
                return
            if user["id"] == ctx["id"]:
                self.respond_form_error("You already own this document.")
                return
            db.execute(
                """INSERT INTO grants(document_id, user_id, permission, created_at) VALUES (?, ?, ?, ?)
                   ON CONFLICT(document_id, user_id) DO UPDATE SET
                   permission = excluded.permission, created_at = excluded.created_at""",
                (doc_id, user["id"], permission, utc_now()),
            )
            record_audit(
                db,
                ctx["email"],
                "share",
                doc_id,
                {"recipient": user["email"], "permission": permission},
            )
        self.redirect("/?notice=Access%20granted")

    def revoke(self, ctx, form):
        doc_id = form.get("document_id", "")
        email = form.get("email", "").strip().casefold()
        if not DOC_ID_RE.fullmatch(doc_id) or not EMAIL_RE.fullmatch(email):
            self.respond_form_error("The access entry was invalid.")
            return
        with db_session() as db:
            document = db.execute(
                "SELECT id FROM documents WHERE id = ? AND owner_id = ?", (doc_id, ctx["id"])
            ).fetchone()
            if not document:
                self.error_page(404, "Document not found.")
                return
            user = db.execute("SELECT id, email FROM users WHERE email = ?", (email,)).fetchone()
            if user:
                removed = db.execute(
                    "DELETE FROM grants WHERE document_id = ? AND user_id = ?",
                    (doc_id, user["id"]),
                ).rowcount
                if removed:
                    record_audit(
                        db, ctx["email"], "revoke", doc_id, {"recipient": user["email"]}
                    )
        self.redirect("/?notice=Access%20revoked")

    def document_access(self, doc_id, action):
        ctx = self.session_context()
        if not ctx:
            self.redirect("/login")
            return
        with db_session() as db:
            document = db.execute(
                """SELECT d.*, g.permission FROM documents d LEFT JOIN grants g
                   ON g.document_id = d.id AND g.user_id = ? WHERE d.id = ?""",
                (ctx["id"], doc_id),
            ).fetchone()
            if not document:
                self.error_page(404, "Document not found.")
                return
            owner = document["owner_id"] == ctx["id"]
            permission = document["permission"]
            allowed = owner or permission in ("view", "download")
            if action == "download" and not owner:
                allowed = permission == "download"
            if not allowed:
                record_audit(
                    db,
                    ctx["email"],
                    "denied_" + action,
                    doc_id,
                )
                self.error_page(403, "You do not have permission to access this document.")
                return
            record_audit(db, ctx["email"], action, doc_id)
        stored_name = document["stored_name"]
        if not re.fullmatch(r"[0-9a-f]{32}", stored_name):
            self.error_page(500, "The stored document reference is invalid.")
            return
        file_path = FILES_DIR / stored_name
        try:
            content = file_path.read_bytes()
        except OSError:
            self.error_page(404, "The document file is unavailable.")
            return
        mime_type = mimetypes.guess_type(document["display_name"])[0] or "application/octet-stream"
        if mime_type not in SAFE_INLINE_TYPES:
            mime_type = "application/octet-stream"
        disposition = "attachment" if action == "download" else "inline"
        safe_ascii_name = re.sub(r"[^A-Za-z0-9._-]", "_", document["display_name"])[:120]
        headers = [
            ("Content-Disposition", '{}; filename="{}"; filename*=UTF-8\'\'{}'.format(
                disposition, safe_ascii_name or "document", quote(document["display_name"])
            )),
            ("Content-Security-Policy", "default-src 'none'; sandbox"),
            ("X-Frame-Options", "SAMEORIGIN"),
        ]
        self.send_body(200, content, mime_type, headers)

    def audit_page(self, doc_id):
        ctx = self.session_context()
        if not ctx:
            self.redirect("/login")
            return
        with db_session() as db:
            document = db.execute(
                "SELECT * FROM documents WHERE id = ?", (doc_id,)
            ).fetchone()
            if not document:
                self.error_page(404, "Document not found.")
                return
            if ctx["role"] != "admin" and document["owner_id"] != ctx["id"]:
                self.error_page(403, "Only the document owner or an admin can read this audit trail.")
                return
            rows = db.execute(
                "SELECT * FROM audit_log ORDER BY id"
            ).fetchall()
            state = db.execute(
                "SELECT head_hash FROM audit_state WHERE singleton = 1"
            ).fetchone()
            if not state or not verify_audit_chain(rows, state["head_hash"]):
                sys.stderr.write("TrustVault audit chain verification failed\n")
                self.error_page(500, "The audit chain failed integrity verification.")
                return
            relevant = [
                row
                for row in rows
                if row["document_id"] == doc_id
                or (
                    row["action"] in ("login", "login_failed", "logout")
                    and (ctx["role"] == "admin" or row["actor"] == ctx["email"])
                )
            ]
        table_rows = []
        for row in relevant:
            try:
                details = json.loads(row["details"])
            except json.JSONDecodeError:
                details = row["details"]
            table_rows.append(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
                    e(row["occurred_at"]),
                    e(row["actor"]),
                    e(row["action"]),
                    e(json.dumps(details, ensure_ascii=False)),
                )
            )
        if not table_rows:
            table_rows.append('<tr><td colspan="4">No audit entries yet.</td></tr>')
        content = (
            self.header(ctx)
            + '<main><p><a href="/">← Your documents</a></p><h1>Audit trail</h1><p>{}</p>'
            '<section class="card" style="margin-top:18px;overflow-x:auto"><table>'
            '<thead><tr><th>When (UTC)</th><th>Who</th><th>Action</th><th>Details</th></tr></thead>'
            '<tbody>{}</tbody></table><p class="small">Hash chain verified. Records are append-only in the application.</p></section></main>'
        ).format(e(document["display_name"]), "".join(table_rows))
        self.send_body(200, page("TrustVault - Audit trail", content))


def main():
    initialize()
    server = ThreadingHTTPServer((HOST, PORT), TrustVaultHandler)
    print("TrustVault is listening on http://{}:{}".format(HOST, PORT))
    print("Private application data: {}".format(DATA_DIR))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping TrustVault.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
