#!/usr/bin/env python3
"""
LocalVault relay server.

Bridges cloud MCP clients (ChatGPT / Claude) to the LocalVault Android app
running on the user's phone:

    chat  --(MCP over HTTPS, OAuth bearer)-->  relay  --(device long-poll)-->  phone

Login is Google-only (OIDC). The relay NEVER stores files and NEVER logs
file contents or tokens; it only forwards JSON-RPC objects in memory.

Python 3 standard library only. Configuration via environment:
    PORT                  listen port (default 8080)
    BASE_URL              public https origin, no trailing slash
                          (if unset, derived from the Host header)
    GOOGLE_CLIENT_ID      Google OAuth web client id
    GOOGLE_CLIENT_SECRET  Google OAuth web client secret
    DB_PATH               sqlite path (default ./relay.db). The DB is only a
                          revocation/used-code registry: all tokens and
                          client ids are HMAC-signed and self-contained, so
                          the permanent grant survives a wiped disk (e.g.
                          Render free tier spin-down/redeploy).
    RELAY_SECRET          optional signing secret. If unset, the signing key
                          is derived from GOOGLE_CLIENT_SECRET. Rotating
                          either secret invalidates every token (kill switch).
    MOCK_GOOGLE=1         LOCAL TESTING ONLY: skip Google, use a fake user
"""

import base64
import hashlib
import hmac
import html
import json
import os
import secrets
import sqlite3
import threading
import time
import urllib.parse
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# --------------------------------------------------------------------------
# Config
# --------------------------------------------------------------------------
PORT = int(os.environ.get("PORT", "8080"))
BASE_URL_ENV = os.environ.get("BASE_URL", "").rstrip("/")
GOOGLE_CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID", "")
GOOGLE_CLIENT_SECRET = os.environ.get("GOOGLE_CLIENT_SECRET", "")
DB_PATH = os.environ.get("DB_PATH", "./relay.db")
RELAY_SECRET = os.environ.get("RELAY_SECRET", "")
MOCK_GOOGLE = os.environ.get("MOCK_GOOGLE", "") == "1"

ACCESS_TOKEN_TTL = 3600          # 1 hour; refresh token has NO expiry
AUTH_CODE_TTL = 300              # 5 minutes, one-time
PENDING_FLOW_TTL = 600           # 10 minutes to finish Google login
DEVICE_POLL_WAIT = 20            # seconds a device long-poll blocks
MCP_FORWARD_WAIT = 60            # seconds to wait for the phone to answer
DEVICE_ONLINE_WINDOW = 35        # polled within this many seconds => online
SCOPE = "vault.read"

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_USERINFO_URL = "https://openidconnect.googleapis.com/v1/userinfo"

# --------------------------------------------------------------------------
# Storage (sqlite). All tokens stored as sha256 hashes.
# --------------------------------------------------------------------------
_db_lock = threading.Lock()
_db = sqlite3.connect(DB_PATH, check_same_thread=False)
_db.row_factory = sqlite3.Row


def _init_db():
    with _db_lock:
        _db.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                sub TEXT PRIMARY KEY,
                email TEXT,
                name TEXT,
                created_at INTEGER
            );
            CREATE TABLE IF NOT EXISTS oauth_clients (
                client_id TEXT PRIMARY KEY,
                client_secret_hash TEXT,
                client_name TEXT,
                redirect_uris TEXT,
                grant_types TEXT,
                token_endpoint_auth_method TEXT,
                created_at INTEGER
            );
            CREATE TABLE IF NOT EXISTS auth_codes (
                code_hash TEXT PRIMARY KEY,
                user_sub TEXT,
                client_id TEXT,
                redirect_uri TEXT,
                code_challenge TEXT,
                scope TEXT,
                expires_at INTEGER,
                used INTEGER DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS access_tokens (
                token_hash TEXT PRIMARY KEY,
                user_sub TEXT,
                client_id TEXT,
                scope TEXT,
                expires_at INTEGER,
                revoked INTEGER DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS refresh_tokens (
                token_hash TEXT PRIMARY KEY,
                user_sub TEXT,
                client_id TEXT,
                scope TEXT,
                created_at INTEGER,
                revoked INTEGER DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS device_tokens (
                token_hash TEXT PRIMARY KEY,
                user_sub TEXT,
                created_at INTEGER,
                last_poll_at INTEGER DEFAULT 0
            );
            """
        )
        _db.commit()


def db_one(sql, params=()):
    with _db_lock:
        return _db.execute(sql, params).fetchone()


def db_exec(sql, params=()):
    with _db_lock:
        _db.execute(sql, params)
        _db.commit()


def sha256_hex(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def new_token(prefix):
    return prefix + secrets.token_urlsafe(32)


# --------------------------------------------------------------------------
# Stateless signed tokens. Payload is readable JSON (no secrets inside);
# authenticity comes from an HMAC-SHA256 signature keyed by RELAY_SECRET
# (or derived from GOOGLE_CLIENT_SECRET). This is what makes the grant
# permanent on hosts with an ephemeral disk: nothing needed to verify a
# token lives only in the DB. The DB remains as a revocation registry --
# a token whose hash is recorded revoked/used is rejected while that
# record exists.
# --------------------------------------------------------------------------
def _signing_key():
    material = RELAY_SECRET or GOOGLE_CLIENT_SECRET or "localvault-mock-only"
    return hashlib.sha256(("localvault-relay-v1:" + material).encode()).digest()


def _b64e(raw):
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64d(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def signed_token(prefix, payload):
    body = _b64e(json.dumps(payload, separators=(",", ":")).encode())
    sig = hmac.new(_signing_key(), (prefix + body).encode(),
                   hashlib.sha256).digest()
    return f"{prefix}{body}.{_b64e(sig)}"


def parse_signed(token, prefix, typ):
    """Return the payload dict if signature/type/expiry check out, else None."""
    try:
        if not token or not token.startswith(prefix):
            return None
        body, sig = token[len(prefix):].rsplit(".", 1)
        expected = hmac.new(_signing_key(), (prefix + body).encode(),
                            hashlib.sha256).digest()
        if not secrets.compare_digest(_b64d(sig), expected):
            return None
        payload = json.loads(_b64d(body).decode())
        if not isinstance(payload, dict) or payload.get("t") != typ:
            return None
        if payload.get("exp") is not None and payload["exp"] < time.time():
            return None
        return payload
    except Exception:
        return None


def client_secret_for(client_id):
    """Deterministic secret for confidential clients; nothing to store."""
    mac = hmac.new(_signing_key(), ("client-secret:" + client_id).encode(),
                   hashlib.sha256).digest()
    return "lv_cs_" + _b64e(mac)


def parse_client(client_id):
    """Reconstruct a registered client from its signed client_id."""
    payload = parse_signed(client_id or "", "lv_client_", "client")
    if payload is None:
        return None
    return {
        "client_id": client_id,
        "redirect_uris": payload.get("ru") or [],
        "grant_types": payload.get("gt") or [],
        "token_endpoint_auth_method": payload.get("am") or "none",
        "client_name": payload.get("nm") or "",
    }


def upsert_user(sub, email, name):
    db_exec(
        "INSERT INTO users(sub,email,name,created_at) VALUES(?,?,?,?) "
        "ON CONFLICT(sub) DO UPDATE SET email=excluded.email, name=excluded.name",
        (sub, email, name, int(time.time())),
    )


# --------------------------------------------------------------------------
# In-memory state: pending login flows + device request queues.
# --------------------------------------------------------------------------
_pending = {}            # nonce -> flow dict
_pending_lock = threading.Lock()

# user_sub -> {"queue": [req,...], "cond": Condition, "last_poll": float, "pollers": int}
_devices = {}
_devices_lock = threading.Lock()
_pending_reqs = {}       # request id -> req dict {event, response, user_sub}


def _device_state(user_sub):
    with _devices_lock:
        st = _devices.get(user_sub)
        if st is None:
            st = {"queue": [], "cond": threading.Condition(),
                  "last_poll": 0.0, "pollers": 0}
            _devices[user_sub] = st
        return st


def device_online(user_sub):
    st = _device_state(user_sub)
    return st["pollers"] > 0 or (time.time() - st["last_poll"]) < DEVICE_ONLINE_WINDOW


def forward_to_device(user_sub, rpc, wait=True):
    """Enqueue a JSON-RPC object for the user's phone.
    Returns the phone's response dict, or None if offline / timed out."""
    if not device_online(user_sub):
        return None
    req = {"id": str(uuid.uuid4()), "rpc": rpc,
           "event": threading.Event(), "response": None, "user_sub": user_sub}
    st = _device_state(user_sub)
    with st["cond"]:
        st["queue"].append(req)
        _pending_reqs[req["id"]] = req
        st["cond"].notify_all()
    if not wait:  # notification: fire and forget
        return {}
    req["event"].wait(MCP_FORWARD_WAIT)
    _pending_reqs.pop(req["id"], None)
    return req["response"]  # None on timeout


def device_poll(user_sub, token_hash):
    """Block up to DEVICE_POLL_WAIT for the next queued request."""
    st = _device_state(user_sub)
    db_exec("UPDATE device_tokens SET last_poll_at=? WHERE token_hash=?",
            (int(time.time()), token_hash))
    deadline = time.time() + DEVICE_POLL_WAIT
    with st["cond"]:
        st["pollers"] += 1
        st["last_poll"] = time.time()
        try:
            while not st["queue"]:
                remaining = deadline - time.time()
                if remaining <= 0:
                    return None
                st["cond"].wait(remaining)
                st["last_poll"] = time.time()
            req = st["queue"].pop(0)
            return {"id": req["id"], "rpc": req["rpc"]}
        finally:
            st["pollers"] -= 1
            st["last_poll"] = time.time()


def device_respond(req_id, response):
    req = _pending_reqs.pop(req_id, None)
    if req is not None:
        req["response"] = response
        req["event"].set()
    return True


# --------------------------------------------------------------------------
# OAuth helpers
# --------------------------------------------------------------------------
def issue_tokens(user_sub, client_id, scope):
    now = int(time.time())
    access = signed_token("lv_at_", {
        "t": "at", "sub": user_sub, "cid": client_id, "scope": scope,
        "exp": now + ACCESS_TOKEN_TTL, "jti": secrets.token_urlsafe(12)})
    # Refresh token: NO expiry. Grant once, permanent until revoked/discarded
    # by the chat client (disconnecting the connector in the chat).
    refresh = signed_token("lv_rt_", {
        "t": "rt", "sub": user_sub, "cid": client_id, "scope": scope,
        "iat": now, "jti": secrets.token_urlsafe(12)})
    db_exec("INSERT OR REPLACE INTO access_tokens(token_hash,user_sub,client_id,scope,expires_at,revoked) "
            "VALUES(?,?,?,?,?,0)",
            (sha256_hex(access), user_sub, client_id, scope, now + ACCESS_TOKEN_TTL))
    db_exec("INSERT OR REPLACE INTO refresh_tokens(token_hash,user_sub,client_id,scope,created_at,revoked) "
            "VALUES(?,?,?,?,?,0)",
            (sha256_hex(refresh), user_sub, client_id, scope, now))
    return {
        "access_token": access,
        "refresh_token": refresh,
        "token_type": "Bearer",
        "expires_in": ACCESS_TOKEN_TTL,
        "scope": scope,
    }


def verify_pkce(verifier, challenge):
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    computed = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return secrets.compare_digest(computed, challenge)


def start_google_flow(handler, flow):
    """Store pending flow, redirect to Google (or complete with mock user)."""
    nonce = secrets.token_urlsafe(24)
    flow["expires"] = time.time() + PENDING_FLOW_TTL
    with _pending_lock:
        # opportunistic cleanup
        for k in [k for k, v in _pending.items() if v["expires"] < time.time()]:
            _pending.pop(k, None)
        _pending[nonce] = flow
    if MOCK_GOOGLE:
        complete_flow(handler, nonce, {
            "sub": "mock-user", "email": "mock@example.com", "name": "Mock User"})
        return
    params = {
        "client_id": GOOGLE_CLIENT_ID,
        "redirect_uri": handler.base_url() + "/auth/google/callback",
        "response_type": "code",
        "scope": "openid email profile",
        "state": nonce,
        "access_type": "online",
        "prompt": "select_account",
    }
    handler.redirect(GOOGLE_AUTH_URL + "?" + urllib.parse.urlencode(params))


def complete_flow(handler, nonce, userinfo):
    with _pending_lock:
        flow = _pending.pop(nonce, None)
    if flow is None or flow["expires"] < time.time():
        handler.html_page(400, "انتهت الجلسة",
                          "انتهت مهلة تسجيل الدخول. أعد المحاولة من جديد.")
        return
    sub = userinfo["sub"]
    upsert_user(sub, userinfo.get("email", ""), userinfo.get("name", ""))

    if flow["type"] == "link":
        token = signed_token("lv_dev_", {
            "t": "dev", "sub": sub, "iat": int(time.time()),
            "jti": secrets.token_urlsafe(12)})
        db_exec("INSERT OR REPLACE INTO device_tokens(token_hash,user_sub,created_at) VALUES(?,?,?)",
                (sha256_hex(token), sub, int(time.time())))
        base = handler.base_url()
        deep = ("localvault://linked?relay=" + urllib.parse.quote(base, safe="")
                + "&token=" + urllib.parse.quote(token, safe=""))
        body = f"""
        <p>تم ربط حسابك <b>{html.escape(userinfo.get('email',''))}</b> بنجاح.</p>
        <p><a class="btn" href="{html.escape(deep)}">فتح التطبيق وإتمام الربط</a></p>
        <p>إذا لم يعمل الزر، انسخ هذا الرمز والصقه في التطبيق يدوياً:</p>
        <p class="token" dir="ltr">{html.escape(token)}</p>
        <p class="muted">لا تشارك هذا الرمز مع أحد؛ هو مفتاح وصول الشات إلى خزنتك.</p>
        """
        handler.html_page(200, "تم الربط ✅", body)
        return

    # MCP authorize flow -> one-time code back to the chat client
    code = signed_token("lv_code_", {
        "t": "code", "sub": sub, "cid": flow["client_id"],
        "ru": flow["redirect_uri"], "cc": flow["code_challenge"],
        "scope": flow["scope"], "exp": int(time.time()) + AUTH_CODE_TTL,
        "jti": secrets.token_urlsafe(12)})
    db_exec("INSERT OR REPLACE INTO auth_codes(code_hash,user_sub,client_id,redirect_uri,"
            "code_challenge,scope,expires_at,used) VALUES(?,?,?,?,?,?,?,0)",
            (sha256_hex(code), sub, flow["client_id"], flow["redirect_uri"],
             flow["code_challenge"], flow["scope"], int(time.time()) + AUTH_CODE_TTL))
    qs = {"code": code}
    if flow.get("state"):
        qs["state"] = flow["state"]
    sep = "&" if "?" in flow["redirect_uri"] else "?"
    handler.redirect(flow["redirect_uri"] + sep + urllib.parse.urlencode(qs))


# --------------------------------------------------------------------------
# HTTP handler
# --------------------------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    server_version = "LocalVaultRelay/1.2"
    _status = 0

    # --- logging: method / path (no query) / status ONLY. Never bodies/tokens.
    def log_message(self, fmt, *args):
        path = self.path.split("?")[0]
        print(f"{self.command} {path} {self._status}", flush=True)

    def send_response(self, code, message=None):
        self._status = code
        super().send_response(code, message)

    # --- helpers
    def base_url(self):
        if BASE_URL_ENV:
            return BASE_URL_ENV
        proto = self.headers.get("X-Forwarded-Proto", "http").split(",")[0].strip()
        host = self.headers.get("Host", f"127.0.0.1:{PORT}")
        return f"{proto}://{host}"

    def read_body(self):
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length) if length > 0 else b""

    def send_json(self, code, obj, extra_headers=None, cors=False):
        data = json.dumps(obj).encode("utf-8") if obj is not None else b""
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        if cors:
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Headers",
                             "Authorization, Content-Type, Mcp-Session-Id, MCP-Protocol-Version")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Expose-Headers", "WWW-Authenticate, Mcp-Session-Id")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if data:
            self.wfile.write(data)

    def redirect(self, url):
        self.send_response(302)
        self.send_header("Location", url)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def html_page(self, code, title, body_html):
        page = f"""<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(title)} — خزنتي المحلية</title>
<style>body{{font-family:sans-serif;background:#0B1220;color:#E6EDF7;padding:28px;
max-width:560px;margin:auto;line-height:1.7}}
.btn{{display:inline-block;background:#2DD4BF;color:#06251F;padding:12px 22px;
border-radius:14px;text-decoration:none;font-weight:bold}}
.token{{background:#16213A;padding:12px;border-radius:12px;word-break:break-all;
font-family:monospace;user-select:all}}
.muted{{color:#93A4BC;font-size:14px}}</style></head>
<body><h2>🗄️ {html.escape(title)}</h2>{body_html}</body></html>"""
        data = page.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def bearer(self):
        auth = self.headers.get("Authorization", "")
        return auth[7:].strip() if auth.lower().startswith("bearer ") else ""

    # --- routing
    def do_OPTIONS(self):
        self.send_json(204, None, cors=True)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path, qs = parsed.path, urllib.parse.parse_qs(parsed.query)
        q = {k: v[0] for k, v in qs.items()}
        try:
            if path == "/":
                self.html_page(200, "خزنتي المحلية — الوسيط",
                               "<p>هذا الخادم يصل شاتات الذكاء الاصطناعي بخزنة ملفاتك "
                               "على هاتفك عبر MCP. الملفات لا تُخزَّن هنا أبداً.</p>"
                               "<p dir=\"ltr\">MCP endpoint: <code>/mcp</code></p>"
                               "<p>تسجيل الدخول عبر Google فقط.</p>")
            elif path == "/healthz":
                self.send_json(200, {"ok": True})
            elif path == "/.well-known/oauth-protected-resource":
                base = self.base_url()
                self.send_json(200, {
                    "resource": base + "/mcp",
                    "authorization_servers": [base],
                    "bearer_methods_supported": ["header"],
                    "scopes_supported": [SCOPE],
                }, cors=True)
            elif path == "/.well-known/oauth-authorization-server":
                base = self.base_url()
                self.send_json(200, {
                    "issuer": base,
                    "authorization_endpoint": base + "/authorize",
                    "token_endpoint": base + "/token",
                    "registration_endpoint": base + "/register",
                    "revocation_endpoint": base + "/revoke",
                    "response_types_supported": ["code"],
                    "grant_types_supported": ["authorization_code", "refresh_token"],
                    "code_challenge_methods_supported": ["S256"],
                    "token_endpoint_auth_methods_supported": ["none", "client_secret_post"],
                    "scopes_supported": [SCOPE],
                }, cors=True)
            elif path == "/authorize":
                self.handle_authorize(q)
            elif path == "/link":
                start_google_flow(self, {"type": "link"})
            elif path == "/auth/google/callback":
                self.handle_google_callback(q)
            elif path == "/mcp":
                self.send_json(405, {"error": "method_not_allowed"}, cors=True)
            else:
                self.send_json(404, {"error": "not_found"})
        except BrokenPipeError:
            pass
        except Exception as e:  # never leak internals
            print(f"ERROR {type(e).__name__}", flush=True)
            try:
                self.send_json(500, {"error": "server_error"})
            except Exception:
                pass

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        try:
            if path == "/mcp":
                self.handle_mcp()
            elif path == "/register":
                self.handle_register()
            elif path == "/token":
                self.handle_token()
            elif path == "/revoke":
                self.handle_revoke()
            elif path == "/device/poll":
                self.handle_device_poll()
            elif path == "/device/respond":
                self.handle_device_respond()
            else:
                self.read_body()
                self.send_json(404, {"error": "not_found"})
        except BrokenPipeError:
            pass
        except Exception as e:
            print(f"ERROR {type(e).__name__}", flush=True)
            try:
                self.send_json(500, {"error": "server_error"})
            except Exception:
                pass

    # --- OAuth endpoints
    def handle_authorize(self, q):
        if q.get("response_type") != "code":
            return self.html_page(400, "طلب غير صالح", "<p>response_type يجب أن يكون code.</p>")
        client = parse_client(q.get("client_id", ""))
        if client is None:
            return self.html_page(400, "عميل غير معروف",
                                  "<p>هذا العميل غير مسجّل لدى الوسيط.</p>")
        redirect_uri = q.get("redirect_uri", "")
        if redirect_uri not in client["redirect_uris"]:
            return self.html_page(400, "رابط عودة غير صالح",
                                  "<p>redirect_uri لا يطابق المسجّل للعميل.</p>")
        challenge = q.get("code_challenge", "")
        method = q.get("code_challenge_method", "S256")
        if not challenge or method != "S256":
            return self.html_page(400, "PKCE مطلوب",
                                  "<p>يجب إرسال code_challenge بطريقة S256.</p>")
        start_google_flow(self, {
            "type": "mcp",
            "client_id": client["client_id"],
            "redirect_uri": redirect_uri,
            "state": q.get("state", ""),
            "code_challenge": challenge,
            "scope": q.get("scope") or SCOPE,
        })

    def handle_google_callback(self, q):
        code, nonce = q.get("code", ""), q.get("state", "")
        if not code or not nonce:
            return self.html_page(400, "تسجيل دخول غير مكتمل",
                                  "<p>أعد المحاولة من جديد.</p>")
        # Exchange code with Google
        form = urllib.parse.urlencode({
            "code": code,
            "client_id": GOOGLE_CLIENT_ID,
            "client_secret": GOOGLE_CLIENT_SECRET,
            "redirect_uri": self.base_url() + "/auth/google/callback",
            "grant_type": "authorization_code",
        }).encode()
        req = urllib.request.Request(
            GOOGLE_TOKEN_URL, data=form,
            headers={"Content-Type": "application/x-www-form-urlencoded"})
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                tok = json.loads(resp.read().decode())
            req2 = urllib.request.Request(
                GOOGLE_USERINFO_URL,
                headers={"Authorization": "Bearer " + tok["access_token"]})
            with urllib.request.urlopen(req2, timeout=15) as resp:
                userinfo = json.loads(resp.read().decode())
        except Exception:
            return self.html_page(502, "تعذّر التحقق من Google",
                                  "<p>حاول مرة أخرى بعد قليل.</p>")
        complete_flow(self, nonce, userinfo)

    def handle_register(self):
        try:
            body = json.loads(self.read_body() or b"{}")
        except Exception:
            return self.send_json(400, {"error": "invalid_client_metadata"}, cors=True)
        redirect_uris = body.get("redirect_uris") or []
        if not isinstance(redirect_uris, list) or not redirect_uris:
            return self.send_json(400, {"error": "invalid_redirect_uri",
                                        "error_description": "redirect_uris required"},
                                  cors=True)
        auth_method = body.get("token_endpoint_auth_method") or "none"
        if auth_method not in ("none", "client_secret_post", "client_secret_basic"):
            auth_method = "none"
        grant_types = body.get("grant_types") or ["authorization_code", "refresh_token"]
        client_id = signed_token("lv_client_", {
            "t": "client", "ru": redirect_uris, "gt": grant_types,
            "am": auth_method, "nm": body.get("client_name", ""),
            "iat": int(time.time()), "jti": secrets.token_urlsafe(12)})
        secret = None
        secret_hash = None
        if auth_method in ("client_secret_post", "client_secret_basic"):
            secret = client_secret_for(client_id)
            secret_hash = sha256_hex(secret)
        db_exec("INSERT OR REPLACE INTO oauth_clients(client_id,client_secret_hash,client_name,"
                "redirect_uris,grant_types,token_endpoint_auth_method,created_at) "
                "VALUES(?,?,?,?,?,?,?)",
                (client_id, secret_hash, body.get("client_name", ""),
                 json.dumps(redirect_uris), json.dumps(grant_types),
                 auth_method, int(time.time())))
        resp = {
            "client_id": client_id,
            "client_id_issued_at": int(time.time()),
            "redirect_uris": redirect_uris,
            "grant_types": grant_types,
            "response_types": body.get("response_types") or ["code"],
            "token_endpoint_auth_method": auth_method,
            "client_name": body.get("client_name", ""),
            "scope": body.get("scope") or SCOPE,
        }
        if secret:
            resp["client_secret"] = secret
            resp["client_secret_expires_at"] = 0
        self.send_json(201, resp, cors=True)

    def _client_auth_ok(self, client, form):
        if client is None:
            return False
        if client["token_endpoint_auth_method"] in ("client_secret_post",
                                                    "client_secret_basic"):
            provided = form.get("client_secret", "")
            return bool(provided) and secrets.compare_digest(
                provided, client_secret_for(client["client_id"]))
        return True  # public client ("none"), protected by PKCE

    def handle_token(self):
        form = {k: v[0] for k, v in
                urllib.parse.parse_qs(self.read_body().decode("utf-8", "replace")).items()}
        grant = form.get("grant_type", "")
        client = parse_client(form.get("client_id", ""))

        if grant == "authorization_code":
            code = form.get("code", "")
            payload = parse_signed(code, "lv_code_", "code")
            row = db_one("SELECT * FROM auth_codes WHERE code_hash=?",
                         (sha256_hex(code),)) if code else None
            if (payload is None or (row is not None and row["used"])
                    or client is None or payload["cid"] != client["client_id"]
                    or form.get("redirect_uri", "") != payload["ru"]
                    or not self._client_auth_ok(client, form)
                    or not verify_pkce(form.get("code_verifier", ""), payload["cc"])):
                return self.send_json(400, {"error": "invalid_grant"}, cors=True)
            db_exec("INSERT OR REPLACE INTO auth_codes(code_hash,user_sub,client_id,redirect_uri,"
                    "code_challenge,scope,expires_at,used) VALUES(?,?,?,?,?,?,?,1)",
                    (sha256_hex(code), payload["sub"], payload["cid"], payload["ru"],
                     payload["cc"], payload["scope"], payload["exp"]))
            return self.send_json(200, issue_tokens(payload["sub"], payload["cid"],
                                                    payload["scope"]), cors=True)

        if grant == "refresh_token":
            token = form.get("refresh_token", "")
            payload = parse_signed(token, "lv_rt_", "rt")
            row = db_one("SELECT * FROM refresh_tokens WHERE token_hash=?",
                         (sha256_hex(token),)) if token else None
            if (payload is None or (row is not None and row["revoked"])
                    or client is None
                    or payload["cid"] != client["client_id"]
                    or not self._client_auth_ok(client, form)):
                return self.send_json(400, {"error": "invalid_grant"}, cors=True)
            # rotate: old refresh dies, new pair issued (still no expiry)
            db_exec("INSERT OR REPLACE INTO refresh_tokens(token_hash,user_sub,client_id,scope,created_at,revoked) "
                    "VALUES(?,?,?,?,?,1)",
                    (sha256_hex(token), payload["sub"], payload["cid"],
                     payload["scope"], payload.get("iat", int(time.time()))))
            return self.send_json(200, issue_tokens(payload["sub"], payload["cid"],
                                                    payload["scope"]), cors=True)

        return self.send_json(400, {"error": "unsupported_grant_type"}, cors=True)

    def handle_revoke(self):
        form = {k: v[0] for k, v in
                urllib.parse.parse_qs(self.read_body().decode("utf-8", "replace")).items()}
        token = form.get("token", "")
        if token:
            h = sha256_hex(token)
            now = int(time.time())
            at = parse_signed(token, "lv_at_", "at")
            rt = parse_signed(token, "lv_rt_", "rt")
            if at is not None:
                db_exec("INSERT OR REPLACE INTO access_tokens(token_hash,user_sub,client_id,scope,expires_at,revoked) "
                        "VALUES(?,?,?,?,?,1)",
                        (h, at["sub"], at["cid"], at["scope"], at["exp"]))
            elif rt is not None:
                db_exec("INSERT OR REPLACE INTO refresh_tokens(token_hash,user_sub,client_id,scope,created_at,revoked) "
                        "VALUES(?,?,?,?,?,1)",
                        (h, rt["sub"], rt["cid"], rt["scope"], now))
            else:  # unknown/legacy token: tombstone both tables anyway
                db_exec("UPDATE access_tokens SET revoked=1 WHERE token_hash=?", (h,))
                db_exec("UPDATE refresh_tokens SET revoked=1 WHERE token_hash=?", (h,))
        self.send_json(200, {}, cors=True)

    # --- MCP endpoint
    def handle_mcp(self):
        raw = self.read_body()
        token = self.bearer()
        payload = parse_signed(token, "lv_at_", "at") if token else None
        row = db_one("SELECT * FROM access_tokens WHERE token_hash=?",
                     (sha256_hex(token),)) if token else None
        if payload is None or (row is not None and row["revoked"]):
            return self.send_json(
                401, {"error": "unauthorized"},
                extra_headers={"WWW-Authenticate":
                               f'Bearer resource_metadata="{self.base_url()}'
                               '/.well-known/oauth-protected-resource"'},
                cors=True)
        try:
            rpc = json.loads(raw or b"{}")
        except Exception:
            return self.send_json(400, {"jsonrpc": "2.0", "id": None,
                                        "error": {"code": -32700, "message": "Parse error"}},
                                  cors=True)
        user_sub = payload["sub"]

        def process_one(obj):
            is_notification = not isinstance(obj, dict) or obj.get("id") is None
            if is_notification:
                forward_to_device(user_sub, obj, wait=False)
                return None
            resp = forward_to_device(user_sub, obj, wait=True)
            if resp is None:
                return {"jsonrpc": "2.0", "id": obj.get("id"),
                        "error": {"code": -32000,
                                  "message": "Phone vault is offline / "
                                             "خزنة الهاتف غير متصلة"}}
            return resp

        if isinstance(rpc, list):
            results = [r for r in (process_one(o) for o in rpc) if r is not None]
            if not results:
                return self.send_json(202, None, cors=True)
            return self.send_json(200, results, cors=True)

        result = process_one(rpc)
        if result is None:
            return self.send_json(202, None, cors=True)
        self.send_json(200, result, cors=True)

    # --- Device endpoints
    def _device_user(self):
        token = self.bearer()
        if not token:
            return None, None
        payload = parse_signed(token, "lv_dev_", "dev")
        if payload is None:
            return None, None
        return payload["sub"], sha256_hex(token)

    def handle_device_poll(self):
        self.read_body()  # {} expected, ignored
        user_sub, token_hash = self._device_user()
        if user_sub is None:
            return self.send_json(401, {"error": "unauthorized"})
        request = device_poll(user_sub, token_hash)
        self.send_json(200, {"request": request})

    def handle_device_respond(self):
        try:
            body = json.loads(self.read_body() or b"{}")
        except Exception:
            body = {}
        user_sub, _ = self._device_user()
        if user_sub is None:
            return self.send_json(401, {"error": "unauthorized"})
        device_respond(body.get("id", ""), body.get("response"))
        self.send_json(200, {"ok": True})


def main():
    _init_db()
    if MOCK_GOOGLE:
        print("=" * 70, flush=True)
        print("WARNING: MOCK_GOOGLE=1 — Google login is BYPASSED with a fake user.",
              flush=True)
        print("This must NEVER be enabled in production.", flush=True)
        print("=" * 70, flush=True)
    if not MOCK_GOOGLE and not RELAY_SECRET and not GOOGLE_CLIENT_SECRET:
        print("WARNING: no RELAY_SECRET / GOOGLE_CLIENT_SECRET; token signing "
              "is NOT secure until one is configured.", flush=True)
    if not MOCK_GOOGLE and (not GOOGLE_CLIENT_ID or not GOOGLE_CLIENT_SECRET):
        print("WARNING: GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET not set; "
              "Google login will fail until they are configured.", flush=True)
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    server.daemon_threads = True
    print(f"LocalVault relay listening on :{PORT} "
          f"(base={BASE_URL_ENV or 'derived from Host'})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
