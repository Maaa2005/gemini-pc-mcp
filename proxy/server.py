#!/usr/bin/env python3
"""Hardened OAuth2 + MCP Security Proxy v2.0 in front of Desktop Commander MCP.

Listens on 127.0.0.1:8020 (localhost only). Tailscale Funnel maps the public
HTTPS hostname onto this proxy. Upstream supergateway (127.0.0.1:8010) never
leaves localhost.

Routes:
  /mcp                                   -> Bearer-required MCP proxy + policy/DLP
  /.well-known/oauth-protected-resource  -> RFC 9728 metadata
  /.well-known/oauth-authorization-server-> RFC 8414 metadata
  /oauth/register        (POST)          -> Dynamic Client Registration
  /oauth/authorize       (GET/POST)      -> owner_code / cookie+CSRF approval
  /oauth/approve-action  (GET/POST)      -> HITL single-use destructive-op approval
  /oauth/token           (POST)          -> authorization_code / refresh_token
  /oauth/revoke          (POST)          -> RFC 7009 token revocation
  /healthz                               -> liveness (200 ok | 200 locked)

Stdlib-only. Python 3.9+ compatible (macOS & Windows).
"""
import base64
import copy
import hashlib
import hmac
import html as _htmlmod
import json
import os
import re
import secrets
import select
import socket
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Ensure sibling policy.py is importable regardless of cwd
_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)

from policy import SecurityPolicyEngine, rotate_file  # noqa: E402

LISTEN_HOST = os.environ.get("MCP_PROXY_HOST", "127.0.0.1")
LISTEN_PORT = int(os.environ.get("MCP_PROXY_PORT", "8020"))
UPSTREAM_HOST = os.environ.get("MCP_UPSTREAM_HOST", "127.0.0.1")
UPSTREAM_PORT = int(os.environ.get("MCP_UPSTREAM_PORT", "8010"))

CONF_DIR = os.path.expanduser(os.environ.get(
    "MCP_PROXY_CONF", "~/.config/gemini-files" if os.name == "nt" else "~/.config/mcp-auth-proxy"))
MASTER_BEARER_FILE = os.path.join(CONF_DIR, "master_bearer")
OWNER_CODE_FILE = os.path.join(CONF_DIR, "owner_code")
COOKIE_SECRET_FILE = os.path.join(CONF_DIR, "cookie_secret")
STORE_FILE = os.path.join(CONF_DIR, "store.json")

PUBLIC_HOST = os.environ.get("MCP_PUBLIC_HOST", "mcp.example.com")
PUBLIC_BASE = f"https://{PUBLIC_HOST}"
RESOURCE_URL = f"{PUBLIC_BASE}/mcp"
SCOPES = ["mcp:read"]  # The distribution only serves read-only filesystem tools.

# Hardened v2.0 defaults (owner-approved)
ACCESS_TTL = int(os.environ.get("MCP_ACCESS_TTL", str(86400)))            # 24h
REFRESH_TTL = int(os.environ.get("MCP_REFRESH_TTL", str(30 * 86400)))     # 30d
REFRESH_ROTATE = os.environ.get("MCP_REFRESH_ROTATE", "1") == "1"         # rotated by default
REFRESH_GRACE_SEC = int(os.environ.get("MCP_REFRESH_GRACE_SEC", "60"))    # 60s idempotent retry window
ALLOW_MASTER_BEARER = os.environ.get("MCP_ALLOW_MASTER_BEARER", "0") == "1"
CODE_TTL = 600
CSRF_TTL = 900

TRUSTED_REDIRECT_HOSTS = {
    h.strip().lower() for h in os.environ.get(
        "MCP_TRUSTED_REDIRECT_HOSTS",
        "oauth-redirect.googleusercontent.com,gemini.google.com",
    ).split(",") if h.strip()
}
OWNER_COOKIE_NAME = "mcp_owner"
OWNER_COOKIE_TTL = int(os.environ.get("MCP_OWNER_COOKIE_TTL", str(30 * 86400)))

# Abuse / rate limiting
AUTH_FAIL_WINDOW = int(os.environ.get("MCP_AUTH_FAIL_WINDOW", "300"))
AUTH_FAIL_MAX = int(os.environ.get("MCP_AUTH_FAIL_MAX", "5"))
AUTH_FAIL_DELAY = float(os.environ.get("MCP_AUTH_FAIL_DELAY", "0.5"))
TOKEN_FAIL_WINDOW = int(os.environ.get("MCP_TOKEN_FAIL_WINDOW", "300"))
TOKEN_FAIL_MAX = int(os.environ.get("MCP_TOKEN_FAIL_MAX", "15"))
MCP_RATE_PER_MIN = int(os.environ.get("MCP_RATE_LIMIT_PER_MIN", "120"))
MCP_RATE_BURST = int(os.environ.get("MCP_RATE_BURST", "30"))
MCP_RATE_BURST_WIN = float(os.environ.get("MCP_RATE_BURST_WIN", "5"))
DCR_WINDOW = int(os.environ.get("MCP_DCR_WINDOW", "3600"))
DCR_MAX_PER_WINDOW = int(os.environ.get("MCP_DCR_MAX_PER_WINDOW", "30"))
DCR_MAX_CLIENTS = int(os.environ.get("MCP_DCR_MAX_CLIENTS", "200"))

# Timeouts & streaming
CLIENT_SOCKET_TIMEOUT = float(os.environ.get("MCP_CLIENT_TIMEOUT", "65"))
CLIENT_WRITE_TIMEOUT = float(os.environ.get("MCP_CLIENT_WRITE_TIMEOUT", "30"))
UPSTREAM_CONNECT_TIMEOUT = float(os.environ.get("MCP_UPSTREAM_CONNECT_TIMEOUT", "10"))
UPSTREAM_HEADER_TIMEOUT = float(os.environ.get("MCP_UPSTREAM_HEADER_TIMEOUT", "300"))
UPSTREAM_POST_TIMEOUT = float(os.environ.get("MCP_UPSTREAM_POST_TIMEOUT", "600"))
GET_SSE_IDLE_TIMEOUT = float(os.environ.get("MCP_GET_SSE_IDLE_TIMEOUT", "14400"))
NON_SSE_BODY_TIMEOUT = float(os.environ.get("MCP_NON_SSE_BODY_TIMEOUT", "120"))
SSE_KEEPALIVE_SEC = float(os.environ.get("MCP_SSE_KEEPALIVE_SEC", "15"))

# Bounded SID grace for Gemini's ~5min keyless follow-up POST (0 disables)
SID_GRACE = int(os.environ.get("MCP_SID_GRACE", "0"))  # Require authentication on every request.

PROXY_LOG_FILE = os.environ.get("MCP_PROXY_LOG", "").strip()
PROXY_LOG_MAX_BYTES = int(os.environ.get("MCP_PROXY_LOG_MAX_BYTES", str(5 * 1024 * 1024)))
PROXY_LOG_BACKUPS = int(os.environ.get("MCP_PROXY_LOG_BACKUPS", "3"))

_HEX_CHUNK_RE = re.compile(rb"^[0-9a-fA-F]{1,8}$")
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "transfer-encoding", "upgrade", "host", "content-length",
    "expect",
}

_rate_lock = threading.Lock()
_log_lock = threading.Lock()
_lock = threading.RLock()
_secret_cache_lock = threading.Lock()
_sid_lock = threading.Lock()

_auth_fails = []
_token_fails = []
_mcp_reqs = []
_dcr_times = []
_secret_cache = {}
_store_cache = {"sig": None, "data": None}
_last_purge_mono = 0.0
# sid -> {"ts": monotonic, "client_id": str, "family_id": str, "token_exp": float}
_authed_sids = {}


class AuthSubsystemError(Exception):
    """Raised when auth storage or secret files are corrupt/unreadable (fail-closed)."""


def _stat_sig(st):
    return (st.st_mtime_ns, st.st_size, st.st_ino)


def _read_secret(path):
    try:
        sig = _stat_sig(os.stat(path))
    except OSError as e:
        raise AuthSubsystemError(f"secret unreadable: {os.path.basename(path)}") from e
    with _secret_cache_lock:
        hit = _secret_cache.get(path)
        if hit and hit[0] == sig:
            return hit[1]
    try:
        with open(path, "r", encoding="utf-8") as f:
            real_sig = _stat_sig(os.fstat(f.fileno()))
            val = f.read().strip()
    except OSError as e:
        raise AuthSubsystemError(f"secret read failed: {os.path.basename(path)}") from e
    if not val:
        raise AuthSubsystemError(f"secret empty: {os.path.basename(path)}")
    with _secret_cache_lock:
        _secret_cache[path] = (real_sig, val)
    return val


def _all_runtime_secrets():
    out = []
    for p in (OWNER_CODE_FILE, COOKIE_SECRET_FILE, MASTER_BEARER_FILE):
        try:
            out.append(_read_secret(p))
        except AuthSubsystemError:
            pass
    return out


def _clear_all_sids(family_id=None):
    with _sid_lock:
        if family_id is None:
            _authed_sids.clear()
        else:
            for k in [k for k, v in _authed_sids.items() if v.get("family_id") == family_id]:
                _authed_sids.pop(k, None)


def _on_lockdown_callback(reason):
    _clear_all_sids()
    with _lock:
        try:
            data = _load_store_raw()
            data["codes"] = {}
            data["access"] = {}
            data["refresh"] = {}
            data["rotated"] = {}
            data["revoked_before"] = time.time()
            _save_store(data)
        except Exception:
            pass


POLICY = SecurityPolicyEngine(
    CONF_DIR, PUBLIC_BASE,
    secret_reader=_all_runtime_secrets,
    on_lockdown=_on_lockdown_callback,
)


def _log(line):
    safe = POLICY.redact_text(str(line))
    text_line = f"{time.strftime('%Y-%m-%d %H:%M:%S')} {safe}\n"
    if not PROXY_LOG_FILE:
        print(text_line, end="", flush=True)
        return
    with _log_lock:
        try:
            rotate_file(PROXY_LOG_FILE, PROXY_LOG_MAX_BYTES, PROXY_LOG_BACKUPS)
            with open(PROXY_LOG_FILE, "a", encoding="utf-8", newline="\n") as f:
                f.write(text_line)
                f.flush()
        except OSError:
            print(text_line, end="", flush=True)


def _valid_header_pair(name, value):
    if not _HEADER_NAME_RE.match(name):
        return False
    for ch in value:
        o = ord(ch)
        if (o < 0x20 and ch != "\t") or o == 0x7f:
            return False
    return True


def _connection_header_tokens(headers_iter):
    extra = set()
    for k, v in headers_iter:
        if k.lower() == "connection":
            for tok in v.split(","):
                t = tok.strip().lower()
                if t:
                    extra.add(t)
    return extra


def _ct_eq(a, b):
    if not isinstance(a, (str, bytes)) or not isinstance(b, (str, bytes)):
        return False
    if isinstance(a, str):
        a = a.encode("utf-8", "surrogatepass")
    if isinstance(b, str):
        b = b.encode("utf-8", "surrogatepass")
    return hmac.compare_digest(a, b)


def _csrf_binding(cookie_val):
    if not cookie_val:
        return ""
    return hashlib.sha256(cookie_val.encode("utf-8")).hexdigest()


def _csrf_token(cookie_val, scope_a, scope_b):
    exp = int(time.time()) + CSRF_TTL
    nonce = secrets.token_urlsafe(16)
    key = _read_secret(COOKIE_SECRET_FILE).encode("utf-8")
    payload = json.dumps(
        ["csrf-v2", exp, nonce, _csrf_binding(cookie_val), scope_a, scope_b],
        separators=(",", ":"), ensure_ascii=True,
    ).encode("utf-8")
    sig = hmac.new(key, payload, hashlib.sha256).hexdigest()
    return f"{exp}.{nonce}.{sig}"


def _valid_csrf_token(token, cookie_val, scope_a, scope_b):
    if not token:
        return False
    parts = token.split(".")
    if len(parts) != 3:
        return False
    exp_s, nonce, sig = parts
    try:
        exp = int(exp_s)
    except ValueError:
        return False
    if exp < time.time() or not nonce or not sig:
        return False
    try:
        key = _read_secret(COOKIE_SECRET_FILE).encode("utf-8")
    except AuthSubsystemError:
        return False
    payload = json.dumps(
        ["csrf-v2", exp, nonce, _csrf_binding(cookie_val), scope_a, scope_b],
        separators=(",", ":"), ensure_ascii=True,
    ).encode("utf-8")
    expect = hmac.new(key, payload, hashlib.sha256).hexdigest()
    return _ct_eq(sig, expect)


def _check_mcp_rate():
    now = time.monotonic()
    with _rate_lock:
        _mcp_reqs[:] = [t for t in _mcp_reqs if now - t <= 60.0]
        if MCP_RATE_PER_MIN > 0 and len(_mcp_reqs) >= MCP_RATE_PER_MIN:
            retry = max(1, int(60.0 - (now - _mcp_reqs[0])))
            return False, retry
        if MCP_RATE_BURST > 0:
            recent = [t for t in _mcp_reqs if now - t <= MCP_RATE_BURST_WIN]
            if len(recent) >= MCP_RATE_BURST:
                retry = max(1, int(MCP_RATE_BURST_WIN - (now - recent[0])))
                return False, retry
        _mcp_reqs.append(now)
    return True, 0


def _check_token_fail_rate():
    now = time.monotonic()
    cutoff = now - TOKEN_FAIL_WINDOW
    with _rate_lock:
        _token_fails[:] = [t for t in _token_fails if t >= cutoff]
        if TOKEN_FAIL_MAX > 0 and len(_token_fails) >= TOKEN_FAIL_MAX:
            retry = max(1, int(_token_fails[0] + TOKEN_FAIL_WINDOW - now))
            return False, retry
    return True, 0


def _record_token_fail():
    now = time.monotonic()
    cutoff = now - TOKEN_FAIL_WINDOW
    with _rate_lock:
        _token_fails[:] = [t for t in _token_fails if t >= cutoff]
        _token_fails.append(now)


def _check_dcr_rate():
    now = time.monotonic()
    cutoff = now - DCR_WINDOW
    with _rate_lock:
        _dcr_times[:] = [t for t in _dcr_times if t >= cutoff]
        if len(_dcr_times) >= DCR_MAX_PER_WINDOW:
            retry_after = max(1, int(_dcr_times[0] + DCR_WINDOW - now))
            return False, retry_after
        _dcr_times.append(now)
    return True, 0


def _refresh_exp():
    if REFRESH_TTL > 0:
        return time.time() + REFRESH_TTL
    return time.time() + 30 * 86400


def _owner_cookie_value():
    exp = int(time.time()) + OWNER_COOKIE_TTL
    key = _read_secret(COOKIE_SECRET_FILE).encode("utf-8")
    sig = hmac.new(key, f"owner:{exp}".encode("ascii"), hashlib.sha256).hexdigest()
    return f"{exp}.{sig}"


def _get_valid_owner_cookie(handler):
    headers = handler.headers.get_all("Cookie") or []
    try:
        key = _read_secret(COOKIE_SECRET_FILE).encode("utf-8")
    except AuthSubsystemError:
        return None
    now = time.time()
    for raw in headers:
        for part in raw.split(";"):
            part = part.strip()
            if not part.startswith(OWNER_COOKIE_NAME + "="):
                continue
            val = part[len(OWNER_COOKIE_NAME) + 1:]
            exp_s, sep, sig = val.partition(".")
            if not sep or not sig:
                continue
            try:
                exp = int(exp_s)
            except ValueError:
                continue
            if exp < now:
                continue
            expect = hmac.new(key, f"owner:{exp}".encode("ascii"),
                              hashlib.sha256).hexdigest()
            if _ct_eq(sig, expect):
                return val
    return None


def _new_id(prefix, nbytes=24):
    return f"{prefix}_{secrets.token_urlsafe(nbytes)}"


def _load_store_raw(allow_missing=False):
    """Fail-closed store loader: corrupt JSON or unreadable file raises AuthSubsystemError."""
    if not os.path.exists(STORE_FILE):
        if allow_missing:
            return {"clients": {}, "codes": {}, "access": {}, "refresh": {}, "rotated": {}}
        raise AuthSubsystemError("store.json missing")
    try:
        sig = _stat_sig(os.stat(STORE_FILE))
    except OSError as e:
        raise AuthSubsystemError("store.json stat failed") from e
    if _store_cache["sig"] == sig and _store_cache["data"] is not None:
        return _store_cache["data"]
    try:
        with open(STORE_FILE, "r", encoding="utf-8") as f:
            real_sig = _stat_sig(os.fstat(f.fileno()))
            data = json.load(f)
    except (OSError, ValueError) as e:
        _store_cache["sig"] = None
        _store_cache["data"] = None
        raise AuthSubsystemError("store.json unreadable or corrupt") from e
    if not isinstance(data, dict):
        raise AuthSubsystemError("store.json root is not an object")
    for k in ("clients", "codes", "access", "refresh", "rotated"):
        data.setdefault(k, {})
    _store_cache["sig"] = real_sig
    _store_cache["data"] = data
    return data


def _load_store():
    return copy.deepcopy(_load_store_raw())


def _write_secret_file(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
        f.flush()
        try:
            os.fsync(f.fileno())
        except OSError:
            pass
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _save_store(data):
    tmp = f"{STORE_FILE}.tmp.{os.getpid()}"
    _write_secret_file(tmp, json.dumps(data))
    os.replace(tmp, STORE_FILE)
    try:
        _store_cache["sig"] = _stat_sig(os.stat(STORE_FILE))
        _store_cache["data"] = copy.deepcopy(data)
    except OSError:
        _store_cache["sig"] = None
        _store_cache["data"] = None


def _purge_expired(data):
    now = time.time()
    changed = False
    for bucket in ("codes", "access", "refresh"):
        for k in [k for k, v in data[bucket].items() if v.get("exp", 0) < now]:
            del data[bucket][k]
            changed = True
    for k in [k for k, v in data.get("rotated", {}).items() if v.get("family_exp", 0) < now]:
        del data["rotated"][k]
        changed = True
    return changed


def _revoke_family_locked(data, family_id):
    if not family_id:
        return
    for bucket in ("access", "refresh", "rotated"):
        for k in [k for k, v in data.get(bucket, {}).items() if v.get("family_id") == family_id]:
            del data[bucket][k]
    _clear_all_sids(family_id=family_id)


def _valid_redirect(uri):
    if not isinstance(uri, str) or not uri or "#" in uri or "\\" in uri:
        return False
    if any(c.isspace() or ord(c) < 0x20 or ord(c) == 0x7f for c in uri):
        return False
    try:
        u = urllib.parse.urlsplit(uri)
        _ = u.port
    except ValueError:
        return False
    if u.fragment or u.username is not None or u.password is not None:
        return False
    if u.scheme == "https" and u.hostname:
        return True
    if u.scheme == "http" and u.hostname in ("localhost", "127.0.0.1", "::1"):
        return True
    return False


def _redirect_host(uri):
    try:
        return (urllib.parse.urlsplit(uri).hostname or "").lower()
    except ValueError:
        return ""


def _redirect_trusted(uri):
    return _redirect_host(uri) in TRUSTED_REDIRECT_HOSTS


def _s256(verifier):
    digest = hashlib.sha256(verifier.encode("ascii", errors="strict")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _bearer_from_headers(headers):
    vals = headers.get_all("Authorization") or []
    if len(vals) != 1:
        return None
    auth = vals[0]
    if not auth.lower().startswith("bearer "):
        return None
    return auth[7:].strip() or None


def _remember_sid(sid, client_id, family_id, token_exp):
    if not sid or len(sid) < 16 or SID_GRACE <= 0:
        return
    now_m = time.monotonic()
    with _sid_lock:
        _authed_sids[sid] = {
            "ts": now_m,
            "client_id": client_id,
            "family_id": family_id,
            "token_exp": token_exp,
            "created_wall": time.time(),
        }
        if len(_authed_sids) > 2000:
            for k in [k for k, v in _authed_sids.items() if now_m - v["ts"] > SID_GRACE]:
                _authed_sids.pop(k, None)


def _sid_auth_info(sid, revoked_before):
    if not sid or SID_GRACE <= 0:
        return None
    now_m = time.monotonic()
    now_w = time.time()
    with _sid_lock:
        rec = _authed_sids.get(sid)
        if not rec:
            return None
        if (now_m - rec["ts"] > SID_GRACE
                or rec["token_exp"] < now_w
                or (revoked_before and rec["created_wall"] < revoked_before)):
            _authed_sids.pop(sid, None)
            return None
        rec["ts"] = now_m
        return dict(rec)


def _check_mcp_auth(handler):
    """Return (ok, client_id, family_id, token_exp, auth_via).

    Raises AuthSubsystemError on corrupt/unreadable auth store (fail-closed).
    """
    global _last_purge_mono
    # Always verify store & core secrets are intact (fail-closed)
    _read_secret(COOKIE_SECRET_FILE)
    _read_secret(OWNER_CODE_FILE)
    token = _bearer_from_headers(handler.headers)

    with _lock:
        data = _load_store_raw()
        revoked_before = float(data.get("revoked_before", 0) or 0)
        if not token:
            if not handler.headers.get("Authorization"):
                info = _sid_auth_info(handler.headers.get("Mcp-Session-Id"), revoked_before)
                if info:
                    return True, info["client_id"], info["family_id"], info["token_exp"], "sid"
            return False, None, None, 0.0, None

        if ALLOW_MASTER_BEARER:
            try:
                master = _read_secret(MASTER_BEARER_FILE)
            except AuthSubsystemError:
                master = ""
            if master and _ct_eq(token, master):
                return True, "master", "master", time.time() + ACCESS_TTL, "master"

        now = time.time()
        mono = time.monotonic()
        rec = data["access"].get(token)
        if mono - _last_purge_mono >= 60.0:
            _last_purge_mono = mono
            if _purge_expired(data):
                _save_store(data)
        if rec and rec.get("exp", 0) >= now:
            return True, rec.get("client_id", "?"), rec.get("family_id", ""), float(rec["exp"]), "bearer"
    return False, None, None, 0.0, None


def _send_json(handler, status, obj, extra_headers=None):
    body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    handler.close_connection = True
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("Pragma", "no-cache")
    handler.send_header("Connection", "close")
    for k, v in (extra_headers or {}).items():
        handler.send_header(k, v)
    handler.end_headers()
    if handler.command != "HEAD":
        handler.wfile.write(body)
        handler.wfile.flush()


def _cors(handler):
    handler.send_header("Access-Control-Allow-Origin", "*")
    handler.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, HEAD, OPTIONS")
    handler.send_header("Access-Control-Allow-Headers",
                        "Content-Type, Authorization, Accept, Mcp-Session-Id")


class _ChunkedDecoder:
    def __init__(self):
        self._buf = bytearray()
        self._state = "SIZE"
        self._rem = 0
        self.done = False

    def feed(self, data):
        if data:
            self._buf += data
        out = []
        while not self.done:
            if self._state == "SIZE":
                nl = self._buf.find(b"\r\n")
                if nl < 0:
                    if len(self._buf) > 4096:
                        raise ValueError("chunk size line too long")
                    break
                tok = bytes(self._buf[:nl]).split(b";", 1)[0].strip()
                del self._buf[:nl + 2]
                if not _HEX_CHUNK_RE.match(tok):
                    raise ValueError(f"bad chunk size: {tok!r}")
                size = int(tok, 16)
                if size == 0:
                    self._state = "TRAILER"
                else:
                    self._rem = size
                    self._state = "DATA"
            elif self._state == "DATA":
                if not self._buf:
                    break
                take = min(len(self._buf), self._rem)
                out.append(bytes(self._buf[:take]))
                del self._buf[:take]
                self._rem -= take
                if self._rem == 0:
                    self._state = "CRLF"
            elif self._state == "CRLF":
                if len(self._buf) < 2:
                    break
                if self._buf[:2] != b"\r\n":
                    raise ValueError("missing CRLF after chunk")
                del self._buf[:2]
                self._state = "SIZE"
            elif self._state == "TRAILER":
                nl = self._buf.find(b"\r\n")
                if nl < 0:
                    if len(self._buf) > 4096:
                        raise ValueError("chunk trailer too long")
                    break
                line = bytes(self._buf[:nl])
                del self._buf[:nl + 2]
                if not line:
                    self.done = True
                    break
        return out


class _MCPHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    request_queue_size = 64
    daemon_threads = True


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "MCPAuthProxy/2.0"
    sys_version = ""

    def setup(self):
        super().setup()
        try:
            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        if CLIENT_SOCKET_TIMEOUT > 0:
            self.connection.settimeout(CLIENT_SOCKET_TIMEOUT)

    def handle_one_request(self):
        super().handle_one_request()
        self.close_connection = True

    def log_message(self, format, *args):
        msg = " ".join(str(a) for a in args).replace("\r", "\\r").replace("\n", "\\n")
        low = msg.lower()
        if "bearer" in low or "code=" in low or "secret" in low or "token=" in low:
            msg = "[redacted]"
        _log(
            f"{self.address_string()} {msg} "
            f"sid={(self.headers.get('Mcp-Session-Id') or '-')[:8]} "
            f"auth={getattr(self, '_auth_via', None) or ('y' if self.headers.get('Authorization') else 'n')}"
        )

    def _body(self):
        te_vals = self.headers.get_all("Transfer-Encoding") or []
        cl_vals = self.headers.get_all("Content-Length") or []
        if te_vals and cl_vals:
            self.close_connection = True
            return None
        if te_vals:
            tokens = [t.strip().lower() for v in te_vals for t in v.split(",") if t.strip()]
            if tokens != ["chunked"]:
                self.close_connection = True
                return None
            res = self._read_chunked()
            if res is None:
                self.close_connection = True
            return res
        if len(cl_vals) > 1:
            self.close_connection = True
            return None
        if cl_vals:
            raw_cl = cl_vals[0].strip()
            if not (raw_cl.isascii() and raw_cl.isdigit()):
                self.close_connection = True
                return None
            length = int(raw_cl)
            if length > 4 * 1024 * 1024:
                self.close_connection = True
                return None
            if length == 0:
                return b""
            data = self.rfile.read(length)
            if len(data) != length:
                self.close_connection = True
                return None
            return data
        return b""

    def _read_chunked(self):
        out = bytearray()
        chunks = 0
        while True:
            chunks += 1
            if chunks > 4096:
                return None
            line = self.rfile.readline(4096)
            if not line or not line.endswith(b"\r\n"):
                return None
            size_tok = line[:-2].split(b";", 1)[0].strip()
            if not _HEX_CHUNK_RE.match(size_tok):
                return None
            size = int(size_tok, 16)
            if size == 0:
                for _ in range(64):
                    trailer = self.rfile.readline(4096)
                    if trailer == b"\r\n":
                        return bytes(out)
                    if not trailer or not trailer.endswith(b"\r\n"):
                        return None
                return None
            if len(out) + size > 4 * 1024 * 1024:
                return None
            chunk = self.rfile.read(size)
            if len(chunk) != size:
                return None
            out += chunk
            if self.rfile.read(2) != b"\r\n":
                return None

    def do_OPTIONS(self):
        path = urllib.parse.urlparse(self.path).path
        self.close_connection = True
        self.send_response(204)
        if path not in ("/oauth/authorize", "/oauth/approve-action"):
            _cors(self)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()

    def do_HEAD(self):
        self._route()

    def do_GET(self):
        self._route()

    def do_POST(self):
        self._route()

    def do_DELETE(self):
        self._route()

    def do_PUT(self):
        self._route()

    def do_PATCH(self):
        self._route()

    def _route(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        # /healthz always responds so local supervisor knows process liveness
        if path == "/healthz":
            locked, _ = POLICY.is_locked_down()
            body = b"locked" if locked else b"ok"
            self.close_connection = True
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            if locked:
                self.send_header("X-MCP-Lockdown", "1")
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
                self.wfile.flush()
            return

        # Fail-closed lockdown check on ALL other routes
        locked, lock_info = POLICY.is_locked_down()
        if locked:
            return _send_json(self, 503, {
                "error": "service_locked_down",
                "error_description": "Proxy is locked down pending owner unlock via gemini-mcp-ctl unlock.",
            })

        try:
            if path == "/.well-known/oauth-protected-resource":
                _send_json(self, 200, {
                    "resource": RESOURCE_URL,
                    "authorization_servers": [PUBLIC_BASE],
                    "scopes_supported": SCOPES,
                    "bearer_methods_supported": ["header"],
                }, {"Access-Control-Allow-Origin": "*"})
            elif path == "/.well-known/oauth-authorization-server":
                _send_json(self, 200, {
                    "issuer": PUBLIC_BASE,
                    "authorization_endpoint": f"{PUBLIC_BASE}/oauth/authorize",
                    "token_endpoint": f"{PUBLIC_BASE}/oauth/token",
                    "registration_endpoint": f"{PUBLIC_BASE}/oauth/register",
                    "revocation_endpoint": f"{PUBLIC_BASE}/oauth/revoke",
                    "response_types_supported": ["code"],
                    "grant_types_supported": ["authorization_code", "refresh_token"],
                    "code_challenge_methods_supported": ["S256"],
                    "token_endpoint_auth_methods_supported": ["client_secret_basic",
                                                              "client_secret_post", "none"],
                    "scopes_supported": SCOPES,
                }, {"Access-Control-Allow-Origin": "*"})
            elif path == "/oauth/register":
                if self.command != "POST":
                    return _send_json(self, 405, {"error": "method_not_allowed"})
                self._dcr()
            elif path == "/oauth/authorize":
                if self.command == "GET":
                    self._authorize_form(parsed)
                elif self.command == "POST":
                    self._authorize_submit()
                else:
                    _send_json(self, 405, {"error": "method_not_allowed"})
            elif path == "/oauth/approve-action":
                if self.command == "GET":
                    self._approve_action_form(parsed)
                elif self.command == "POST":
                    self._approve_action_submit()
                else:
                    _send_json(self, 405, {"error": "method_not_allowed"})
            elif path == "/oauth/token":
                if self.command != "POST":
                    return _send_json(self, 405, {"error": "method_not_allowed"})
                self._token()
            elif path == "/oauth/revoke":
                if self.command != "POST":
                    return _send_json(self, 405, {"error": "method_not_allowed"})
                self._revoke()
            elif path == "/mcp":
                self._proxy_mcp()
            else:
                _send_json(self, 404, {"error": "not_found"})
        except AuthSubsystemError as e:
            _log(f"FAIL-CLOSED auth subsystem error: {e}")
            POLICY.audit("auth_subsystem_error", detail=str(e))
            _send_json(self, 503, {"error": "auth_subsystem_unavailable"})

    # ---- DCR ----
    def _dcr(self):
        ok_rate, retry_after = _check_dcr_rate()
        if not ok_rate:
            return _send_json(self, 429, {"error": "too_many_requests"},
                              {"Retry-After": str(retry_after)})
        raw = self._body()
        if raw is None:
            return _send_json(self, 413, {"error": "too_large"})
        try:
            req = json.loads(raw.decode("utf-8") or "{}")
        except (ValueError, UnicodeDecodeError):
            return _send_json(self, 400, {"error": "invalid_request"})
        redirect_uris = req.get("redirect_uris") or []
        if not isinstance(redirect_uris, list) or not redirect_uris:
            return _send_json(self, 400, {"error": "invalid_redirect_uri"})
        for u in redirect_uris:
            if not _valid_redirect(u):
                return _send_json(self, 400, {"error": "invalid_redirect_uri"})
        client_id = _new_id("mcp_cli", 12)
        client_secret = secrets.token_urlsafe(32)
        with _lock:
            data = _load_store()
            _purge_expired(data)
            if len(data["clients"]) >= DCR_MAX_CLIENTS:
                active_cids = {v.get("client_id") for v in data["access"].values()} | \
                              {v.get("client_id") for v in data["refresh"].values()}
                evictable = sorted(
                    (v.get("created", 0), k)
                    for k, v in data["clients"].items() if k not in active_cids
                )
                while len(data["clients"]) >= DCR_MAX_CLIENTS and evictable:
                    _, old_cid = evictable.pop(0)
                    del data["clients"][old_cid]
                if len(data["clients"]) >= DCR_MAX_CLIENTS:
                    return _send_json(self, 429, {"error": "too_many_requests"})
            data["clients"][client_id] = {
                "secret": client_secret,
                "redirect_uris": redirect_uris,
                "name": str(req.get("client_name", ""))[:120],
                "created": int(time.time()),
            }
            _save_store(data)
        _send_json(self, 201, {
            "client_id": client_id,
            "client_secret": client_secret,
            "redirect_uris": redirect_uris,
            "token_endpoint_auth_method": "client_secret_post",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "scope": " ".join(SCOPES),
        })

    # ---- Owner auth helper ----
    def _verify_owner_code_submit(self, submitted_code):
        with _rate_lock:
            now_m = time.monotonic()
            cutoff = now_m - AUTH_FAIL_WINDOW
            _auth_fails[:] = [t for t in _auth_fails if t >= cutoff]
            if len(_auth_fails) >= AUTH_FAIL_MAX:
                retry_after = max(1, int(_auth_fails[0] + AUTH_FAIL_WINDOW - now_m))
                return "rate_limited", retry_after
            owner = _read_secret(OWNER_CODE_FILE)
            ok = bool(owner) and _ct_eq(submitted_code, owner)
            if ok:
                _auth_fails.clear()
                return "ok", 0
            _auth_fails.append(now_m)
        if AUTH_FAIL_DELAY > 0:
            time.sleep(AUTH_FAIL_DELAY)
        POLICY.audit("owner_code_failed")
        return "denied", 0

    # ---- authorize ----
    def _authorize_form(self, parsed):
        q = urllib.parse.parse_qs(parsed.query)
        client_id = (q.get("client_id") or [""])[0]
        redirect_uri = (q.get("redirect_uri") or [""])[0]
        state = (q.get("state") or [""])[0]
        scope = " ".join(SCOPES)
        challenge = (q.get("code_challenge") or [""])[0]
        method = (q.get("code_challenge_method") or ["S256"])[0]
        rtype = (q.get("response_type") or [""])[0]
        resource = (q.get("resource") or [""])[0]
        if rtype != "code" or not client_id or not redirect_uri:
            return _send_json(self, 400, {"error": "invalid_request"})
        with _lock:
            data = _load_store()
            cli = data["clients"].get(client_id)
        if cli is None:
            return _send_json(self, 400, {"error": "invalid_client"})
        if redirect_uri not in cli.get("redirect_uris", []):
            return _send_json(self, 400, {"error": "invalid_redirect_uri"})
        if not (cli.get("secret") or "").strip():
            if not challenge or (method or "S256") != "S256":
                return _send_json(self, 400, {"error": "invalid_request"})
        esc = lambda v: _htmlmod.escape(v or "", quote=True)
        cli_name = (cli.get("name") or "").strip()
        who = f"{esc(cli_name)}（<code>{esc(client_id)}</code>）" if cli_name else f"<code>{esc(client_id)}</code>"
        cookie_val = _get_valid_owner_cookie(self)
        trusted = _redirect_trusted(redirect_uri)
        rhost = _redirect_host(redirect_uri)
        if cookie_val and trusted:
            auth_block = "<p>ログイン済みです。ボタンを押すだけで承認できます。</p>"
        else:
            auth_block = """<p>承認するにはこのマシンの <code>owner_code</code> を入力してください。</p>
<p><input type="password" name="owner_code" placeholder="owner code" style="width:100%;padding:8px"></p>"""
        warn = "" if trusted else (
            f'<p style="border:2px solid #c00;padding:8px;color:#900">'
            f'リダイレクト先 <b>{esc(rhost)}</b> は信頼リストにありません。心当たりがなければ承認しないでください。</p>'
        )
        csrf = _csrf_token(cookie_val, client_id, redirect_uri)
        page = f"""<!doctype html><html lang="ja"><head><meta charset="utf-8">
<title>MCP 接続の承認</title></head><body style="font-family:sans-serif;max-width:560px;margin:40px auto">
<h2>MCP 接続の承認</h2>
<p>クライアント {who}（自己申告・未検証）が <code>/mcp</code> へのアクセスを求めています。</p>
<p style="word-break:break-all">リダイレクト先: <b>{esc(rhost)}</b><br><span style="font-size:0.85em;color:#555"><code>{esc(redirect_uri)}</code></span></p>
{warn}
<form method="post" action="/oauth/authorize">
{auth_block}
<input type="hidden" name="csrf_token" value="{esc(csrf)}">
<input type="hidden" name="client_id" value="{esc(client_id)}">
<input type="hidden" name="redirect_uri" value="{esc(redirect_uri)}">
<input type="hidden" name="state" value="{esc(state)}">
<input type="hidden" name="scope" value="{esc(scope)}">
<input type="hidden" name="code_challenge" value="{esc(challenge)}">
<input type="hidden" name="code_challenge_method" value="{esc(method)}">
<input type="hidden" name="resource" value="{esc(resource)}">
<p><button type="submit" style="padding:8px 24px">承認する</button></p>
</form></body></html>""".encode("utf-8")
        ru_parts = urllib.parse.urlsplit(redirect_uri)
        form_action = f"'self' {ru_parts.scheme}://{ru_parts.netloc}" if ru_parts.scheme and ru_parts.netloc else "'self'"
        self.close_connection = True
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(page)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy",
                         f"default-src 'none'; style-src 'unsafe-inline'; form-action {form_action} https:; base-uri 'none'; frame-ancestors 'none'")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(page)
        self.wfile.flush()

    def _authorize_submit(self):
        raw = self._body()
        if raw is None:
            return _send_json(self, 400, {"error": "invalid_request"})
        form = urllib.parse.parse_qs(raw.decode("utf-8", errors="replace"))
        g = lambda k: (form.get(k) or [""])[0]
        client_id, redirect_uri = g("client_id"), g("redirect_uri")
        state, scope = g("state"), " ".join(SCOPES)
        challenge, method, resource = g("code_challenge"), g("code_challenge_method") or "S256", g("resource")
        cookie_val = _get_valid_owner_cookie(self)
        one_click = bool(cookie_val) and _redirect_trusted(redirect_uri)
        if one_click:
            if not _valid_csrf_token(g("csrf_token"), cookie_val, client_id, redirect_uri):
                return _send_json(self, 403, {"error": "invalid_csrf"})
        else:
            st, retry = self._verify_owner_code_submit(g("owner_code"))
            if st == "rate_limited":
                return _send_json(self, 429, {"error": "too_many_requests"},
                                  {"Retry-After": str(retry)})
            if st != "ok":
                return _send_json(self, 403, {"error": "access_denied"})
        with _lock:
            data = _load_store()
            cli = data["clients"].get(client_id)
            if cli is None or redirect_uri not in cli.get("redirect_uris", []):
                return _send_json(self, 400, {"error": "invalid_request"})
            if challenge and method != "S256":
                return _send_json(self, 400, {"error": "invalid_request"})
            if not (cli.get("secret") or "").strip() and not challenge:
                return _send_json(self, 400, {"error": "invalid_request"})
            code = _new_id("mcp_code", 24)
            data["codes"][code] = {
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "challenge": challenge or None,
                "method": method,
                "scope": scope,
                "resource": resource,
                "exp": time.time() + CODE_TTL,
                "used": False,
            }
            _save_store(data)
        POLICY.audit("oauth_approved", client_id=client_id,
                     redirect_host=_redirect_host(redirect_uri),
                     via="cookie" if one_click else "owner_code")
        dest = redirect_uri + ("&" if "?" in redirect_uri else "?") + urllib.parse.urlencode(
            {"code": code, "state": state} if state else {"code": code})
        self.close_connection = True
        self.send_response(302)
        self.send_header("Location", dest)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Set-Cookie",
                         f"{OWNER_COOKIE_NAME}={_owner_cookie_value()}; "
                         f"Max-Age={OWNER_COOKIE_TTL}; Path=/oauth; "
                         "HttpOnly; Secure; SameSite=Lax")
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()

    # ---- HITL destructive-op browser approval ----
    def _approve_action_form(self, parsed):
        q = urllib.parse.parse_qs(parsed.query)
        rid = (q.get("id") or [""])[0]
        rec = POLICY.get_approval_request(rid)
        if not rec or rec.get("status") != "pending":
            return _send_json(self, 404, {"error": "approval_not_found_or_expired"})
        esc = lambda v: _htmlmod.escape(str(v or ""), quote=True)
        cookie_val = _get_valid_owner_cookie(self)
        csrf = _csrf_token(cookie_val, "approve-action", rid)
        auth_block = (
            "<p>ログイン済みです。内容を確認して承認または拒否してください。</p>"
            if cookie_val else
            '<p>承認するには <code>owner_code</code> を入力してください。</p>'
            '<p><input type="password" name="owner_code" placeholder="owner code" style="width:100%;padding:8px"></p>'
        )
        page = f"""<!doctype html><html lang="ja"><head><meta charset="utf-8">
<title>破壊的操作の単回承認</title></head><body style="font-family:sans-serif;max-width:600px;margin:40px auto">
<h2>破壊的操作・権限変更の承認</h2>
<p><b>ID:</b> <code>{esc(rid)}</code> / <b>Tool:</b> <code>{esc(rec.get('tool'))}</code> / <b>Reason:</b> <code>{esc(rec.get('reason'))}</code></p>
<pre style="background:#f5f5f5;padding:12px;overflow:auto;border:1px solid #ccc">{esc(rec.get('preview'))}</pre>
<form method="post" action="/oauth/approve-action">
{auth_block}
<input type="hidden" name="id" value="{esc(rid)}">
<input type="hidden" name="csrf_token" value="{esc(csrf)}">
<p>
  <button type="submit" name="decision" value="approve" style="padding:8px 20px;background:#b91c1c;color:#fff;border:none">1回だけ承認する</button>
  <button type="submit" name="decision" value="deny" style="padding:8px 20px;margin-left:12px">拒否する</button>
</p>
</form></body></html>""".encode("utf-8")
        self.close_connection = True
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(page)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(page)
        self.wfile.flush()

    def _approve_action_submit(self):
        raw = self._body()
        if raw is None:
            return _send_json(self, 400, {"error": "invalid_request"})
        form = urllib.parse.parse_qs(raw.decode("utf-8", errors="replace"))
        g = lambda k: (form.get(k) or [""])[0]
        rid = g("id")
        decision = g("decision")
        cookie_val = _get_valid_owner_cookie(self)
        if cookie_val:
            if not _valid_csrf_token(g("csrf_token"), cookie_val, "approve-action", rid):
                return _send_json(self, 403, {"error": "invalid_csrf"})
        else:
            st, retry = self._verify_owner_code_submit(g("owner_code"))
            if st == "rate_limited":
                return _send_json(self, 429, {"error": "too_many_requests"},
                                  {"Retry-After": str(retry)})
            if st != "ok":
                return _send_json(self, 403, {"error": "access_denied"})
        approve = (decision == "approve")
        ok, rec = POLICY.decide_approval(rid, approve=approve, via="browser")
        if not ok:
            return _send_json(self, 404, {"error": "approval_not_found_or_expired"})
        msg = "承認しました（1回限り有効）。Gemini 側で再実行できます。" if approve else "拒否しました。"
        page = f"<!doctype html><html lang='ja'><meta charset='utf-8'><body style='font-family:sans-serif;max-width:560px;margin:40px auto'><p>{_htmlmod.escape(msg)}</p></body></html>".encode("utf-8")
        self.close_connection = True
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(page)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(page)
        self.wfile.flush()

    # ---- token & revoke ----
    def _client_auth(self, form):
        auth = self.headers.get("Authorization", "")
        cid = (form.get("client_id") or [""])[0]
        csec = (form.get("client_secret") or [""])[0]
        if auth.lower().startswith("basic "):
            try:
                dec = base64.b64decode(auth[6:].strip()).decode("utf-8")
                cid, _, csec = dec.partition(":")
            except (ValueError, UnicodeDecodeError):
                return "", False
        with _lock:
            data = _load_store()
            cli = data["clients"].get(cid) if cid else None
        if cli is None:
            return cid, False
        if cli.get("secret"):
            if not csec or not _ct_eq(csec, cli["secret"]):
                return cid, False
            return cid, True
        return cid, True

    def _parse_form_or_json(self):
        raw = self._body()
        if raw is None:
            return None, 413
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip()
        if ctype == "application/json":
            try:
                j = json.loads(raw.decode("utf-8") or "{}")
            except (ValueError, UnicodeDecodeError):
                return None, 400
            return {k: [str(v)] for k, v in j.items()}, 200
        return urllib.parse.parse_qs(raw.decode("utf-8", errors="replace")), 200

    def _token(self):
        ok_rate, retry = _check_token_fail_rate()
        if not ok_rate:
            return _send_json(self, 429, {"error": "too_many_requests"},
                              {"Retry-After": str(retry)})
        form, st = self._parse_form_or_json()
        if form is None:
            return _send_json(self, st, {"error": "invalid_request" if st == 400 else "too_large"})
        g = lambda k: (form.get(k) or [""])[0]
        grant = g("grant_type")
        if grant == "authorization_code":
            return self._grant_code(form, g)
        if grant == "refresh_token":
            return self._grant_refresh(form, g)
        _record_token_fail()
        return _send_json(self, 400, {"error": "unsupported_grant_type"})

    def _issue_access(self, data, client_id, scope, family_id):
        at = _new_id("mcp_at", 32)
        data["access"][at] = {
            "client_id": client_id,
            "scope": scope,
            "family_id": family_id,
            "exp": time.time() + ACCESS_TTL,
        }
        return at

    def _grant_code(self, form, g):
        code, verifier, redirect_uri = g("code"), g("code_verifier"), g("redirect_uri")
        cid, authed = self._client_auth(form)
        if not code or not redirect_uri:
            _record_token_fail()
            return _send_json(self, 400, {"error": "invalid_request"})
        with _lock:
            data = _load_store()
            _purge_expired(data)
            rec = data["codes"].get(code)
            if rec is None or rec.get("used"):
                _record_token_fail()
                return _send_json(self, 400, {"error": "invalid_grant"})
            if rec["client_id"] != cid or not authed:
                _record_token_fail()
                return _send_json(self, 400, {"error": "invalid_client"})
            if rec["redirect_uri"] != redirect_uri:
                _record_token_fail()
                return _send_json(self, 400, {"error": "invalid_grant"})
            chal = rec.get("challenge")
            if chal:
                if (rec.get("method") or "S256") != "S256":
                    _record_token_fail()
                    return _send_json(self, 400, {"error": "invalid_grant"})
                try:
                    got = _s256(verifier)
                except (ValueError, UnicodeError):
                    _record_token_fail()
                    return _send_json(self, 400, {"error": "invalid_grant"})
                if not verifier or not _ct_eq(got, chal):
                    _record_token_fail()
                    return _send_json(self, 400, {"error": "invalid_grant"})
            rec["used"] = True
            del data["codes"][code]
            fam = _new_id("fam", 12)
            scope = " ".join(SCOPES)
            at = self._issue_access(data, cid, scope, fam)
            rt = _new_id("mcp_rt", 32)
            data["refresh"][rt] = {
                "client_id": cid,
                "scope": scope,
                "family_id": fam,
                "exp": _refresh_exp(),
            }
            _save_store(data)
        POLICY.audit("token_issued", client_id=cid, family_id=fam)
        return _send_json(self, 200, {
            "access_token": at, "token_type": "Bearer", "expires_in": ACCESS_TTL,
            "refresh_token": rt, "scope": scope,
        })

    def _grant_refresh(self, form, g):
        rt = g("refresh_token")
        cid, authed = self._client_auth(form)
        if not rt:
            _record_token_fail()
            return _send_json(self, 400, {"error": "invalid_request"})
        now = time.time()
        with _lock:
            data = _load_store()
            _purge_expired(data)
            # Check rotated cache first (RFC 9700: idempotent retry within 60s; replay detection after)
            rot = data["rotated"].get(rt)
            if rot is not None:
                if (now <= rot.get("grace_exp", 0)
                        and rot.get("client_id") == cid
                        and authed
                        and rot.get("new_at") in data["access"]):
                    POLICY.audit("refresh_grace_retry", client_id=cid, family_id=rot.get("family_id"))
                    return _send_json(self, 200, {
                        "access_token": rot["new_at"],
                        "token_type": "Bearer",
                        "expires_in": max(1, int(data["access"][rot["new_at"]]["exp"] - now)),
                        "refresh_token": rot["new_rt"],
                        "scope": rot.get("scope", ""),
                    })
                # Replay detected outside grace window or wrong client -> revoke entire token family!
                fam = rot.get("family_id", "")
                _revoke_family_locked(data, fam)
                _save_store(data)
                _record_token_fail()
                POLICY.record_auth_violation("refresh_token_reuse", cid or "?", f"family={fam} revoked")
                return _send_json(self, 400, {"error": "invalid_grant"})

            rec = data["refresh"].get(rt)
            if rec is None or rec["client_id"] != cid or not authed:
                _record_token_fail()
                return _send_json(self, 400, {"error": "invalid_grant"})
            fam = rec.get("family_id") or _new_id("fam", 12)
            scope = " ".join(SCOPES)
            at = self._issue_access(data, cid, scope, fam)
            new_rt = rt
            if REFRESH_ROTATE:
                del data["refresh"][rt]
                new_rt = _new_id("mcp_rt", 32)
                rt_exp = _refresh_exp()
                data["refresh"][new_rt] = {
                    "client_id": cid,
                    "scope": scope,
                    "family_id": fam,
                    "exp": rt_exp,
                }
                if REFRESH_GRACE_SEC > 0:
                    data["rotated"][rt] = {
                        "client_id": cid,
                        "family_id": fam,
                        "scope": scope,
                        "new_at": at,
                        "new_rt": new_rt,
                        "grace_exp": now + REFRESH_GRACE_SEC,
                        "family_exp": rt_exp,
                    }
            _save_store(data)
        POLICY.audit("token_refreshed", client_id=cid, family_id=fam, rotated=REFRESH_ROTATE)
        return _send_json(self, 200, {
            "access_token": at, "token_type": "Bearer", "expires_in": ACCESS_TTL,
            "refresh_token": new_rt, "scope": scope,
        })

    def _revoke(self):
        form, st = self._parse_form_or_json()
        if form is None:
            return _send_json(self, st, {"error": "invalid_request"})
        g = lambda k: (form.get(k) or [""])[0]
        tok = g("token")
        cid, authed = self._client_auth(form)
        if not authed:
            return _send_json(self, 401, {"error": "invalid_client"})
        if tok:
            with _lock:
                data = _load_store()
                changed = False
                for bucket in ("access", "refresh"):
                    rec = data[bucket].get(tok)
                    if rec and rec.get("client_id") == cid:
                        fam = rec.get("family_id")
                        if bucket == "refresh" and fam:
                            _revoke_family_locked(data, fam)
                        else:
                            del data[bucket][tok]
                            if fam:
                                _clear_all_sids(family_id=fam)
                        changed = True
                if changed:
                    _save_store(data)
            POLICY.audit("token_revoked", client_id=cid)
        return _send_json(self, 200, {"revoked": True})

    # ---- MCP proxy ----
    def _write_downstream(self, data, chunked):
        if not data:
            return
        if chunked:
            self.wfile.write(f"{len(data):x}\r\n".encode("ascii") + data + b"\r\n")
        else:
            self.wfile.write(data)
        self.wfile.flush()

    def _proxy_mcp(self):
        t0 = time.monotonic()
        ok_rate, retry_after = _check_mcp_rate()
        if not ok_rate:
            return _send_json(self, 429, {"error": "too_many_requests"},
                              {"Retry-After": str(retry_after)})
        auth_vals = self.headers.get_all("Authorization") or []
        if len(auth_vals) > 1:
            return _send_json(self, 400, {"error": "invalid_request"})

        ok, cid, fam, token_exp, auth_via = _check_mcp_auth(self)
        self._auth_via = auth_via
        if ok and auth_via != "sid":
            _remember_sid(self.headers.get("Mcp-Session-Id"), cid, fam, token_exp)
        if not ok:
            auth_hdr = {
                "WWW-Authenticate": 'Bearer resource_metadata="'
                f'{PUBLIC_BASE}/.well-known/oauth-protected-resource"'
            }
            return _send_json(self, 401, {
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32001, "message":
                          "missing or invalid Bearer token. Use OAuth flow at "
                          f"{PUBLIC_BASE}/.well-known/oauth-authorization-server"},
            }, auth_hdr)

        body = b"" if self.command == "HEAD" else self._body()
        if body is None:
            return _send_json(self, 400, {"error": "invalid_request"})

        # Enforce MCP JSON-RPC Policy BEFORE forwarding to upstream
        if self.command == "POST" and body:
            allowed, err_obj = POLICY.inspect_mcp_request(body, cid, auth_via)
            if not allowed:
                return _send_json(self, 200, err_obj)

        # Never allow DELETE on keyless SID
        if self.command == "DELETE" and auth_via == "sid":
            return _send_json(self, 401, {"error": "bearer_required"})

        req_conn_tokens = _connection_header_tokens(self.headers.items())
        req_skip = HOP_BY_HOP | req_conn_tokens | {"cookie", "authorization", "accept-encoding"}
        req_lines = [
            f"{self.command} /mcp HTTP/1.1",
            f"Host: {UPSTREAM_HOST}:{UPSTREAM_PORT}",
            "Connection: close",
        ]
        for k, v in self.headers.items():
            kl = k.lower()
            if kl in req_skip:
                continue
            if not _valid_header_pair(k, v):
                return _send_json(self, 400, {"error": "invalid_request"})
            req_lines.append(f"{k}: {v}")
        if body or self.command in ("POST", "PUT", "PATCH"):
            req_lines.append(f"Content-Length: {len(body)}")
        raw_req = ("\r\n".join(req_lines) + "\r\n\r\n").encode("latin-1") + body

        up = None
        self.close_connection = True
        try:
            up = socket.create_connection((UPSTREAM_HOST, UPSTREAM_PORT), timeout=UPSTREAM_CONNECT_TIMEOUT)
            try:
                up.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            up.sendall(raw_req)
            up.settimeout(30.0)

            hdr_buf = bytearray()
            hdr_deadline = time.monotonic() + UPSTREAM_HEADER_TIMEOUT
            watch_client = True
            status_code = 0
            reason = ""
            up_headers = []

            for _ in range(5):
                while True:
                    sep_idx = hdr_buf.find(b"\r\n\r\n")
                    if sep_idx >= 0:
                        break
                    if len(hdr_buf) > 65536:
                        raise OSError("upstream response headers too large")
                    rem = hdr_deadline - time.monotonic()
                    if rem <= 0:
                        raise TimeoutError("upstream header timeout")
                    rlist = [up, self.connection] if watch_client else [up]
                    readable, _, _ = select.select(rlist, [], [], min(1.0, rem))
                    if watch_client and self.connection in readable:
                        try:
                            peek = self.connection.recv(1, socket.MSG_PEEK)
                        except OSError:
                            return
                        if not peek:
                            if self.command == "GET":
                                return
                            watch_client = False
                        else:
                            watch_client = False
                    if up in readable:
                        part = up.recv(16384)
                        if not part:
                            raise OSError("upstream closed before headers")
                        hdr_buf += part

                head_bytes = bytes(hdr_buf[:sep_idx])
                del hdr_buf[:sep_idx + 4]
                head_lines = head_bytes.decode("latin-1").split("\r\n")
                if not head_lines:
                    raise OSError("empty upstream status line")
                st_parts = head_lines[0].split(" ", 2)
                if len(st_parts) < 2 or not st_parts[1].isdigit():
                    raise OSError(f"malformed upstream status: {head_lines[0]!r}")
                status_code = int(st_parts[1])
                reason = st_parts[2] if len(st_parts) > 2 else ""
                up_headers = []
                for line in head_lines[1:]:
                    if ":" not in line:
                        continue
                    k, v = line.split(":", 1)
                    k = k.strip()
                    v = v.strip()
                    if not _valid_header_pair(k, v):
                        raise OSError(f"invalid upstream header: {k!r}")
                    up_headers.append((k, v))
                if not (100 <= status_code < 200) or status_code == 101:
                    break
            else:
                raise OSError("too many 1xx responses from upstream")

            if auth_via != "sid":
                for k, v in up_headers:
                    if k.lower() == "mcp-session-id":
                        _remember_sid(v, cid, fam, token_exp)
            leftover = bytes(hdr_buf)
            resp_conn_tokens = _connection_header_tokens(up_headers)
            resp_skip = HOP_BY_HOP | resp_conn_tokens | {"date", "server"}

            te_tokens = []
            cl_vals = []
            is_sse = False
            is_text_like = False
            has_cache_control = False
            has_accel_buffering = False
            has_content_encoding = False
            for k, v in up_headers:
                kl = k.lower()
                if kl == "transfer-encoding":
                    te_tokens.extend(t.strip().lower() for t in v.split(",") if t.strip())
                elif kl == "content-length":
                    cl_vals.extend(t.strip() for t in v.split(",") if t.strip())
                elif kl == "content-type":
                    vl = v.lower()
                    if vl.startswith("text/event-stream"):
                        is_sse = True
                        is_text_like = True
                    elif vl.startswith("application/json") or vl.startswith("text/"):
                        is_text_like = True
                elif kl == "cache-control":
                    has_cache_control = True
                elif kl == "x-accel-buffering":
                    has_accel_buffering = True
                elif kl == "content-encoding" and v.strip().lower() != "identity":
                    has_content_encoding = True

            is_chunked = False
            if te_tokens:
                if te_tokens != ["chunked"]:
                    raise OSError(f"unsupported upstream transfer-encoding: {te_tokens}")
                is_chunked = True
                content_length = None
            elif cl_vals:
                if any(not (v.isascii() and v.isdigit()) for v in cl_vals):
                    raise OSError(f"invalid upstream content-length: {cl_vals}")
                if len(set(cl_vals)) > 1:
                    raise OSError(f"conflicting upstream content-length: {cl_vals}")
                content_length = int(cl_vals[0])
            else:
                content_length = None
        except (OSError, TimeoutError) as e:
            _log(f"{self.address_string()} upstream error ({int((time.monotonic()-t0)*1000)}ms): {e}")
            if up is not None:
                try:
                    up.close()
                except OSError:
                    pass
            return _send_json(self, 502, {"error": "upstream unavailable"})

        if CLIENT_WRITE_TIMEOUT > 0:
            try:
                self.connection.settimeout(CLIENT_WRITE_TIMEOUT)
            except OSError:
                pass
        no_body = (
            self.command == "HEAD"
            or status_code in (204, 304)
            or (100 <= status_code < 200)
        )
        should_redact = is_text_like and not has_content_encoding
        # Use chunked encoding whenever streaming OR redacting (length may change!)
        client_chunked = (not no_body) and (is_sse or is_chunked or content_length is None or should_redact)
        allow_keepalive = is_sse and (not has_content_encoding) and SSE_KEEPALIVE_SEC > 0
        redactor = POLICY.make_stream_redactor() if should_redact else None
        try:
            self.send_response(status_code, reason)
            for k, v in up_headers:
                if k.lower() in resp_skip:
                    continue
                self.send_header(k, v)
            if no_body:
                if status_code not in (204, 304) and not (100 <= status_code < 200):
                    self.send_header("Content-Length", "0")
            elif client_chunked:
                self.send_header("Transfer-Encoding", "chunked")
                if is_sse:
                    if not has_accel_buffering:
                        self.send_header("X-Accel-Buffering", "no")
                    if not has_cache_control:
                        self.send_header("Cache-Control", "no-cache")
            else:
                self.send_header("Content-Length", str(content_length))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.flush()

            if no_body:
                return

            decoder = _ChunkedDecoder() if is_chunked else None
            rem_len = content_length
            tail = b"\n\n"
            last_client_write = time.monotonic()
            last_upstream_read = time.monotonic()

            def _emit_downstream(out_bytes):
                nonlocal tail, last_client_write
                if not out_bytes:
                    return
                self._write_downstream(out_bytes, client_chunked)
                last_client_write = time.monotonic()
                if is_sse:
                    tail = (tail + out_bytes)[-4:]

            def _forward_payload(payload):
                if not payload:
                    return
                if redactor is not None:
                    out_bytes = redactor.feed(payload)
                    _emit_downstream(out_bytes)
                else:
                    _emit_downstream(payload)

            def _at_sse_boundary():
                return tail.endswith(b"\n\n") or tail.endswith(b"\r\n\r\n") or tail.endswith(b"\r\r")

            def _consume_raw(raw_bytes):
                nonlocal rem_len
                if decoder is not None:
                    for piece in decoder.feed(raw_bytes):
                        _forward_payload(piece)
                    return decoder.done
                if rem_len is not None:
                    piece = raw_bytes[:rem_len]
                    rem_len -= len(piece)
                    _forward_payload(piece)
                    return rem_len <= 0
                _forward_payload(raw_bytes)
                return False

            done = False
            if leftover:
                done = _consume_raw(leftover)
                last_upstream_read = time.monotonic()
            elif rem_len == 0:
                done = True

            if self.command == "GET" and is_sse:
                idle_limit = GET_SSE_IDLE_TIMEOUT
            elif is_sse:
                idle_limit = UPSTREAM_POST_TIMEOUT
            else:
                idle_limit = NON_SSE_BODY_TIMEOUT

            clean_eof = done
            while not done:
                now = time.monotonic()
                if idle_limit > 0 and (now - last_upstream_read) >= idle_limit:
                    clean_eof = False
                    break
                rlist = [up, self.connection] if watch_client else [up]
                readable, _, _ = select.select(rlist, [], [], 1.0)
                if watch_client and self.connection in readable:
                    try:
                        peek = self.connection.recv(1, socket.MSG_PEEK)
                    except OSError:
                        return
                    if not peek:
                        if self.command == "GET" and is_sse:
                            return
                        watch_client = False
                    else:
                        watch_client = False
                if up in readable:
                    part = up.recv(16384)
                    if not part:
                        clean_eof = (decoder is None and rem_len is None)
                        break
                    last_upstream_read = time.monotonic()
                    done = _consume_raw(part)
                    if done:
                        clean_eof = True
                elif allow_keepalive and (time.monotonic() - last_client_write) >= SSE_KEEPALIVE_SEC:
                    if _at_sse_boundary():
                        self._write_downstream(b": keepalive\n\n", client_chunked)
                        last_client_write = time.monotonic()

            if redactor is not None:
                _emit_downstream(redactor.flush())

            if client_chunked and clean_eof:
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError, ValueError, OSError):
            pass
        finally:
            try:
                up.close()
            except OSError:
                pass


def main():
    os.makedirs(CONF_DIR, mode=0o700, exist_ok=True)
    try:
        os.chmod(CONF_DIR, 0o700)
    except OSError:
        pass
    for name in (MASTER_BEARER_FILE, OWNER_CODE_FILE, COOKIE_SECRET_FILE):
        if not os.path.exists(name):
            _write_secret_file(name, secrets.token_urlsafe(32))
            _log(f"generated {os.path.basename(name)}")
    with _lock:
        if not os.path.exists(STORE_FILE):
            _save_store({"clients": {}, "codes": {}, "access": {}, "refresh": {}, "rotated": {}})
        else:
            # Validate existing store on startup (fail-closed if corrupt)
            _load_store_raw()
    srv = _MCPHTTPServer((LISTEN_HOST, LISTEN_PORT), Handler)
    _log(f"mcp-auth-proxy v2.0 listening on {LISTEN_HOST}:{LISTEN_PORT} -> upstream "
         f"{UPSTREAM_HOST}:{UPSTREAM_PORT}/mcp (access={ACCESS_TTL}s refresh={REFRESH_TTL}s "
         f"rotate={int(REFRESH_ROTATE)} sid_grace={SID_GRACE}s master={int(ALLOW_MASTER_BEARER)})")
    srv.serve_forever()


if __name__ == "__main__":
    main()
