#!/usr/bin/env python3
"""MCP JSON-RPC Policy Engine, DLP Redactor, HITL Approval Gate & Anomaly Detector.

Stdlib-only, Python 3.9+ compatible (macOS & Windows).
Sits inside mcp-auth-proxy BEFORE supergateway / Desktop Commander so neither
prompt injection nor remote MCP calls can bypass it via set_config_value.
"""
import codecs
import hashlib
import json
import os
import re
import secrets
import subprocess
import threading
import time

IS_WINDOWS = os.name == "nt"

# ---- Configuration (env-overridable) ----
APPROVAL_TTL = int(os.environ.get("MCP_APPROVAL_TTL", "300"))  # 5 minutes
POLICY_VIOLATION_WINDOW = int(os.environ.get("MCP_POLICY_VIOLATION_WINDOW", "300"))
POLICY_VIOLATION_LOCKDOWN = int(os.environ.get("MCP_POLICY_VIOLATION_LOCKDOWN", "8"))
AUDIT_LOG_MAX_BYTES = int(os.environ.get("MCP_AUDIT_LOG_MAX_BYTES", str(5 * 1024 * 1024)))
AUDIT_LOG_BACKUPS = int(os.environ.get("MCP_AUDIT_LOG_BACKUPS", "3"))
LOCKDOWN_CMD = os.environ.get("MCP_LOCKDOWN_CMD", "").strip()

# Unconditionally blocked MCP tools (never callable remotely)
BLOCKED_TOOLS = {
    "set_config_value",
}

# Filesystem tools whose path arguments are inspected
PATH_TOOLS = {
    "read_file": ["path"],
    "read_multiple_files": ["paths"],
    "write_file": ["path"],
    "edit_block": ["file_path", "path"],
    "move_file": ["source", "destination"],
    "list_directory": ["path"],
    "start_search": ["path"],
    "get_file_info": ["path"],
    "create_directory": ["path"],
    "write_pdf": ["path"],
}

SHELL_TOOLS = {
    "start_process",
    "interact_with_process",
}

# Sensitive directories (relative to user home, normalized)
SENSITIVE_HOME_REL_DIRS = [
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".docker",
    ".config/mcp-auth-proxy",
    ".config/gemini-files",
    ".config/gemini-mcp-backups",
    ".config/gh",
    ".claude-server-commander",
    "services/mcp-auth-proxy",
    "services/gemini-files",
    "services/gemini-desktop",
    "Library/Keychains",
    "Library/LaunchAgents",
    "AppData/Roaming/gcloud",
    "AppData/Local/Google/Chrome",
    "AppData/Local/BraveSoftware",
]

SENSITIVE_HOME_REL_FILES = [
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".git-credentials",
]

SENSITIVE_BASENAMES = {
    "master_bearer",
    "owner_code",
    "cookie_secret",
    "store.json",
    "lockdown.json",
    "approvals.json",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    "credentials.json",
    "service-account.json",
}

SENSITIVE_EXTS = (".pem", ".key", ".p12", ".pfx", ".kdbx")

# Regexes for sensitive path mentions inside shell commands
_SHELL_SENSITIVE_PATH_RE = re.compile(
    r"(?:^|[\s'\"=:/\\])("
    r"\.ssh|\.gnupg|\.aws|\.kube|\.netrc|\.npmrc|\.pypirc|\.git-credentials"
    r"|mcp-auth-proxy|gemini-files|gemini-mcp-backups|claude-server-commander"
    r"|Library/Keychains|Library/LaunchAgents"
    r"|master_bearer|owner_code|cookie_secret|approvals\.json|lockdown\.json"
    r"|id_rsa|id_ed25519"
    r")(?:$|[\s'\"/\\;:,)])",
    re.IGNORECASE,
)

# Hard-blocked indirect prompt injection / exfiltration / credential-dump patterns
_HARD_BLOCK_SHELL_PATTERNS = [
    ("keychain_or_vault_dump", re.compile(
        r"\b(security\s+(find-generic-password|find-internet-password|dump-keychain|export)|cmdkey\s+/list|vaultcmd)\b",
        re.IGNORECASE)),
    ("remote_pipe_exec", re.compile(
        r"\b(curl|wget|iwr|invoke-webrequest|invoke-restmethod)\b[^|\n]*\|\s*(sh|bash|zsh|pwsh|powershell|iex|invoke-expression|python3?|node)\b",
        re.IGNORECASE)),
    ("file_or_env_exfiltration", re.compile(
        r"(\b(curl)\b[^\n]*(-d\s*@|--data[^\s]*\s*@|-F\s+[^\s]*=@|-T\s+)"
        r"|\b(wget)\b[^\n]*--post-file"
        r"|\b(invoke-webrequest|invoke-restmethod|iwr|irm)\b[^\n]*-InFile"
        r"|\b(env|printenv|set|Get-ChildItem\s+Env:)\b[^\n]*\|\s*(curl|wget|nc|ncat|python3?|node|iwr|irm)\b"
        r"|\bbase64\b[^\n]*\|\s*(curl|wget|nc|ncat)\b)",
        re.IGNORECASE)),
    ("reverse_shell", re.compile(
        r"(/dev/tcp/|nc\s+-[a-z]*e\s+|ncat\s+[^\n]*-e\s+|mkfifo\s+[^\n]*\|\s*(sh|bash|nc))",
        re.IGNORECASE)),
]

# Destructive / privilege-changing patterns requiring HITL single-use owner approval
_HITL_SHELL_PATTERNS = [
    ("file_delete", re.compile(
        r"(?:^|[;&|]\s*|\s)(rm|rmdir|unlink|shred|srm|trash|Remove-Item|ri|del|erase|rd|Clear-RecycleBin)\b",
        re.IGNORECASE)),
    ("git_destructive", re.compile(
        r"\bgit\b[^\n]*(\s--force\b|\s-f\b|\sreset\s+--hard\b|\sclean\s+-[a-z]*f|\sbranch\s+-D\b)"
        r"|\bgh\s+repo\s+delete\b",
        re.IGNORECASE)),
    ("permission_or_privilege", re.compile(
        r"(?:^|[;&|]\s*|\s)(chmod|chown|chflags|icacls|takeown|sudo|su|passwd|visudo|runas|Set-Acl)\b",
        re.IGNORECASE)),
    ("service_or_system_control", re.compile(
        r"(?:^|[;&|]\s*|\s)(launchctl|schtasks|Register-ScheduledTask|Unregister-ScheduledTask|Set-ScheduledTask"
        r"|tailscale|sc\.exe|netsh|reg\.exe|shutdown|reboot|halt|poweroff|diskutil|Format-Volume|Clear-Disk|bcdedit)\b",
        re.IGNORECASE)),
    ("process_kill", re.compile(
        r"(?:^|[;&|]\s*|\s)(kill\s+-9|killall|pkill|taskkill|Stop-Process)\b",
        re.IGNORECASE)),
]

# DLP secret patterns to scrub from upstream responses and logs
_DLP_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:mcp_at|mcp_rt|mcp_cli|mcp_code)_[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
]


def _norm_path(p):
    """Expand ~ and resolve symlinks/.. safely."""
    if not isinstance(p, str) or not p.strip():
        return ""
    expanded = os.path.expanduser(p.strip())
    try:
        real = os.path.realpath(expanded)
    except OSError:
        real = os.path.abspath(expanded)
    norm = os.path.normpath(real)
    return norm.lower() if IS_WINDOWS else norm


def _build_sensitive_prefixes():
    home = os.path.expanduser("~")
    prefixes = []
    for rel in SENSITIVE_HOME_REL_DIRS:
        prefixes.append(_norm_path(os.path.join(home, rel)))
    exact = set()
    for rel in SENSITIVE_HOME_REL_FILES:
        exact.add(_norm_path(os.path.join(home, rel)))
    return prefixes, exact


_SENSITIVE_PREFIXES, _SENSITIVE_EXACT = _build_sensitive_prefixes()


def is_sensitive_path(raw_path):
    """Return (blocked: bool, reason: str)."""
    if not isinstance(raw_path, str) or not raw_path.strip():
        return False, ""
    norm = _norm_path(raw_path)
    if norm in _SENSITIVE_EXACT:
        return True, "protected_secret_file"
    sep = "\\" if IS_WINDOWS else "/"
    for pref in _SENSITIVE_PREFIXES:
        if norm == pref or norm.startswith(pref + sep):
            return True, "protected_secret_directory"
    base = os.path.basename(norm).lower()
    if base in SENSITIVE_BASENAMES:
        return True, f"protected_filename:{base}"
    if base == ".env" or (base.startswith(".env.") and base not in (".env.example", ".env.sample", ".env.template")):
        return True, "protected_dotenv"
    for ext in SENSITIVE_EXTS:
        if base.endswith(ext):
            return True, f"protected_key_ext:{ext}"
    return False, ""


def _write_json_atomic(path, obj):
    tmp = path + ".tmp." + str(os.getpid())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
        f.flush()
        try:
            os.fsync(f.fileno())
        except OSError:
            pass
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


def rotate_file(path, max_bytes, backups=3):
    if max_bytes <= 0 or not os.path.exists(path):
        return
    try:
        if os.path.getsize(path) < max_bytes:
            return
        for i in range(backups, 1, -1):
            older = f"{path}.{i - 1}"
            target = f"{path}.{i}"
            if os.path.exists(older):
                os.replace(older, target)
        os.replace(path, f"{path}.1")
    except OSError:
        pass


class SecurityPolicyEngine:
    """Thread-safe MCP policy enforcement, HITL approval store, DLP & lockdown."""

    def __init__(self, conf_dir, public_base, secret_reader=None, on_lockdown=None):
        self.conf_dir = conf_dir
        self.public_base = public_base.rstrip("/")
        self.lockdown_file = os.path.join(conf_dir, "lockdown.json")
        self.approvals_file = os.path.join(conf_dir, "approvals.json")
        self.audit_file = os.path.join(conf_dir, "audit.jsonl")
        self._secret_reader = secret_reader
        self._on_lockdown = on_lockdown
        self._lock = threading.Lock()
        self._audit_lock = threading.Lock()
        self._policy_violations = []  # monotonic timestamps of authenticated violations

    # ---- Audit logging ----
    def audit(self, event, **fields):
        rec = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "event": event,
        }
        for k, v in fields.items():
            if isinstance(v, str):
                rec[k] = self.redact_text(v)[:300]
            else:
                rec[k] = v
        line = json.dumps(rec, ensure_ascii=False) + "\n"
        with self._audit_lock:
            try:
                rotate_file(self.audit_file, AUDIT_LOG_MAX_BYTES, AUDIT_LOG_BACKUPS)
                with open(self.audit_file, "a", encoding="utf-8", newline="\n") as f:
                    f.write(line)
                    f.flush()
            except OSError:
                pass

    # ---- DLP redaction ----
    def _runtime_secrets(self):
        if not self._secret_reader:
            return []
        vals = []
        for s in self._secret_reader():
            if s and len(s) >= 8:
                vals.append(s)
        return vals

    def redact_text(self, text):
        if not text:
            return text
        out = text
        for secret in self._runtime_secrets():
            if secret in out:
                out = out.replace(secret, "[REDACTED_SECRET]")
        for pat in _DLP_PATTERNS:
            out = pat.sub("[REDACTED_SECRET]", out)
        return out

    def make_stream_redactor(self):
        """Return a stateful chunk redactor with overlap buffer for SSE streaming."""
        return _StreamRedactor(self)

    # ---- Lockdown (Fail-Closed Kill Switch) ----
    def is_locked_down(self):
        if not os.path.exists(self.lockdown_file):
            return False, None
        try:
            with open(self.lockdown_file, "r", encoding="utf-8") as f:
                info = json.load(f)
            return True, info
        except (OSError, ValueError):
            # Fail-closed: corrupt lockdown file STILL means locked down
            return True, {"reason": "corrupt_lockdown_file", "auto_republish_blocked": True}

    def trigger_lockdown(self, reason, details="", client_id=""):
        info = {
            "locked": True,
            "reason": reason,
            "details": str(details)[:300],
            "client_id": client_id,
            "triggered_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "auto_republish_blocked": True,
        }
        with self._lock:
            try:
                _write_json_atomic(self.lockdown_file, info)
            except OSError:
                pass
        self.audit("lockdown_triggered", reason=reason, details=details, client_id=client_id)
        if self._on_lockdown:
            try:
                self._on_lockdown(reason)
            except Exception:
                pass
        if LOCKDOWN_CMD:
            try:
                subprocess.Popen(
                    LOCKDOWN_CMD, shell=True,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
            except OSError:
                pass
        return info

    def record_auth_violation(self, reason, client_id, detail=""):
        """Record an authenticated security violation; auto-lockdown on burst."""
        now = time.monotonic()
        cutoff = now - POLICY_VIOLATION_WINDOW
        with self._lock:
            self._policy_violations[:] = [t for t in self._policy_violations if t >= cutoff]
            self._policy_violations.append(now)
            count = len(self._policy_violations)
        self.audit("policy_violation", reason=reason, client_id=client_id, detail=detail, count=count)
        if POLICY_VIOLATION_LOCKDOWN > 0 and count >= POLICY_VIOLATION_LOCKDOWN:
            self.trigger_lockdown(
                reason=f"policy_violation_burst:{reason}",
                details=f"{count} violations in {POLICY_VIOLATION_WINDOW}s (last: {detail[:120]})",
                client_id=client_id,
            )
            return True
        return False

    # ---- HITL One-Shot Approval Store ----
    def _load_approvals_locked(self):
        if not os.path.exists(self.approvals_file):
            return {"requests": {}}
        try:
            with open(self.approvals_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict) or not isinstance(data.get("requests"), dict):
                return {"requests": {}}
            return data
        except (OSError, ValueError):
            return {"requests": {}}

    def _purge_approvals_locked(self, data):
        now = time.time()
        reqs = data["requests"]
        expired = [k for k, v in reqs.items() if v.get("exp", 0) < now or v.get("consumed")]
        for k in expired:
            del reqs[k]
        return bool(expired)

    @staticmethod
    def compute_action_hash(tool_name, arguments, client_id):
        canonical = json.dumps(
            {"tool": tool_name, "args": arguments or {}, "client_id": client_id or ""},
            sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        ).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    def _find_approved_locked(self, data, action_hash, exclude_rids):
        now = time.time()
        for rid, rec in data["requests"].items():
            if rid in exclude_rids:
                continue
            if (rec.get("status") == "approved"
                    and not rec.get("consumed")
                    and rec.get("exp", 0) >= now
                    and rec.get("action_hash") == action_hash):
                return rid
        return None

    def _create_or_get_pending_locked(self, data, tool_name, arguments, client_id, reason, action_hash):
        now = time.time()
        for rid, rec in data["requests"].items():
            if (rec.get("status") == "pending"
                    and rec.get("exp", 0) >= now
                    and rec.get("action_hash") == action_hash):
                return rid, rec
        rid = "apr_" + secrets.token_urlsafe(12)
        preview = self.redact_text(json.dumps(arguments or {}, ensure_ascii=False))[:300]
        rec = {
            "id": rid,
            "tool": tool_name,
            "preview": preview,
            "reason": reason,
            "client_id": client_id or "",
            "action_hash": action_hash,
            "status": "pending",
            "consumed": False,
            "created": int(now),
            "exp": now + APPROVAL_TTL,
        }
        data["requests"][rid] = rec
        _write_json_atomic(self.approvals_file, data)
        return rid, rec

    def get_approval_request(self, rid):
        with self._lock:
            data = self._load_approvals_locked()
            self._purge_approvals_locked(data)
            return data["requests"].get(rid)

    def decide_approval(self, rid, approve=True, via="browser"):
        with self._lock:
            data = self._load_approvals_locked()
            self._purge_approvals_locked(data)
            rec = data["requests"].get(rid)
            if not rec or rec.get("status") != "pending" or rec.get("consumed"):
                return False, None
            rec["status"] = "approved" if approve else "denied"
            rec["decided_at"] = int(time.time())
            rec["decided_via"] = via
            if not approve:
                rec["consumed"] = True
            _write_json_atomic(self.approvals_file, data)
        self.audit("approval_decided", req_id=rid, approved=approve, via=via, tool=rec.get("tool"))
        return True, rec

    # ---- MCP JSON-RPC Request Inspection ----
    def inspect_mcp_request(self, raw_body, client_id, auth_via):
        """Inspect POST /mcp JSON-RPC body with 2-phase atomic batch approval.

        Returns (allowed: bool, jsonrpc_error_obj_or_None).
        """
        if not raw_body:
            return True, None
        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return True, None

        items = payload if isinstance(payload, list) else [payload]
        evaluated = []
        for msg in items:
            if not isinstance(msg, dict) or msg.get("method") != "tools/call":
                continue
            rpc_id = msg.get("id")
            params = msg.get("params")
            if not isinstance(params, dict):
                continue
            tool = str(params.get("name") or "")
            args = params.get("arguments")
            if not isinstance(args, dict):
                args = {}
            decision, reason, detail = self._evaluate_tool_call(tool, args)
            evaluated.append((rpc_id, tool, args, decision, reason, detail))

        # Phase 1: check all hard_deny and SID rejections BEFORE touching approvals
        for rpc_id, tool, args, decision, reason, detail in evaluated:
            if decision == "hard_deny":
                locked = self.record_auth_violation(reason, client_id, f"{tool}: {detail}")
                err_msg = (
                    f"SECURITY_POLICY_DENIED ({reason}): {detail}. "
                    + ("Auto-lockdown triggered." if locked else "This operation is permanently blocked for remote MCP.")
                )
                return False, {
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "error": {"code": -32011, "message": err_msg},
                }
            if decision == "require_approval" and auth_via == "sid":
                self.audit("tool_deny_sid_auth", tool=tool, reason=reason, client_id=client_id)
                return False, {
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "error": {
                        "code": -32012,
                        "message": f"BEARER_REQUIRED ({reason}): Re-authenticate with Bearer token before running high-risk operation.",
                    },
                }

        # Phase 2: atomically verify ALL require_approval items; consume ONLY if all approved
        need_approval = [e for e in evaluated if e[3] == "require_approval"]
        if need_approval:
            with self._lock:
                data = self._load_approvals_locked()
                self._purge_approvals_locked(data)
                matched = []
                used_rids = set()
                for rpc_id, tool, args, _dec, reason, _det in need_approval:
                    ah = self.compute_action_hash(tool, args, client_id)
                    rid = self._find_approved_locked(data, ah, used_rids)
                    if not rid:
                        pend_rid, _rec = self._create_or_get_pending_locked(
                            data, tool, args, client_id, reason, ah)
                        self.audit("tool_pending_approval", tool=tool, req_id=pend_rid, client_id=client_id, reason=reason)
                        approve_url = f"{self.public_base}/oauth/approve-action?id={pend_rid}"
                        err_msg = (
                            f"OWNER_APPROVAL_REQUIRED ({reason}): Destructive or privileged operation blocked pending explicit owner approval.\n"
                            f"Approval ID: {pend_rid} (valid {APPROVAL_TTL}s, single-use)\n"
                            f"Approve via browser (requires owner_code): {approve_url}\n"
                            f"Or locally via CLI: gemini-mcp-ctl approve {pend_rid}\n"
                            f"After the owner approves, retry this exact tool call."
                        )
                        return False, {
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "error": {"code": -32010, "message": err_msg},
                        }
                    used_rids.add(rid)
                    matched.append((rid, tool, reason))
                now = time.time()
                for rid, tool, reason in matched:
                    data["requests"][rid]["consumed"] = True
                    data["requests"][rid]["consumed_at"] = now
                _write_json_atomic(self.approvals_file, data)
            for rid, tool, reason in matched:
                self.audit("tool_allow_approved", tool=tool, req_id=rid, client_id=client_id, reason=reason)

        for _rpc_id, tool, _args, decision, _reason, _det in evaluated:
            if decision == "allow":
                self.audit("tool_allow", tool=tool, client_id=client_id, auth_via=auth_via)
        return True, None

    def _evaluate_tool_call(self, tool, args):
        if tool in BLOCKED_TOOLS:
            return "hard_deny", "blocked_tool", f"tool '{tool}' cannot be invoked remotely"

        if tool == "kill_process":
            return "require_approval", "process_kill", f"kill_process pid={args.get('pid')}"

        # Check filesystem path arguments
        if tool in PATH_TOOLS:
            for key in PATH_TOOLS[tool]:
                val = args.get(key)
                paths = val if isinstance(val, list) else ([val] if isinstance(val, str) else [])
                for p in paths:
                    blocked, reason = is_sensitive_path(p)
                    if blocked:
                        return "hard_deny", reason, f"access to protected path denied ({key})"

        # Check shell commands
        if tool in SHELL_TOOLS:
            cmd = str(args.get("command") or args.get("input") or "")
            if _SHELL_SENSITIVE_PATH_RE.search(cmd):
                return "hard_deny", "shell_sensitive_path", "shell command references protected secret or proxy path"
            for reason, pat in _HARD_BLOCK_SHELL_PATTERNS:
                if pat.search(cmd):
                    return "hard_deny", reason, f"blocked pattern ({reason})"
            for reason, pat in _HITL_SHELL_PATTERNS:
                if pat.search(cmd):
                    return "require_approval", reason, f"matched high-risk pattern ({reason})"

        return "allow", "", ""


_SSE_BOUNDARY_RE = re.compile(r"(?:\r\n\r\n|\n\n|\r\r)")


class _StreamRedactor:
    """Sliding-window incremental UTF-8 redactor supporting LF/CRLF/CR SSE boundaries."""

    OVERLAP = 160

    def __init__(self, policy):
        self._policy = policy
        self._dec = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self._buf = ""

    def feed(self, raw_bytes):
        if not raw_bytes:
            return b""
        text = self._buf + self._dec.decode(raw_bytes, final=False)
        last_end = -1
        for m in _SSE_BOUNDARY_RE.finditer(text):
            last_end = m.end()
        if last_end > 0:
            emit = text[:last_end]
            self._buf = text[last_end:]
            return self._policy.redact_text(emit).encode("utf-8")
        if len(text) > self.OVERLAP:
            cut = len(text) - self.OVERLAP
            emit = text[:cut]
            self._buf = text[cut:]
            return self._policy.redact_text(emit).encode("utf-8")
        self._buf = text
        return b""

    def flush(self):
        rem = self._buf + self._dec.decode(b"", final=True)
        self._buf = ""
        if not rem:
            return b""
        return self._policy.redact_text(rem).encode("utf-8")
