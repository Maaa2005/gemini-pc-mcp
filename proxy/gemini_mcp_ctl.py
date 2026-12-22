#!/usr/bin/env python3
"""Owner control CLI for Hardened MCP Auth Proxy (macOS & Windows).

Subcommands:
  status         Show proxy/upstream/Funnel/lockdown/token/pending-approval status
  panic          Emergency kill switch: lock down, revoke all tokens, close Funnel
  unlock         Owner recovery: clear lockdown and restore Tailscale Funnel
  pending        List pending HITL destructive-operation approval requests
  approve <id>   Approve a single-use HITL request locally
  deny <id>      Deny a pending HITL request
  revoke-all     Revoke all issued access & refresh tokens (keep owner_code)
  rotate-secrets Rotate owner_code, cookie_secret, master_bearer and revoke all tokens
"""
import json
import os
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request

IS_WINDOWS = os.name == "nt"
DEFAULT_CONF = "~/.config/gemini-files" if IS_WINDOWS else "~/.config/mcp-auth-proxy"
CONF_DIR = os.path.expanduser(os.environ.get("MCP_PROXY_CONF", DEFAULT_CONF))
PROXY_PORT = int(os.environ.get("MCP_PROXY_PORT", "8020"))
UPSTREAM_PORT = int(os.environ.get("MCP_UPSTREAM_PORT", "8010"))
FUNNEL_HTTPS_PORT = os.environ.get("MCP_FUNNEL_HTTPS_PORT", "8443" if IS_WINDOWS else "443")

LOCKDOWN_FILE = os.path.join(CONF_DIR, "lockdown.json")
STORE_FILE = os.path.join(CONF_DIR, "store.json")
APPROVALS_FILE = os.path.join(CONF_DIR, "approvals.json")


def _write_atomic(path, text):
    os.makedirs(CONF_DIR, mode=0o700, exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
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


def _http_health(port):
    url = f"http://127.0.0.1:{port}/healthz"
    try:
        with urllib.request.urlopen(url, timeout=3) as resp:
            return resp.status, resp.read().decode("utf-8", "replace").strip()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace").strip()
    except Exception as e:
        return 0, str(e)


def _run_tailscale(args):
    cmd = ["tailscale"] + args
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        return r.returncode, (r.stdout + r.stderr).strip()
    except Exception as e:
        return 1, str(e)


def _funnel_off():
    return _run_tailscale(["funnel", f"--https={FUNNEL_HTTPS_PORT}", "off"])


def _funnel_on():
    if IS_WINDOWS or FUNNEL_HTTPS_PORT != "443":
        return _run_tailscale(["funnel", "--bg", f"--https={FUNNEL_HTTPS_PORT}", str(PROXY_PORT)])
    return _run_tailscale(["funnel", "--bg", str(PROXY_PORT)])


def _revoke_all_tokens():
    if not os.path.exists(STORE_FILE):
        return 0
    try:
        with open(STORE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as e:
        print(f"ERROR: could not read {STORE_FILE} ({e}); original file preserved.", file=sys.stderr)
        return -1
    n = len(data.get("access", {})) + len(data.get("refresh", {}))
    data["codes"] = {}
    data["access"] = {}
    data["refresh"] = {}
    data["rotated"] = {}
    data["revoked_before"] = time.time()
    _write_atomic(STORE_FILE, json.dumps(data))
    return n


def cmd_status():
    p_code, p_body = _http_health(PROXY_PORT)
    u_code, u_body = _http_health(UPSTREAM_PORT)
    locked = os.path.exists(LOCKDOWN_FILE)
    lock_info = {}
    if locked:
        try:
            lock_info = json.load(open(LOCKDOWN_FILE, "r", encoding="utf-8"))
        except Exception:
            lock_info = {"reason": "corrupt_lockdown_file"}
    rc_ts, ts_out = _run_tailscale(["funnel", "status"])
    n_clients = n_at = n_rt = n_pending = 0
    try:
        st = json.load(open(STORE_FILE, "r", encoding="utf-8"))
        n_clients = len(st.get("clients", {}))
        n_at = len(st.get("access", {}))
        n_rt = len(st.get("refresh", {}))
    except Exception:
        pass
    try:
        ap = json.load(open(APPROVALS_FILE, "r", encoding="utf-8"))
        now = time.time()
        n_pending = sum(1 for v in ap.get("requests", {}).values()
                        if v.get("status") == "pending" and v.get("exp", 0) >= now)
    except Exception:
        pass

    print(f"conf_dir  : {CONF_DIR}")
    print(f"lockdown  : {'LOCKED (' + str(lock_info.get('reason', '?')) + ')' if locked else 'UNLOCKED'}")
    print(f"proxy     : http://127.0.0.1:{PROXY_PORT}/healthz -> {p_code} {p_body}")
    print(f"upstream  : http://127.0.0.1:{UPSTREAM_PORT}/healthz -> {u_code} {u_body}")
    print(f"tokens    : clients={n_clients} access={n_at} refresh={n_rt} pending_approvals={n_pending}")
    print(f"funnel    : (rc={rc_ts})")
    for line in ts_out.splitlines()[:8]:
        print(f"  {line}")


def cmd_panic(reason="manual_owner_panic"):
    info = {
        "locked": True,
        "reason": reason,
        "triggered_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "auto_republish_blocked": True,
    }
    _write_atomic(LOCKDOWN_FILE, json.dumps(info, indent=2))
    revoked = _revoke_all_tokens()
    rc, out = _funnel_off()
    print(f"LOCKED DOWN: wrote {LOCKDOWN_FILE}")
    print(f"REVOKED    : {revoked if revoked >= 0 else 'ERROR (store preserved)'}")
    print(f"FUNNEL OFF : rc={rc} {out}")
    if rc != 0 or revoked < 0:
        return 1
    return 0


def cmd_unlock():
    if os.path.exists(LOCKDOWN_FILE):
        os.remove(LOCKDOWN_FILE)
        print(f"UNLOCKED   : removed {LOCKDOWN_FILE}")
    else:
        print("UNLOCKED   : already unlocked")
    p_code, p_body = _http_health(PROXY_PORT)
    if p_code != 200:
        print(f"WARNING    : proxy not healthy ({p_code} {p_body}); Funnel not re-opened.")
        return 1
    rc, out = _funnel_on()
    print(f"FUNNEL ON  : rc={rc} {out}")
    return rc


def cmd_pending():
    if not os.path.exists(APPROVALS_FILE):
        print("No pending approval requests.")
        return
    data = json.load(open(APPROVALS_FILE, "r", encoding="utf-8"))
    now = time.time()
    found = 0
    for rid, rec in data.get("requests", {}).items():
        if rec.get("status") == "pending" and rec.get("exp", 0) >= now:
            rem = int(rec["exp"] - now)
            print(f"{rid}  ttl={rem}s  tool={rec.get('tool')}  reason={rec.get('reason')}")
            print(f"  args: {rec.get('preview', '')}")
            found += 1
    if not found:
        print("No pending approval requests.")


def cmd_decide(rid, approve):
    if not os.path.exists(APPROVALS_FILE):
        print("No approvals file.", file=sys.stderr)
        return 1
    data = json.load(open(APPROVALS_FILE, "r", encoding="utf-8"))
    rec = data.get("requests", {}).get(rid)
    if not rec or rec.get("status") != "pending" or rec.get("exp", 0) < time.time():
        print(f"Request {rid} not found, expired, or already decided.", file=sys.stderr)
        return 1
    rec["status"] = "approved" if approve else "denied"
    rec["decided_at"] = int(time.time())
    rec["decided_via"] = "cli"
    if not approve:
        rec["consumed"] = True
    _write_atomic(APPROVALS_FILE, json.dumps(data, ensure_ascii=False, indent=2))
    print(f"{'APPROVED' if approve else 'DENIED'} {rid} (tool={rec.get('tool')}, single-use)")
    return 0


def cmd_rotate_secrets():
    for name in ("owner_code", "cookie_secret", "master_bearer"):
        _write_atomic(os.path.join(CONF_DIR, name), secrets.token_urlsafe(32))
    revoked = _revoke_all_tokens()
    print(f"ROTATED owner_code, cookie_secret, master_bearer and revoked {revoked} tokens.")
    print("Note: Secrets are written with 0600 permissions and intentionally not printed.")


def main():
    if len(sys.argv) < 2:
        print(__doc__.strip())
        sys.exit(2)
    sub = sys.argv[1]
    if sub == "status":
        cmd_status()
    elif sub in ("panic", "stop"):
        sys.exit(cmd_panic(" ".join(sys.argv[2:]) or "manual_owner_panic"))
    elif sub in ("unlock", "resume"):
        sys.exit(cmd_unlock())
    elif sub == "pending":
        cmd_pending()
    elif sub == "approve" and len(sys.argv) >= 3:
        sys.exit(cmd_decide(sys.argv[2], True))
    elif sub == "deny" and len(sys.argv) >= 3:
        sys.exit(cmd_decide(sys.argv[2], False))
    elif sub == "revoke-all":
        n = _revoke_all_tokens()
        if n < 0:
            sys.exit(1)
        print(f"Revoked {n} active tokens.")
    elif sub == "rotate-secrets":
        cmd_rotate_secrets()
    else:
        print(__doc__.strip())
        sys.exit(2)


if __name__ == "__main__":
    main()
