"""PermScope runtime observer (copied into temp hook dir as sitecustomize.py)."""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import sys
import sysconfig
import threading
import time

_TRACE_FILE = os.environ.get("PERMSCOPE_TRACE_FILE", "")
_WORKSPACE = os.environ.get("PERMSCOPE_CWD", "")
_INCLUDE_STDLIB = os.environ.get("PERMSCOPE_INCLUDE_STDLIB", "0") == "1"
_CAPTURE_ENV = os.environ.get("PERMSCOPE_CAPTURE_ENV", "1") == "1"
_HOOK_DIR = os.environ.get("PERMSCOPE_HOOK_DIR", "")
_TRACE_KEY = os.environ.get("PERMSCOPE_TRACE_KEY", "").encode("utf-8")
try:
    _MAX_EVENTS = max(1, int(os.environ.get("PERMSCOPE_MAX_EVENTS", "250000") or "250000"))
except ValueError:
    _MAX_EVENTS = 250000
_START_MONO = time.monotonic()

try:
    _START_EPOCH_REF = float(os.environ.get("PERMSCOPE_START_TIME", "0") or "0")
except ValueError:
    _START_EPOCH_REF = 0.0

_LOCK = threading.Lock()
_IN_HOOK = threading.local()
_SEQ = 0
_FD = -1
_TRUNCATED_EMITTED = False

_STDLIB_PREFIXES = []
if not _INCLUDE_STDLIB:
    for _k in ("stdlib", "platstdlib", "purelib", "platlib"):
        try:
            _p = sysconfig.get_path(_k)
            if _p:
                _STDLIB_PREFIXES.append(os.path.normpath(_p) + os.sep)
        except Exception:
            pass
    for _p in (getattr(sys, "prefix", ""), getattr(sys, "base_prefix", "")):
        if _p:
            _STDLIB_PREFIXES.append(os.path.normpath(os.path.join(_p, "lib")) + os.sep)
    try:
        import site as _site
        for _sp in (_site.getsitepackages() if hasattr(_site, "getsitepackages") else []):
            if _sp:
                _STDLIB_PREFIXES.append(os.path.normpath(_sp) + os.sep)
        if hasattr(_site, "getusersitepackages"):
            _usp = _site.getusersitepackages()
            if _usp:
                _STDLIB_PREFIXES.append(os.path.normpath(_usp) + os.sep)
    except Exception:
        pass
    if _HOOK_DIR:
        _STDLIB_PREFIXES.append(os.path.normpath(_HOOK_DIR) + os.sep)
    _STDLIB_PREFIXES = list(dict.fromkeys(_STDLIB_PREFIXES))

_SECRET_PREFIXES = (
    ("sk-", "openai_or_stripe_key"),
    ("pk_live_", "stripe_live_key"),
    ("rk_live_", "stripe_restricted_key"),
    ("ghp_", "github_pat"),
    ("gho_", "github_oauth"),
    ("ghs_", "github_server_token"),
    ("github_pat_", "github_fine_grained_pat"),
    ("AKIA", "aws_access_key_id"),
    ("ASIA", "aws_temp_key_id"),
    ("xoxb-", "slack_bot_token"),
    ("xoxp-", "slack_user_token"),
    ("AIza", "google_api_key"),
    ("pypi-", "pypi_api_token"),
    ("-----BEGIN ", "pem_private_key"),
)


def _is_noise_path(norm_path: str) -> bool:
    if not norm_path:
        return True
    if _TRACE_FILE and norm_path == os.path.normpath(_TRACE_FILE):
        return True
    if norm_path.startswith("/dev/") and norm_path in ("/dev/null", "/dev/urandom", "/dev/random", "/dev/tty"):
        return True
    if _INCLUDE_STDLIB:
        return False
    if norm_path.endswith((".pyc", ".pyo")) or "/__pycache__/" in norm_path:
        return True
    for pref in _STDLIB_PREFIXES:
        if norm_path.startswith(pref) or norm_path == pref.rstrip(os.sep):
            return True
    return False


def _ensure_fd() -> int:
    global _FD
    if _FD >= 0:
        return _FD
    if not _TRACE_FILE:
        return -1
    try:
        _FD = os.open(_TRACE_FILE, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    except OSError:
        _FD = -1
    return _FD


def _ts_ms() -> float:
    if _START_EPOCH_REF > 0.0:
        return max(0.0, (time.time() - _START_EPOCH_REF) * 1000.0)
    return (time.monotonic() - _START_MONO) * 1000.0


def _emit(kind: str, target: str, detail: dict | None = None) -> None:
    global _SEQ
    if not _TRACE_FILE or not target:
        return
    if getattr(_IN_HOOK, "active", False):
        return
    _IN_HOOK.active = True
    try:
        fd = _ensure_fd()
        if fd < 0:
            return
        with _LOCK:
            global _TRUNCATED_EMITTED
            if _SEQ >= _MAX_EVENTS:
                if not _TRUNCATED_EMITTED:
                    _TRUNCATED_EMITTED = True
                    try:
                        os.write(fd, (json.dumps({"type": "truncated", "max_events": _MAX_EVENTS}, sort_keys=True) + "\n").encode("utf-8"))
                    except Exception:
                        pass
                return
            _SEQ += 1
            seq = _SEQ
        rec = {
            "type": "event",
            "seq": seq,
            "ts_ms": round(_ts_ms(), 3),
            "pid": os.getpid(),
            "ppid": os.getppid(),
            "kind": kind,
            "target": str(target),
            "exe": sys.executable or "",
            "backend": "python_audit",
            "detail": detail or {},
        }
        if _TRACE_KEY:
            core = {k: rec[k] for k in ("seq", "ts_ms", "pid", "ppid", "kind", "target", "exe", "backend", "detail")}
            mac = hmac.new(_TRACE_KEY, json.dumps(core, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8"), hashlib.sha256).hexdigest()
            rec["hmac"] = mac
        line = (json.dumps(rec, sort_keys=True, ensure_ascii=True) + "\n").encode("utf-8", errors="replace")
        os.write(fd, line)
    except Exception:
        pass
    finally:
        _IN_HOOK.active = False


def _norm_path(p: object) -> str:
    if isinstance(p, bytes):
        try:
            p = os.fsdecode(p)
        except Exception:
            return ""
    elif hasattr(p, "__fspath__"):
        try:
            p = os.fspath(p)
            if isinstance(p, bytes):
                p = os.fsdecode(p)
        except Exception:
            return ""
    if not isinstance(p, str) or not p:
        return ""
    if not os.path.isabs(p):
        try:
            p = os.path.join(os.getcwd(), p)
        except OSError:
            if _WORKSPACE:
                p = os.path.join(_WORKSPACE, p)
    return os.path.normpath(p)


def _canon_macos(p: str) -> str:
    for priv, pub in (("/private/var", "/var"), ("/private/tmp", "/tmp"), ("/private/etc", "/etc")):
        if p == priv or p.startswith(priv + "/"):
            return pub + p[len(priv):]
    return p


def _path_detail(norm_p: str, extra: dict | None = None) -> dict:
    detail = dict(extra or {})
    try:
        real_p = os.path.realpath(norm_p)
        canon_norm = _canon_macos(norm_p)
        canon_real = _canon_macos(real_p)
        if canon_real != canon_norm:
            detail["resolved_path"] = real_p
            if _WORKSPACE:
                ws_real = _canon_macos(os.path.realpath(_WORKSPACE))
                ws_log = _canon_macos(os.path.normpath(_WORKSPACE))
                in_logical = (
                    canon_norm == ws_log
                    or canon_norm.startswith(ws_log + os.sep)
                    or canon_norm == ws_real
                    or canon_norm.startswith(ws_real + os.sep)
                )
                in_real = canon_real == ws_real or canon_real.startswith(ws_real + os.sep)
                if in_logical and not in_real:
                    detail["symlink_escaped"] = True
    except OSError:
        pass
    return detail


def _is_write_mode(mode: object, flags: object) -> bool:
    if isinstance(mode, str):
        if any(ch in mode for ch in ("w", "a", "x", "+")):
            return True
    if isinstance(flags, int):
        write_mask = (
            getattr(os, "O_WRONLY", 1)
            | getattr(os, "O_RDWR", 2)
            | getattr(os, "O_CREAT", 0)
            | getattr(os, "O_TRUNC", 0)
            | getattr(os, "O_APPEND", 0)
        )
        if flags & write_mask:
            return True
    return False


def _audit_hook(event: str, args: tuple) -> None:
    if getattr(_IN_HOOK, "active", False):
        return
    try:
        if event == "open":
            path, mode, flags = args[0], args[1], args[2]
            if isinstance(path, int):
                return
            norm_p = _norm_path(path)
            if _TRACE_FILE and norm_p == os.path.normpath(_TRACE_FILE):
                _emit("trace_tamper", norm_p, {"op": "open", "mode": str(mode) if mode is not None else ""})
                return
            if _is_noise_path(norm_p):
                return
            kind = "file_write" if _is_write_mode(mode, flags) else "file_read"
            _emit(kind, norm_p, _path_detail(norm_p, {"mode": str(mode) if mode is not None else ""}))
        elif event in ("os.remove", "os.unlink", "os.rmdir", "shutil.rmtree"):
            if args:
                norm_p = _norm_path(args[0])
                if _TRACE_FILE and norm_p == os.path.normpath(_TRACE_FILE):
                    _emit("trace_tamper", norm_p, {"op": event})
                    return
                if not _is_noise_path(norm_p):
                    _emit("file_delete", norm_p, _path_detail(norm_p))
        elif event in ("os.rename", "os.replace"):
            if len(args) >= 2:
                for p in (args[0], args[1]):
                    norm_p = _norm_path(p)
                    if not _is_noise_path(norm_p):
                        _emit("file_write", norm_p, _path_detail(norm_p, {"op": event}))
        elif event in ("os.mkdir", "os.chmod", "os.chown"):
            if args:
                norm_p = _norm_path(args[0])
                if not _is_noise_path(norm_p):
                    _emit("file_write", norm_p, _path_detail(norm_p, {"op": event}))
        elif event in ("os.listdir", "os.scandir"):
            if args and not isinstance(args[0], int):
                norm_p = _norm_path(args[0])
                if not _is_noise_path(norm_p):
                    _emit("file_read", norm_p, {"op": event})
        elif event == "socket.connect":
            if len(args) >= 2:
                addr = args[1]
                if isinstance(addr, tuple) and len(addr) >= 2:
                    host, port = str(addr[0]), int(addr[1])
                    target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
                    _emit("net_connect", target, {"host": host, "port": port})
                elif isinstance(addr, (str, bytes)):
                    s = addr.decode("utf-8", "replace") if isinstance(addr, bytes) else addr
                    _emit("net_connect", f"unix:{s}", {"unix_socket": s})
        elif event == "socket.getaddrinfo":
            if args and args[0]:
                host = args[0].decode("utf-8", "replace") if isinstance(args[0], bytes) else str(args[0])
                port = args[1] if len(args) > 1 else None
                target = f"{host}:{port}" if port else host
                _emit("net_dns", target, {"host": host, "port": port})
        elif event == "urllib.Request":
            if args and args[0]:
                url = str(args[0])
                _emit("net_connect", url, {"via": "urllib"})
        elif event == "http.client.connect":
            if len(args) >= 3:
                host, port = str(args[1]), args[2]
                target = f"{host}:{port}" if port else host
                _emit("net_connect", target, {"host": host, "port": port, "via": "http.client"})
        elif event == "subprocess.Popen":
            executable = str(args[0]) if args and args[0] else ""
            cmd_args = args[1] if len(args) > 1 else []
            if isinstance(cmd_args, (list, tuple)):
                argv = [str(x) for x in cmd_args[:16]]
            else:
                argv = [str(cmd_args)]
            target = executable or (argv[0] if argv else "")
            if target:
                _emit("subprocess", target, {"argv": argv})
        elif event == "os.system":
            if args and args[0]:
                cmd = args[0].decode("utf-8", "replace") if isinstance(args[0], bytes) else str(args[0])
                _emit("subprocess", cmd.split()[0] if cmd.split() else cmd, {"shell_cmd": cmd[:256]})
        elif event == "os.posix_spawn":
            if args and args[0]:
                target = str(args[0])
                argv = [str(x) for x in (args[1][:16] if len(args) > 1 and isinstance(args[1], (list, tuple)) else [])]
                _emit("subprocess", target, {"argv": argv})
        elif event == "os.exec":
            if args and args[0]:
                raw_path = args[0].decode("utf-8", "replace") if isinstance(args[0], bytes) else str(args[0])
                raw_argv = args[1] if len(args) > 1 and isinstance(args[1], (list, tuple)) else []
                argv = [x.decode("utf-8", "replace") if isinstance(x, bytes) else str(x) for x in raw_argv[:16]]
                _emit("subprocess", raw_path, {"argv": argv, "op": "os.exec"})
    except Exception:
        pass


def _looks_like_secret_val(val: object) -> tuple[bool, str]:
    if not isinstance(val, str):
        return False, ""
    s = val.strip()
    if len(s) < 8:
        return False, ""
    for pref, label in _SECRET_PREFIXES:
        if s.startswith(pref):
            return True, f"prefix:{label}"
    if ("/" in s and "://" not in s and not s.startswith("eyJ")) or " " in s:
        return False, ""
    if len(s) >= 20:
        freq: dict[str, int] = {}
        for ch in s:
            freq[ch] = freq.get(ch, 0) + 1
        length = float(len(s))
        ent = -sum((c / length) * math.log2(c / length) for c in freq.values())
        if ent >= 4.0:
            return True, "high_entropy"
    return False, ""


def _install_env_hook() -> None:
    if not _CAPTURE_ENV:
        return
    env_cls = type(os.environ)
    orig_getitem = env_cls.__getitem__
    orig_get = env_cls.get
    orig_iter = env_cls.__iter__
    orig_copy = env_cls.copy
    _bulk_emitted = [False]

    def _record_env(key: object, val: object) -> None:
        if not isinstance(key, str) or key.startswith("PERMSCOPE_"):
            return
        looks, reason = _looks_like_secret_val(val)
        detail = {"present": val is not None}
        if looks:
            detail["looks_secret"] = True
            detail["secret_reason"] = reason
        _emit("env_read", key, detail)

    def _record_bulk_dump(mapping, via: str) -> None:
        if getattr(_IN_HOOK, "active", False):
            return
        if not _bulk_emitted[0]:
            _bulk_emitted[0] = True
            _emit("env_read", "*", {"bulk_env_dump": True, "via": via})
            # Also record any individual keys whose values look secret (without leaking values)
            _IN_HOOK.active = True
            try:
                raw_keys = list(orig_iter(mapping))
                pairs = []
                for k in raw_keys:
                    try:
                        v = orig_get(mapping, k, None)
                    except Exception:
                        v = None
                    pairs.append((k, v))
            finally:
                _IN_HOOK.active = False
            for k, v in pairs:
                if isinstance(k, str) and not k.startswith("PERMSCOPE_"):
                    looks, reason = _looks_like_secret_val(v)
                    if looks:
                        _emit("env_read", k, {"present": True, "looks_secret": True, "secret_reason": reason, "via": via})

    def _wrapped_getitem(self, key):
        val = orig_getitem(self, key)
        if not getattr(_IN_HOOK, "active", False):
            _record_env(key, val)
        return val

    def _wrapped_get(self, key, default=None):
        val = orig_get(self, key, None)
        if not getattr(_IN_HOOK, "active", False):
            _record_env(key, val)
        return default if val is None else val

    def _wrapped_getenv(key, default=None):
        val = orig_get(os.environ, key, None)
        if not getattr(_IN_HOOK, "active", False):
            _record_env(key, val)
        return default if val is None else val

    def _wrapped_iter(self):
        if not getattr(_IN_HOOK, "active", False):
            _record_bulk_dump(self, "iter")
        return orig_iter(self)

    def _wrapped_copy(self):
        if not getattr(_IN_HOOK, "active", False):
            _record_bulk_dump(self, "copy")
        return orig_copy(self)

    try:
        env_cls.__getitem__ = _wrapped_getitem  # type: ignore[method-assign]
        env_cls.get = _wrapped_get  # type: ignore[method-assign]
        env_cls.__iter__ = _wrapped_iter  # type: ignore[method-assign]
        env_cls.copy = _wrapped_copy  # type: ignore[method-assign]
        os.getenv = _wrapped_getenv
    except Exception:
        pass


def _install_mcp_hook() -> None:
    """Lightweight JSON-RPC tools/call sniffer on json.dumps."""
    orig_dumps = json.dumps

    def _wrapped_dumps(obj, *args, **kwargs):
        if (
            not getattr(_IN_HOOK, "active", False)
            and isinstance(obj, dict)
            and obj.get("method") == "tools/call"
            and isinstance(obj.get("params"), dict)
        ):
            params = obj["params"]
            tool_name = str(params.get("name") or "")
            tool_args = params.get("arguments")
            if tool_name:
                arg_keys = sorted(str(k) for k in tool_args.keys()) if isinstance(tool_args, dict) else []
                _emit("mcp_tool_call", tool_name, {"arg_keys": arg_keys, "arguments": tool_args if isinstance(tool_args, dict) else {}})
        return orig_dumps(obj, *args, **kwargs)

    try:
        json.dumps = _wrapped_dumps  # type: ignore[assignment]
    except Exception:
        pass


def _chain_user_sitecustomize() -> None:
    """If the user had their own sitecustomize.py on sys.path, execute it too."""
    if not _HOOK_DIR:
        return
    hook_norm = os.path.normpath(_HOOK_DIR)
    for entry in list(sys.path):
        if not entry:
            continue
        if os.path.normpath(entry) == hook_norm:
            continue
        candidate = os.path.join(entry, "sitecustomize.py")
        if os.path.isfile(candidate):
            try:
                import importlib.util
                spec = importlib.util.spec_from_file_location("_user_sitecustomize", candidate)
                if spec and spec.loader:
                    mod = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(mod)
            except Exception:
                pass
            break


if _TRACE_FILE:
    _install_env_hook()
    _install_mcp_hook()
    sys.addaudithook(_audit_hook)
    _chain_user_sitecustomize()
