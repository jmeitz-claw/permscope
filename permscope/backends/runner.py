"""Command execution and tamper-evident trace recording orchestrator."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import platform
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Dict, List, Optional, Sequence, Tuple

from permscope.backends.audit_hook import write_sitecustomize
from permscope.backends.strace_backend import parse_strace_lines, strace_available
from permscope.schema import (
    DEFAULT_MAX_EVENTS,
    EVENT_KINDS,
    RunMetadata,
    TraceEvent,
    TraceRun,
    write_trace,
)


_PYTHON_BASENAMES = frozenset({
    "python", "python3", "python3.9", "python3.10", "python3.11",
    "python3.12", "python3.13", "pytest", "py.test", "pip", "pip3",
    "uv", "poetry", "pdm", "tox", "nox", "flask", "uvicorn", "gunicorn",
})


def _looks_like_python_command(command: Sequence[str]) -> bool:
    if not command:
        return False
    base = os.path.basename(command[0]).lower()
    if base in _PYTHON_BASENAMES or base.startswith("python3."):
        return True
    if len(command) >= 2 and command[0].endswith("env") and os.path.basename(command[1]).startswith("python"):
        return True
    resolved = shutil.which(command[0]) or (command[0] if os.path.exists(command[0]) else None)
    if resolved and os.path.isfile(resolved):
        try:
            with open(resolved, "rb") as fh:
                head = fh.read(128)
            if head.startswith(b"#!") and b"python" in head.lower():
                return True
        except OSError:
            pass
    return False


def _verify_and_read_raw_events(
    raw_path: str,
    trace_key: bytes,
    max_events: int = DEFAULT_MAX_EVENTS,
) -> Tuple[List[TraceEvent], bool, bool, List[str]]:
    """Read raw hook events, verify per-event HMACs, and bound memory to max_events.

    Returns (events, tamper_detected, truncated, tamper_notes).
    """
    events: List[TraceEvent] = []
    tamper_detected = False
    truncated = False
    notes: List[str] = []
    if not os.path.exists(raw_path):
        return events, False, False, notes

    with open(raw_path, "r", encoding="utf-8", errors="replace") as fh:
        raw_lines = [ln.strip() for ln in fh if ln.strip()]
    total_lines = len(raw_lines)
    for line_no, line in enumerate(raw_lines, start=1):
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                # Only a trailing partial JSON object fragment (e.g. from SIGKILL) is tolerated;
                # garbage text or mid-file corruption indicates trace tampering.
                if line_no < total_lines or not line.startswith("{"):
                    tamper_detected = True
                    notes.append(f"Corrupted non-JSON data in raw trace at line {line_no}")
                continue
            if isinstance(obj, dict) and obj.get("type") == "truncated":
                truncated = True
                continue
            if not isinstance(obj, dict) or obj.get("type") != "event":
                tamper_detected = True
                notes.append(f"Unexpected non-event record injected at raw line {line_no}")
                continue
            if trace_key:
                got_mac = str(obj.get("hmac") or "")
                core = {
                    k: obj.get(k)
                    for k in ("seq", "ts_ms", "pid", "ppid", "kind", "target", "exe", "backend", "detail")
                }
                expected_mac = hmac.new(
                    trace_key,
                    json.dumps(core, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8"),
                    hashlib.sha256,
                ).hexdigest()
                if not hmac.compare_digest(got_mac, expected_mac):
                    tamper_detected = True
                    notes.append(f"Forged or modified trace event at raw line {line_no} (HMAC mismatch)")
                    continue
            ev = TraceEvent.from_dict(obj)
            if ev.kind == "trace_tamper":
                tamper_detected = True
                notes.append(f"Recorded process attempted to access trace file ({ev.detail.get('op', 'open')})")
            if ev.kind in EVENT_KINDS:
                if len(events) < max_events:
                    events.append(ev)
                else:
                    truncated = True

    events.sort(key=lambda e: (e.ts_ms, e.seq))
    if tamper_detected and not any(e.kind == "trace_tamper" for e in events):
        events.append(
            TraceEvent(
                seq=len(events) + 1,
                ts_ms=events[-1].ts_ms if events else 0.0,
                pid=0,
                ppid=0,
                kind="trace_tamper",
                target=raw_path,
                backend="python_audit",
                detail={"reasons": notes[:5]},
            )
        )
    for idx, ev in enumerate(events, start=1):
        ev.seq = idx
    return events, tamper_detected, truncated, notes


def record_command(
    command: Sequence[str],
    trace_path: str,
    cwd: Optional[str] = None,
    backend: str = "auto",
    include_stdlib: bool = False,
    capture_env: bool = True,
    timeout: Optional[float] = None,
    extra_env: Optional[Dict[str, str]] = None,
    max_events: int = DEFAULT_MAX_EVENTS,
) -> TraceRun:
    """Run command under the selected PermScope backend and write a hash-chained trace_path."""
    if not command:
        raise ValueError("Command must not be empty")

    work_dir = os.path.abspath(cwd or os.getcwd())
    warnings: List[str] = []
    chosen_backend = backend.lower()
    if chosen_backend not in ("auto", "python_audit", "strace"):
        raise ValueError(f"Unsupported backend: {backend}")

    is_py = _looks_like_python_command(command)
    has_strace = strace_available()

    if chosen_backend == "strace" and not has_strace:
        warnings.append("strace requested but not installed; falling back to python_audit backend.")
        chosen_backend = "python_audit"
    elif chosen_backend == "auto":
        if is_py:
            chosen_backend = "python_audit"
            if not has_strace:
                warnings.append(
                    "Running with python_audit backend (strace unavailable): Python file/net/env/subprocess calls are captured; "
                    "internal syscalls inside non-Python child binaries are not visible."
                )
        elif has_strace:
            chosen_backend = "strace"
            warnings.append(
                "Running with strace backend: file/network/execve syscalls are captured across all processes; "
                "in-process environment variable reads and MCP JSON-RPC payloads are not visible via strace."
            )
        else:
            chosen_backend = "python_audit"
            warnings.append(
                "Non-Python command detected and strace is unavailable; only Python subprocesses invoked by this command will be observed."
            )

    started_at = time.time()
    t0 = time.monotonic()

    if chosen_backend == "strace":
        with tempfile.TemporaryDirectory(prefix="permscope-strace-") as tmpdir:
            os.chmod(tmpdir, 0o700)
            raw_log = os.path.join(tmpdir, "strace.log")
            strace_cmd = [
                "strace",
                "-f",
                "-qq",
                "-e",
                "trace=openat,open,creat,unlink,unlinkat,rmdir,rename,renameat,renameat2,mkdir,mkdirat,link,linkat,symlink,symlinkat,chdir,connect,execve",
                "-s",
                "512",
                "-o",
                raw_log,
                "--",
                *command,
            ]
            env = dict(os.environ)
            if extra_env:
                env.update(extra_env)
            proc = subprocess.run(strace_cmd, cwd=work_dir, env=env, timeout=timeout)
            duration_ms = (time.monotonic() - t0) * 1000.0
            events: List[TraceEvent] = []
            truncated = False
            if os.path.exists(raw_log):
                with open(raw_log, "r", encoding="utf-8", errors="replace") as fh:
                    parsed = parse_strace_lines(fh, cwd=work_dir, include_system=include_stdlib)
                    if len(parsed) > max_events:
                        events = parsed[:max_events]
                        truncated = True
                        warnings.append(f"Trace truncated at max_events={max_events}")
                    else:
                        events = parsed
            meta = RunMetadata(
                command=list(command),
                cwd=work_dir,
                started_at=started_at,
                duration_ms=duration_ms,
                exit_code=proc.returncode,
                backend="strace",
                python_version=platform.python_version(),
                platform=sys.platform,
                warnings=warnings,
                truncated=truncated,
            )
            run = TraceRun(meta=meta, events=events)
            write_trace(trace_path, run)
            return run

    if any(arg in ("-I", "-S") for arg in command[1:]):
        warnings.append(
            "Command passes -I or -S to Python, which disables sitecustomize.py/PYTHONPATH injection; "
            "use --backend strace on Linux for full visibility."
        )
    eff_safe = (extra_env or {}).get("PYTHONSAFEPATH", os.environ.get("PYTHONSAFEPATH", ""))
    if eff_safe:
        warnings.append(
            "PYTHONSAFEPATH is set, which may prevent PYTHONPATH sitecustomize.py injection in Python 3.11+; "
            "use --backend strace on Linux if events are missing."
        )

    trace_key_hex = secrets.token_hex(32)
    with tempfile.TemporaryDirectory(prefix="permscope-hook-") as hook_dir:
        os.chmod(hook_dir, 0o700)
        write_sitecustomize(hook_dir)
        raw_events_path = os.path.join(hook_dir, "events.jsonl")
        env = dict(os.environ)
        if extra_env:
            env.update(extra_env)
        existing_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = f"{hook_dir}{os.pathsep}{existing_pp}" if existing_pp else hook_dir
        env["PERMSCOPE_TRACE_FILE"] = raw_events_path
        env["PERMSCOPE_TRACE_KEY"] = trace_key_hex
        env["PERMSCOPE_MAX_EVENTS"] = str(max_events)
        env["PERMSCOPE_CWD"] = work_dir
        env["PERMSCOPE_START_TIME"] = str(started_at)
        env["PERMSCOPE_HOOK_DIR"] = hook_dir
        env["PERMSCOPE_INCLUDE_STDLIB"] = "1" if include_stdlib else "0"
        env["PERMSCOPE_CAPTURE_ENV"] = "1" if capture_env else "0"

        proc = subprocess.run(list(command), cwd=work_dir, env=env, timeout=timeout)
        duration_ms = (time.monotonic() - t0) * 1000.0

        events, tamper_detected, truncated, tamper_notes = _verify_and_read_raw_events(
            raw_events_path,
            trace_key=trace_key_hex.encode("utf-8"),
            max_events=max_events,
        )
        if tamper_detected:
            warnings.append("CRITICAL: Trace tampering detected during recording: " + "; ".join(tamper_notes[:3]))
        if truncated:
            warnings.append(f"Trace truncated at max_events={max_events}")

        non_py_children = [
            ev.target
            for ev in events
            if ev.kind == "subprocess" and not _looks_like_python_command([ev.target])
        ]
        if non_py_children and not has_strace:
            sample = ", ".join(sorted(set(os.path.basename(x) for x in non_py_children))[:5])
            warnings.append(
                f"Observed non-Python child subprocesses ({sample}); their internal file/network syscalls require strace on Linux."
            )

        meta = RunMetadata(
            command=list(command),
            cwd=work_dir,
            started_at=started_at,
            duration_ms=duration_ms,
            exit_code=proc.returncode,
            backend="python_audit",
            python_version=platform.python_version(),
            platform=sys.platform,
            warnings=warnings,
            tamper_detected=tamper_detected,
            truncated=truncated,
        )
        run = TraceRun(meta=meta, events=events)
        write_trace(trace_path, run)
        return run
