"""Core data structures, tamper-evident hash-chained JSONL trace I/O, and path helpers."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from permscope.migrations import CURRENT_TRACE_SCHEMA_VERSION, migrate_trace_meta

EVENT_KINDS = frozenset({
    "file_read",
    "file_write",
    "file_delete",
    "file_stat",
    "net_connect",
    "net_dns",
    "env_read",
    "subprocess",
    "mcp_tool_call",
    "symlink_resolve",
    "trace_tamper",
})

DEFAULT_MAX_EVENTS = 250_000


def _canonical_event_payload(ev_dict: Dict[str, Any]) -> str:
    core = {
        "seq": ev_dict.get("seq", 0),
        "ts_ms": ev_dict.get("ts_ms", 0.0),
        "pid": ev_dict.get("pid", 0),
        "ppid": ev_dict.get("ppid", 0),
        "kind": ev_dict.get("kind", ""),
        "target": ev_dict.get("target", ""),
        "exe": ev_dict.get("exe", ""),
        "backend": ev_dict.get("backend", ""),
        "detail": ev_dict.get("detail") or {},
    }
    return json.dumps(core, sort_keys=True, separators=(",", ":"))


def compute_event_hash(prev_hash: str, ev_dict: Dict[str, Any]) -> str:
    """Compute SHA-256 link hash for a trace event."""
    payload = f"{prev_hash}|{_canonical_event_payload(ev_dict)}".encode("utf-8", errors="replace")
    return hashlib.sha256(payload).hexdigest()


@dataclass
class TraceEvent:
    """Single observed runtime action."""

    seq: int
    ts_ms: float
    pid: int
    ppid: int
    kind: str
    target: str
    exe: str = ""
    backend: str = "python_audit"
    detail: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "type": "event",
            "seq": self.seq,
            "ts_ms": round(self.ts_ms, 3),
            "pid": self.pid,
            "ppid": self.ppid,
            "kind": self.kind,
            "target": self.target,
            "exe": self.exe,
            "backend": self.backend,
            "detail": self.detail,
        }

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "TraceEvent":
        return cls(
            seq=int(raw.get("seq", 0)),
            ts_ms=float(raw.get("ts_ms", 0.0)),
            pid=int(raw.get("pid", 0)),
            ppid=int(raw.get("ppid", 0)),
            kind=str(raw.get("kind", "")),
            target=str(raw.get("target", "")),
            exe=str(raw.get("exe", "")),
            backend=str(raw.get("backend", "unknown")),
            detail=dict(raw.get("detail") or {}),
        )


@dataclass
class RunMetadata:
    """Metadata describing a recorded execution."""

    run_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    command: List[str] = field(default_factory=list)
    cwd: str = ""
    started_at: float = field(default_factory=time.time)
    duration_ms: float = 0.0
    exit_code: Optional[int] = None
    backend: str = "python_audit"
    python_version: str = ""
    platform: str = ""
    warnings: List[str] = field(default_factory=list)
    tamper_detected: bool = False
    truncated: bool = False
    chain_seed: str = field(default_factory=lambda: uuid.uuid4().hex)
    schema_version: str = CURRENT_TRACE_SCHEMA_VERSION

    def to_dict(self) -> Dict[str, Any]:
        return {
            "type": "meta",
            "schema_version": self.schema_version,
            "run_id": self.run_id,
            "command": list(self.command),
            "cwd": self.cwd,
            "started_at": round(self.started_at, 3),
            "duration_ms": round(self.duration_ms, 3),
            "exit_code": self.exit_code,
            "backend": self.backend,
            "python_version": self.python_version,
            "platform": self.platform,
            "warnings": list(self.warnings),
            "tamper_detected": self.tamper_detected,
            "truncated": self.truncated,
            "chain_seed": self.chain_seed,
        }

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "RunMetadata":
        migrated = migrate_trace_meta(raw)
        return cls(
            run_id=str(migrated.get("run_id") or uuid.uuid4().hex[:12]),
            command=[str(x) for x in (migrated.get("command") or [])],
            cwd=str(migrated.get("cwd", "")),
            started_at=float(migrated.get("started_at", 0.0)),
            duration_ms=float(migrated.get("duration_ms", 0.0)),
            exit_code=migrated.get("exit_code"),
            backend=str(migrated.get("backend", "unknown")),
            python_version=str(migrated.get("python_version", "")),
            platform=str(migrated.get("platform", "")),
            warnings=[str(w) for w in (migrated.get("warnings") or [])],
            tamper_detected=bool(migrated.get("tamper_detected", False)),
            truncated=bool(migrated.get("truncated", False)),
            chain_seed=str(migrated.get("chain_seed") or ""),
            schema_version=str(migrated.get("schema_version") or CURRENT_TRACE_SCHEMA_VERSION),
        )


@dataclass
class TraceRun:
    """Complete trace: metadata plus ordered events."""

    meta: RunMetadata
    events: List[TraceEvent] = field(default_factory=list)

    def counts_by_kind(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for ev in self.events:
            counts[ev.kind] = counts.get(ev.kind, 0) + 1
        return counts


def write_trace(path: str, run: TraceRun) -> str:
    """Atomically write a SHA-256 hash-chained TraceRun JSONL file and return final_hash."""
    abs_path = os.path.abspath(path)
    parent = os.path.dirname(abs_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    if not run.meta.chain_seed:
        run.meta.chain_seed = uuid.uuid4().hex

    meta_dict = run.meta.to_dict()
    meta_canon = json.dumps(meta_dict, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    prev_hash = hashlib.sha256(f"{run.meta.chain_seed}:{meta_canon}".encode("utf-8")).hexdigest()
    fd, tmp_path = tempfile.mkstemp(prefix=".permscope-tmp-", suffix=".jsonl", dir=parent or None)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(meta_dict, sort_keys=True) + "\n")
            for idx, ev in enumerate(run.events, start=1):
                if ev.seq <= 0:
                    ev.seq = idx
                rec = ev.to_dict()
                ev_hash = compute_event_hash(prev_hash, rec)
                rec["prev_hash"] = prev_hash
                rec["event_hash"] = ev_hash
                prev_hash = ev_hash
                fh.write(json.dumps(rec, sort_keys=True) + "\n")
            summary = {
                "type": "summary",
                "total_events": len(run.events),
                "counts": run.counts_by_kind(),
                "final_hash": prev_hash,
                "hash_algo": "sha256",
            }
            fh.write(json.dumps(summary, sort_keys=True) + "\n")
        os.replace(tmp_path, abs_path)
    except Exception:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
        raise
    return prev_hash


def verify_trace_integrity(path: str) -> Dict[str, Any]:
    """Verify the SHA-256 hash chain and tamper flags of a recorded JSONL trace."""
    if not os.path.exists(path):
        raise FileNotFoundError(f"Trace file not found: {path}")

    meta: Optional[Dict[str, Any]] = None
    summary: Optional[Dict[str, Any]] = None
    expected_prev = ""
    has_chain = False
    event_count = 0
    errors: List[str] = []

    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line_no, raw_line in enumerate(fh, start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                errors.append(f"Line {line_no}: malformed JSON")
                continue
            if not isinstance(obj, dict):
                errors.append(f"Line {line_no}: non-object JSON record")
                continue
            rec_type = obj.get("type")
            if rec_type == "meta":
                meta = obj
                seed = str(obj.get("chain_seed") or "")
                if seed:
                    meta_canon = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
                    expected_prev = hashlib.sha256(f"{seed}:{meta_canon}".encode("utf-8")).hexdigest()
                    has_chain = True
                if obj.get("tamper_detected"):
                    errors.append("Runtime tamper flag set in trace metadata")
            elif rec_type == "event":
                event_count += 1
                if has_chain:
                    got_prev = str(obj.get("prev_hash") or "")
                    got_hash = str(obj.get("event_hash") or "")
                    if got_prev != expected_prev:
                        errors.append(f"Line {line_no}: broken hash chain (prev_hash mismatch)")
                    calc = compute_event_hash(expected_prev, obj)
                    if got_hash != calc:
                        errors.append(f"Line {line_no}: event payload modified (event_hash mismatch)")
                    expected_prev = got_hash or calc
            elif rec_type == "summary":
                summary = obj

    if has_chain:
        if summary is None:
            errors.append("Missing summary footer (possible truncation)")
        else:
            if str(summary.get("final_hash") or "") != expected_prev:
                errors.append("Summary final_hash mismatch (events added or removed)")
            if int(summary.get("total_events", -1)) != event_count:
                errors.append(
                    f"Summary total_events mismatch ({summary.get('total_events')} vs {event_count})"
                )

    return {
        "valid": len(errors) == 0,
        "hash_chained": has_chain,
        "event_count": event_count,
        "tamper_detected": bool((meta or {}).get("tamper_detected", False)) or len(errors) > 0,
        "errors": errors,
    }


def read_trace(path: str, max_events: int = DEFAULT_MAX_EVENTS) -> TraceRun:
    """Read a JSONL trace file, bounding memory to max_events and tolerating partial lines."""
    meta = RunMetadata()
    events: List[TraceEvent] = []
    if not os.path.exists(path):
        raise FileNotFoundError(f"Trace file not found: {path}")
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for raw_line in fh:
            line = raw_line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(obj, dict):
                continue
            rec_type = obj.get("type")
            if rec_type == "meta":
                meta = RunMetadata.from_dict(obj)
            elif rec_type == "event" or (rec_type is None and "kind" in obj and "target" in obj):
                ev = TraceEvent.from_dict(obj)
                if ev.kind in EVENT_KINDS:
                    if len(events) < max_events:
                        events.append(ev)
                    else:
                        meta.truncated = True
    events.sort(key=lambda e: (e.ts_ms, e.seq))
    for idx, ev in enumerate(events, start=1):
        ev.seq = idx
    return TraceRun(meta=meta, events=events)


def normalize_path(path: str, cwd: str = "") -> str:
    """Normalize a filesystem path without collapsing symlinks silently."""
    if not path:
        return ""
    expanded = os.path.expanduser(path)
    if not os.path.isabs(expanded) and cwd:
        expanded = os.path.join(cwd, expanded)
    return os.path.normpath(expanded)


def canonicalize_macos_alias(path: str) -> str:
    """Normalize macOS firmlink/symlink aliases (/private/var -> /var, /private/tmp -> /tmp, /private/etc -> /etc)."""
    if not path:
        return ""
    norm = os.path.normpath(path)
    for priv, pub in (("/private/var", "/var"), ("/private/tmp", "/tmp"), ("/private/etc", "/etc")):
        if norm == priv or norm.startswith(priv + "/"):
            return pub + norm[len(priv):]
    return norm


def make_display_path(abs_path: str, workspace: str) -> Tuple[str, bool]:
    """Return (workspace-relative or absolute path, is_inside_workspace)."""
    if not abs_path:
        return "", False
    norm_abs = canonicalize_macos_alias(abs_path)
    if not workspace:
        return norm_abs, False
    norm_ws = canonicalize_macos_alias(os.path.abspath(workspace))
    try:
        common = os.path.commonpath([norm_abs, norm_ws])
    except ValueError:
        return norm_abs, False
    if common == norm_ws:
        rel = os.path.relpath(norm_abs, norm_ws)
        return ("." if rel == "." else rel.replace(os.sep, "/")), True
    return norm_abs, False
