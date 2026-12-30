"""ToolGate-compatible least-privilege policy generator."""
from __future__ import annotations

import fnmatch
import json
import math
import os
import re
import urllib.parse
from collections import defaultdict
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from permscope import EDITION, __version__
from permscope.migrations import CURRENT_POLICY_SCHEMA_VERSION, migrate_policy_dict
from permscope.generalizer import (
    GeneralizedRule,
    compute_privilege_surface_score,
    compute_safe_allowed_roots,
    generalize_paths,
    is_ephemeral_path,
)
from permscope.schema import TraceEvent, TraceRun, make_display_path
from permscope.sensitivity import (
    METADATA_HOSTS,
    SensitiveFinding,
    is_sensitive_env,
    is_sensitive_host,
    is_sensitive_path,
    scan_trace_findings,
)

# ToolGate's default destructive argument patterns (kept intact in generated policies)
TOOLGATE_DEFAULT_DENIED_ARG_PATTERNS: List[Dict[str, str]] = [
    {
        "name": "destructive_rm_root",
        "scope": "command",
        "pattern": r"(?i)\brm\s+(?=(?:(?:-[a-zA-Z]+|--[a-z-]*)\s+)*(?:-[a-zA-Z]*r[a-zA-Z]*|--recursive))(?=(?:(?:-[a-zA-Z]+|--[a-z-]*)\s+)*(?:-[a-zA-Z]*f[a-zA-Z]*|--force))(?:(?:-[a-zA-Z]+|--[a-z-]*)\s+)+(?:/(?:\s|$|\*)|~(?:/|\s|$)|\$HOME\b)",
        "message": "Destructive recursive rm targeting root or home directory",
    },
    {
        "name": "pipe_to_shell",
        "scope": "command",
        "pattern": r"(?i)\b(?:curl|wget)\b[^\n|]*\|\s*(?:sh|bash|zsh|dash)\b",
        "message": "Remote script piped directly into shell",
    },
    {
        "name": "sql_drop_or_truncate",
        "scope": "sql",
        "pattern": r"(?i)\b(?:DROP\s+(?:TABLE|DATABASE|SCHEMA)|TRUNCATE\s+TABLE)\b",
        "message": "Destructive SQL DROP/TRUNCATE statement",
    },
    {
        "name": "disk_wipe",
        "scope": "command",
        "pattern": r"(?i)\b(?:mkfs\.[a-z0-9]+|dd\s+if=[^\n]*\bof=/dev/)",
        "message": "Raw disk format or overwrite command",
    },
    {
        "name": "fork_bomb",
        "scope": "command",
        "pattern": r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;",
        "message": "Shell fork bomb pattern",
    },
]


def _normalize_host(target: str) -> str:
    """Extract clean host:port or host from a network target or URL."""
    s = target.strip()
    if not s:
        return ""
    if s.startswith("unix:"):
        return s
    if "://" in s:
        parsed = urllib.parse.urlparse(s)
        host = (parsed.hostname or "").lower()
        if not host:
            return s
        port = parsed.port or (443 if parsed.scheme == "https" else 80 if parsed.scheme == "http" else None)
        return f"{host}:{port}" if port else host
    return s.lower()


def _extract_hostname_only(host_port: str) -> str:
    if host_port.startswith("unix:"):
        return ""
    if host_port.startswith("[") and "]" in host_port:
        return host_port[1:host_port.index("]")]
    if ":" in host_port:
        return host_port.rsplit(":", 1)[0]
    return host_port


def _build_evidence_map(
    runs: Sequence[TraceRun],
    workspace: str,
) -> Dict[str, Dict[str, Any]]:
    """Build per-resource evidence: count, first_step, first_ts_ms, runs_seen, stability."""
    total_runs = max(1, len(runs))
    stats: Dict[Tuple[str, str], Dict[str, Any]] = {}

    disp_cache: Dict[str, str] = {}
    for run_idx, run in enumerate(runs):
        seen_in_run: Set[Tuple[str, str]] = set()
        for ev in run.events:
            target = ev.target
            if ev.kind in ("file_read", "file_write", "file_delete"):
                cached = disp_cache.get(ev.target)
                if cached is None:
                    cached, _ = make_display_path(ev.target, workspace)
                    disp_cache[ev.target] = cached
                target = cached
            elif ev.kind in ("net_connect", "net_dns"):
                target = _normalize_host(ev.target)
            elif ev.kind == "subprocess":
                target = os.path.basename(ev.target) if ev.target else ""
            if not target:
                continue
            key = (ev.kind, target)
            entry = stats.get(key)
            if entry is None:
                entry = {
                    "kind": ev.kind,
                    "target": target,
                    "count": 0,
                    "first_step": ev.seq,
                    "first_ts_ms": round(ev.ts_ms, 2),
                    "runs_seen": 0,
                    "total_runs": total_runs,
                    "sample_pids": [],
                }
                stats[key] = entry
            entry["count"] += 1
            if ev.pid and ev.pid not in entry["sample_pids"] and len(entry["sample_pids"]) < 5:
                entry["sample_pids"].append(ev.pid)
            if key not in seen_in_run:
                seen_in_run.add(key)
                entry["runs_seen"] += 1

    out: Dict[str, Dict[str, Any]] = {}
    for (kind, target), entry in sorted(stats.items()):
        ratio = entry["runs_seen"] / float(total_runs)
        if kind in ("file_read", "file_write", "file_delete") and is_ephemeral_path(target):
            stability = "ephemeral"
        elif total_runs == 1:
            stability = "single_run"
        elif ratio >= 1.0:
            stability = "always"
        elif ratio >= 0.5:
            stability = "frequent"
        else:
            stability = "seen_once"
        entry["stability"] = stability
        entry["stability_ratio"] = round(ratio, 3)
        out[f"{kind}:{target}"] = entry
    return out


def _is_excluded_path(disp: str, abs_p: str, patterns: Sequence[str]) -> bool:
    for pat in patterns:
        if fnmatch.fnmatch(disp, pat) or fnmatch.fnmatch(abs_p, pat):
            return True
    return False


def generate_policy(
    runs: Sequence[TraceRun],
    workspace: str = "",
    min_siblings: int = 3,
    enable_generalization: bool = True,
    check_disk_blast_radius: bool = True,
    min_stability: str = "all",
    headroom_multiplier: float = 1.5,
    include_pro_metadata: bool = True,
    edition: Optional[str] = None,
    exclude_patterns: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Generate a ToolGate-compatible least-privilege policy from one or more TraceRuns."""
    if not runs:
        raise ValueError("At least one TraceRun is required to generate a policy")

    ws = workspace or runs[0].meta.cwd or os.getcwd()
    ws_abs = os.path.abspath(ws)
    excl = [str(x) for x in (exclude_patterns or []) if x]
    all_events: List[TraceEvent] = [ev for r in runs for ev in r.events]
    findings: List[SensitiveFinding] = scan_trace_findings(all_events)
    evidence_map = _build_evidence_map(runs, ws_abs)

    stability_order = {"all": 0, "frequent": 1, "always": 2}
    if min_stability not in stability_order:
        raise ValueError(f"min_stability must be one of {sorted(stability_order)}")
    min_stab_rank = stability_order[min_stability]

    def _passes_stability(kind: str, disp_target: str) -> bool:
        if len(runs) <= 1 or min_stab_rank == 0:
            return True
        ev_info = evidence_map.get(f"{kind}:{disp_target}")
        if not ev_info:
            return True
        stab = ev_info["stability"]
        if stab == "ephemeral":
            return False
        if min_stab_rank == 2:
            return stab == "always"
        if min_stab_rank == 1:
            return stab in ("always", "frequent")
        return True

    read_paths_set: Set[str] = set()
    write_paths_set: Set[str] = set()
    delete_paths_set: Set[str] = set()
    deny_paths: Set[str] = set()
    net_allow: Set[str] = set()
    net_deny: Set[str] = set(METADATA_HOSTS)
    env_allow: Set[str] = set()
    env_deny: Set[str] = set()
    subprocesses: Set[str] = set()
    mcp_tool_counts: Dict[str, int] = defaultdict(int)
    max_mcp_per_run: Dict[str, int] = defaultdict(int)
    sens_path_cache: Dict[str, bool] = {}
    disp_path_cache: Dict[str, str] = {}

    def _is_sens(p: str) -> bool:
        val = sens_path_cache.get(p)
        if val is None:
            val = bool(is_sensitive_path(p))
            sens_path_cache[p] = val
        return val

    def _disp(p: str) -> str:
        val = disp_path_cache.get(p)
        if val is None:
            val, _ = make_display_path(p, ws_abs)
            disp_path_cache[p] = val
        return val

    for run in runs:
        per_run_mcp: Dict[str, int] = defaultdict(int)
        for ev in run.events:
            if ev.kind == "file_read":
                if _is_sens(ev.target) or ev.detail.get("symlink_escaped"):
                    deny_paths.add(ev.target)
                elif ev.target not in read_paths_set:
                    disp = _disp(ev.target)
                    if excl and _is_excluded_path(disp, ev.target, excl):
                        continue
                    if _passes_stability("file_read", disp):
                        read_paths_set.add(ev.target)
            elif ev.kind == "file_write":
                if _is_sens(ev.target) or ev.detail.get("symlink_escaped"):
                    deny_paths.add(ev.target)
                elif ev.target not in write_paths_set:
                    disp = _disp(ev.target)
                    if excl and _is_excluded_path(disp, ev.target, excl):
                        continue
                    if _passes_stability("file_write", disp):
                        write_paths_set.add(ev.target)
            elif ev.kind == "file_delete":
                if _is_sens(ev.target) or ev.detail.get("symlink_escaped"):
                    deny_paths.add(ev.target)
                elif ev.target not in delete_paths_set:
                    disp = _disp(ev.target)
                    if excl and _is_excluded_path(disp, ev.target, excl):
                        continue
                    if _passes_stability("file_delete", disp):
                        delete_paths_set.add(ev.target)
            elif ev.kind in ("net_connect", "net_dns"):
                norm_h = _normalize_host(ev.target)
                if not norm_h:
                    continue
                if is_sensitive_host(norm_h):
                    net_deny.add(_extract_hostname_only(norm_h) or norm_h)
                elif _passes_stability(ev.kind, norm_h):
                    net_allow.add(norm_h)
            elif ev.kind == "env_read":
                if ev.target == "*" or ev.detail.get("bulk_env_dump"):
                    env_deny.add("*")
                    continue
                if is_sensitive_env(
                    ev.target,
                    looks_secret=bool(ev.detail.get("looks_secret", False)),
                    secret_reason=str(ev.detail.get("secret_reason", "")),
                ):
                    env_deny.add(ev.target)
                elif _passes_stability("env_read", ev.target):
                    env_allow.add(ev.target)
            elif ev.kind == "subprocess":
                cmd_name = os.path.basename(ev.target) if ev.target else ""
                if cmd_name and _passes_stability("subprocess", cmd_name):
                    subprocesses.add(cmd_name)
            elif ev.kind == "mcp_tool_call":
                mcp_tool_counts[ev.target] += 1
                per_run_mcp[ev.target] += 1
        for tool_name, cnt in per_run_mcp.items():
            if cnt > max_mcp_per_run[tool_name]:
                max_mcp_per_run[tool_name] = cnt

    read_rules = generalize_paths(
        sorted(read_paths_set),
        workspace=ws_abs,
        min_siblings=min_siblings,
        enable_generalization=enable_generalization,
        check_disk_blast_radius=check_disk_blast_radius,
    )
    write_rules = generalize_paths(
        sorted(write_paths_set),
        workspace=ws_abs,
        min_siblings=min_siblings,
        enable_generalization=enable_generalization,
        check_disk_blast_radius=check_disk_blast_radius,
    )
    delete_rules = generalize_paths(
        sorted(delete_paths_set),
        workspace=ws_abs,
        min_siblings=min_siblings,
        enable_generalization=enable_generalization,
        check_disk_blast_radius=check_disk_blast_radius,
    )

    non_ephemeral_writes = [p for p in (write_paths_set | delete_paths_set) if not is_ephemeral_path(make_display_path(p, ws_abs)[0])]
    allowed_roots = compute_safe_allowed_roots(sorted(read_paths_set | write_paths_set | delete_paths_set), workspace=ws_abs)

    # Determine ToolGate allow_tools and call budgets
    inferred_tools: List[str] = []
    if mcp_tool_counts:
        allow_tools = sorted(mcp_tool_counts.keys())
        max_calls_per_tool = {
            t: max(cnt + 2, int(math.ceil(cnt * headroom_multiplier)))
            for t, cnt in sorted(max_mcp_per_run.items())
        }
        max_calls_total = max(sum(max_mcp_per_run.values()) + 5, int(math.ceil(sum(max_mcp_per_run.values()) * headroom_multiplier)))
    else:
        # Infer canonical MCP capability tool names from observed OS behavior
        if read_rules:
            inferred_tools.append("read_file")
        if non_ephemeral_writes:
            inferred_tools.append("write_file")
        if delete_rules:
            inferred_tools.append("delete_file")
        if net_allow:
            inferred_tools.append("http_request")
        if subprocesses:
            inferred_tools.append("run_command")
        allow_tools = inferred_tools
        max_calls_per_tool = {}
        max_calls_total = None

    # Build ToolGate denied_arg_patterns: defaults + any sensitive paths observed
    denied_arg_patterns = [dict(p) for p in TOOLGATE_DEFAULT_DENIED_ARG_PATTERNS]
    for idx, sens_p in enumerate(sorted(deny_paths)):
        disp_sens, _ = make_display_path(sens_p, ws_abs)
        denied_arg_patterns.append({
            "name": f"permscope_denied_sensitive_path_{idx + 1}",
            "scope": "any",
            "pattern": re.escape(os.path.basename(sens_p) or disp_sens),
            "message": f"PermScope auto-denied sensitive path observed during recording: {disp_sens}",
        })

    read_only = len(non_ephemeral_writes) == 0 and not any(
        t.startswith(("write_", "delete_", "edit_", "run_", "exec_", "push_", "deploy_"))
        for t in allow_tools
    )

    warnings: List[str] = []
    for r in runs:
        for w in r.meta.warnings:
            if w not in warnings:
                warnings.append(w)

    eff_edition = edition or EDITION

    permscope_ext: Dict[str, Any] = {
        "schema_version": CURRENT_POLICY_SCHEMA_VERSION,
        "excluded_patterns": list(excl),
        "generator": f"permscope-{eff_edition}/{__version__}",
        "workspace": ws_abs,
        "runs_analyzed": len(runs),
        "min_stability": min_stability,
        "toolgate_compatibility": {
            "native_enforced": [
                "mode",
                "default_action",
                "read_only",
                "allow_tools",
                "deny_tools",
                "allowed_roots",
                "block_path_traversal",
                "denied_arg_patterns",
                "denied_domains",
                "max_calls_total",
                "max_calls_per_tool",
                "circuit_breaker",
                "redaction",
                "tool_list_shield",
            ],
            "permscope_extended": [
                "files.read",
                "files.write",
                "files.delete",
                "files.deny",
                "network.allow_hosts",
                "env.allow",
                "env.deny",
                "subprocesses.allow",
                "evidence",
                "findings",
            ],
            "note": (
                "ToolGate loads this file directly and enforces all top-level fields. "
                "Fine-grained read/write file globs, outbound network allowlists, env var rules, "
                "and subprocess allowlists live under 'permscope' and are verified by PermScope replay/diff."
            ),
        },
        "files": {
            "read": [r.pattern for r in read_rules],
            "write": [r.pattern for r in write_rules],
            "delete": [r.pattern for r in delete_rules],
            "deny": sorted(make_display_path(p, ws_abs)[0] for p in deny_paths),
        },
        "network": {
            "allow_hosts": sorted(net_allow),
            "deny_hosts": sorted(net_deny),
        },
        "env": {
            "allow": sorted(env_allow),
            "deny": sorted(env_deny),
        },
        "subprocesses": {
            "allow": sorted(subprocesses),
        },
        "coverage_warnings": warnings,
    }

    if include_pro_metadata:
        permscope_ext["generalization"] = {
            "read": [r.to_dict() for r in read_rules],
            "write": [r.to_dict() for r in write_rules],
            "delete": [r.to_dict() for r in delete_rules],
        }
        permscope_ext["evidence"] = evidence_map
        permscope_ext["findings"] = [f.to_dict() for f in findings]
        permscope_ext["privilege_surface"] = compute_privilege_surface_score(
            read_rules=read_rules,
            write_rules=write_rules,
            delete_rules=delete_rules,
            network_hosts=sorted(net_allow),
            env_vars=sorted(env_allow),
            subprocesses=sorted(subprocesses),
            sensitive_finding_count=len(findings),
        )

    policy: Dict[str, Any] = {
        "version": 1,
        "mode": "enforce",
        "block_response": "tool_error",
        "default_action": "deny",
        "read_only": read_only,
        "dry_run": False,
        "allow_tools": allow_tools,
        "deny_tools": [],
        "allowed_roots": allowed_roots,
        "block_path_traversal": True,
        "denied_arg_patterns": denied_arg_patterns,
        "denied_domains": sorted(net_deny),
        "max_calls_total": max_calls_total,
        "max_calls_per_tool": max_calls_per_tool,
        "circuit_breaker": {
            "enabled": True,
            "max_identical_consecutive": 3,
            "max_ping_pong_cycles": 2,
            "exempt_tools": [],
        },
        "redaction": {
            "enabled": True,
            "redact_pii": False,
            "action": "redact",
            "annotate": True,
        },
        "tool_list_shield": {
            "enabled": True,
            "mode": "filter",
        },
        "permscope": permscope_ext,
    }
    return policy


def write_policy(path: str, policy: Dict[str, Any]) -> None:
    """Write policy JSON cleanly."""
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(policy, fh, indent=2, sort_keys=False)
        fh.write("\n")


def load_policy_json(path: str) -> Dict[str, Any]:
    """Read and schema-migrate a PermScope/ToolGate policy JSON file."""
    with open(path, "r", encoding="utf-8") as fh:
        raw = json.load(fh)
    return migrate_policy_dict(raw)


