"""Schema versioning and lossless migration for PermScope traces and policies."""
from __future__ import annotations

import copy
from typing import Any, Dict

CURRENT_TRACE_SCHEMA_VERSION = "1.1"
CURRENT_POLICY_SCHEMA_VERSION = "1.1"


def migrate_trace_meta(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Migrate a trace meta record from legacy/1.0 to CURRENT_TRACE_SCHEMA_VERSION."""
    out = copy.deepcopy(raw)
    ver = str(out.get("schema_version") or "1.0")
    if ver == "1.0":
        out.setdefault("tamper_detected", False)
        out.setdefault("truncated", False)
        out.setdefault("chain_seed", "")
        out["schema_version"] = CURRENT_TRACE_SCHEMA_VERSION
    elif ver != CURRENT_TRACE_SCHEMA_VERSION:
        out["schema_version"] = ver
    return out


def migrate_policy_dict(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Migrate a PermScope/ToolGate policy JSON from 1.0 (or unversioned) to 1.1."""
    if not isinstance(raw, dict):
        raise ValueError("Policy root must be a JSON object")
    out = copy.deepcopy(raw)
    out.setdefault("version", 1)
    ps = out.get("permscope")
    if not isinstance(ps, dict):
        ps = {}
        out["permscope"] = ps
    ver = str(ps.get("schema_version") or "1.0")
    if ver == "1.0":
        ps.setdefault("excluded_patterns", [])
        ps.setdefault("coverage_warnings", [])
        ps["schema_version"] = CURRENT_POLICY_SCHEMA_VERSION
    return out
