"""Safe path generalization, blast-radius estimation, and privilege-surface scoring."""
from __future__ import annotations

import fnmatch
import os
import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from permscope.schema import canonicalize_macos_alias, make_display_path
from permscope.sensitivity import is_sensitive_path


# Directories that must NEVER be generalized into wildcard globs or broad allowed_roots
FORBIDDEN_GENERALIZE_DIRS = frozenset({
    "/",
    "/etc",
    "/usr",
    "/var",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/opt",
    "/root",
    "/home",
    "/Users",
    "/tmp",
    "/private/tmp",
    "/var/tmp",
    "/dev",
    "/proc",
    "/sys",
})

EPHEMERAL_PATH_RE = re.compile(
    r"(?:^|/)(?:tmp[a-zA-Z0-9_-]{4,}|pytest-of-[^/]+|__pycache__|\.[^/]*\.swp|.*\.tmp(?:\.\d+)?|.*-[0-9a-f]{8,}\.tmp)(?:/|$)"
)


@dataclass
class GeneralizedRule:
    """A single file rule (exact path or safe glob) with blast-radius metadata."""

    pattern: str
    is_glob: bool
    observed_paths: List[str] = field(default_factory=list)
    disk_matches: Optional[int] = None
    widening_factor: Optional[float] = None
    blocked_generalization_reason: str = ""

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "pattern": self.pattern,
            "is_glob": self.is_glob,
            "observed_count": len(self.observed_paths),
        }
        if self.disk_matches is not None:
            out["disk_matches"] = self.disk_matches
        if self.widening_factor is not None:
            out["widening_factor"] = round(self.widening_factor, 2)
        if self.blocked_generalization_reason:
            out["blocked_generalization_reason"] = self.blocked_generalization_reason
        return out


def is_ephemeral_path(path: str) -> bool:
    """Return True if path looks like a transient temp/cache/PID-scoped path."""
    norm = path.replace("\\", "/")
    return bool(EPHEMERAL_PATH_RE.search(norm))


def _home_dirs() -> Set[str]:
    homes: Set[str] = set()
    for env_k in ("HOME", "USERPROFILE"):
        v = os.environ.get(env_k)
        if v:
            homes.add(os.path.normpath(v))
    expanded = os.path.expanduser("~")
    if expanded and expanded != "~":
        homes.add(os.path.normpath(expanded))
    return homes


def is_forbidden_generalize_dir(abs_dir: str) -> bool:
    """Return True if abs_dir is too broad or sensitive to glob."""
    norm = os.path.normpath(abs_dir)
    if norm in FORBIDDEN_GENERALIZE_DIRS:
        return True
    if norm in _home_dirs():
        return True
    if is_sensitive_path(norm):
        return True
    # Also forbid direct parent of home (e.g. /home/user is in _home_dirs)
    parts = [p for p in norm.split(os.sep) if p]
    if len(parts) <= 1:
        return True
    return False


def _inspect_disk_glob(abs_dir: str, filename_pattern: str, max_scan: int = 500) -> Tuple[Optional[int], Optional[str]]:
    """Count files on disk matching filename_pattern in abs_dir and check for sensitive sweeps.

    Returns (match_count_or_None, first_sensitive_file_hit_or_None).
    """
    if not abs_dir or not os.path.isdir(abs_dir):
        return None, None
    count = 0
    try:
        entries = os.listdir(abs_dir)
    except OSError:
        return None, None
    for idx, entry in enumerate(entries):
        if idx >= max_scan:
            break
        if fnmatch.fnmatch(entry, filename_pattern):
            full = os.path.join(abs_dir, entry)
            if is_sensitive_path(full):
                return count, full
            count += 1
    return count, None


def generalize_paths(
    paths: Sequence[str],
    workspace: str = "",
    min_siblings: int = 3,
    enable_generalization: bool = True,
    check_disk_blast_radius: bool = True,
) -> List[GeneralizedRule]:
    """Generalize observed paths into minimal safe globs without widening into secrets or home dirs."""
    unique_abs = sorted(set(os.path.normpath(p) for p in paths if p and not is_sensitive_path(p)))
    if not unique_abs:
        return []

    if not enable_generalization:
        rules: List[GeneralizedRule] = []
        for p in unique_abs:
            disp, _ = make_display_path(p, workspace)
            rules.append(GeneralizedRule(pattern=disp, is_glob=False, observed_paths=[p], disk_matches=1, widening_factor=1.0))
        return rules

    # Collapse ephemeral temp paths (/tmp/<random>...) into bounded temp globs so
    # randomized temp dirs do not self-block on replay.
    ephemeral_buckets: Dict[str, List[str]] = defaultdict(list)
    non_ephemeral: List[str] = []
    ws_norm = os.path.normpath(workspace) if workspace else ""
    for p in unique_abs:
        in_ws = bool(ws_norm and (p == ws_norm or p.startswith(ws_norm + os.sep)))
        norm_p = p.replace("\\", "/")
        if not in_ws and (is_ephemeral_path(p) or norm_p.startswith(("/tmp/", "/private/tmp/", "/var/folders/", "/private/var/folders/"))):
            if norm_p.startswith("/tmp/pytest-of-"):
                ephemeral_buckets["/tmp/pytest-of-*/*"].append(p)
            elif norm_p.startswith("/tmp/pip-"):
                ephemeral_buckets["/tmp/pip-*"].append(p)
            elif norm_p.startswith("/tmp/") or norm_p.startswith("/private/tmp/"):
                ephemeral_buckets["/tmp/*"].append(p)
            elif norm_p.startswith("/var/folders/") or norm_p.startswith("/private/var/folders/"):
                ephemeral_buckets["/var/folders/*"].append(p)
            else:
                non_ephemeral.append(p)
        else:
            non_ephemeral.append(p)

    # Group by (parent_dir, ext)
    by_dir_ext: Dict[Tuple[str, str], List[str]] = defaultdict(list)
    for p in non_ephemeral:
        parent = os.path.dirname(p)
        base = os.path.basename(p)
        _, ext = os.path.splitext(base)
        by_dir_ext[(parent, ext.lower())].append(p)

    rules = []
    for eph_pat, eph_paths in sorted(ephemeral_buckets.items()):
        rules.append(
            GeneralizedRule(
                pattern=eph_pat,
                is_glob=True,
                observed_paths=eph_paths,
                disk_matches=len(eph_paths),
                widening_factor=1.0,
            )
        )
    for (parent, ext), group in sorted(by_dir_ext.items()):
        disp_parent, inside_ws = make_display_path(parent, workspace)
        # Only generalize inside workspace or non-forbidden directories
        can_try = (
            len(group) >= min_siblings
            and bool(ext)
            and not is_forbidden_generalize_dir(parent)
            and (inside_ws or not workspace)
        )
        if not can_try:
            for p in group:
                disp, _ = make_display_path(p, workspace)
                rules.append(GeneralizedRule(pattern=disp, is_glob=False, observed_paths=[p], disk_matches=1, widening_factor=1.0))
            continue

        file_glob = f"*{ext}" if ext else "*"
        if disp_parent in ("", "."):
            pattern = file_glob
        else:
            pattern = f"{disp_parent.rstrip('/')}/{file_glob}"

        # Safety check: never emit bare "*" at workspace root if it could sweep sensitive files
        disk_matches: Optional[int] = None
        blocked_reason = ""
        if check_disk_blast_radius:
            disk_matches, sens_hit = _inspect_disk_glob(parent, file_glob)
            if sens_hit is not None:
                blocked_reason = f"Refused glob '{pattern}': would match sensitive file '{os.path.basename(sens_hit)}' on disk"
            elif file_glob == "*" and disk_matches is not None and disk_matches > len(group) * 10:
                blocked_reason = f"Refused bare glob '{pattern}': widening factor too high ({disk_matches} vs {len(group)} observed)"

        if blocked_reason:
            for p in group:
                disp, _ = make_display_path(p, workspace)
                rules.append(
                    GeneralizedRule(
                        pattern=disp,
                        is_glob=False,
                        observed_paths=[p],
                        disk_matches=1,
                        widening_factor=1.0,
                        blocked_generalization_reason=blocked_reason,
                    )
                )
        else:
            wf = (float(disk_matches) / float(len(group))) if (disk_matches is not None and len(group) > 0) else None
            rules.append(
                GeneralizedRule(
                    pattern=pattern,
                    is_glob=True,
                    observed_paths=list(group),
                    disk_matches=disk_matches,
                    widening_factor=wf,
                )
            )

    rules.sort(key=lambda r: r.pattern)
    return rules


def compute_safe_allowed_roots(paths: Sequence[str], workspace: str = "") -> List[str]:
    """Compute minimal safe allowed_roots for ToolGate (never '/', '$HOME', or sensitive dirs)."""
    safe_paths = [canonicalize_macos_alias(p) for p in paths if p and not is_sensitive_path(p)]
    if not safe_paths:
        if workspace and not is_forbidden_generalize_dir(os.path.abspath(workspace)):
            return [os.path.abspath(workspace)]
        return []

    roots: Set[str] = set()
    ws_abs = canonicalize_macos_alias(os.path.abspath(workspace)) if workspace else ""

    for p in safe_paths:
        if ws_abs:
            try:
                if os.path.commonpath([p, ws_abs]) == ws_abs:
                    if not is_forbidden_generalize_dir(ws_abs):
                        roots.add(ws_abs)
                        continue
            except ValueError:
                pass
        parent = p if os.path.isdir(p) else os.path.dirname(p)
        if parent and not is_forbidden_generalize_dir(parent):
            roots.add(parent)

    # Collapse nested roots (if /a/b and /a/b/c are both present, keep /a/b)
    sorted_roots = sorted(roots, key=lambda s: (len(s), s))
    minimal: List[str] = []
    for candidate in sorted_roots:
        covered = False
        for existing in minimal:
            try:
                if os.path.commonpath([candidate, existing]) == existing:
                    covered = True
                    break
            except ValueError:
                pass
        if not covered:
            minimal.append(candidate)
    return minimal


def compute_privilege_surface_score(
    read_rules: Sequence[GeneralizedRule],
    write_rules: Sequence[GeneralizedRule],
    delete_rules: Sequence[GeneralizedRule],
    network_hosts: Sequence[str],
    env_vars: Sequence[str],
    subprocesses: Sequence[str],
    sensitive_finding_count: int,
) -> Dict[str, Any]:
    """Compute a 0-100 privilege surface score (lower = tighter least-privilege)."""
    score = 0.0
    glob_reads = sum(1 for r in read_rules if r.is_glob)
    glob_writes = sum(1 for r in write_rules if r.is_glob)
    score += min(15.0, len(read_rules) * 0.5 + glob_reads * 1.5)
    score += min(25.0, len(write_rules) * 2.0 + glob_writes * 4.0)
    score += min(10.0, len(delete_rules) * 3.0)
    score += min(20.0, len(network_hosts) * 4.0)
    score += min(10.0, len(env_vars) * 0.75)
    score += min(10.0, len(subprocesses) * 2.5)
    score += min(25.0, sensitive_finding_count * 10.0)
    final_score = int(round(min(100.0, score)))
    if final_score <= 20:
        grade = "tight"
    elif final_score <= 45:
        grade = "moderate"
    elif final_score <= 70:
        grade = "broad"
    else:
        grade = "high_risk"
    return {
        "score": final_score,
        "grade": grade,
        "breakdown": {
            "read_rules": len(read_rules),
            "read_globs": glob_reads,
            "write_rules": len(write_rules),
            "write_globs": glob_writes,
            "delete_rules": len(delete_rules),
            "network_hosts": len(network_hosts),
            "env_vars": len(env_vars),
            "subprocesses": len(subprocesses),
            "sensitive_findings": sensitive_finding_count,
        },
    }
