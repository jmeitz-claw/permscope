"""Linux strace backend and syscall log parser for PermScope."""
from __future__ import annotations

import os
import re
import shutil
from typing import Dict, Iterable, List, Optional, Tuple

from permscope.schema import TraceEvent, normalize_path

_STRACE_LINE_RE = re.compile(
    r"^(?:(?P<pid>\d+)\s+)?(?P<syscall>[a-zA-Z0-9_]+)\((?P<args>.*)\)\s+=\s+(?P<ret>[^\s]+)(?P<rest>.*)$"
)
_UNFINISHED_RE = re.compile(
    r"^(?:(?P<pid>\d+)\s+)?(?P<syscall>[a-zA-Z0-9_]+)\((?P<partial>.*)\s+<unfinished \.\.\.>$"
)
_RESUMED_RE = re.compile(
    r"^(?:(?P<pid>\d+)\s+)?<\.\.\.\s+(?P<syscall>[a-zA-Z0-9_]+)\s+resumed>(?P<rest>.*)$"
)
_QUOTED_STR_RE = re.compile(r'"((?:\\.|[^"\\])*)"')
_DIRFD_RE = re.compile(r"^\s*\d+<([^>]+)>\s*,")
_IPV4_RE = re.compile(r'sin_port=htons\((\d+)\).*?sin_addr=inet_addr\("([^"]+)"\)')
_IPV6_RE = re.compile(r'sin6_port=htons\((\d+)\).*?inet_pton\(AF_INET6,\s*"([^"]+)"')
_UNIX_RE = re.compile(r'sun_path="((?:\\.|[^"\\])*)"')

_WRITE_FLAGS = ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND")

_DEFAULT_NOISE_PREFIXES = (
    "/lib/",
    "/lib64/",
    "/usr/lib/",
    "/usr/lib64/",
    "/etc/ld.so",
    "/proc/self/stat",
    "/proc/self/status",
    "/proc/self/cmdline",
    "/sys/",
    "/dev/null",
    "/dev/urandom",
    "/dev/random",
)


def strace_available() -> bool:
    """Return True if strace binary is installed and executable."""
    return shutil.which("strace") is not None


def _unescape_strace(raw: str) -> str:
    """Unescape common strace C-escaped sequences safely."""
    try:
        return bytes(raw, "utf-8").decode("unicode_escape")
    except Exception:
        return raw


def _is_strace_noise(path: str, include_system: bool = False) -> bool:
    if not path:
        return True
    if include_system:
        return False
    if path.endswith((".so", ".pyc", ".pyo")) or ".so." in os.path.basename(path):
        return True
    for pref in _DEFAULT_NOISE_PREFIXES:
        if path.startswith(pref):
            return True
    return False


def parse_strace_lines(
    lines: Iterable[str],
    cwd: str = "",
    include_system: bool = False,
) -> List[TraceEvent]:
    """Parse strace output lines into normalized TraceEvent objects.

    Handles per-PID chdir tracking and reassembles interleaved
    <unfinished ...> / <... resumed> syscall pairs from multi-threaded runs.
    """
    events: List[TraceEvent] = []
    seq = 0
    pid_cwd: Dict[int, str] = {}
    pending: Dict[Tuple[int, str], str] = {}

    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("---") or line.startswith("+++"):
            continue

        # Reassemble unfinished/resumed lines
        m_unf = _UNFINISHED_RE.match(line)
        if m_unf:
            u_pid = int(m_unf.group("pid") or 0)
            u_sc = m_unf.group("syscall")
            pending[(u_pid, u_sc)] = f"{u_pid} {u_sc}({m_unf.group('partial')}"
            continue

        m_res = _RESUMED_RE.match(line)
        if m_res:
            r_pid = int(m_res.group("pid") or 0)
            r_sc = m_res.group("syscall")
            prefix = pending.pop((r_pid, r_sc), None)
            if prefix is None:
                continue
            line = prefix + m_res.group("rest")

        m = _STRACE_LINE_RE.match(line)
        if not m:
            continue
        pid = int(m.group("pid") or 0)
        syscall = m.group("syscall")
        args_str = m.group("args")
        ret = m.group("ret")
        rest = m.group("rest")

        # Skip failed ENOENT/EACCES syscalls unless it's connect EINPROGRESS
        if ret == "-1" and "EINPROGRESS" not in rest:
            continue

        eff_cwd = pid_cwd.get(pid, cwd)

        if syscall == "chdir":
            quoted = _QUOTED_STR_RE.findall(args_str)
            if quoted:
                new_dir = normalize_path(_unescape_strace(quoted[0]), cwd=eff_cwd)
                pid_cwd[pid] = new_dir
            continue

        if syscall in ("open", "openat", "creat"):
            quoted = _QUOTED_STR_RE.findall(args_str)
            if not quoted:
                continue
            raw_path = _unescape_strace(quoted[0])
            norm_p = normalize_path(raw_path, cwd=eff_cwd)
            if _is_strace_noise(norm_p, include_system=include_system):
                continue
            is_write = syscall == "creat" or any(fl in args_str for fl in _WRITE_FLAGS)
            seq += 1
            events.append(
                TraceEvent(
                    seq=seq,
                    ts_ms=float(seq),
                    pid=pid,
                    ppid=0,
                    kind="file_write" if is_write else "file_read",
                    target=norm_p,
                    backend="strace",
                    detail={"syscall": syscall},
                )
            )
        elif syscall in ("unlink", "unlinkat", "rmdir"):
            quoted = _QUOTED_STR_RE.findall(args_str)
            if not quoted:
                continue
            norm_p = normalize_path(_unescape_strace(quoted[0]), cwd=eff_cwd)
            if _is_strace_noise(norm_p, include_system=include_system):
                continue
            seq += 1
            events.append(
                TraceEvent(
                    seq=seq,
                    ts_ms=float(seq),
                    pid=pid,
                    ppid=0,
                    kind="file_delete",
                    target=norm_p,
                    backend="strace",
                    detail={"syscall": syscall},
                )
            )
        elif syscall in ("rename", "renameat", "renameat2", "mkdir", "mkdirat", "link", "linkat", "symlink", "symlinkat"):
            quoted = _QUOTED_STR_RE.findall(args_str)
            for q in quoted:
                norm_p = normalize_path(_unescape_strace(q), cwd=eff_cwd)
                if _is_strace_noise(norm_p, include_system=include_system):
                    continue
                seq += 1
                events.append(
                    TraceEvent(
                        seq=seq,
                        ts_ms=float(seq),
                        pid=pid,
                        ppid=0,
                        kind="file_write",
                        target=norm_p,
                        backend="strace",
                        detail={"syscall": syscall},
                    )
                )
        elif syscall == "connect":
            m4 = _IPV4_RE.search(args_str)
            if m4:
                port, ip = int(m4.group(1)), m4.group(2)
                seq += 1
                events.append(
                    TraceEvent(
                        seq=seq,
                        ts_ms=float(seq),
                        pid=pid,
                        ppid=0,
                        kind="net_connect",
                        target=f"{ip}:{port}",
                        backend="strace",
                        detail={"host": ip, "port": port, "syscall": "connect"},
                    )
                )
                continue
            m6 = _IPV6_RE.search(args_str)
            if m6:
                port, ip = int(m6.group(1)), m6.group(2)
                seq += 1
                events.append(
                    TraceEvent(
                        seq=seq,
                        ts_ms=float(seq),
                        pid=pid,
                        ppid=0,
                        kind="net_connect",
                        target=f"[{ip}]:{port}",
                        backend="strace",
                        detail={"host": ip, "port": port, "syscall": "connect"},
                    )
                )
                continue
            mu = _UNIX_RE.search(args_str)
            if mu:
                sock_path = _unescape_strace(mu.group(1))
                if not sock_path.startswith("/var/run/nscd"):
                    seq += 1
                    events.append(
                        TraceEvent(
                            seq=seq,
                            ts_ms=float(seq),
                            pid=pid,
                            ppid=0,
                            kind="net_connect",
                            target=f"unix:{sock_path}",
                            backend="strace",
                            detail={"unix_socket": sock_path, "syscall": "connect"},
                        )
                    )
        elif syscall == "execve":
            quoted = _QUOTED_STR_RE.findall(args_str)
            if not quoted:
                continue
            exe_path = _unescape_strace(quoted[0])
            argv = [_unescape_strace(q) for q in quoted[1:17]]
            seq += 1
            events.append(
                TraceEvent(
                    seq=seq,
                    ts_ms=float(seq),
                    pid=pid,
                    ppid=0,
                    kind="subprocess",
                    target=exe_path,
                    exe=exe_path,
                    backend="strace",
                    detail={"argv": argv, "syscall": "execve"},
                )
            )

    return events
