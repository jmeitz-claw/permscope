"""Core tests for PermScope: live capture, strace parser, safe generalizer, and real ToolGate compatibility."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

from permscope.backends.runner import record_command
from permscope.backends.strace_backend import parse_strace_lines
from permscope.cli import main as cli_main
from permscope.generalizer import compute_safe_allowed_roots, generalize_paths, is_forbidden_generalize_dir
from permscope.policy_gen import generate_policy, write_policy
from permscope.schema import RunMetadata, TraceEvent, TraceRun, read_trace, write_trace

TOOLGATE_PATH = "/workspace/lite-publish-2026-12-30/stage/toolgate-paid"


def _import_real_toolgate():
    if TOOLGATE_PATH not in sys.path and os.path.isdir(TOOLGATE_PATH):
        sys.path.insert(0, TOOLGATE_PATH)
    from tool_gate import policy as tg_policy  # type: ignore[import-not-found]
    return tg_policy


def test_live_python_audit_capture_files_env_subprocess_mcp(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    data_dir = workspace / "data"
    data_dir.mkdir()
    for name in ("a.txt", "b.txt", "c.txt"):
        (data_dir / name).write_text(f"hello {name}", encoding="utf-8")

    secret_val = "sk-live-SUPERSECRETVALUE9876543210"
    script = workspace / "agent_sim.py"
    script.write_text(
        """
import json, os, subprocess, sys
for n in ("a.txt", "b.txt", "c.txt"):
    with open(os.path.join("data", n), "r", encoding="utf-8") as fh:
        fh.read()
with open("output.log", "w", encoding="utf-8") as fh:
    fh.write("done")
_ = os.getenv("APP_MODE", "dev")
_ = os.environ.get("OPENAI_API_KEY")
_ = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "data/a.txt"}}})
subprocess.run([sys.executable, "-c", "print('child')"], check=True)
""",
        encoding="utf-8",
    )

    trace_path = tmp_path / "trace.jsonl"
    run = record_command(
        [sys.executable, str(script)],
        trace_path=str(trace_path),
        cwd=str(workspace),
        backend="python_audit",
        extra_env={"APP_MODE": "prod", "OPENAI_API_KEY": secret_val},
    )
    assert run.meta.exit_code == 0
    kinds = run.counts_by_kind()
    assert kinds.get("file_read", 0) >= 3
    assert kinds.get("file_write", 0) >= 1
    assert kinds.get("env_read", 0) >= 2
    assert kinds.get("subprocess", 0) >= 1
    assert kinds.get("mcp_tool_call", 0) >= 1

    # CRITICAL: secret value must NEVER appear in the raw trace file!
    raw_trace = trace_path.read_text(encoding="utf-8")
    assert secret_val not in raw_trace

    policy = generate_policy([run], workspace=str(workspace))
    assert "data/*.txt" in policy["permscope"]["files"]["read"]
    assert "output.log" in policy["permscope"]["files"]["write"]
    assert "APP_MODE" in policy["permscope"]["env"]["allow"]
    assert "OPENAI_API_KEY" in policy["permscope"]["env"]["deny"]
    assert "OPENAI_API_KEY" not in policy["permscope"]["env"]["allow"]
    assert "read_file" in policy["allow_tools"]
    assert policy["read_only"] is False

    # Validate with REAL ToolGate policy loader!
    pol_path = tmp_path / "policy.json"
    write_policy(str(pol_path), policy)
    assert secret_val not in pol_path.read_text(encoding="utf-8")

    tg = _import_real_toolgate()
    cfg = tg.load_policy(str(pol_path))
    assert cfg.default_action == "deny"
    assert cfg.mode == "enforce"
    assert "read_file" in cfg.allow_tools
    assert tg.check_tool_allowlist(cfg, "read_file") is None
    assert tg.check_tool_allowlist(cfg, "delete_database") is not None
    assert tg.check_arguments(cfg, "read_file", {"path": str(workspace / "data" / "a.txt")}) == []
    assert len(tg.check_arguments(cfg, "read_file", {"path": "/etc/passwd"})) > 0


def test_read_only_policy_inferred_when_no_writes(tmp_path: Path) -> None:
    ws = tmp_path / "ro_ws"
    ws.mkdir()
    (ws / "readme.md").write_text("hi", encoding="utf-8")
    run = TraceRun(
        meta=RunMetadata(command=["python", "ro.py"], cwd=str(ws)),
        events=[
            TraceEvent(1, 1.0, 10, 1, "file_read", str(ws / "readme.md")),
        ],
    )
    pol = generate_policy([run], workspace=str(ws))
    assert pol["read_only"] is True
    assert pol["allow_tools"] == ["read_file"]

    tg = _import_real_toolgate()
    cfg = tg.parse_policy_dict(pol)
    assert cfg.read_only is True
    assert tg.check_read_only_or_dry_run(cfg, "write_file") is not None


def test_generalizer_never_widens_forbidden_dirs_or_sensitive_siblings(tmp_path: Path) -> None:
    assert is_forbidden_generalize_dir("/") is True
    assert is_forbidden_generalize_dir("/etc") is True
    assert is_forbidden_generalize_dir("/tmp") is True
    assert is_forbidden_generalize_dir(os.path.expanduser("~")) is True
    assert is_forbidden_generalize_dir(os.path.expanduser("~/.ssh")) is True

    # Directory has 3 benign .json files AND a secrets.json on disk -> MUST refuse *.json!
    cfg_dir = tmp_path / "cfg"
    cfg_dir.mkdir()
    for n in ("a.json", "b.json", "c.json", "secrets.json"):
        (cfg_dir / n).write_text("{}", encoding="utf-8")

    observed = [str(cfg_dir / n) for n in ("a.json", "b.json", "c.json")]
    rules = generalize_paths(observed, workspace=str(tmp_path), min_siblings=3, check_disk_blast_radius=True)
    assert all(not r.is_glob for r in rules)
    assert all("secrets.json" in r.blocked_generalization_reason for r in rules)
    assert sorted(r.pattern for r in rules) == ["cfg/a.json", "cfg/b.json", "cfg/c.json"]

    # Clean directory without sensitive files -> safely generalizes to clean/*.json
    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    for n in ("a.json", "b.json", "c.json", "d.json"):
        (clean_dir / n).write_text("{}", encoding="utf-8")
    rules_clean = generalize_paths(
        [str(clean_dir / n) for n in ("a.json", "b.json", "c.json")],
        workspace=str(tmp_path),
        min_siblings=3,
        check_disk_blast_radius=True,
    )
    assert len(rules_clean) == 1
    assert rules_clean[0].is_glob is True
    assert rules_clean[0].pattern == "clean/*.json"
    assert rules_clean[0].disk_matches == 4
    assert rules_clean[0].widening_factor == pytest.approx(4 / 3, rel=0.02)


def test_allowed_roots_never_includes_root_or_home(tmp_path: Path) -> None:
    roots = compute_safe_allowed_roots(
        ["/etc/hosts", os.path.expanduser("~/.ssh/id_rsa"), str(tmp_path / "proj" / "a.py")],
        workspace=str(tmp_path / "proj"),
    )
    assert "/" not in roots
    assert os.path.expanduser("~") not in roots
    assert "/etc" not in roots
    assert str(tmp_path / "proj") in roots


def test_strace_parser_comprehensive() -> None:
    sample_lines = [
        '101 openat(AT_FDCWD, "/workspace/app/main.py", O_RDONLY|O_CLOEXEC) = 3',
        '101 openat(AT_FDCWD, "/workspace/app/missing.py", O_RDONLY) = -1 ENOENT (No such file or directory)',
        '101 open("/workspace/app/out.txt", O_WRONLY|O_CREAT|O_TRUNC, 0666) = 4',
        '101 unlinkat(AT_FDCWD, "/workspace/app/old.tmp", 0) = 0',
        '101 renameat2(AT_FDCWD, "/workspace/app/a.txt", AT_FDCWD, "/workspace/app/b.txt", 0) = 0',
        '101 connect(5, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("93.184.216.34")}, 16) = -1 EINPROGRESS (Operation now in progress)',
        '101 connect(6, {sa_family=AF_INET6, sin6_port=htons(8443), inet_pton(AF_INET6, "2001:db8::1", &sin6_addr)}, 28) = 0',
        '101 connect(7, {sa_family=AF_UNIX, sun_path="/var/run/docker.sock"}, 23) = 0',
        '101 execve("/usr/bin/git", ["git", "status"], 0x7fff /* 20 vars */) = 0',
        '101 openat(AT_FDCWD, "/usr/lib/x86_64-linux-gnu/libc.so.6", O_RDONLY) = 3',
        '+++ exited with 0 +++',
    ]
    events = parse_strace_lines(sample_lines, cwd="/workspace/app")
    kinds = [(e.kind, e.target) for e in events]
    assert ("file_read", "/workspace/app/main.py") in kinds
    assert ("file_read", "/workspace/app/missing.py") not in kinds
    assert ("file_write", "/workspace/app/out.txt") in kinds
    assert ("file_delete", "/workspace/app/old.tmp") in kinds
    assert ("file_write", "/workspace/app/a.txt") in kinds
    assert ("file_write", "/workspace/app/b.txt") in kinds
    assert ("net_connect", "93.184.216.34:443") in kinds
    assert ("net_connect", "[2001:db8::1]:8443") in kinds
    assert ("net_connect", "unix:/var/run/docker.sock") in kinds
    assert ("subprocess", "/usr/bin/git") in kinds
    # libc.so.6 filtered as system noise
    assert all("libc.so" not in e.target for e in events)


def test_cli_record_policy_inspect_run(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    ws = tmp_path / "cli_ws"
    ws.mkdir()
    (ws / "hello.txt").write_text("world", encoding="utf-8")
    trace_file = tmp_path / "t.jsonl"
    pol_file = tmp_path / "p.json"

    rc = cli_main([
        "record", "-o", str(trace_file), "--cwd", str(ws), "--",
        sys.executable, "-c", "open('hello.txt').read()",
    ])
    assert rc == 0
    assert trace_file.exists()

    rc2 = cli_main(["inspect", str(trace_file)])
    assert rc2 == 0

    rc3 = cli_main(["policy", str(trace_file), "-o", str(pol_file), "--workspace", str(ws)])
    assert rc3 == 0
    pol = json.loads(pol_file.read_text(encoding="utf-8"))
    assert "hello.txt" in pol["permscope"]["files"]["read"]

    pol2_file = tmp_path / "p2.json"
    rc4 = cli_main([
        "run", "-o", str(pol2_file), "--cwd", str(ws), "--",
        sys.executable, "-c", "open('hello.txt').read()",
    ])
    assert rc4 == 0
    assert pol2_file.exists()
