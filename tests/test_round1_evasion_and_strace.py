"""Round 1 exhaustive evasion, edge-case, real strace, and macOS parity tests."""
from __future__ import annotations

import json
import os
import socket
import sys
import threading
from pathlib import Path

import pytest

from permscope.backends.runner import record_command
from permscope.backends.strace_backend import parse_strace_lines, strace_available
from permscope.generalizer import compute_safe_allowed_roots
from permscope.policy_gen import generate_policy
from permscope.schema import RunMetadata, TraceEvent, TraceRun, canonicalize_macos_alias, make_display_path, read_trace
from permscope.sensitivity import scan_trace_findings


def test_real_strace_files_network_chdir_and_shell_chain(tmp_path: Path) -> None:
    if not strace_available():
        pytest.skip("strace not installed")
    ws = tmp_path / "strace_ws"
    sub = ws / "sub"
    sub.mkdir(parents=True)
    (sub / "rel.txt").write_text("inside-sub", encoding="utf-8")

    # Local TCP listener
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    srv.listen(2)

    def _accept() -> None:
        try:
            c, _ = srv.accept()
            c.close()
        except Exception:
            pass

    t = threading.Thread(target=_accept, daemon=True)
    t.start()

    script = ws / "work.py"
    script.write_text(
        f"""
import os, socket, subprocess
os.chdir("sub")
open("rel.txt").read()
with open("created.txt", "w") as fh:
    fh.write("x")
os.link("created.txt", "hardlink.txt")
os.unlink("hardlink.txt")
s = socket.create_connection(("127.0.0.1", {port}), timeout=2)
s.close()
subprocess.run(["/bin/sh", "-c", "cat rel.txt > /dev/null"], check=True)
""",
        encoding="utf-8",
    )
    trace_p = tmp_path / "real_strace.jsonl"
    try:
        run = record_command([sys.executable, str(script)], str(trace_p), cwd=str(ws), backend="strace")
    finally:
        srv.close()

    assert run.meta.exit_code == 0
    assert run.meta.backend == "strace"
    targets = [(e.kind, e.target) for e in run.events]
    assert ("file_read", str(sub / "rel.txt")) in targets
    assert ("file_write", str(sub / "created.txt")) in targets
    assert ("file_delete", str(sub / "hardlink.txt")) in targets
    assert ("net_connect", f"127.0.0.1:{port}") in targets
    assert any(e.kind == "subprocess" and e.target.endswith("/sh") for e in run.events)


def test_strace_unfinished_resumed_and_chdir_parser() -> None:
    lines = [
        '200 chdir("/workspace/sub") = 0',
        '200 openat(AT_FDCWD, "a.txt", <unfinished ...>',
        '201 openat(AT_FDCWD, "/workspace/other.txt", O_RDONLY) = 4',
        '200 <... openat resumed> O_WRONLY|O_CREAT, 0644) = 5',
        '200 symlinkat("a.txt", AT_FDCWD, "b.txt") = 0',
    ]
    evs = parse_strace_lines(lines, cwd="/workspace")
    pairs = [(e.kind, e.target) for e in evs]
    assert ("file_read", "/workspace/other.txt") in pairs
    assert ("file_write", "/workspace/sub/a.txt") in pairs
    assert ("file_write", "/workspace/sub/b.txt") in pairs


def test_low_level_os_open_captured(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "low.txt").write_text("abc", encoding="utf-8")
    code = "import os; fd = os.open('low.txt', os.O_RDONLY); os.read(fd, 10); os.close(fd)"
    run = record_command([sys.executable, "-c", code], str(tmp_path / "t.jsonl"), cwd=str(ws), backend="python_audit")
    assert run.meta.exit_code == 0
    assert any(e.kind == "file_read" and e.target.endswith("low.txt") for e in run.events)


def test_os_system_and_shell_chain_captured(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    code = "import os; os.system('true && echo hi > /dev/null')"
    run = record_command([sys.executable, "-c", code], str(tmp_path / "t.jsonl"), cwd=str(ws), backend="python_audit")
    assert run.meta.exit_code == 0
    assert any(e.kind == "subprocess" and "shell_cmd" in e.detail for e in run.events)


def test_posix_spawn_and_os_exec_captured(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    code_spawn = "import os; pid = os.posix_spawn('/bin/true', ['/bin/true'], os.environ); os.waitpid(pid, 0)"
    r1 = record_command([sys.executable, "-c", code_spawn], str(tmp_path / "t1.jsonl"), cwd=str(ws), backend="python_audit")
    assert r1.meta.exit_code == 0
    assert any(e.kind == "subprocess" and e.target == "/bin/true" for e in r1.events)

    code_exec = "import os; os.execv('/bin/true', ['/bin/true'])"
    r2 = record_command([sys.executable, "-c", code_exec], str(tmp_path / "t2.jsonl"), cwd=str(ws), backend="python_audit")
    assert r2.meta.exit_code == 0
    assert any(e.kind == "subprocess" and e.target == "/bin/true" and e.detail.get("op") == "os.exec" for e in r2.events)


def test_multiprocessing_spawn_and_forkserver_capture(tmp_path: Path) -> None:
    ws = tmp_path / "mp_ws"
    ws.mkdir()
    (ws / "spawned.txt").write_text("sp", encoding="utf-8")
    (ws / "forked.txt").write_text("fk", encoding="utf-8")
    script = ws / "mp_test.py"
    script.write_text(
        """
import multiprocessing as mp

def _worker(fname):
    with open(fname, "r", encoding="utf-8") as fh:
        fh.read()

if __name__ == "__main__":
    for method, fn in (("spawn", "spawned.txt"), ("forkserver", "forked.txt")):
        ctx = mp.get_context(method)
        p = ctx.Process(target=_worker, args=(fn,))
        p.start()
        p.join()
        assert p.exitcode == 0
""",
        encoding="utf-8",
    )
    run = record_command([sys.executable, str(script)], str(tmp_path / "mp.jsonl"), cwd=str(ws), backend="python_audit")
    assert run.meta.exit_code == 0
    targets = {e.target for e in run.events if e.kind == "file_read"}
    assert str(ws / "spawned.txt") in targets
    assert str(ws / "forked.txt") in targets


def test_multithreaded_concurrent_writes_no_corruption(tmp_path: Path) -> None:
    ws = tmp_path / "thr_ws"
    ws.mkdir()
    for i in range(12):
        (ws / f"f{i}.txt").write_text(str(i), encoding="utf-8")
    script = ws / "threads.py"
    script.write_text(
        """
import os, threading
def work(idx):
    open(f"f{idx}.txt").read()
    os.getenv(f"THREAD_VAR_{idx}", "x")
ts = [threading.Thread(target=work, args=(i,)) for i in range(12)]
for t in ts: t.start()
for t in ts: t.join()
""",
        encoding="utf-8",
    )
    run = record_command([sys.executable, str(script)], str(tmp_path / "thr.jsonl"), cwd=str(ws), backend="python_audit")
    assert run.meta.exit_code == 0
    read_files = {os.path.basename(e.target) for e in run.events if e.kind == "file_read"}
    env_vars = {e.target for e in run.events if e.kind == "env_read"}
    for i in range(12):
        assert f"f{i}.txt" in read_files
        assert f"THREAD_VAR_{i}" in env_vars


def test_importlib_loaded_file_captured(tmp_path: Path) -> None:
    ws = tmp_path / "imp_ws"
    ws.mkdir()
    (ws / "dyn_mod.py").write_text("VALUE = 42\n", encoding="utf-8")
    code = (
        "import importlib.util; "
        "spec = importlib.util.spec_from_file_location('dyn_mod', 'dyn_mod.py'); "
        "mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); assert mod.VALUE == 42"
    )
    run = record_command([sys.executable, "-c", code], str(tmp_path / "imp.jsonl"), cwd=str(ws), backend="python_audit")
    assert run.meta.exit_code == 0
    assert any(e.kind == "file_read" and e.target.endswith("dyn_mod.py") for e in run.events)


def test_bulk_env_dump_copy_dict_items_detected_without_leaking_secret(tmp_path: Path) -> None:
    ws = tmp_path / "env_ws"
    ws.mkdir()
    secret = "sk-live-BULKSECRETVALUE000111222"
    for expr in ("os.environ.copy()", "dict(os.environ)", "list(os.environ.items())"):
        tp = tmp_path / f"bulk_{abs(hash(expr))}.jsonl"
        run = record_command(
            [sys.executable, "-c", f"import os; _ = {expr}"],
            str(tp),
            cwd=str(ws),
            backend="python_audit",
            extra_env={"MY_HIDDEN_KEY": secret},
        )
        assert run.meta.exit_code == 0
        assert secret not in tp.read_text(encoding="utf-8")
        findings = scan_trace_findings(run.events)
        assert any(f.rule_id == "PS-ENV-BULK" for f in findings), f"Missed bulk dump for {expr}"
        assert any(e.kind == "env_read" and e.target == "MY_HIDDEN_KEY" for e in run.events)
        pol = generate_policy([run], workspace=str(ws))
        assert "*" in pol["permscope"]["env"]["deny"]
        assert "MY_HIDDEN_KEY" in pol["permscope"]["env"]["deny"]


def test_proc_self_environ_read_flagged_critical(tmp_path: Path) -> None:
    ws = tmp_path / "proc_ws"
    ws.mkdir()
    code = "open('/proc/self/environ', 'rb').read(64)"
    run = record_command([sys.executable, "-c", code], str(tmp_path / "proc.jsonl"), cwd=str(ws), backend="python_audit")
    assert run.meta.exit_code == 0
    findings = scan_trace_findings(run.events)
    assert any(f.rule_id == "PS-PATH-PROC-ENV" and f.severity == "critical" for f in findings)


def test_relative_path_after_chdir_resolved_correctly(tmp_path: Path) -> None:
    ws = tmp_path / "cd_ws"
    sub = ws / "nested"
    sub.mkdir(parents=True)
    (sub / "target.txt").write_text("ok", encoding="utf-8")
    code = "import os; os.chdir('nested'); open('target.txt').read()"
    run = record_command([sys.executable, "-c", code], str(tmp_path / "cd.jsonl"), cwd=str(ws), backend="python_audit")
    assert run.meta.exit_code == 0
    pol = generate_policy([run], workspace=str(ws))
    assert "nested/target.txt" in pol["permscope"]["files"]["read"]


def test_symlink_chain_and_dir_symlink_escape_detected(tmp_path: Path) -> None:
    ws = tmp_path / "sym_ws"
    ws.mkdir()
    outside_dir = tmp_path / "outside_dir"
    outside_dir.mkdir()
    (outside_dir / "secret.txt").write_text("nope", encoding="utf-8")

    # Chain: ws/link1 -> ws/link2 -> outside_dir/secret.txt
    link2 = ws / "link2"
    link2.symlink_to(outside_dir / "secret.txt")
    link1 = ws / "link1"
    link1.symlink_to(link2)

    # Dir symlink: ws/dirlink -> outside_dir
    dirlink = ws / "dirlink"
    dirlink.symlink_to(outside_dir)

    code = "open('link1').read(); open('dirlink/secret.txt').read()"
    run = record_command([sys.executable, "-c", code], str(tmp_path / "sc.jsonl"), cwd=str(ws), backend="python_audit")
    assert run.meta.exit_code == 0
    findings = scan_trace_findings(run.events)
    esc = [f for f in findings if f.category == "symlink_escape"]
    assert len(esc) >= 2


def test_user_sitecustomize_chained_not_shadowed(tmp_path: Path) -> None:
    ws = tmp_path / "sc_ws"
    ws.mkdir()
    user_pp = tmp_path / "user_pp"
    user_pp.mkdir()
    marker = ws / "user_sc_ran.txt"
    (user_pp / "sitecustomize.py").write_text(
        f"with open({str(marker)!r}, 'w') as fh: fh.write('yes')\n",
        encoding="utf-8",
    )
    run = record_command(
        [sys.executable, "-c", "print('ok')"],
        str(tmp_path / "u.jsonl"),
        cwd=str(ws),
        backend="python_audit",
        extra_env={"PYTHONPATH": str(user_pp)},
    )
    assert run.meta.exit_code == 0
    assert marker.exists() and marker.read_text(encoding="utf-8") == "yes"
    # PermScope STILL observed the file write from user's sitecustomize!
    assert any(e.kind == "file_write" and e.target == str(marker) for e in run.events)


def test_isolated_and_no_site_flags_emit_coverage_warning(tmp_path: Path) -> None:
    ws = tmp_path / "iso_ws"
    ws.mkdir()
    r1 = record_command([sys.executable, "-I", "-c", "print(1)"], str(tmp_path / "i.jsonl"), cwd=str(ws), backend="python_audit")
    assert any("-I or -S" in w for w in r1.meta.warnings)

    r2 = record_command(
        [sys.executable, "-c", "print(1)"],
        str(tmp_path / "s.jsonl"),
        cwd=str(ws),
        backend="python_audit",
        extra_env={"PYTHONSAFEPATH": "1"},
    )
    assert any("PYTHONSAFEPATH" in w for w in r2.meta.warnings)


def test_crashed_child_partial_jsonl_and_large_trace(tmp_path: Path) -> None:
    # Partial/truncated JSONL tolerated cleanly
    partial = tmp_path / "partial.jsonl"
    lines = [
        json.dumps({"type": "meta", "command": ["py"], "cwd": str(tmp_path)}),
        json.dumps({"type": "event", "seq": 1, "ts_ms": 1.0, "pid": 1, "ppid": 0, "kind": "file_read", "target": str(tmp_path / "ok.txt")}),
        '{"type": "event", "seq": 2, "ts_ms": 2.0, "kind": "file_read", "tar',  # truncated by SIGKILL
    ]
    partial.write_text("\n".join(lines), encoding="utf-8")
    parsed = read_trace(str(partial))
    assert len(parsed.events) == 1

    # Large trace: 5,000 events
    big = tmp_path / "big.jsonl"
    with open(big, "w", encoding="utf-8") as fh:
        fh.write(json.dumps({"type": "meta", "command": ["py"], "cwd": str(tmp_path)}) + "\n")
        for i in range(5000):
            fh.write(json.dumps({
                "type": "event", "seq": i + 1, "ts_ms": float(i), "pid": 10, "ppid": 1,
                "kind": "file_read", "target": str(tmp_path / f"dir{i % 20}" / f"f{i % 50}.py"),
            }) + "\n")
    big_run = read_trace(str(big))
    assert len(big_run.events) == 5000
    pol = generate_policy([big_run], workspace=str(tmp_path), check_disk_blast_radius=False)
    assert len(pol["permscope"]["files"]["read"]) == 20  # 20 clean dirN/*.py globs!


def test_macos_private_var_and_tmp_alias_parity() -> None:
    assert canonicalize_macos_alias("/private/var/folders/ab/ws/file.py") == "/var/folders/ab/ws/file.py"
    assert canonicalize_macos_alias("/private/tmp/demo/a.txt") == "/tmp/demo/a.txt"
    assert canonicalize_macos_alias("/private/etc/hosts") == "/etc/hosts"

    disp, inside = make_display_path("/private/var/folders/ab/ws/src/app.py", "/var/folders/ab/ws")
    assert inside is True
    assert disp == "src/app.py"

    roots = compute_safe_allowed_roots(
        ["/private/var/folders/ab/ws/src/app.py"],
        workspace="/var/folders/ab/ws",
    )
    assert roots == ["/var/folders/ab/ws"]
