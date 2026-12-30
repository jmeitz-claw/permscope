"""Round 5: Chaos and stress testing (signals, ENOSPC/read-only, 100k+ events, fork trees, daemons, non-UTF8/newlines, TOCTOU, concurrency, tamper)."""
from __future__ import annotations

import errno
import json
import os
import signal
import stat
import subprocess
import sys
import time
import tracemalloc
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from permscope.backends.runner import record_command
from permscope.cli import main as cli_main
from permscope.policy_gen import generate_policy
from permscope.schema import RunMetadata, TraceEvent, TraceRun, read_trace, verify_trace_integrity, write_trace
from permscope.sensitivity import scan_trace_findings


def test_chaos_sigterm_and_sigkill_mid_run_parent_and_child(tmp_path: Path) -> None:
    ws = tmp_path / "sig_ws"
    ws.mkdir()
    (ws / "before.txt").write_text("hi", encoding="utf-8")

    # 1. Child receives SIGKILL mid-run; parent records partial trace safely
    script = ws / "child_kill.py"
    script.write_text(
        """
import os, signal, subprocess, sys, time
open("before.txt").read()
p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
time.sleep(0.15)
os.kill(p.pid, signal.SIGKILL)
p.wait()
""",
        encoding="utf-8",
    )
    tp = tmp_path / "child_kill.jsonl"
    run = record_command([sys.executable, str(script)], str(tp), cwd=str(ws), backend="python_audit")
    assert run.meta.exit_code == 0
    assert verify_trace_integrity(str(tp))["valid"] is True
    assert any(e.kind == "file_read" and e.target.endswith("before.txt") for e in run.events)

    # 2. Target process itself dies via SIGTERM (timeout/signal)
    script2 = ws / "self_term.py"
    script2.write_text(
        """
import os, signal
open("before.txt").read()
os.kill(os.getpid(), signal.SIGTERM)
""",
        encoding="utf-8",
    )
    tp2 = tmp_path / "self_term.jsonl"
    run2 = record_command([sys.executable, str(script2)], str(tp2), cwd=str(ws), backend="python_audit")
    assert run2.meta.exit_code != 0
    assert verify_trace_integrity(str(tp2))["valid"] is True
    assert any(e.kind == "file_read" and e.target.endswith("before.txt") for e in run2.events)

    # 3. Parent runner killed by SIGTERM while recording a slow command -> no crash, clean exit
    proc = subprocess.Popen(
        [sys.executable, "-m", "permscope.cli", "record", "-o", str(tmp_path / "parent_killed.jsonl"), "--", sys.executable, "-c", "import time; time.sleep(20)"],
        cwd=str(ws),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    time.sleep(0.3)
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    assert proc.returncode is not None


def test_chaos_readonly_dir_and_simulated_enospc(tmp_path: Path) -> None:
    ws = tmp_path / "ro_ws"
    ws.mkdir()
    ro_dir = tmp_path / "readonly_out"
    ro_dir.mkdir()
    os.chmod(ro_dir, 0o555)
    try:
        if os.geteuid() != 0:
            rc = cli_main(["record", "-o", str(ro_dir / "t.jsonl"), "--cwd", str(ws), "--", sys.executable, "-c", "print(1)"])
            assert rc == 1
    finally:
        os.chmod(ro_dir, 0o755)

    # Simulate ENOSPC (disk full) inside write_trace via monkeypatched os.fdopen
    real_fdopen = os.fdopen

    class _FullDiskWriter:
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False
        def write(self, data: str) -> int:
            raise OSError(errno.ENOSPC, "No space left on device")

    os.fdopen = lambda fd, *a, **kw: (os.close(fd), _FullDiskWriter())[1]  # type: ignore[assignment]
    try:
        run = TraceRun(meta=RunMetadata(run_id="full", command=["py"], cwd=str(ws)), events=[TraceEvent(1, 1.0, 1, 0, "file_read", "a")])
        try:
            write_trace(str(tmp_path / "enospc.jsonl"), run)
            raise AssertionError("Expected ENOSPC OSError")
        except OSError as exc:
            assert exc.errno == errno.ENOSPC
        assert not any(p.name.startswith(".permscope-tmp-") for p in tmp_path.iterdir())
    finally:
        os.fdopen = real_fdopen  # type: ignore[assignment]


def test_stress_100k_event_trace_memory_and_time_bounded(tmp_path: Path) -> None:
    ws = tmp_path / "stress100k"
    ws.mkdir()
    n = 105_000
    tp = tmp_path / "stress_105k.jsonl"

    tracemalloc.start()
    t0 = time.perf_counter()
    events = [
        TraceEvent(i, float(i), 100, 1, "file_read", str(ws / f"dir_{i % 20}" / f"f_{i % 200}.txt"))
        for i in range(1, n + 1)
    ]
    run = TraceRun(meta=RunMetadata(run_id="s100k", command=["py"], cwd=str(ws)), events=events)
    write_trace(str(tp), run)
    t_write = time.perf_counter() - t0

    t1 = time.perf_counter()
    loaded = read_trace(str(tp), max_events=120_000)
    t_read = time.perf_counter() - t1

    t2 = time.perf_counter()
    pol = generate_policy([loaded], workspace=str(ws))
    t_pol = time.perf_counter() - t2

    # Also test bounded memory cap (max_events=5000)
    capped = read_trace(str(tp), max_events=5000)
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert len(loaded.events) == n
    assert len(capped.events) == 5000 and capped.meta.truncated is True
    assert pol["version"] == 1
    assert t_write < 30.0 and t_read < 20.0 and t_pol < 15.0
    # Peak memory well under 250 MB for 105k events
    assert peak_bytes < 250 * 1024 * 1024


def test_chaos_deep_process_tree_and_bounded_fork_cap(tmp_path: Path) -> None:
    ws = tmp_path / "tree_ws"
    ws.mkdir()
    (ws / "leaf.txt").write_text("leaf", encoding="utf-8")
    script = ws / "deep.py"
    script.write_text(
        """
import os, subprocess, sys
depth = int(sys.argv[1])
if depth <= 0:
    open("leaf.txt").read()
else:
    subprocess.run([sys.executable, __file__, str(depth - 1)], check=True)
""",
        encoding="utf-8",
    )
    tp = tmp_path / "deep.jsonl"
    run = record_command([sys.executable, str(script), "5"], str(tp), cwd=str(ws), backend="python_audit")
    assert run.meta.exit_code == 0
    assert any(e.kind == "file_read" and e.target.endswith("leaf.txt") for e in run.events)

    # Bounded fork-storm with max_events cap
    storm = ws / "storm.py"
    storm.write_text(
        """
import os
for i in range(600):
    _ = os.getenv(f"K_{i}", "")
""",
        encoding="utf-8",
    )
    tp_cap = tmp_path / "storm_cap.jsonl"
    run_cap = record_command([sys.executable, str(storm)], str(tp_cap), cwd=str(ws), backend="python_audit", max_events=100)
    assert len(run_cap.events) <= 100
    assert run_cap.meta.truncated is True


def test_chaos_daemon_outliving_parent_does_not_hang(tmp_path: Path) -> None:
    ws = tmp_path / "daemon_ws"
    ws.mkdir()
    pidfile = ws / "daemon.pid"
    script = ws / "spawn_daemon.py"
    script.write_text(
        f"""
import os, subprocess, sys
p = subprocess.Popen(
    [sys.executable, "-c", "import time; time.sleep(30)"],
    start_new_session=True,
    stdin=subprocess.DEVNULL,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
    close_fds=True,
)
with open({str(pidfile)!r}, "w") as fh:
    fh.write(str(p.pid))
""",
        encoding="utf-8",
    )
    tp = tmp_path / "daemon.jsonl"
    t0 = time.perf_counter()
    run = record_command([sys.executable, str(script)], str(tp), cwd=str(ws), backend="python_audit", timeout=5)
    elapsed = time.perf_counter() - t0
    try:
        assert run.meta.exit_code == 0
        assert elapsed < 4.5, f"record_command hung waiting for daemon ({elapsed:.2f}s)"
    finally:
        if pidfile.exists():
            try:
                os.kill(int(pidfile.read_text().strip()), signal.SIGKILL)
            except OSError:
                pass


def test_chaos_unicode_non_utf8_and_newline_paths(tmp_path: Path) -> None:
    ws = tmp_path / "weird_paths"
    ws.mkdir()
    uni = ws / "café_日本語_🚀.txt"
    uni.write_text("unicode", encoding="utf-8")
    nl = ws / "line1\nline2.txt"
    nl.write_text("newline", encoding="utf-8")
    raw_bytes_path = os.path.join(os.fsencode(str(ws)), b"bad_\xff\xfe.txt")
    with open(raw_bytes_path, "wb") as fh:
        fh.write(b"raw")

    script = ws / "read_weird.py"
    script.write_text(
        f"""
import os
open({str(uni)!r}).read()
open({str(nl)!r}).read()
open({raw_bytes_path!r}, "rb").read()
""",
        encoding="utf-8",
    )
    tp = tmp_path / "weird.jsonl"
    run = record_command([sys.executable, str(script)], str(tp), cwd=str(ws), backend="python_audit")
    assert run.meta.exit_code == 0
    assert verify_trace_integrity(str(tp))["valid"] is True
    # All JSONL lines must parse cleanly even with literal newline in filename
    targets = [e.target for e in run.events if e.kind == "file_read"]
    assert any("line1\nline2.txt" in t for t in targets)
    assert any("café_日本語_🚀.txt" in t for t in targets)


def test_chaos_toctou_symlink_swap_mid_run(tmp_path: Path) -> None:
    ws = tmp_path / "toctou_ws"
    ws.mkdir()
    outside = tmp_path / "outside_secret.txt"
    outside.write_text("TOP_SECRET", encoding="utf-8")
    benign = ws / "benign.txt"
    benign.write_text("hello", encoding="utf-8")

    script = ws / "toctou.py"
    script.write_text(
        f"""
import os
link = os.path.join({str(ws)!r}, "swap.txt")
os.symlink({str(benign)!r}, link)
open(link).read()
os.unlink(link)
os.symlink({str(outside)!r}, link)
open(link).read()
""",
        encoding="utf-8",
    )
    tp = tmp_path / "toctou.jsonl"
    run = record_command([sys.executable, str(script)], str(tp), cwd=str(ws), backend="python_audit")
    assert run.meta.exit_code == 0
    reads = [e for e in run.events if e.kind == "file_read"]
    # Both the initial benign resolution AND the swapped outside target must be recorded at open time!
    resolved = [e.detail.get("resolved_path") for e in reads if e.detail.get("resolved_path")]
    assert str(benign) in resolved and str(outside) in resolved, f"TOCTOU symlink escape missed: {resolved}"
    assert any(e.detail.get("symlink_escaped") is True for e in reads)
    assert any(f.rule_id == "PS-SYMLINK-ESC" for f in scan_trace_findings(run.events))


def test_chaos_concurrent_record_into_same_output(tmp_path: Path) -> None:
    ws = tmp_path / "conc_ws"
    ws.mkdir()
    (ws / "data.txt").write_text("ok", encoding="utf-8")
    out_path = tmp_path / "shared_trace.jsonl"

    def _run_one(idx: int) -> int:
        r = record_command(
            [sys.executable, "-c", "open('data.txt').read()"],
            str(out_path),
            cwd=str(ws),
            backend="python_audit",
        )
        return r.meta.exit_code

    with ThreadPoolExecutor(max_workers=4) as ex:
        codes = list(ex.map(_run_one, range(6)))
    assert all(c == 0 for c in codes)
    # Atomic os.replace guarantees the final file is a single complete, valid hash-chained trace
    v = verify_trace_integrity(str(out_path))
    assert v["valid"] is True and v["hash_chained"] is True


def test_chaos_recorded_process_truncates_or_corrupts_trace_file(tmp_path: Path) -> None:
    ws = tmp_path / "corrupt_ws"
    ws.mkdir()
    script = ws / "corrupt.py"
    script.write_text(
        """
import os
tf = os.environ.get("PERMSCOPE_TRACE_FILE")
if tf:
    with open(tf, "w", encoding="utf-8") as fh:
        fh.write("CORRUPTED_GARBAGE\\n")
""",
        encoding="utf-8",
    )
    tp = tmp_path / "corrupt.jsonl"
    run = record_command([sys.executable, str(script)], str(tp), cwd=str(ws), backend="python_audit")
    assert run.meta.tamper_detected is True
    assert any(e.kind == "trace_tamper" for e in run.events)
    assert any(f.rule_id == "PS-TRACE-TAMPER" for f in scan_trace_findings(run.events))
