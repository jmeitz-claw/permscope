"""Lite-clean property-based policy safety fuzzing & core unit tests (zero Pro imports)."""
from __future__ import annotations

import fnmatch
import os
import random
import sys
from pathlib import Path
from unittest import mock

import pytest

from permscope.backends import _hook_runtime as hr
from permscope.backends.runner import _looks_like_python_command, record_command
from permscope.backends.strace_backend import _is_strace_noise, parse_strace_lines
from permscope.generalizer import (
    _inspect_disk_glob,
    compute_safe_allowed_roots,
    generalize_paths,
    is_ephemeral_path,
    is_forbidden_generalize_dir,
)
from permscope.policy_gen import _extract_hostname_only, _normalize_host, generate_policy, load_policy_json, write_policy
from permscope.schema import RunMetadata, TraceEvent, TraceRun, canonicalize_macos_alias, make_display_path, normalize_path
from permscope.sensitivity import classify_secret_value, is_sensitive_env, is_sensitive_host, is_sensitive_path, shannon_entropy

TOOLGATE_PATH = "/workspace/lite-publish-2026-12-30/stage/toolgate-paid"
if TOOLGATE_PATH not in sys.path and os.path.isdir(TOOLGATE_PATH):
    sys.path.insert(0, TOOLGATE_PATH)


SENSITIVE_FILENAMES = [
    ".env", ".env.local", "secrets.json", "credentials.yaml",
    "server.key", "private.pem", "id_rsa", ".netrc", ".pypirc",
]
BENIGN_EXTS = [".py", ".json", ".yaml", ".txt", ".md", ".csv", ".toml"]


@pytest.mark.parametrize("seed", list(range(1, 21)))
def test_lite_property_generalizer_never_sweeps_untouched_sensitive_file(tmp_path: Path, seed: int) -> None:
    rng = random.Random(3000 + seed)
    ws = tmp_path / f"lws_{seed}"
    ws.mkdir()
    untouched = []
    observed = []
    for d_idx in range(rng.randint(2, 4)):
        sub = ws / f"d_{d_idx}"
        sub.mkdir()
        ext = rng.choice(BENIGN_EXTS)
        for f_idx in range(rng.randint(3, 5)):
            fp = sub / f"f_{f_idx}{ext}"
            fp.write_text("ok", encoding="utf-8")
            observed.append(str(fp))
        sf = sub / rng.choice(SENSITIVE_FILENAMES)
        sf.write_text("SECRET", encoding="utf-8")
        untouched.append(sf)

    rules = generalize_paths(observed, workspace=str(ws), min_siblings=3, check_disk_blast_radius=True)
    for sf in untouched:
        disp, _ = make_display_path(str(sf), str(ws))
        for r in rules:
            assert not fnmatch.fnmatch(disp, r.pattern)


@pytest.mark.parametrize("seed", list(range(1, 21)))
def test_lite_property_policy_roundtrips_real_toolgate(tmp_path: Path, seed: int) -> None:
    from tool_gate import policy as tg_policy  # type: ignore[import-not-found]

    rng = random.Random(4000 + seed)
    ws = tmp_path / f"tg_{seed}"
    ws.mkdir()
    files = []
    events = []
    for i in range(rng.randint(2, 6)):
        fp = ws / f"m_{i}.py"
        fp.write_text("x = 1\n", encoding="utf-8")
        files.append(str(fp))
        events.append(TraceEvent(i + 1, float(i + 1), 1, 0, "file_read", str(fp)))
    run = TraceRun(meta=RunMetadata(run_id=f"l{seed}", cwd=str(ws)), events=events)
    pol = generate_policy([run], workspace=str(ws), include_pro_metadata=False, edition="lite")
    pol_path = tmp_path / f"p_{seed}.json"
    write_policy(str(pol_path), pol)
    cfg = tg_policy.load_policy(str(pol_path))
    assert cfg.default_action == "deny"
    assert tg_policy.check_arguments(cfg, "read_file", {"path": files[0]}) == []
    assert len(tg_policy.check_arguments(cfg, "read_file", {"path": "/etc/passwd"})) > 0


@pytest.mark.parametrize("host_in,expected", [
    ("https://API.Example.com/v1", "api.example.com:443"),
    ("http://example.com/x", "example.com:80"),
    ("http://example.com:8080/x", "example.com:8080"),
    ("unix:/var/run/app.sock", "unix:/var/run/app.sock"),
    ("", ""),
])
def test_lite_normalize_host_variants(host_in: str, expected: str) -> None:
    assert _normalize_host(host_in) == expected


@pytest.mark.parametrize("val,expected_host", [
    ("[2001:db8::1]:443", "2001:db8::1"),
    ("api.github.com:443", "api.github.com"),
    ("api.github.com", "api.github.com"),
    ("unix:/tmp/s", ""),
])
def test_lite_extract_hostname_variants(val: str, expected_host: str) -> None:
    assert _extract_hostname_only(val) == expected_host


def test_lite_core_helpers_coverage(tmp_path: Path) -> None:
    assert hr._is_noise_path("/dev/null") is True
    assert hr._is_write_mode("w", 0) is True
    assert hr._looks_like_secret_val("sk-1234567890")[0] is True
    assert _looks_like_python_command(["python3", "a.py"]) is True
    assert _looks_like_python_command([str(tmp_path)]) is False
    assert _is_strace_noise("/app/mod.pyc") is True
    assert _inspect_disk_glob(str(tmp_path / "nope"), "*.py") == (None, None)
    assert shannon_entropy("") == 0.0
    assert classify_secret_value("short") == (False, "")
    assert is_sensitive_host("[fd00:ec2::254]:80") is not None
    assert canonicalize_macos_alias("/private/tmp/x") == "/tmp/x"
    assert normalize_path("a.py", cwd="/ws") == "/ws/a.py"
    assert is_ephemeral_path("/tmp/tmpabcdef/x.txt") is True
    assert is_forbidden_generalize_dir("/var/tmp") is True
    assert compute_safe_allowed_roots([], workspace="/") == []
    bad = tmp_path / "bad.json"
    bad.write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError):
        load_policy_json(str(bad))
