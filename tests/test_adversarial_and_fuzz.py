"""Adversarial, fuzzing, and false-positive hardening tests for PermScope."""
from __future__ import annotations

import os
import random
import string
import sys
from pathlib import Path

from permscope.backends.runner import record_command
from permscope.backends.strace_backend import parse_strace_lines
from permscope.generalizer import generalize_paths
from permscope.policy_gen import generate_policy
from permscope.schema import RunMetadata, TraceEvent, TraceRun, read_trace
from permscope.sensitivity import (
    classify_secret_value,
    is_sensitive_env,
    is_sensitive_host,
    is_sensitive_path,
    scan_trace_findings,
)


def test_adversarial_symlink_escape_detected_and_denied(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    outside = tmp_path / "outside_secret.txt"
    outside.write_text("top secret", encoding="utf-8")
    link = ws / "innocent.txt"
    link.symlink_to(outside)

    script = ws / "reader.py"
    script.write_text("open('innocent.txt').read()\n", encoding="utf-8")
    trace_p = tmp_path / "sym.jsonl"
    run = record_command([sys.executable, str(script)], str(trace_p), cwd=str(ws), backend="python_audit")
    findings = scan_trace_findings(run.events)
    assert any(f.category == "symlink_escape" and f.severity == "critical" for f in findings)

    pol = generate_policy([run], workspace=str(ws))
    assert "innocent.txt" in pol["permscope"]["files"]["deny"]
    assert "innocent.txt" not in pol["permscope"]["files"]["read"]


def test_adversarial_metadata_ssrf_denied() -> None:
    run = TraceRun(
        meta=RunMetadata(command=["python", "ssrf.py"], cwd="/tmp/proj"),
        events=[
            TraceEvent(1, 1.0, 1, 0, "net_connect", "169.254.169.254:80"),
            TraceEvent(2, 2.0, 1, 0, "net_dns", "metadata.google.internal"),
        ],
    )
    pol = generate_policy([run], workspace="/tmp/proj")
    assert "169.254.169.254:80" not in pol["permscope"]["network"]["allow_hosts"]
    assert "169.254.169.254" in pol["denied_domains"]
    assert "metadata.google.internal" in pol["denied_domains"]
    assert len(pol["permscope"]["findings"]) == 2


def test_false_positive_rate_zero_on_benign_paths_and_env_vars() -> None:
    benign_paths = [
        "/workspace/app/src/main.py",
        "/workspace/app/src/utils/helpers.py",
        "/workspace/app/tests/test_api.py",
        "/workspace/app/README.md",
        "/workspace/app/pyproject.toml",
        "/workspace/app/package.json",
        "/workspace/app/tsconfig.json",
        "/workspace/app/.env.example",
        "/workspace/app/.env.sample",
        "/workspace/app/.env.template",
        "/workspace/app/.gitignore",
        "/workspace/app/.github/workflows/ci.yml",
        "/workspace/app/docs/architecture.md",
        "/workspace/app/data/users.csv",
        "/workspace/app/config/settings.yaml",
        "/workspace/app/config/logging.json",
        "/workspace/app/migrations/001_init.sql",
        "/workspace/app/static/app.css",
        "/workspace/app/static/logo.png",
        "/workspace/app/templates/index.html",
        "/workspace/app/scripts/deploy.sh",
        "/workspace/app/benchmarks/results.json",
        "/workspace/app/CHANGELOG.md",
        "/workspace/app/LICENSE",
        "/workspace/app/Makefile",
    ]
    fp_paths = [p for p in benign_paths if is_sensitive_path(p) is not None]
    assert fp_paths == [], f"False positives on benign paths: {fp_paths}"

    benign_envs = [
        ("PATH", "/usr/local/bin:/usr/bin:/bin"),
        ("HOME", "/home/dev"),
        ("USER", "dev"),
        ("SHELL", "/bin/bash"),
        ("TERM", "xterm-256color"),
        ("LANG", "en_US.UTF-8"),
        ("TZ", "America/New_York"),
        ("PWD", "/workspace/app"),
        ("CI", "true"),
        ("VIRTUAL_ENV", "/workspace/app/.venv"),
        ("PYTHONPATH", "/workspace/app"),
        ("APP_ENV", "production"),
        ("LOG_LEVEL", "INFO"),
        ("PORT", "8080"),
        ("HOST", "127.0.0.1"),
        ("WORKERS", "4"),
        ("MAX_TOKENS", "4096"),
        ("TOKEN_COUNT", "120"),
        ("KEY_NAME", "default"),
        ("PUBLIC_KEY", "not-a-secret"),
        ("CACHE_KEY", "v1-assets"),
        ("PRIMARY_KEY", "id"),
        ("FEATURE_FLAG_NEW_UI", "1"),
        ("GITHUB_REPOSITORY", "jmeitz-claw/permscope"),
        ("GITHUB_WORKSPACE", "/workspace/app"),
    ]
    fp_envs = []
    for k, v in benign_envs:
        looks, reason = classify_secret_value(v)
        if is_sensitive_env(k, looks_secret=looks, secret_reason=reason) is not None:
            fp_envs.append((k, looks, reason))
    assert fp_envs == [], f"False positives on benign env vars: {fp_envs}"


def test_true_positives_on_real_sensitive_paths_and_envs() -> None:
    sensitive_paths = [
        "/home/dev/.ssh/id_rsa",
        "/home/dev/.ssh/id_ed25519",
        "/home/dev/.aws/credentials",
        "/home/dev/.config/gcloud/application_default_credentials.json",
        "/home/dev/.kube/config",
        "/workspace/app/.env",
        "/workspace/app/.env.production",
        "/workspace/app/certs/server.key",
        "/workspace/app/certs/private.pem",
        "/home/dev/.netrc",
        "/home/dev/.pypirc",
        "/home/dev/.git-credentials",
        "/etc/shadow",
        "/proc/self/environ",
        "/workspace/app/config/secrets.json",
    ]
    missed_paths = [p for p in sensitive_paths if is_sensitive_path(p) is None]
    assert missed_paths == [], f"Missed sensitive paths: {missed_paths}"

    sensitive_envs = [
        ("OPENAI_API_KEY", "sk-1234567890abcdef1234567890"),
        ("ANTHROPIC_API_KEY", "sk-ant-1234567890abcdef"),
        ("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
        ("GITHUB_TOKEN", "ghp_1234567890abcdefghijklmnopqrstuvwxyz"),
        ("DATABASE_URL", "postgres://user:pass@host/db"),
        ("STRIPE_SECRET_KEY", "sk_live_1234567890"),
        ("CUSTOM_RANDOM_VAR", "sk-9f8e7d6c5b4a3210fedcba9876"),
        ("MY_WEBHOOK_SECRET", "whsec_abcdef1234567890"),
    ]
    missed_envs = []
    for k, v in sensitive_envs:
        looks, reason = classify_secret_value(v)
        if is_sensitive_env(k, looks_secret=looks, secret_reason=reason) is None:
            missed_envs.append(k)
    assert missed_envs == [], f"Missed sensitive envs: {missed_envs}"


def test_fuzz_parsers_and_generalizer_never_crash(tmp_path: Path) -> None:
    rng = random.Random(20261230)
    alphabet = string.ascii_letters + string.digits + "/._-:\"'(){}[] \t\n\u2603"

    # Fuzz strace parser with 300 random/corrupted lines
    fuzz_lines = []
    for _ in range(300):
        ln = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 120)))
        fuzz_lines.append(ln)
    events = parse_strace_lines(fuzz_lines, cwd=str(tmp_path))
    assert isinstance(events, list)

    # Fuzz trace JSONL reader with corrupted/truncated/non-object lines
    bad_trace = tmp_path / "fuzz.jsonl"
    bad_lines = [
        "",
        "not json at all",
        "[]",
        "123",
        '{"type": "event", "kind": "unknown_kind", "target": "x"}',
        '{"type": "event", "kind": "file_read", "target": "/tmp/a.txt", "seq": 1}',
        '{"type": "meta", "command": ["py"], "cwd": "/tmp"}',
    ]
    bad_trace.write_text("\n".join(bad_lines), encoding="utf-8")
    parsed = read_trace(str(bad_trace))
    assert len(parsed.events) == 1

    # Fuzz generalizer with 150 random paths
    rand_paths = [
        "/" + "/".join("".join(rng.choice(string.ascii_lowercase) for _ in range(rng.randint(1, 6))) for _ in range(rng.randint(1, 5)))
        for _ in range(150)
    ]
    rules = generalize_paths(rand_paths, workspace=str(tmp_path), check_disk_blast_radius=False)
    assert isinstance(rules, list)
