"""Tests specific to PermScope Lite edition separation and standalone operation."""
from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path

import pytest

import permscope
from permscope.cli import build_parser, main as cli_main
from permscope.policy_gen import generate_policy
from permscope.schema import RunMetadata, TraceEvent, TraceRun


def test_lite_edition_marker_and_no_pro_modules() -> None:
    assert permscope.EDITION == "lite"
    for mod_name in ("permscope.union", "permscope.replay", "permscope.drift", "permscope.reports", "permscope.coverage"):
        with pytest.raises(ModuleNotFoundError):
            importlib.import_module(mod_name)


def test_lite_cli_excludes_pro_subcommands() -> None:
    parser = build_parser()
    sub_actions = [a for a in parser._actions if hasattr(a, "choices") and isinstance(a.choices, dict)]
    choices = set(sub_actions[0].choices.keys())
    assert {"record", "policy", "run", "inspect", "verify", "version"}.issubset(choices)
    for pro_cmd in ("union", "replay", "diff", "audit", "report", "coverage", "explain"):
        assert pro_cmd not in choices


def test_lite_cli_end_to_end_run(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "hello.txt").write_text("hi", encoding="utf-8")
    pol_path = tmp_path / "policy.json"
    rc = cli_main([
        "run", "-o", str(pol_path), "--cwd", str(ws), "--",
        sys.executable, "-c", "open('hello.txt').read()",
    ])
    assert rc == 0
    pol = json.loads(pol_path.read_text(encoding="utf-8"))
    assert "permscope-lite/" in pol["permscope"]["generator"]
    assert "hello.txt" in pol["permscope"]["files"]["read"]
    assert "evidence" not in pol["permscope"]
