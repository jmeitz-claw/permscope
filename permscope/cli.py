"""Command-line interface for PermScope (Lite & Pro)."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from typing import List, Optional, Sequence

from permscope import EDITION, __version__
from permscope.backends.runner import record_command
from permscope.policy_gen import generate_policy, load_policy_json, write_policy
from permscope.schema import DEFAULT_MAX_EVENTS, read_trace, verify_trace_integrity
from permscope.sensitivity import scan_trace_findings


def _strip_leading_dashdash(cmd: List[str]) -> List[str]:
    if cmd and cmd[0] == "--":
        return cmd[1:]
    return cmd


def _cmd_record(args: argparse.Namespace) -> int:
    cmd = _strip_leading_dashdash(list(args.command))
    if not cmd:
        print("permscope: error: missing command after --", file=sys.stderr)
        return 1
    run = record_command(
        command=cmd,
        trace_path=args.output,
        cwd=args.cwd,
        backend=args.backend,
        include_stdlib=args.include_stdlib,
        capture_env=not args.no_env,
        timeout=args.timeout,
        max_events=args.max_events,
    )
    if args.json:
        print(json.dumps({"trace": args.output, "meta": run.meta.to_dict(), "counts": run.counts_by_kind()}, indent=2))
    else:
        print(f"Recorded {len(run.events)} events ({run.meta.backend}, {run.meta.duration_ms:.1f} ms, exit={run.meta.exit_code}) -> {args.output}")
        counts = run.counts_by_kind()
        if counts:
            summary = ", ".join(f"{k}={v}" for k, v in sorted(counts.items()))
            print(f"  events: {summary}")
        for w in run.meta.warnings:
            print(f"  note: {w}")
    if args.strict and (run.meta.warnings or run.meta.tamper_detected or run.meta.truncated):
        print("permscope: strict mode failed due to coverage warnings, truncation, or trace tampering.", file=sys.stderr)
        return 3
    return 0


def _cmd_policy(args: argparse.Namespace) -> int:
    run = read_trace(args.trace)
    if args.strict and (run.meta.warnings or run.meta.tamper_detected or run.meta.truncated):
        print("permscope: strict mode failed due to trace coverage warnings or tampering.", file=sys.stderr)
        return 3
    policy = generate_policy(
        runs=[run],
        workspace=args.workspace or run.meta.cwd,
        min_siblings=args.min_siblings,
        enable_generalization=not args.no_generalize,
        check_disk_blast_radius=not args.no_disk_check,
        include_pro_metadata=(EDITION == "pro"),
        edition=EDITION,
        exclude_patterns=args.exclude or [],
    )
    if args.output:
        write_policy(args.output, policy)
        print(f"Wrote ToolGate-compatible policy -> {args.output}")
    else:
        print(json.dumps(policy, indent=2))
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    cmd = _strip_leading_dashdash(list(args.command))
    if not cmd:
        print("permscope: error: missing command after --", file=sys.stderr)
        return 1
    cleanup_trace = False
    trace_path = args.trace
    if not trace_path:
        fd, trace_path = tempfile.mkstemp(prefix="permscope-", suffix=".jsonl")
        os.close(fd)
        cleanup_trace = True
    try:
        run = record_command(
            command=cmd,
            trace_path=trace_path,
            cwd=args.cwd,
            backend=args.backend,
            include_stdlib=args.include_stdlib,
            capture_env=not args.no_env,
            timeout=args.timeout,
            max_events=args.max_events,
        )
        if args.strict and (run.meta.warnings or run.meta.tamper_detected or run.meta.truncated):
            print("permscope: strict mode failed due to coverage warnings or trace tampering.", file=sys.stderr)
            return 3
        policy = generate_policy(
            runs=[run],
            workspace=args.workspace or run.meta.cwd,
            min_siblings=args.min_siblings,
            enable_generalization=not args.no_generalize,
            include_pro_metadata=(EDITION == "pro"),
            edition=EDITION,
            exclude_patterns=args.exclude or [],
        )
        if args.output:
            write_policy(args.output, policy)
            print(f"Recorded {len(run.events)} events and wrote policy -> {args.output}")
        else:
            print(json.dumps(policy, indent=2))
        return 0
    finally:
        if cleanup_trace and os.path.exists(trace_path):
            try:
                os.remove(trace_path)
            except OSError:
                pass


def _cmd_inspect(args: argparse.Namespace) -> int:
    run = read_trace(args.trace)
    counts = run.counts_by_kind()
    if args.json:
        print(json.dumps({"meta": run.meta.to_dict(), "total_events": len(run.events), "counts": counts}, indent=2))
        return 0
    print(f"Trace: {args.trace}")
    print(f"  run_id:   {run.meta.run_id}")
    print(f"  command:  {' '.join(run.meta.command)}")
    print(f"  backend:  {run.meta.backend}")
    print(f"  duration: {run.meta.duration_ms:.1f} ms (exit={run.meta.exit_code})")
    print(f"  events:   {len(run.events)}")
    for k, v in sorted(counts.items()):
        print(f"    {k}: {v}")
    for w in run.meta.warnings:
        print(f"  warning:  {w}")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    res = verify_trace_integrity(args.trace)
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        status = "VALID" if res["valid"] else "TAMPERED / INVALID"
        print(f"Trace integrity: {status} (hash_chained={res['hash_chained']}, events={res['event_count']})")
        for err in res["errors"]:
            print(f"  error: {err}")
    return 0 if res["valid"] else 2
















def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="permscope",
        description=f"PermScope ({EDITION} v{__version__}): Observe real agent behavior and generate least-privilege ToolGate policies.",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_rec = sub.add_parser("record", help="Record a command run to a hash-chained JSONL trace file")
    p_rec.add_argument("-o", "--output", default="permscope-trace.jsonl", help="Output JSONL trace path")
    p_rec.add_argument("--cwd", default=None, help="Working directory")
    p_rec.add_argument("--backend", default="auto", choices=["auto", "python_audit", "strace"], help="Capture backend")
    p_rec.add_argument("--include-stdlib", action="store_true", help="Include Python stdlib/system file reads")
    p_rec.add_argument("--no-env", action="store_true", help="Disable env var read capture")
    p_rec.add_argument("--timeout", type=float, default=None, help="Command timeout in seconds")
    p_rec.add_argument("--max-events", type=int, default=DEFAULT_MAX_EVENTS, help="Cap recorded events to bound memory")
    p_rec.add_argument("--strict", action="store_true", help="Exit 3 if any coverage warning, truncation, or tampering occurs")
    p_rec.add_argument("--json", action="store_true", help="Emit JSON summary")
    p_rec.add_argument("command", nargs=argparse.REMAINDER, help="Command to execute (prefix with --)")
    p_rec.set_defaults(func=_cmd_record)

    p_pol = sub.add_parser("policy", help="Generate a ToolGate-compatible policy from a trace")
    p_pol.add_argument("trace", help="Input JSONL trace file")
    p_pol.add_argument("-o", "--output", default=None, help="Output policy JSON path (default: stdout)")
    p_pol.add_argument("--workspace", default=None, help="Workspace root directory")
    p_pol.add_argument("--min-siblings", type=int, default=3, help="Minimum sibling files before globbing")
    p_pol.add_argument("--no-generalize", action="store_true", help="Keep exact paths only")
    p_pol.add_argument("--no-disk-check", action="store_true", help="Skip on-disk blast-radius check")
    p_pol.add_argument("--exclude", action="append", default=[], help="Glob pattern to exclude noisy paths (repeatable)")
    p_pol.add_argument("--strict", action="store_true", help="Exit 3 if trace has coverage warnings or tampering")
    p_pol.set_defaults(func=_cmd_policy)

    p_run = sub.add_parser("run", help="One-shot: record a command and immediately generate a policy")
    p_run.add_argument("-o", "--output", default=None, help="Output policy JSON path (default: stdout)")
    p_run.add_argument("--trace", default=None, help="Optional path to keep the raw JSONL trace")
    p_run.add_argument("--cwd", default=None, help="Working directory")
    p_run.add_argument("--workspace", default=None, help="Workspace root directory")
    p_run.add_argument("--backend", default="auto", choices=["auto", "python_audit", "strace"])
    p_run.add_argument("--include-stdlib", action="store_true")
    p_run.add_argument("--no-env", action="store_true")
    p_run.add_argument("--min-siblings", type=int, default=3)
    p_run.add_argument("--no-generalize", action="store_true")
    p_run.add_argument("--exclude", action="append", default=[], help="Glob pattern to exclude noisy paths (repeatable)")
    p_run.add_argument("--max-events", type=int, default=DEFAULT_MAX_EVENTS)
    p_run.add_argument("--strict", action="store_true", help="Exit 3 if any coverage warning or tampering occurs")
    p_run.add_argument("--timeout", type=float, default=None)
    p_run.add_argument("command", nargs=argparse.REMAINDER, help="Command to execute (prefix with --)")
    p_run.set_defaults(func=_cmd_run)

    p_ins = sub.add_parser("inspect", help="Inspect a recorded trace file")
    p_ins.add_argument("trace", help="Input JSONL trace file")
    p_ins.add_argument("--json", action="store_true")
    p_ins.set_defaults(func=_cmd_inspect)

    p_vrf = sub.add_parser("verify", help="Verify SHA-256 hash-chain integrity of a recorded trace")
    p_vrf.add_argument("trace", help="Input JSONL trace file")
    p_vrf.add_argument("--json", action="store_true")
    p_vrf.set_defaults(func=_cmd_verify)

    p_ver = sub.add_parser("version", help="Print PermScope version and edition")
    p_ver.set_defaults(func=lambda _a: (print(f"permscope {__version__} ({EDITION})"), 0)[1])


    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        return int(args.func(args))
    except (FileNotFoundError, PermissionError, OSError, ValueError, json.JSONDecodeError, RuntimeError, subprocess.TimeoutExpired) as exc:
        print(f"permscope: error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
