# PermScope Lite (`permscope-cli`) v1.0.0

**Free, zero-dependency runtime least-privilege observer & ToolGate policy generator (Python 3.9+ stdlib only).**

PermScope Lite records what your Python AI agent, MCP server, or CLI tool *actually* touches at runtime — files, network sockets, environment variables, subprocesses, and MCP tool calls — and generates a minimal, blast-radius-checked **ToolGate-compatible policy JSON**.

## Included in Lite (Free, MIT)

- `permscope record` — Record a tamper-evident, SHA-256 hash-chained JSONL trace (`python_audit` on macOS/Linux/Windows, or `strace` on Linux).
- `permscope policy` — Compile a trace into a minimal ToolGate-compatible policy with automatic sensitive-resource deny rules, blast-radius-checked glob generalization, `--exclude` noise filtering, and `--strict` coverage gating.
- `permscope run` — Record and generate a policy in a single command.
- `permscope inspect` — Summarize recorded events, coverage warnings, and sensitive findings.
- `permscope verify` — Verify the SHA-256 hash chain and runtime tamper flags of a trace file.
- `permscope version` — Print version and edition.

## Install

PermScope Lite is available on [PyPI](https://pypi.org/project/permscope-cli/).

```bash
pip install permscope-cli
```

## Quick Start

```bash
permscope run -o policy.json -- python3 my_agent.py
permscope record -o trace.jsonl -- python3 my_agent.py
permscope verify trace.jsonl
permscope policy trace.jsonl -o policy.json --exclude ".pytest_cache/*" --strict
```

## PermScope Pro ($19)

[Get PermScope Pro from the MeitzCraft store](https://meitzcraft7.gumroad.com/l/jvgnud).

Also available in the **[Agent Safety Bundle](https://meitzcraft7.gumroad.com/l/cqzwpx)**: ContextShield, ToolGate, MCPLock, and PermScope together for $39, compared with $56 separately.

Need multi-run stability analysis, CI drift gates, or recorder blind-spot auditing? **PermScope Pro** ($19 one-time on Gumroad) adds:

- `permscope coverage` — Differential oracle comparing `python_audit` vs `strace` on your real workload.
- `permscope explain` — Rule-by-rule explanations ("why is this rule here?").
- `permscope union` — Multi-run determinism scoring and `--min-stability` filtering.
- `permscope replay` — Offline policy simulator with counterfactual tightening analysis.
- `permscope diff` — CI drift gate against a baseline policy.
- `permscope audit` — Compare an existing hand-written policy against observed least privilege.
- `permscope report` — Shareable Markdown and HTML audit reports.

## License

MIT. See [LICENSE](LICENSE).
