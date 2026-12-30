# Changelog

All notable changes to PermScope are documented in this file.

## [1.0.0] — 2026-12-30

### Added
- **Core Runtime Observer (Lite & Pro):**
  - Cross-platform `python_audit` backend via `sys.addaudithook` + `sitecustomize.py` chaining (captures `open`, `os.open`, `os.system`, `os.posix_spawn`, `os.exec*`, `subprocess`, `multiprocessing`, `socket.connect`, `socket.getaddrinfo`, `os.environ` reads & bulk dumps, `/proc/self/environ`, and MCP JSON-RPC `tools/call`).
  - Linux `strace` backend with `-f -y` support, per-PID `chdir` tracking, `openat`/`unlinkat` `dirfd` path resolution, and `<unfinished ...>`/`<... resumed>` reassembly.
  - Sensitive resource detection (`sensitivity.py`) with auto-deny rules for credentials, SSH/private keys (while exempting public CA bundles like `cacert.pem`), cloud metadata endpoints, bulk env dumps, symlink escapes, and trace tampering.
  - Blast-radius-checked path generalization (`generalizer.py`) that refuses globs matching sensitive sibling files on disk and collapses ephemeral `/tmp/*` & `/var/folders/*` scratch paths.
  - ToolGate-compatible policy compiler (`policy_gen.py`), verified against real `tool_gate.policy.load_policy()`.
- **Tamper-Evident Traces & Schema Versioning (Lite & Pro):**
  - Per-run 32-byte HMAC-SHA256 hook event signing, trace-file open/delete trap (`PS-TRACE-TAMPER`), and SHA-256 hash-chained JSONL traces binding metadata, every event, and the summary footer.
  - `permscope verify <trace.jsonl>` command to verify trace integrity and detect post-hoc edits or truncation.
  - Atomic `mkstemp` + `os.replace` trace writes and `--max-events` memory bounds with truncation sentinel.
  - Schema version `1.1` with lossless automatic `1.0 -> 1.1` migration (`migrations.py`).
  - `--exclude` repeatable glob filtering, `--strict` mode (exit 3 on coverage warnings/truncation/tamper), and clean CLI error reporting.
- **Pro-Only Capabilities:**
  - `permscope coverage` — Differential oracle comparing `python_audit` vs `strace` on live workloads with per-category diff and capability matrix.
  - `permscope explain` — Explains why each rule was included, generalized, or refused generalization.
  - `permscope union`, `permscope replay` (with `--counterfactual`), `permscope diff`, `permscope audit`, and `permscope report` (Markdown & HTML).

### Hardening & Verification
- Benchmarked across 8 real-world workloads (`hukkin/tomli`, `pallets/click`, `pallets/markupsafe`, `psf/requests`, `Textualize/rich`, real `pip install` into a fresh venv, and a 16-commit git-heavy CLI workflow under both `python_audit` and `strace`).
- Passed 9 chaos & stress scenarios (SIGTERM/SIGKILL, read-only/ENOSPC disks, 105k-event stress test, depth-5 process trees, long-running daemons, Unicode/non-UTF8/newline paths, TOCTOU symlink swaps, concurrent runs, and active trace tampering).
- Achieved **90.3% (167/185)** honest whole-package AST mutation score across all 15 modules, with 100% passing tests on both Python 3.9.25 and Python 3.13.5.
