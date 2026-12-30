"""Capture backends for PermScope (Python audit hooks + Linux strace)."""
from __future__ import annotations

from permscope.backends.runner import record_command
from permscope.backends.strace_backend import parse_strace_lines, strace_available

__all__ = ["record_command", "parse_strace_lines", "strace_available"]
