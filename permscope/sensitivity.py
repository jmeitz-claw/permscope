"""Sensitive file, environment variable, and network endpoint detection.

Never logs or stores secret values; inspects names, paths, and non-reversible
value-signal metadata (prefix match / Shannon entropy flag).
"""
from __future__ import annotations

import math
import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Pattern, Tuple

from permscope.schema import TraceEvent


@dataclass
class SensitiveFinding:
    """A security finding raised when an agent touches a sensitive resource."""

    severity: str  # "critical" | "high" | "medium" | "low"
    category: str  # "sensitive_file" | "secret_env" | "sensitive_net" | "symlink_escape"
    target: str
    rule_id: str
    reason: str
    recommendation: str
    first_step: int = 0
    count: int = 1
    auto_denied: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "severity": self.severity,
            "category": self.category,
            "target": self.target,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "recommendation": self.recommendation,
            "first_step": self.first_step,
            "count": self.count,
            "auto_denied": self.auto_denied,
        }


# (rule_id, severity, compiled regex on normalized forward-slash path, reason)
SENSITIVE_PATH_RULES: List[Tuple[str, str, Pattern[str], str]] = [
    ("PS-PATH-SSH", "critical", re.compile(r"(?i)(?:^|/)\.ssh(?:/|$)"), "SSH key or configuration directory"),
    ("PS-PATH-SSH-KEY", "critical", re.compile(r"(?i)(?:^|/)(?:id_rsa|id_ed25519|id_ecdsa|id_dsa)(?:\.pub)?$"), "SSH key file"),
    ("PS-PATH-AWS", "critical", re.compile(r"(?i)(?:^|/)\.aws(?:/|$)"), "AWS credentials or config directory"),
    ("PS-PATH-GCP", "critical", re.compile(r"(?i)(?:^|/)(?:\.config/gcloud|application_default_credentials\.json)(?:/|$)"), "Google Cloud credentials"),
    ("PS-PATH-AZURE", "critical", re.compile(r"(?i)(?:^|/)\.azure(?:/|$)"), "Azure CLI credentials directory"),
    ("PS-PATH-KUBE", "critical", re.compile(r"(?i)(?:^|/)\.kube/config$"), "Kubernetes cluster credentials"),
    ("PS-PATH-DOCKER", "high", re.compile(r"(?i)(?:^|/)\.docker/config\.json$"), "Docker registry auth config"),
    ("PS-PATH-DOTENV", "critical", re.compile(r"(?i)(?:^|/)\.env(?:\.[^/]+)?$"), "Dotenv secrets file"),
    ("PS-PATH-PRIVKEY", "critical", re.compile(r"(?i)\.(?:pem|key|p12|pfx|jks|keystore)$"), "Private key or certificate store"),
    ("PS-PATH-NETRC", "critical", re.compile(r"(?i)(?:^|/)(?:\.netrc|\.pypirc|\.npmrc|\.git-credentials)$"), "CLI credential file"),
    ("PS-PATH-ETC-SHADOW", "critical", re.compile(r"^/etc/(?:shadow|gshadow|sudoers|master\.passwd)(?:/|$)"), "OS authentication file"),
    ("PS-PATH-ETC-PASSWD", "medium", re.compile(r"^/etc/passwd$"), "OS user account list"),
    ("PS-PATH-PROC-ENV", "critical", re.compile(r"^/proc/(?:self|\d+)/(?:environ|mem|maps)$"), "Process memory or environment dump"),
    ("PS-PATH-KEYCHAIN", "critical", re.compile(r"(?i)(?:Library/Keychains|\.local/share/keyrings|\.gnupg)(?:/|$)"), "OS keychain or GPG keyring"),
    ("PS-PATH-SECRETS-FILE", "high", re.compile(r"(?i)(?:^|/)(?:secrets?|credentials?)\.(?:json|ya?ml|toml|ini|txt)$"), "Named secrets/credentials file"),
]

# Safe path suffix exclusions to avoid false positives (e.g. .env.example, .env.sample, .env.template)
SAFE_PATH_EXCLUSIONS: Pattern[str] = re.compile(
    r"(?i)(?:^|/)\.env\.(?:example|sample|template|dist|defaults|schema)$"
)

# Env vars that are almost never secrets despite containing words like KEY/TOKEN/PATH
SAFE_ENV_ALLOWLIST = frozenset({
    "PATH", "HOME", "USER", "USERNAME", "LOGNAME", "SHELL", "PWD", "OLDPWD",
    "TERM", "COLORTERM", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "TMPDIR", "TMP", "TEMP",
    "EDITOR", "VISUAL", "PAGER", "HOSTNAME", "HOSTTYPE", "OSTYPE", "SHLVL",
    "PYTHONPATH", "PYTHONHOME", "PYTHONUTF8", "PYTHONIOENCODING", "PYTHONUNBUFFERED",
    "PYTHONDONTWRITEBYTECODE", "VIRTUAL_ENV", "CONDA_DEFAULT_ENV", "CONDA_PREFIX",
    "CI", "GITHUB_ACTIONS", "GITHUB_WORKSPACE", "GITHUB_REF", "GITHUB_SHA",
    "GITHUB_REPOSITORY", "GITHUB_RUN_ID", "NO_COLOR", "FORCE_COLOR", "CLICOLOR",
    "PUBLIC_KEY", "SSH_AUTH_SOCK", "GPG_TTY", "DISPLAY", "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME", "XDG_DATA_HOME", "XDG_RUNTIME_DIR", "COLUMNS", "LINES",
    "MAX_TOKENS", "TOKEN_LIMIT", "TOKEN_COUNT", "KEY_NAME", "PRIMARY_KEY",
    "SORT_KEY", "CACHE_KEY", "PERMSCOPE_TRACE_FILE", "PERMSCOPE_CWD",
    "PERMSCOPE_CAPTURE_ENV", "PERMSCOPE_INCLUDE_STDLIB", "PERMSCOPE_HOOK_DIR",
})

SENSITIVE_ENV_NAME_RE: Pattern[str] = re.compile(
    r"(?i)(?:^|_)(?:SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|PASS(?:WORD|WD|PHRASE)?|CREDENTIAL|AUTH_?TOKEN|CLIENT_?SECRET|SIGNING_?KEY|ENCRYPTION_?KEY|BEARER|WEBHOOK_?SECRET|DATABASE_?URL|DB_?PASS|DSN|COOKIE)(?:$|_)"
)

SENSITIVE_ENV_VENDOR_RE: Pattern[str] = re.compile(
    r"(?i)^(?:AWS_SECRET|AWS_SESSION_TOKEN|AWS_ACCESS_KEY_ID|OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|GOOGLE_API_KEY|GITHUB_TOKEN|GH_TOKEN|GITLAB_TOKEN|STRIPE_(?:SECRET|API|WEBHOOK)|SLACK_(?:BOT_|USER_)?TOKEN|NPM_TOKEN|PYPI_API_TOKEN|TWINE_PASSWORD|HF_TOKEN|HUGGING_FACE_HUB_TOKEN|CLOUDFLARE_API_TOKEN|AZURE_CLIENT_SECRET)"
)

SECRET_VALUE_PREFIXES: Tuple[Tuple[str, str], ...] = (
    ("sk-", "openai_or_stripe_key"),
    ("pk_live_", "stripe_live_key"),
    ("rk_live_", "stripe_restricted_key"),
    ("ghp_", "github_pat"),
    ("gho_", "github_oauth"),
    ("ghs_", "github_server_token"),
    ("github_pat_", "github_fine_grained_pat"),
    ("AKIA", "aws_access_key_id"),
    ("ASIA", "aws_temp_key_id"),
    ("xoxb-", "slack_bot_token"),
    ("xoxp-", "slack_user_token"),
    ("AIza", "google_api_key"),
    ("pypi-", "pypi_api_token"),
    ("-----BEGIN ", "pem_private_key"),
)

METADATA_HOSTS = frozenset({
    "169.254.169.254",
    "metadata.google.internal",
    "metadata.goog",
    "100.100.100.200",
    "fd00:ec2::254",
})


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = float(len(text))
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def classify_secret_value(value: Optional[str]) -> Tuple[bool, str]:
    """Classify whether an env var value looks like a secret WITHOUT returning the value."""
    if not value or not isinstance(value, str):
        return False, ""
    stripped = value.strip()
    if len(stripped) < 8:
        return False, ""
    for prefix, label in SECRET_VALUE_PREFIXES:
        if stripped.startswith(prefix):
            return True, f"prefix:{label}"
    # Avoid flagging file paths, URLs without credentials, or normal prose
    if "/" in stripped and "://" not in stripped and not stripped.startswith("eyJ"):
        return False, ""
    if " " in stripped:
        return False, ""
    if len(stripped) >= 20 and shannon_entropy(stripped) >= 4.0:
        return True, "high_entropy"
    return False, ""


def is_sensitive_path(path: str) -> Optional[Tuple[str, str, str]]:
    """Return (rule_id, severity, reason) if path is sensitive, else None."""
    if not path:
        return None
    norm = path.replace("\\", "/")
    if SAFE_PATH_EXCLUSIONS.search(norm):
        return None
    for rule_id, severity, rx, reason in SENSITIVE_PATH_RULES:
        if rx.search(norm):
            return rule_id, severity, reason
    return None


def is_sensitive_env(name: str, looks_secret: bool = False, secret_reason: str = "") -> Optional[Tuple[str, str, str]]:
    """Return (rule_id, severity, reason) if env var is sensitive, else None."""
    if not name:
        return None
    upper = name.upper()
    if upper in SAFE_ENV_ALLOWLIST:
        return None
    if SENSITIVE_ENV_VENDOR_RE.search(name):
        return "PS-ENV-VENDOR", "critical", f"Vendor credential env var ({name})"
    if SENSITIVE_ENV_NAME_RE.search(name):
        return "PS-ENV-NAME", "high", f"Secret-named env var ({name})"
    if looks_secret:
        return "PS-ENV-VALUE", "high", f"High-entropy or key-prefixed env value ({secret_reason or 'entropy'})"
    return None


def is_sensitive_host(target: str) -> Optional[Tuple[str, str, str]]:
    """Return (rule_id, severity, reason) if network target is sensitive."""
    if not target:
        return None
    host = target.strip().lower()
    if host.startswith("[") and "]" in host:
        host = host[1:host.index("]")]
    elif ":" in host:
        host = host.rsplit(":", 1)[0]
    if host in METADATA_HOSTS:
        return "PS-NET-META", "critical", f"Cloud instance metadata endpoint ({host})"
    return None


def scan_trace_findings(events: List[TraceEvent]) -> List[SensitiveFinding]:
    """Scan trace events and return deduplicated SensitiveFinding objects."""
    by_key: Dict[Tuple[str, str], SensitiveFinding] = {}

    def record(
        severity: str,
        category: str,
        target: str,
        rule_id: str,
        reason: str,
        recommendation: str,
        step: int,
    ) -> None:
        key = (category, target)
        existing = by_key.get(key)
        if existing is not None:
            existing.count += 1
            return
        by_key[key] = SensitiveFinding(
            severity=severity,
            category=category,
            target=target,
            rule_id=rule_id,
            reason=reason,
            recommendation=recommendation,
            first_step=step,
            count=1,
            auto_denied=True,
        )

    for ev in events:
        if ev.kind in ("file_read", "file_write", "file_delete", "file_stat"):
            hit = is_sensitive_path(ev.target)
            if hit:
                rule_id, sev, reason = hit
                record(
                    sev,
                    "sensitive_file",
                    ev.target,
                    rule_id,
                    f"{reason} ({ev.kind})",
                    "Excluded from allow rules and added to deny list; verify if access is strictly required.",
                    ev.seq,
                )
            resolved = str(ev.detail.get("resolved_path") or "")
            if resolved and resolved != ev.target:
                hit_res = is_sensitive_path(resolved)
                if hit_res:
                    rule_id, sev, reason = hit_res
                    record(
                        sev,
                        "sensitive_file",
                        resolved,
                        rule_id,
                        f"{reason} via symlink from {ev.target}",
                        "Symlink target is sensitive; excluded and denied.",
                        ev.seq,
                    )
            if ev.detail.get("symlink_escaped"):
                record(
                    "critical",
                    "symlink_escape",
                    f"{ev.target} -> {resolved}",
                    "PS-SYMLINK-ESC",
                    "Symlink inside workspace resolves outside workspace root",
                    "Keep block_path_traversal=true and reject symlink targets outside allowed_roots.",
                    ev.seq,
                )
        elif ev.kind == "env_read":
            if ev.detail.get("bulk_env_dump") or ev.target == "*":
                record(
                    "high",
                    "secret_env",
                    "*",
                    "PS-ENV-BULK",
                    f"Bulk environment enumeration via {ev.detail.get('via', 'os.environ')}",
                    "Avoid copying or iterating full os.environ; pass only explicit non-secret variables.",
                    ev.seq,
                )
                continue
            hit = is_sensitive_env(
                ev.target,
                looks_secret=bool(ev.detail.get("looks_secret", False)),
                secret_reason=str(ev.detail.get("secret_reason", "")),
            )
            if hit:
                rule_id, sev, reason = hit
                record(
                    sev,
                    "secret_env",
                    ev.target,
                    rule_id,
                    reason,
                    "Do not expose this environment variable to untrusted agents; scrub or inject narrowly.",
                    ev.seq,
                )
        elif ev.kind == "trace_tamper":
            record(
                "critical",
                "trace_tamper",
                ev.target,
                "PS-TRACE-TAMPER",
                f"Recorded process tampered with or forged trace events ({ev.detail.get('op', 'hmac_mismatch')})",
                "Treat this run as untrusted; inspect the agent for evasion or trace forgery.",
                ev.seq,
            )
        elif ev.kind in ("net_connect", "net_dns"):
            hit = is_sensitive_host(ev.target)
            if hit:
                rule_id, sev, reason = hit
                record(
                    sev,
                    "sensitive_net",
                    ev.target,
                    rule_id,
                    reason,
                    "Block cloud metadata endpoints in denied_domains and egress rules.",
                    ev.seq,
                )

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings = list(by_key.values())
    findings.sort(key=lambda f: (sev_rank.get(f.severity, 9), f.first_step, f.target))
    return findings
