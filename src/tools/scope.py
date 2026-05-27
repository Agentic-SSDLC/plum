from __future__ import annotations

import fnmatch
import json
import os
import re
import time
from pathlib import Path
from urllib.parse import urlparse


class ScopeViolation(Exception):
    pass


_REQUEST_LOG = Path(os.environ.get("PLUM_REQUEST_LOG", "/tmp/plum/request-log.jsonl"))

_include_patterns: list[str] | None = None
_exclude_patterns: list[str] | None = None
_auth_patterns: list[str] | None = None


def _parse_patterns(env_var: str) -> list[str] | None:
    raw = os.environ.get(env_var, "").strip()
    if not raw:
        return None
    return [p.strip().lower() for p in raw.split(",") if p.strip()]


def _get_include() -> list[str] | None:
    global _include_patterns
    if _include_patterns is None:
        _include_patterns = _parse_patterns("PLUM_SCOPE_INCLUDE") or []
    return _include_patterns or None


def _get_exclude() -> list[str] | None:
    global _exclude_patterns
    if _exclude_patterns is None:
        _exclude_patterns = _parse_patterns("PLUM_SCOPE_EXCLUDE") or []
    return _exclude_patterns or None


def _parse_config_auth_domains() -> list[str]:
    env_val = os.environ.get("PLUM_AUTH_DOMAINS", "").strip()
    if env_val:
        return [p.strip().lower() for p in env_val.split(",") if p.strip()]

    workspace = os.environ.get("PLUM_WORKSPACE", "/workspace")
    config_path = Path(workspace) / "config.md"
    if not config_path.exists():
        return []

    try:
        text = config_path.read_text()
    except Exception:
        return []

    in_auth_section = False
    patterns = []
    for line in text.splitlines():
        if re.match(r"^#{1,3}\s+auth\s+domains?\s*$", line, re.IGNORECASE):
            in_auth_section = True
            continue
        if in_auth_section:
            if line.startswith("#"):
                break
            m = re.match(r"^\s*[-*]\s+(.+)", line)
            if m:
                patterns.append(m.group(1).strip().lower())
    return patterns


def _get_auth() -> list[str] | None:
    global _auth_patterns
    if _auth_patterns is None:
        _auth_patterns = _parse_config_auth_domains()
    return _auth_patterns or None


def check_scope(url: str, allow_auth: bool = False) -> None:
    hostname = urlparse(url).hostname
    if not hostname:
        raise ScopeViolation(f"Cannot parse hostname from URL: {url}")
    hostname = hostname.lower()

    if allow_auth:
        auth = _get_auth()
        if auth:
            for pat in auth:
                if fnmatch.fnmatch(hostname, pat):
                    return

    exclude = _get_exclude()
    if exclude:
        for pat in exclude:
            if fnmatch.fnmatch(hostname, pat):
                raise ScopeViolation(
                    f"URL {url} matches exclude pattern '{pat}'"
                )

    include = _get_include()
    if include:
        for pat in include:
            if fnmatch.fnmatch(hostname, pat):
                return
        raise ScopeViolation(
            f"URL {url} does not match any include pattern: {include}"
        )


def log_request(method: str, url: str, tool: str, audit_unit: str = "") -> None:
    _REQUEST_LOG.parent.mkdir(parents=True, exist_ok=True)
    entry = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "method": method,
        "url": url,
        "tool": tool,
        "audit_unit": audit_unit,
    }
    with open(_REQUEST_LOG, "a") as f:
        f.write(json.dumps(entry) + "\n")


def is_dry_run() -> bool:
    return os.environ.get("PLUM_DRY_RUN", "").strip() in ("1", "true", "yes")
