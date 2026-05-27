import json
import os
from pathlib import Path

import pytest

FIXTURES_DIR = Path(__file__).parent / "fixtures"


@pytest.fixture
def fixtures_dir():
    return FIXTURES_DIR


@pytest.fixture
def neon_results_dir(tmp_path):
    for f in ["findings.sarif", "audit-plan.json", "api-spec.md", "findings-report.md"]:
        src = FIXTURES_DIR / f
        if src.exists():
            (tmp_path / f).write_text(src.read_text())
    return tmp_path


@pytest.fixture
def output_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("OUTPUT_DIR", str(tmp_path))
    return tmp_path


@pytest.fixture(autouse=True)
def reset_scope_state():
    import src.tools.scope as scope
    scope._include_patterns = None
    scope._exclude_patterns = None
    scope._auth_patterns = None
    yield
    scope._include_patterns = None
    scope._exclude_patterns = None
    scope._auth_patterns = None


@pytest.fixture(autouse=True)
def reset_http_state():
    import src.tools.http_client as http_client
    http_client._request_counts.clear()
    http_client._token_cache.clear()
    yield
    http_client._request_counts.clear()
    http_client._token_cache.clear()


@pytest.fixture
def clean_env(monkeypatch):
    for key in list(os.environ):
        if key.startswith("PLUM_") or key in (
            "TARGET_URL", "CREDS_ATTACKER", "CREDS_USER",
            "CREDS_ADMIN", "AUTH_TYPE", "NEON_RESULTS_PATH",
            "SOURCE_REPO_PATH", "OUTPUT_DIR",
        ):
            monkeypatch.delenv(key, raising=False)
    return monkeypatch


@pytest.fixture
def scope_env(monkeypatch):
    def _set(include="", exclude="", auth_domains="", dry_run=""):
        if include:
            monkeypatch.setenv("PLUM_SCOPE_INCLUDE", include)
        if exclude:
            monkeypatch.setenv("PLUM_SCOPE_EXCLUDE", exclude)
        if auth_domains:
            monkeypatch.setenv("PLUM_AUTH_DOMAINS", auth_domains)
        if dry_run:
            monkeypatch.setenv("PLUM_DRY_RUN", dry_run)
    return _set
