from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.tools.scope import ScopeViolation, check_scope, is_dry_run, log_request


class TestCheckScope:
    def test_no_patterns_allows_all(self, clean_env):
        check_scope("https://anything.example.com/path")

    def test_include_matching_url_passes(self, clean_env, scope_env):
        scope_env(include="*.example.com")
        check_scope("https://app.example.com/api")

    def test_include_nonmatching_url_raises(self, clean_env, scope_env):
        scope_env(include="*.example.com")
        with pytest.raises(ScopeViolation):
            check_scope("https://evil.com/api")

    def test_exclude_matching_url_raises(self, clean_env, scope_env):
        scope_env(exclude="*.evil.com")
        with pytest.raises(ScopeViolation):
            check_scope("https://app.evil.com/path")

    def test_exclude_nonmatching_passes(self, clean_env, scope_env):
        scope_env(exclude="*.evil.com")
        check_scope("https://good.com/path")

    def test_include_and_exclude_exclude_wins(self, clean_env, scope_env):
        scope_env(include="*.example.com", exclude="bad.example.com")
        with pytest.raises(ScopeViolation):
            check_scope("https://bad.example.com/path")

    def test_no_hostname_raises(self, clean_env):
        with pytest.raises(ScopeViolation):
            check_scope("not-a-url")

    def test_multiple_include_patterns(self, clean_env, scope_env):
        scope_env(include="*.a.com,*.b.com")
        check_scope("https://app.a.com")
        check_scope("https://app.b.com")

    def test_wildcard_include(self, clean_env, scope_env):
        scope_env(include="*")
        check_scope("https://anything.whatever.com")


class TestCheckScopeAuth:
    def test_auth_domain_bypasses_include(self, clean_env, scope_env):
        scope_env(include="*.target.com", auth_domains="sso.auth.com")
        check_scope("https://sso.auth.com/oauth", allow_auth=True)

    def test_auth_domain_from_env(self, clean_env, scope_env):
        scope_env(auth_domains="sso.example.com")
        check_scope("https://sso.example.com/login", allow_auth=True)

    def test_auth_domain_still_needs_flag(self, clean_env, scope_env):
        scope_env(include="*.target.com", auth_domains="sso.auth.com")
        with pytest.raises(ScopeViolation):
            check_scope("https://sso.auth.com/oauth", allow_auth=False)


class TestParseConfigAuthDomains:
    def test_env_var_takes_precedence(self, clean_env, scope_env, tmp_path, monkeypatch):
        config = tmp_path / "config.md"
        config.write_text("## Auth Domains\n- fromfile.com\n")
        monkeypatch.setenv("PLUM_WORKSPACE", str(tmp_path))
        scope_env(auth_domains="fromenv.com")
        check_scope("https://fromenv.com/login", allow_auth=True)
        with pytest.raises(ScopeViolation):
            scope_env(include="*.target.com")
            check_scope("https://fromfile.com/login", allow_auth=True)

    def test_reads_config_md(self, clean_env, tmp_path, monkeypatch):
        config = tmp_path / "config.md"
        config.write_text("## Auth Domains\n- sso.example.com\n- *.auth.org\n")
        monkeypatch.setenv("PLUM_WORKSPACE", str(tmp_path))
        check_scope("https://sso.example.com/oauth", allow_auth=True)

    def test_missing_config_returns_empty(self, clean_env, tmp_path, monkeypatch):
        monkeypatch.setenv("PLUM_WORKSPACE", str(tmp_path))
        check_scope("https://anything.com/path")

    def test_stops_at_next_heading(self, clean_env, tmp_path, monkeypatch):
        config = tmp_path / "config.md"
        config.write_text(
            "## Auth Domains\n- auth.example.com\n## Other\n- not-auth.com\n"
        )
        monkeypatch.setenv("PLUM_WORKSPACE", str(tmp_path))
        monkeypatch.setenv("PLUM_SCOPE_INCLUDE", "*.target.com")
        check_scope("https://auth.example.com/x", allow_auth=True)
        with pytest.raises(ScopeViolation):
            check_scope("https://not-auth.com/x", allow_auth=True)


class TestIsDryRun:
    def test_true_values(self, clean_env, monkeypatch):
        for val in ("1", "true", "yes"):
            monkeypatch.setenv("PLUM_DRY_RUN", val)
            assert is_dry_run() is True

    def test_false_values(self, clean_env, monkeypatch):
        for val in ("0", "no", "false", ""):
            monkeypatch.setenv("PLUM_DRY_RUN", val)
            assert is_dry_run() is False

    def test_unset_returns_false(self, clean_env):
        assert is_dry_run() is False


class TestLogRequest:
    def test_writes_jsonl(self, clean_env, tmp_path, monkeypatch):
        log_path = tmp_path / "request-log.jsonl"
        monkeypatch.setattr("src.tools.scope._REQUEST_LOG", log_path)
        log_request("GET", "https://example.com/api", "http_request")
        lines = log_path.read_text().strip().splitlines()
        assert len(lines) == 1
        entry = json.loads(lines[0])
        assert entry["method"] == "GET"
        assert entry["url"] == "https://example.com/api"
        assert entry["tool"] == "http_request"

    def test_appends_multiple(self, clean_env, tmp_path, monkeypatch):
        log_path = tmp_path / "request-log.jsonl"
        monkeypatch.setattr("src.tools.scope._REQUEST_LOG", log_path)
        log_request("GET", "https://a.com", "t1")
        log_request("POST", "https://b.com", "t2")
        lines = log_path.read_text().strip().splitlines()
        assert len(lines) == 2

    def test_entry_has_required_fields(self, clean_env, tmp_path, monkeypatch):
        log_path = tmp_path / "request-log.jsonl"
        monkeypatch.setattr("src.tools.scope._REQUEST_LOG", log_path)
        log_request("PUT", "https://c.com/x", "test_tool")
        entry = json.loads(log_path.read_text().strip())
        assert set(entry.keys()) == {"timestamp", "method", "url", "tool", "audit_unit"}

    def test_creates_parent_directories(self, clean_env, tmp_path, monkeypatch):
        log_path = tmp_path / "deep" / "nested" / "log.jsonl"
        monkeypatch.setattr("src.tools.scope._REQUEST_LOG", log_path)
        log_request("GET", "https://d.com", "t")
        assert log_path.exists()
