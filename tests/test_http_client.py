from __future__ import annotations

import json
from base64 import b64encode
from datetime import timedelta
from unittest.mock import MagicMock, patch

import httpx
import pytest

from src.tools.http_client import (
    MAX_BODY_SIZE,
    MAX_REQUESTS_PER_AU,
    SQLI_ERROR_RE,
    _build_response,
    _detect_indicators,
    _truncate_body,
    check_auth,
    check_cors,
    http_request,
    http_request_sequence,
)
from src.tools.scope import ScopeViolation


def _mock_response(status_code=200, headers=None, text="OK", elapsed=0.05):
    resp = MagicMock(spec=httpx.Response)
    resp.status_code = status_code
    resp.headers = headers or {}
    resp.text = text
    resp.content = text.encode()
    resp.elapsed = timedelta(seconds=elapsed)
    resp.cookies = {}
    return resp


@pytest.fixture
def mock_httpx(monkeypatch):
    def _factory(status_code=200, headers=None, text="OK", elapsed=0.05, side_effect=None):
        resp = _mock_response(status_code, headers, text, elapsed)
        mock_client = MagicMock()
        if side_effect:
            mock_client.request.side_effect = side_effect
        else:
            mock_client.request.return_value = resp
        mock_client.__enter__ = lambda self: mock_client
        mock_client.__exit__ = MagicMock(return_value=False)
        monkeypatch.setattr("src.tools.http_client.httpx.Client", lambda **kwargs: mock_client)
        return mock_client
    return _factory


@pytest.fixture
def target_env(monkeypatch):
    monkeypatch.setenv("TARGET_URL", "https://app.example.com")
    monkeypatch.setenv("PLUM_SCOPE_INCLUDE", "*.example.com")


class TestDetectIndicators:
    def test_sqli_sqlite_error(self):
        indicators = _detect_indicators("GET", 200, {}, "sqlite3.OperationalError: near", False)
        assert "sqli_error" in indicators

    def test_sqli_mysql_error(self):
        indicators = _detect_indicators("GET", 200, {}, "You have an error in your SQL syntax near MySQL", False)
        assert "sqli_error" in indicators

    def test_sqli_postgres_error(self):
        indicators = _detect_indicators("GET", 200, {}, "PostgreSQL query ERROR: column not found", False)
        assert "sqli_error" in indicators

    def test_sqli_oracle_error(self):
        indicators = _detect_indicators("GET", 200, {}, "ORA-00942: table or view does not exist", False)
        assert "sqli_error" in indicators

    def test_sqli_no_match(self):
        indicators = _detect_indicators("GET", 200, {}, "Hello World", False)
        assert "sqli_error" not in indicators

    def test_auth_bypass_post_200_no_creds(self):
        indicators = _detect_indicators("POST", 200, {}, "", False)
        assert "auth_bypass" in indicators

    def test_no_auth_bypass_with_creds(self):
        indicators = _detect_indicators("POST", 200, {}, "", True)
        assert "auth_bypass" not in indicators

    def test_no_auth_bypass_get(self):
        indicators = _detect_indicators("GET", 200, {}, "", False)
        assert "auth_bypass" not in indicators

    def test_no_auth_bypass_on_error_status(self):
        indicators = _detect_indicators("POST", 401, {}, "", False)
        assert "auth_bypass" not in indicators

    def test_cors_wildcard(self):
        indicators = _detect_indicators("GET", 200, {"access-control-allow-origin": "*"}, "", False)
        assert "cors_wildcard" in indicators

    def test_cors_specific_origin_not_flagged(self):
        indicators = _detect_indicators(
            "GET", 200, {"access-control-allow-origin": "https://app.com"}, "", False
        )
        assert "cors_wildcard" not in indicators

    def test_status_anomaly_500(self):
        indicators = _detect_indicators("GET", 500, {}, "", False)
        assert "status_anomaly" in indicators

    def test_status_anomaly_503(self):
        indicators = _detect_indicators("GET", 503, {}, "", False)
        assert "status_anomaly" in indicators

    def test_no_status_anomaly_200(self):
        indicators = _detect_indicators("GET", 200, {}, "", False)
        assert "status_anomaly" not in indicators

    def test_multiple_indicators(self):
        indicators = _detect_indicators(
            "POST", 500, {"access-control-allow-origin": "*"},
            "sqlite3.OperationalError", False,
        )
        assert "sqli_error" in indicators
        assert "status_anomaly" in indicators
        assert "cors_wildcard" in indicators
        assert "auth_bypass" not in indicators


class TestTruncateBody:
    def test_short_body_unchanged(self):
        body = "short"
        assert _truncate_body(body) == "short"

    def test_long_body_truncated(self):
        body = "x" * (MAX_BODY_SIZE + 100)
        result = _truncate_body(body)
        assert len(result) < len(body)
        assert "TRUNCATED" in result

    def test_exact_limit_unchanged(self):
        body = "x" * MAX_BODY_SIZE
        assert _truncate_body(body) == body


class TestBuildResponse:
    def test_error_response_timeout(self):
        result = _build_response(None, "GET", False, error="Timeout after 10s")
        assert result["status_code"] == -1
        assert "timeout" in result["indicators"]

    def test_error_response_connection(self):
        result = _build_response(None, "GET", False, error="Connection refused")
        assert "connection_error" in result["indicators"]

    def test_success_response(self):
        resp = _mock_response(200, {"content-type": "text/html"}, "OK", 0.05)
        result = _build_response(resp, "GET", False)
        assert result["status_code"] == 200
        assert result["body"] == "OK"
        assert result["elapsed_ms"] == 50.0

    def test_indicators_populated(self):
        resp = _mock_response(500, {}, "error")
        result = _build_response(resp, "GET", False)
        assert "status_anomaly" in result["indicators"]


class TestParseCreds:
    def test_token_prefix(self, monkeypatch):
        monkeypatch.setenv("CREDS_ATTACKER", "token:abc123")
        from src.tools.http_client import _parse_creds
        result = _parse_creds("attacker")
        assert result == {"Authorization": "Bearer abc123"}

    def test_cookie_prefix(self, monkeypatch):
        monkeypatch.setenv("CREDS_ATTACKER", "cookie:sess=xyz")
        from src.tools.http_client import _parse_creds
        result = _parse_creds("attacker")
        assert result == {"Cookie": "sess=xyz"}

    def test_basic_auth_fallback(self, monkeypatch):
        monkeypatch.setenv("CREDS_ATTACKER", "user:pass")
        monkeypatch.setenv("AUTH_TYPE", "basic")
        from src.tools.http_client import _parse_creds
        result = _parse_creds("attacker")
        expected = b64encode(b"user:pass").decode()
        assert result == {"Authorization": f"Basic {expected}"}

    def test_invalid_role(self):
        from src.tools.http_client import _parse_creds
        assert _parse_creds("nonexistent") is None

    def test_empty_env(self, clean_env):
        from src.tools.http_client import _parse_creds
        assert _parse_creds("attacker") is None

    def test_no_colon(self, monkeypatch):
        monkeypatch.setenv("CREDS_ATTACKER", "justtoken")
        from src.tools.http_client import _parse_creds
        assert _parse_creds("attacker") is None

    def test_header_prefix(self, monkeypatch):
        monkeypatch.setenv("CREDS_ATTACKER", "header:X-API-Key=abc123")
        from src.tools.http_client import _parse_creds
        result = _parse_creds("attacker")
        assert result == {"X-API-Key": "abc123"}

    def test_header_prefix_no_value(self, monkeypatch):
        monkeypatch.setenv("CREDS_ATTACKER", "header:BadFormat")
        from src.tools.http_client import _parse_creds
        assert _parse_creds("attacker") is None

    def test_oauth2_cc(self, monkeypatch):
        monkeypatch.setenv("CREDS_ATTACKER", "my_client:my_secret")
        monkeypatch.setenv("AUTH_TYPE", "oauth2-cc")
        monkeypatch.setenv("PLUM_TOKEN_URL", "https://auth.example.com/token")

        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {"access_token": "cc_token_123"}

        mock_client = MagicMock()
        mock_client.post.return_value = mock_resp
        mock_client.__enter__ = lambda self: mock_client
        mock_client.__exit__ = MagicMock(return_value=False)
        monkeypatch.setattr("src.tools.http_client.httpx.Client", lambda **kwargs: mock_client)

        from src.tools.http_client import _parse_creds
        result = _parse_creds("attacker")
        assert result == {"Authorization": "Bearer cc_token_123"}

    def test_oauth2_cc_no_token_url(self, monkeypatch, clean_env):
        monkeypatch.setenv("CREDS_ATTACKER", "my_client:my_secret")
        monkeypatch.setenv("AUTH_TYPE", "oauth2-cc")
        from src.tools.http_client import _parse_creds
        assert _parse_creds("attacker") is None

    def test_oidc_discovery_and_exchange(self, monkeypatch):
        monkeypatch.setenv("CREDS_ATTACKER", "user1:pass1")
        monkeypatch.setenv("AUTH_TYPE", "oidc")
        monkeypatch.setenv("PLUM_OIDC_ISSUER", "https://keycloak.example.com/realms/test")
        monkeypatch.setenv("PLUM_OIDC_CLIENT_ID", "myapp")

        disco_resp = MagicMock()
        disco_resp.status_code = 200
        disco_resp.json.return_value = {
            "token_endpoint": "https://keycloak.example.com/realms/test/protocol/openid-connect/token",
        }

        token_resp = MagicMock()
        token_resp.status_code = 200
        token_resp.json.return_value = {"access_token": "oidc_token_456"}

        mock_client = MagicMock()
        mock_client.get.return_value = disco_resp
        mock_client.post.return_value = token_resp
        mock_client.__enter__ = lambda self: mock_client
        mock_client.__exit__ = MagicMock(return_value=False)
        monkeypatch.setattr("src.tools.http_client.httpx.Client", lambda **kwargs: mock_client)

        from src.tools.http_client import _parse_creds
        result = _parse_creds("attacker")
        assert result == {"Authorization": "Bearer oidc_token_456"}

    def test_oidc_no_issuer(self, monkeypatch, clean_env):
        monkeypatch.setenv("CREDS_ATTACKER", "user1:pass1")
        monkeypatch.setenv("AUTH_TYPE", "oidc")
        from src.tools.http_client import _parse_creds
        assert _parse_creds("attacker") is None

    def test_runtime_creds_override_env(self, monkeypatch):
        monkeypatch.setenv("CREDS_ATTACKER", "user:pass")
        from src.tools.http_client import _parse_creds, set_credentials, _runtime_creds
        _runtime_creds.clear()
        set_credentials("attacker", "token:runtime-jwt-123")
        result = _parse_creds("attacker")
        assert result == {"Authorization": "Bearer runtime-jwt-123"}
        _runtime_creds.clear()

    def test_runtime_creds_invalid_role(self):
        from src.tools.http_client import set_credentials
        result = json.loads(set_credentials("nonexistent", "token:abc"))
        assert "error" in result

    def test_runtime_creds_empty_value(self):
        from src.tools.http_client import set_credentials
        result = json.loads(set_credentials("attacker", ""))
        assert "error" in result


class TestHttpRequest:
    def test_missing_audit_unit(self, target_env, mock_httpx):
        mock_httpx()
        result = json.loads(http_request("GET", "/api"))
        assert "error" in result
        assert "audit_unit" in result["error"]

    def test_relative_path_with_target_url(self, target_env, mock_httpx):
        mock_httpx()
        result = json.loads(http_request("GET", "/api/v1", audit_unit="test"))
        assert result["status_code"] == 200

    def test_absolute_url(self, mock_httpx, monkeypatch):
        monkeypatch.setenv("PLUM_SCOPE_INCLUDE", "*.example.com")
        mock_httpx()
        result = json.loads(http_request("GET", "https://app.example.com/api", audit_unit="test"))
        assert result["status_code"] == 200

    def test_relative_path_no_target_url(self, clean_env):
        result = json.loads(http_request("GET", "/api", audit_unit="test"))
        assert "error" in result

    def test_scope_violation(self, monkeypatch, mock_httpx):
        monkeypatch.setenv("PLUM_SCOPE_INCLUDE", "*.allowed.com")
        mock_httpx()
        result = json.loads(http_request("GET", "https://blocked.com/api", audit_unit="test"))
        assert "error" in result

    def test_budget_exhausted(self, target_env, mock_httpx, monkeypatch):
        monkeypatch.setattr("src.tools.http_client.MAX_REQUESTS_PER_AU", 5)
        mock_httpx()
        for i in range(5):
            http_request("GET", "/api", audit_unit="AU-TEST")
        result = json.loads(http_request("GET", "/api", audit_unit="AU-TEST"))
        assert "error" in result
        assert "budget" in result["error"].lower()

    def test_budget_per_au(self, target_env, mock_httpx, monkeypatch):
        monkeypatch.setattr("src.tools.http_client.MAX_REQUESTS_PER_AU", 5)
        mock_httpx()
        for i in range(5):
            http_request("GET", "/api", audit_unit="AU-A")
        result = json.loads(http_request("GET", "/api", audit_unit="AU-B"))
        assert "error" not in result

    def test_success_response_structure(self, target_env, mock_httpx):
        mock_httpx()
        result = json.loads(http_request("GET", "/api", audit_unit="test"))
        assert "status_code" in result
        assert "headers" in result
        assert "body" in result
        assert "elapsed_ms" in result
        assert "indicators" in result

    def test_timeout_handling(self, target_env, mock_httpx):
        mock_httpx(side_effect=httpx.TimeoutException("timeout"))
        result = json.loads(http_request("GET", "/api", audit_unit="test"))
        assert result["status_code"] == -1
        assert "timeout" in result["indicators"]

    def test_connect_error_handling(self, target_env, mock_httpx):
        mock_httpx(side_effect=httpx.ConnectError("refused"))
        result = json.loads(http_request("GET", "/api", audit_unit="test"))
        assert result["status_code"] == -1
        assert "connection_error" in result["indicators"]

    def test_path_without_leading_slash(self, target_env, mock_httpx):
        client = mock_httpx()
        http_request("GET", "api/v1", audit_unit="test")
        call_args = client.request.call_args
        assert "/api/v1" in call_args.kwargs.get("url", "")

    def test_custom_headers(self, target_env, mock_httpx):
        client = mock_httpx()
        http_request("GET", "/api", headers='{"X-Custom": "value"}', audit_unit="test")
        call_args = client.request.call_args
        assert call_args.kwargs["headers"]["X-Custom"] == "value"


class TestHttpRequestSequence:
    def test_multiple_requests(self, target_env, mock_httpx):
        mock_httpx()
        reqs = json.dumps([
            {"method": "GET", "path": "/a"},
            {"method": "GET", "path": "/b"},
            {"method": "GET", "path": "/c"},
        ])
        result = json.loads(http_request_sequence(reqs, audit_unit="test"))
        assert len(result) == 3

    def test_stops_on_error(self, clean_env):
        reqs = json.dumps([
            {"method": "GET", "path": "/a"},
            {"method": "GET", "path": "/b"},
        ])
        result = json.loads(http_request_sequence(reqs, audit_unit="test"))
        assert len(result) == 1
        assert "error" in result[0]

    def test_invalid_json_input(self):
        result = json.loads(http_request_sequence("not json", audit_unit="test"))
        assert "error" in result


class TestCheckCors:
    def test_no_target_url_no_url_param(self, clean_env):
        result = json.loads(check_cors(audit_unit="test"))
        assert "error" in result

    def test_sends_preflight_and_get(self, target_env, mock_httpx):
        client = mock_httpx()
        result = json.loads(check_cors("https://app.example.com/", audit_unit="test"))
        assert "preflight" in result
        assert "get_with_origin" in result
        assert "analysis" in result

    def test_analysis_wildcard(self, target_env, mock_httpx):
        mock_httpx(headers={"access-control-allow-origin": "*"})
        result = json.loads(check_cors("https://app.example.com/", audit_unit="test"))
        assert result["analysis"]["is_wildcard"] is True


class TestCheckAuth:
    def test_sends_unauth_and_auth(self, target_env, mock_httpx):
        mock_httpx()
        result = json.loads(check_auth("/api", audit_unit="test"))
        assert "unauthenticated" in result
        assert "authenticated" in result
        assert "analysis" in result

    def test_analysis_auth_required(self, target_env, mock_httpx):
        mock_httpx(status_code=401)
        result = json.loads(check_auth("/api", audit_unit="test"))
        assert result["analysis"]["auth_required"] is True

    def test_analysis_unauth_succeeds(self, target_env, mock_httpx):
        mock_httpx(status_code=200)
        result = json.loads(check_auth("/api", audit_unit="test"))
        assert result["analysis"]["unauth_succeeds"] is True
