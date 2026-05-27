from __future__ import annotations

import json
from datetime import timedelta
from unittest.mock import MagicMock

import httpx

from src.tools.http_client import check_auth, check_cors, http_request


def _mock_response(status_code=200, headers=None, text="OK"):
    resp = MagicMock(spec=httpx.Response)
    resp.status_code = status_code
    resp.headers = headers or {}
    resp.text = text
    resp.content = text.encode()
    resp.elapsed = timedelta(seconds=0.05)
    resp.cookies = {}
    return resp


class TestHttpIntegration:
    def test_get_root(self, monkeypatch):
        monkeypatch.setenv("TARGET_URL", "https://app.example.com")
        monkeypatch.setenv("PLUM_SCOPE_INCLUDE", "*.example.com")

        mock_client = MagicMock()
        mock_client.request.return_value = _mock_response(200, text="<html>Welcome</html>")
        mock_client.__enter__ = lambda self: mock_client
        mock_client.__exit__ = MagicMock(return_value=False)
        monkeypatch.setattr("src.tools.http_client.httpx.Client", lambda **kwargs: mock_client)

        result = json.loads(http_request("GET", "/", audit_unit="test"))
        assert result["status_code"] == 200
        assert "body" in result

    def test_nonexistent_path_404(self, monkeypatch):
        monkeypatch.setenv("TARGET_URL", "https://app.example.com")
        monkeypatch.setenv("PLUM_SCOPE_INCLUDE", "*.example.com")

        mock_client = MagicMock()
        mock_client.request.return_value = _mock_response(404, text="Not Found")
        mock_client.__enter__ = lambda self: mock_client
        mock_client.__exit__ = MagicMock(return_value=False)
        monkeypatch.setattr("src.tools.http_client.httpx.Client", lambda **kwargs: mock_client)

        result = json.loads(http_request("GET", "/nonexistent-path-12345", audit_unit="test"))
        assert result["status_code"] == 404

    def test_cors_check_returns_analysis(self, monkeypatch):
        monkeypatch.setenv("TARGET_URL", "https://app.example.com")
        monkeypatch.setenv("PLUM_SCOPE_INCLUDE", "*.example.com")

        mock_client = MagicMock()
        mock_client.request.return_value = _mock_response(
            200, headers={"access-control-allow-origin": "*"}
        )
        mock_client.__enter__ = lambda self: mock_client
        mock_client.__exit__ = MagicMock(return_value=False)
        monkeypatch.setattr("src.tools.http_client.httpx.Client", lambda **kwargs: mock_client)

        result = json.loads(check_cors(audit_unit="test"))
        assert "analysis" in result
        assert "preflight" in result
        assert "get_with_origin" in result

    def test_auth_check_returns_both_responses(self, monkeypatch):
        monkeypatch.setenv("TARGET_URL", "https://app.example.com")
        monkeypatch.setenv("PLUM_SCOPE_INCLUDE", "*.example.com")

        mock_client = MagicMock()
        mock_client.request.return_value = _mock_response(401)
        mock_client.__enter__ = lambda self: mock_client
        mock_client.__exit__ = MagicMock(return_value=False)
        monkeypatch.setattr("src.tools.http_client.httpx.Client", lambda **kwargs: mock_client)

        result = json.loads(check_auth("/api", audit_unit="test"))
        assert "unauthenticated" in result
        assert "authenticated" in result
        assert "analysis" in result
        assert result["analysis"]["auth_required"] is True
