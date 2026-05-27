from __future__ import annotations

import json
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from src.tools.ratelimit import test_rate_limit as _test_rate_limit
from src.tools.scope import ScopeViolation


class TestRateLimit:
    async def test_dry_run_returns_dry_run_json(self, clean_env, scope_env):
        scope_env(include="*.example.com", dry_run="1")
        result = await _test_rate_limit(
            url="https://app.example.com/login",
            method="POST",
            count=10,
            interval_ms=0,
        )
        parsed = json.loads(result)
        assert parsed["dry_run"] is True
        assert parsed["would_send"] == 10
        assert parsed["interval_ms"] == 0
        assert parsed["url"] == "https://app.example.com/login"

    async def test_scope_check_raises_for_out_of_scope(self, clean_env, scope_env):
        scope_env(include="*.example.com")
        with pytest.raises(ScopeViolation):
            await _test_rate_limit(
                url="https://evil.com/login",
                method="POST",
                count=5,
                interval_ms=0,
            )

    async def test_count_capped_at_200(self, clean_env, scope_env, monkeypatch):
        scope_env(include="*.example.com")

        request_count = 0

        real_request = httpx.AsyncClient.request

        async def counting_request(self, method, url, **kwargs):
            nonlocal request_count
            request_count += 1
            mock_resp = MagicMock(spec=httpx.Response)
            mock_resp.status_code = 200
            mock_resp.content = b"ok"
            return mock_resp

        monkeypatch.setattr("httpx.AsyncClient.request", counting_request)

        result = await _test_rate_limit(
            url="https://app.example.com/login",
            method="GET",
            count=500,
            interval_ms=0,
        )
        assert request_count == 200
        assert "200 requests" in result
