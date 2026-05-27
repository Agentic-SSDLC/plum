from __future__ import annotations

import json
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

import src.tools.oob as oob_mod
from src.tools.oob import disconnect_oob, get_oob_url, oob_status


@pytest.fixture(autouse=True)
def reset_oob():
    oob_mod._state.clear()
    yield
    oob_mod._state.clear()


@pytest.fixture
def mock_interactsh(monkeypatch):
    monkeypatch.setenv("PLUM_OOB_URL", "https://oast.example.com")
    monkeypatch.setenv("PLUM_OOB_TOKEN", "test-token")

    register_resp = AsyncMock()
    register_resp.status_code = 200
    register_resp.json.return_value = {"success": True}
    register_resp.raise_for_status = MagicMock()

    poll_resp = AsyncMock()
    poll_resp.status_code = 200
    poll_resp.json.return_value = {"data": None, "extra": None, "aes_key": ""}
    poll_resp.raise_for_status = MagicMock()

    deregister_resp = AsyncMock()
    deregister_resp.status_code = 200
    deregister_resp.raise_for_status = MagicMock()

    mock_client = AsyncMock()
    mock_client.post.return_value = register_resp
    mock_client.get.return_value = poll_resp
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)

    monkeypatch.setattr("src.tools.oob.httpx.AsyncClient", lambda **kwargs: mock_client)
    return mock_client


class TestOobIntegration:
    async def test_generate_url(self, mock_interactsh):
        result = await get_oob_url(label="test")
        assert result["status"] == "ok"
        assert "url" in result

    async def test_status_after_connect(self, mock_interactsh):
        await get_oob_url(label="test")
        result = await oob_status()
        assert result["status"] == "connected"

    async def test_disconnect(self, mock_interactsh):
        await get_oob_url(label="setup")
        result = await disconnect_oob()
        assert result["status"] in ("ok", "disconnected")
