from __future__ import annotations

import pytest

import src.tools.oob as oob
from src.tools.oob import (
    _InteractshClient,
    _random_alnum,
    disconnect_oob,
    get_oob_url,
    oob_status,
)


@pytest.fixture(autouse=True)
def reset_oob_state():
    oob._state.clear()
    yield
    oob._state.clear()


class TestRandomAlnum:
    def test_length_matches(self):
        for n in (0, 1, 10, 33):
            assert len(_random_alnum(n)) == n

    def test_only_lowercase_and_digits(self):
        result = _random_alnum(200)
        allowed = set("abcdefghijklmnopqrstuvwxyz0123456789")
        assert set(result).issubset(allowed)


class TestInteractshClient:
    def test_init_correlation_id_length(self):
        client = _InteractshClient("https://oob.example.com", "tok")
        assert len(client.correlation_id) == 20

    def test_init_has_rsa_keys(self):
        client = _InteractshClient("https://oob.example.com", "tok")
        assert client._private_key is not None
        assert client._public_key is not None

    def test_generate_url_contains_correlation_id(self):
        client = _InteractshClient("https://oob.example.com", "tok")
        url = client.generate_url("lbl")
        assert client.correlation_id in url
        assert url.startswith("https://oob.example.com/")

    def test_generate_url_total_suffix_length(self):
        client = _InteractshClient("https://oob.example.com", "tok")
        url = client.generate_url()
        suffix = url.split("/")[-1]
        # correlation_id (20) + nonce (13) = 33
        assert len(suffix) == 33


class TestGetOobUrl:
    async def test_no_env_vars_returns_error(self, clean_env):
        result = await get_oob_url()
        assert result["status"] == "error"
        assert "not set" in result["message"]

    async def test_connection_failure_returns_error(self, clean_env, monkeypatch):
        monkeypatch.setenv("PLUM_OOB_URL", "https://oob.example.com")
        monkeypatch.setenv("PLUM_OOB_TOKEN", "tok")

        async def _fail_post(self, *args, **kwargs):
            raise ConnectionError("refused")

        monkeypatch.setattr("httpx.AsyncClient.post", _fail_post)
        result = await get_oob_url()
        assert result["status"] == "error"
        assert "Failed to connect" in result["message"]


class TestOobStatus:
    async def test_not_configured(self, clean_env):
        result = await oob_status()
        assert result["status"] == "not_configured"


class TestDisconnectOob:
    async def test_not_connected(self):
        result = await disconnect_oob()
        assert result["status"] == "not_connected"
        assert "Not connected" in result["message"]
