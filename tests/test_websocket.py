from __future__ import annotations

import asyncio
import json
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from src.tools.scope import ScopeViolation

import src.tools.websocket as websocket
from src.tools.websocket import ws_close, ws_connect, ws_fuzz, ws_send


@pytest.fixture(autouse=True)
def reset_connections():
    websocket._connections.clear()
    yield
    websocket._connections.clear()


def _mock_ws(response_headers=None, remote_address=("127.0.0.1", 8080)):
    ws = AsyncMock()
    ws.response_headers = response_headers or {"Upgrade": "websocket"}
    ws.remote_address = remote_address
    return ws


class TestWsConnect:
    async def test_success_returns_connection_id(self, clean_env, scope_env):
        scope_env(include="*.example.com")
        mock_ws = _mock_ws()
        connect_coro = AsyncMock(return_value=mock_ws)
        with patch("src.tools.websocket.websockets.connect", connect_coro):
            result = json.loads(await ws_connect("wss://app.example.com/ws"))
        assert result["status"] == "connected"
        assert "connection_id" in result
        assert result["url"] == "wss://app.example.com/ws"
        assert len(websocket._connections) == 1

    async def test_scope_violation_raises(self, clean_env, scope_env):
        scope_env(include="*.example.com")
        with pytest.raises(ScopeViolation):
            await ws_connect("wss://evil.com/ws")

    async def test_dry_run(self, clean_env, scope_env):
        scope_env(include="*.example.com", dry_run="1")
        result = json.loads(await ws_connect("wss://app.example.com/ws"))
        assert result["dry_run"] is True
        assert result["would_connect"] == "wss://app.example.com/ws"
        assert len(websocket._connections) == 0

    async def test_connection_failure(self, clean_env, scope_env):
        scope_env(include="*.example.com")
        with patch(
            "src.tools.websocket.websockets.connect",
            side_effect=ConnectionRefusedError("refused"),
        ):
            result = json.loads(await ws_connect("wss://app.example.com/ws"))
        assert result["status"] == "failed"
        assert "refused" in result["error"]

    async def test_custom_headers_forwarded(self, clean_env, scope_env):
        scope_env(include="*.example.com")
        mock_ws = _mock_ws()
        with patch("src.tools.websocket.websockets.connect", return_value=mock_ws) as mock_connect:
            await ws_connect(
                "wss://app.example.com/ws",
                headers='{"X-Custom": "value"}',
                cookies="session=abc",
            )
            mock_connect.assert_called_once()
            call_kwargs = mock_connect.call_args
            extra = call_kwargs.kwargs.get("additional_headers") or call_kwargs[1].get("additional_headers")
            assert extra["X-Custom"] == "value"
            assert extra["Cookie"] == "session=abc"


class TestWsSend:
    async def test_send_and_receive(self, clean_env, scope_env):
        scope_env(include="*")
        mock_ws = _mock_ws()
        mock_ws.recv = AsyncMock(side_effect=["response1", asyncio.TimeoutError()])
        websocket._connections["abc"] = mock_ws

        result = json.loads(await ws_send("abc", "hello"))
        mock_ws.send.assert_awaited_once_with("hello")
        assert result["sent"] == "hello"
        assert result["responses"] == ["response1"]
        assert result["count"] == 1

    async def test_invalid_connection_id(self, clean_env):
        result = json.loads(await ws_send("nonexistent", "hello"))
        assert "error" in result
        assert "nonexistent" in result["error"]

    async def test_dry_run(self, clean_env, scope_env):
        scope_env(dry_run="1")
        mock_ws = _mock_ws()
        websocket._connections["abc"] = mock_ws

        result = json.loads(await ws_send("abc", "hello"))
        assert result["dry_run"] is True
        assert result["would_send"] == "hello"
        mock_ws.send.assert_not_awaited()

    async def test_timeout_returns_partial(self, clean_env, scope_env):
        scope_env(include="*")
        mock_ws = _mock_ws()
        mock_ws.recv = AsyncMock(side_effect=asyncio.TimeoutError())
        websocket._connections["abc"] = mock_ws

        result = json.loads(await ws_send("abc", "hello", timeout=0.01))
        assert result["sent"] == "hello"
        assert result["responses"] == []
        assert result["count"] == 0


class TestWsFuzz:
    async def test_template_replacement(self, clean_env, scope_env):
        scope_env(include="*")
        mock_ws = _mock_ws()
        mock_ws.recv = AsyncMock(side_effect=["resp1", "resp2"])
        websocket._connections["abc"] = mock_ws

        payloads = json.dumps(["<script>", "' OR 1=1"])
        result = json.loads(await ws_fuzz("abc", "test {FUZZ} end", payloads))

        assert len(result["results"]) == 2
        calls = [c.args[0] for c in mock_ws.send.call_args_list]
        assert calls[0] == "test <script> end"
        assert calls[1] == "test ' OR 1=1 end"

    async def test_dry_run_returns_payload_count(self, clean_env, scope_env):
        scope_env(dry_run="1")
        mock_ws = _mock_ws()
        websocket._connections["abc"] = mock_ws

        payloads = json.dumps(["a", "b", "c"])
        result = json.loads(await ws_fuzz("abc", "msg {FUZZ}", payloads))
        assert result["dry_run"] is True
        assert result["payload_count"] == 3

    async def test_error_stops_fuzzing(self, clean_env, scope_env):
        scope_env(include="*")
        mock_ws = _mock_ws()
        mock_ws.send = AsyncMock(side_effect=[None, RuntimeError("broken")])
        mock_ws.recv = AsyncMock(return_value="ok")
        websocket._connections["abc"] = mock_ws

        payloads = json.dumps(["p1", "p2", "p3"])
        result = json.loads(await ws_fuzz("abc", "{FUZZ}", payloads))
        # After the error on p2's send, fuzzing should stop (break)
        assert len(result["results"]) == 2
        assert "error" in result["results"][1]


class TestWsClose:
    async def test_existing_connection_removed(self, clean_env):
        mock_ws = _mock_ws()
        websocket._connections["abc"] = mock_ws

        result = json.loads(await ws_close("abc"))
        assert result["status"] == "closed"
        assert result["connection_id"] == "abc"
        assert "abc" not in websocket._connections
        mock_ws.close.assert_awaited_once()

    async def test_nonexistent_returns_error(self, clean_env):
        result = json.loads(await ws_close("nope"))
        assert "error" in result
        assert "nope" in result["error"]

    async def test_close_exception_ignored(self, clean_env):
        mock_ws = _mock_ws()
        mock_ws.close = AsyncMock(side_effect=RuntimeError("close failed"))
        websocket._connections["abc"] = mock_ws

        result = json.loads(await ws_close("abc"))
        assert result["status"] == "closed"
        assert "abc" not in websocket._connections
