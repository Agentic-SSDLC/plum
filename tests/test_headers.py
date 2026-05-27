from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

import pytest

from src.tools.headers import scan_tls


class TestScanTls:
    async def test_dry_run_returns_json(self, clean_env, scope_env):
        scope_env(dry_run="1")
        result = json.loads(await scan_tls("example.com", 443))
        assert result["dry_run"] is True
        assert result["would_scan"] == "example.com:443"

    async def test_connection_error_returns_message(self, clean_env):
        with patch("src.tools.headers.socket.create_connection", side_effect=OSError("Connection refused")):
            result = await scan_tls("unreachable.example.com", 443)
        assert "Connection refused" in result
        assert "Connection failed" in result

    async def test_detects_weak_cipher(self, clean_env):
        mock_ssock = MagicMock()
        mock_ssock.version.return_value = "TLSv1.2"
        mock_ssock.cipher.return_value = ("RC4-SHA", "TLSv1.2", 128)
        mock_ssock.getpeercert.return_value = None
        mock_ssock.__enter__ = MagicMock(return_value=mock_ssock)
        mock_ssock.__exit__ = MagicMock(return_value=False)

        mock_sock = MagicMock()
        mock_sock.__enter__ = MagicMock(return_value=mock_sock)
        mock_sock.__exit__ = MagicMock(return_value=False)

        mock_ctx = MagicMock()
        mock_ctx.wrap_socket.return_value = mock_ssock

        import ssl

        with (
            patch("src.tools.headers.socket.create_connection", return_value=mock_sock),
            patch("src.tools.headers.ssl.create_default_context", return_value=mock_ctx),
            patch("src.tools.headers.ssl.SSLContext", return_value=mock_ctx),
        ):
            result = await scan_tls("weak.example.com", 443)

        assert "RC4" in result
        assert "Weak cipher" in result
