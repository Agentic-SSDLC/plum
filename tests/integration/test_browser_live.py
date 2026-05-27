from __future__ import annotations

import json
from unittest.mock import AsyncMock, MagicMock, patch

import src.tools.browser as browser_mod
from src.tools.browser import (
    browser_close,
    browser_get_page_source,
    browser_navigate,
)

import pytest


@pytest.fixture(autouse=True)
def reset_browser():
    browser_mod._playwright = None
    browser_mod._browser = None
    browser_mod._context = None
    browser_mod._page = None
    yield
    browser_mod._playwright = None
    browser_mod._browser = None
    browser_mod._context = None
    browser_mod._page = None


@pytest.fixture
def mock_page(monkeypatch):
    page = AsyncMock()
    page.url = "https://app.example.com/"
    page.title = AsyncMock(return_value="Test App")
    page.is_closed.return_value = False
    page.evaluate = AsyncMock(return_value="page text content")
    page.content = AsyncMock(return_value="<html><body>Hello</body></html>")
    page.screenshot = AsyncMock(return_value=b"\x89PNG fake")
    page.goto = AsyncMock(return_value=MagicMock(headers={"content-type": "text/html"}))
    page.wait_for_load_state = AsyncMock()
    page.wait_for_function = AsyncMock()

    monkeypatch.setattr("src.tools.browser._ensure_browser", AsyncMock(return_value=page))
    monkeypatch.setattr(
        "src.tools.browser._take_screenshot",
        AsyncMock(return_value={"path": "/tmp/test.png", "base64": "abc", "finding_id": ""}),
    )
    monkeypatch.setenv("PLUM_SCOPE_INCLUDE", "*.example.com")
    return page


class TestBrowserIntegration:
    async def test_navigate_and_screenshot(self, mock_page):
        result = json.loads(await browser_navigate("https://app.example.com/"))
        assert "url" in result
        assert "screenshot" in result

    async def test_page_source(self, mock_page):
        source = await browser_get_page_source()
        assert "<html>" in source
        assert len(source) > 0

    async def test_close(self, mock_page):
        mock_page.is_closed = MagicMock(return_value=False)
        mock_page.close = AsyncMock()
        browser_mod._page = mock_page
        browser_mod._browser = AsyncMock()
        browser_mod._context = AsyncMock()
        browser_mod._playwright = AsyncMock()

        result = json.loads(await browser_close())
        assert result["status"] == "closed"
        assert browser_mod._page is None
