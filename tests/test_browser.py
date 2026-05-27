from __future__ import annotations

import base64
import json
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

import src.tools.browser as browser
from src.tools.browser import (
    _save_screenshot,
    browser_click,
    browser_close,
    browser_execute_js,
    browser_fill,
    browser_get_page_source,
    browser_navigate,
)
from src.tools.scope import ScopeViolation


@pytest.fixture(autouse=True)
def reset_browser_globals():
    """Reset all browser singleton state before and after each test."""
    browser._playwright = None
    browser._browser = None
    browser._context = None
    browser._page = None
    yield
    browser._playwright = None
    browser._browser = None
    browser._context = None
    browser._page = None


@pytest.fixture
def mock_page():
    """Patch _ensure_browser to return an AsyncMock Page and _take_screenshot to skip waits."""
    page = AsyncMock()
    page.url = "https://target.example.com/page"
    page.title = AsyncMock(return_value="Test Page")
    page.goto = AsyncMock(return_value=MagicMock(headers={"content-type": "text/html"}))
    page.click = AsyncMock()
    page.fill = AsyncMock()
    page.evaluate = AsyncMock(return_value="")
    page.content = AsyncMock(return_value="<html><body>hello</body></html>")
    page.screenshot = AsyncMock(return_value=b"\x89PNG fake screenshot bytes")
    page.is_closed = MagicMock(return_value=False)
    page.close = AsyncMock()
    page.wait_for_load_state = AsyncMock()
    page.wait_for_function = AsyncMock()

    mock_shot = {
        "path": "/tmp/plum/screenshots/test.png",
        "finding_id": "",
        "base64": base64.b64encode(b"fake").decode(),
    }

    with (
        patch("src.tools.browser._ensure_browser", return_value=page),
        patch("src.tools.browser._take_screenshot", AsyncMock(return_value=mock_shot)),
    ):
        yield page


# ---------------------------------------------------------------------------
# TestSaveScreenshot
# ---------------------------------------------------------------------------


class TestSaveScreenshot:
    def test_saves_png_to_dir(self, tmp_path):
        with patch.object(browser, "SCREENSHOT_DIR", tmp_path):
            png_data = b"\x89PNG test data"
            result = _save_screenshot(png_data, "login page")
            saved = tmp_path / result["path"].split("/")[-1]
            assert saved.exists()
            assert saved.read_bytes() == png_data

    def test_filename_format(self, tmp_path):
        with patch.object(browser, "SCREENSHOT_DIR", tmp_path):
            result = _save_screenshot(b"x", "my cool finding")
            filename = result["path"].split("/")[-1]
            # Format: YYYYMMDD-HHMMSS-slug.png
            parts = filename.split("-", 2)
            assert len(parts[0]) == 8  # date
            assert filename.endswith(".png")
            assert "my-cool-finding" in filename

    def test_returns_base64(self, tmp_path):
        with patch.object(browser, "SCREENSHOT_DIR", tmp_path):
            png_data = b"\x89PNG test"
            result = _save_screenshot(png_data, "test shot")
            assert "base64" in result
            assert base64.b64decode(result["base64"]) == png_data


# ---------------------------------------------------------------------------
# TestBrowserNavigate
# ---------------------------------------------------------------------------


class TestBrowserNavigate:
    async def test_scope_check(self, mock_page, monkeypatch):
        monkeypatch.setenv("PLUM_SCOPE_INCLUDE", "*.allowed.com")
        import src.tools.scope as scope
        scope._include_patterns = None
        with pytest.raises(ScopeViolation):
            await browser_navigate("https://evil.attacker.com/pwn")

    async def test_dry_run(self, mock_page, monkeypatch):
        monkeypatch.setenv("PLUM_SCOPE_INCLUDE", "*.example.com")
        monkeypatch.setenv("PLUM_DRY_RUN", "1")
        import src.tools.scope as scope
        scope._include_patterns = None
        result = json.loads(await browser_navigate("https://target.example.com/test"))
        assert result["dry_run"] is True
        assert result["would_navigate"] == "https://target.example.com/test"
        mock_page.goto.assert_not_called()


# ---------------------------------------------------------------------------
# TestBrowserClick
# ---------------------------------------------------------------------------


class TestBrowserClick:
    async def test_calls_page_click(self, mock_page, monkeypatch):
        monkeypatch.setenv("PLUM_SCOPE_INCLUDE", "*.example.com")
        await browser_click("#submit-btn")
        mock_page.click.assert_called_once_with("#submit-btn")


# ---------------------------------------------------------------------------
# TestBrowserFill
# ---------------------------------------------------------------------------


class TestBrowserFill:
    async def test_returns_status(self, mock_page, monkeypatch):
        monkeypatch.setenv("PLUM_SCOPE_INCLUDE", "*.example.com")
        result = json.loads(await browser_fill("#username", "admin"))
        assert result["filled"] == "#username"
        assert result["status"] == "ok"


# ---------------------------------------------------------------------------
# TestBrowserExecuteJs
# ---------------------------------------------------------------------------


class TestBrowserExecuteJs:
    async def test_returns_result(self, mock_page, monkeypatch):
        monkeypatch.setenv("PLUM_SCOPE_INCLUDE", "*.example.com")
        mock_page.evaluate = AsyncMock(return_value=42)
        result = json.loads(await browser_execute_js("1 + 1"))
        assert result["result"] == 42

    async def test_error_handling(self, mock_page, monkeypatch):
        monkeypatch.setenv("PLUM_SCOPE_INCLUDE", "*.example.com")
        mock_page.evaluate = AsyncMock(side_effect=Exception("ReferenceError: x is not defined"))
        result = json.loads(await browser_execute_js("x.y.z"))
        assert "error" in result
        assert "ReferenceError" in result["error"]


# ---------------------------------------------------------------------------
# TestBrowserGetPageSource
# ---------------------------------------------------------------------------


class TestBrowserGetPageSource:
    async def test_truncation(self, mock_page, monkeypatch):
        monkeypatch.setenv("PLUM_SCOPE_INCLUDE", "*.example.com")
        big_content = "A" * 250_000
        mock_page.content = AsyncMock(return_value=big_content)
        result = await browser_get_page_source()
        assert len(result) < len(big_content)
        assert "TRUNCATED" in result
        assert result.startswith("A" * 100)


# ---------------------------------------------------------------------------
# TestBrowserClose
# ---------------------------------------------------------------------------


class TestBrowserClose:
    async def test_clears_globals(self):
        browser._playwright = AsyncMock()
        browser._browser = AsyncMock()
        browser._context = AsyncMock()
        page = AsyncMock()
        page.is_closed = MagicMock(return_value=False)
        browser._page = page

        await browser_close()

        assert browser._playwright is None
        assert browser._browser is None
        assert browser._context is None
        assert browser._page is None
