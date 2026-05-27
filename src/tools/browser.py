from __future__ import annotations

import asyncio
import base64
import json
import os
import time
from pathlib import Path
from playwright.async_api import async_playwright, Browser, BrowserContext, Page

from src.tools.scope import check_scope, is_dry_run

SCREENSHOT_DIR = Path(os.environ.get("PLUM_SCREENSHOT_DIR", "/tmp/plum/screenshots"))
DEBUG_SCREENSHOT_DIR = Path(os.environ.get("PLUM_DEBUG_SCREENSHOT_DIR", "/tmp/plum/debug-screenshots"))
NAV_TIMEOUT = 30_000
ACTION_TIMEOUT = 10_000
MAX_PAGE_SOURCE = 200_000

_playwright = None
_browser: Browser | None = None
_context: BrowserContext | None = None
_page: Page | None = None


async def _ensure_browser() -> Page:
    global _playwright, _browser, _context, _page
    if _page and not _page.is_closed():
        return _page

    if _playwright is None:
        _playwright = await async_playwright().start()

    proxy_url = os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY")
    _browser = await _playwright.chromium.launch(
        headless=True,
        proxy={"server": proxy_url} if proxy_url else None,
        args=[
            "--disable-blink-features=AutomationControlled",
            "--no-sandbox",
            "--disable-dev-shm-usage",
            "--disable-gpu",
        ],
    )
    _context = await _browser.new_context(
        viewport={"width": 1920, "height": 1080},
        locale="en-US",
        user_agent=(
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"
        ),
        ignore_https_errors=True,
    )
    await _context.add_init_script(
        "Object.defineProperty(navigator, 'webdriver', {get: () => undefined})"
    )
    _page = await _context.new_page()
    _page.set_default_navigation_timeout(NAV_TIMEOUT)
    _page.set_default_timeout(ACTION_TIMEOUT)
    return _page


def _save_screenshot(png_bytes: bytes, description: str, auto: bool = False, finding_id: str = "") -> dict:
    target_dir = DEBUG_SCREENSHOT_DIR if auto else SCREENSHOT_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    ts = time.strftime("%Y%m%d-%H%M%S")
    slug = description.replace(" ", "-")[:60]
    prefix = f"{finding_id}-" if finding_id else ""
    filename = f"{ts}-{prefix}{slug}.png"
    path = target_dir / filename
    path.write_bytes(png_bytes)
    return {
        "path": str(path),
        "finding_id": finding_id,
        "base64": base64.b64encode(png_bytes).decode(),
    }


async def _page_has_content(page: Page) -> bool:
    result = await page.evaluate("""() => {
        const text = (document.body?.innerText || '').trim();
        const interactive = document.querySelectorAll(
            'input, button, a[href], table, select, textarea, form'
        ).length;
        return { t: text.length, i: interactive };
    }""")
    return result["t"] > 50 or result["i"] > 5


async def _take_screenshot(page: Page, description: str, auto: bool = False, finding_id: str = "") -> dict:
    try:
        await page.wait_for_load_state("load", timeout=15_000)
    except Exception:
        pass
    try:
        await page.wait_for_load_state("networkidle", timeout=10_000)
    except Exception:
        pass
    try:
        await page.wait_for_function(
            "() => document.body && document.body.offsetHeight > 0",
            timeout=5_000,
        )
    except Exception:
        pass
    await asyncio.sleep(0.5)

    has_content = await _page_has_content(page)
    if not has_content:
        for _ in range(3):
            await asyncio.sleep(2)
            has_content = await _page_has_content(page)
            if has_content:
                break

    png = await page.screenshot(full_page=False)
    result = _save_screenshot(png, description, auto=auto, finding_id=finding_id)
    if not has_content:
        result["blank"] = True
    return result


async def _page_state(page: Page, description: str, response_headers: dict | None = None) -> str:
    title = await page.title()
    text = await page.evaluate("() => document.body?.innerText?.substring(0, 4096) || ''")
    shot = await _take_screenshot(page, description, auto=True)
    result = {
        "url": page.url,
        "title": title,
        "text_content": text,
        "screenshot": shot,
    }
    if response_headers is not None:
        result["response_headers"] = response_headers
    if shot.get("blank"):
        result["warning"] = "Page appears blank — screenshot is not reliable evidence. The page may not have rendered, or a redirect occurred before content loaded."
    return json.dumps(result)


async def browser_navigate(url: str, wait_for: str = "networkidle") -> str:
    check_scope(url)
    if is_dry_run():
        return json.dumps({"dry_run": True, "would_navigate": url})
    page = await _ensure_browser()
    response = await page.goto(url, wait_until=wait_for)
    headers = dict(response.headers) if response else {}
    return await _page_state(page, "navigate", response_headers=headers)


async def browser_click(selector: str) -> str:
    page = await _ensure_browser()
    await page.click(selector)
    await page.wait_for_load_state("domcontentloaded")
    return await _page_state(page, "click")


async def browser_fill(selector: str, value: str) -> str:
    page = await _ensure_browser()
    await page.fill(selector, value)
    return json.dumps({"url": page.url, "filled": selector, "status": "ok"})


async def browser_select_option(selector: str, value: str) -> str:
    page = await _ensure_browser()
    selected = await page.select_option(selector, value)
    return json.dumps({"url": page.url, "selected": selected, "status": "ok"})


async def browser_press_key(key: str) -> str:
    page = await _ensure_browser()
    await page.keyboard.press(key)
    await asyncio.sleep(0.3)
    return json.dumps({"url": page.url, "key": key, "status": "ok"})


async def browser_wait_for(selector: str, timeout: int = 10000) -> str:
    page = await _ensure_browser()
    try:
        await page.wait_for_selector(selector, timeout=timeout)
        visible = await page.is_visible(selector)
        return json.dumps({"found": True, "visible": visible, "selector": selector})
    except Exception:
        return json.dumps({"found": False, "selector": selector, "timeout": timeout})


async def browser_submit_form(url: str, form_data: str, submit_selector: str = "") -> str:
    check_scope(url)
    if is_dry_run():
        return json.dumps({"dry_run": True, "would_submit": url})
    page = await _ensure_browser()
    response = await page.goto(url, wait_until="load")
    headers = dict(response.headers) if response else {}

    fields = json.loads(form_data)
    for sel, val in fields.items():
        await page.fill(sel, val)

    if submit_selector:
        async with page.expect_navigation(wait_until="networkidle", timeout=NAV_TIMEOUT) as nav:
            await page.click(submit_selector)
        nav_response = await nav.value
        if nav_response:
            headers = dict(nav_response.headers)
    else:
        async with page.expect_navigation(wait_until="networkidle", timeout=NAV_TIMEOUT) as nav:
            await page.keyboard.press("Enter")
        nav_response = await nav.value
        if nav_response:
            headers = dict(nav_response.headers)

    return await _page_state(page, "form-submit", response_headers=headers)


async def browser_screenshot(finding_id: str, description: str = "screenshot") -> str:
    page = await _ensure_browser()
    shot = await _take_screenshot(page, description, finding_id=finding_id)
    return json.dumps(shot)


async def browser_get_cookies() -> str:
    page = await _ensure_browser()
    cookies = await page.context.cookies()
    return json.dumps(cookies)


async def browser_set_cookies(cookies_json: str) -> str:
    page = await _ensure_browser()
    cookies = json.loads(cookies_json)
    await page.context.add_cookies(cookies)
    return json.dumps({"status": "ok", "count": len(cookies)})


async def browser_execute_js(script: str) -> str:
    page = await _ensure_browser()
    try:
        result = await page.evaluate(script)
        return json.dumps({"result": result})
    except Exception as e:
        return json.dumps({"error": str(e)})


async def browser_get_page_source() -> str:
    page = await _ensure_browser()
    content = await page.content()
    if len(content) > MAX_PAGE_SOURCE:
        content = content[:MAX_PAGE_SOURCE] + f"\n<!-- TRUNCATED — {len(content)} bytes total -->"
    return content


async def browser_hover(selector: str) -> str:
    page = await _ensure_browser()
    await page.hover(selector)
    await asyncio.sleep(0.3)
    return json.dumps({"url": page.url, "hovered": selector, "status": "ok"})


async def browser_type(selector: str, text: str, delay: int = 50) -> str:
    page = await _ensure_browser()
    await page.click(selector)
    await page.keyboard.type(text, delay=delay)
    return json.dumps({"url": page.url, "typed": selector, "status": "ok"})


async def browser_drag_drop(source: str, target: str) -> str:
    page = await _ensure_browser()
    await page.drag_and_drop(source, target)
    return json.dumps({"url": page.url, "source": source, "target": target, "status": "ok"})


async def browser_get_frames() -> str:
    page = await _ensure_browser()
    frames = []
    for frame in page.frames:
        frames.append({
            "name": frame.name,
            "url": frame.url,
            "is_main": frame == page.main_frame,
        })
    return json.dumps(frames)


async def browser_switch_frame(name_or_url: str) -> str:
    page = await _ensure_browser()
    for frame in page.frames:
        if frame.name == name_or_url or frame.url == name_or_url:
            title = await frame.title()
            text = await frame.evaluate("() => document.body?.innerText?.substring(0, 2048) || ''")
            return json.dumps({
                "switched": True,
                "frame_name": frame.name,
                "frame_url": frame.url,
                "title": title,
                "text_content": text,
            })
    return json.dumps({"switched": False, "error": f"No frame matching '{name_or_url}'"})


async def browser_get_network_log() -> str:
    page = await _ensure_browser()
    entries = await page.evaluate("""() => {
        return performance.getEntriesByType('resource').map(e => ({
            name: e.name,
            type: e.initiatorType,
            duration: Math.round(e.duration),
            size: e.transferSize || 0,
        }));
    }""")
    return json.dumps(entries)


async def browser_intercept(url_pattern: str, response_body: str = "", status: int = 200, headers_json: str = "{}") -> str:
    page = await _ensure_browser()
    hdrs = json.loads(headers_json)

    async def handle_route(route):
        await route.fulfill(status=status, body=response_body, headers=hdrs)

    await page.route(url_pattern, handle_route)
    return json.dumps({"intercepting": url_pattern, "status": status})


async def browser_clear_intercepts() -> str:
    page = await _ensure_browser()
    await page.unroute_all()
    return json.dumps({"status": "ok", "cleared": True})


async def browser_close() -> str:
    global _browser, _context, _page, _playwright
    if _page and not _page.is_closed():
        await _page.close()
    if _context:
        await _context.close()
    if _browser:
        await _browser.close()
    if _playwright:
        await _playwright.stop()
    _page = _context = _browser = _playwright = None
    return json.dumps({"status": "closed"})
