"""Plum MCP server — single entry point exposing all tools.

Tool groups are controlled by the PLUM_TOOLS env var (comma-separated).
Available groups: http, browser, websocket, headers, ratelimit, oob, jwt.
Default: all groups enabled.
"""
from __future__ import annotations

import os

from mcp.server.fastmcp import FastMCP

_TOOL_GROUPS = {g.strip() for g in os.environ.get("PLUM_TOOLS", "http,browser,websocket,headers,ratelimit,oob,jwt").split(",")}

def _enabled(group: str) -> bool:
    return group in _TOOL_GROUPS

if _enabled("http"):
    from src.tools.http_client import (
        check_auth,
        check_cors,
        http_request,
        http_request_sequence,
        set_credentials,
    )


if _enabled("browser"):
    from src.tools.browser import (
        browser_clear_intercepts,
        browser_click,
        browser_close,
        browser_drag_drop,
        browser_execute_js,
        browser_fill,
        browser_get_cookies,
        browser_get_frames,
        browser_get_network_log,
        browser_get_page_source,
        browser_hover,
        browser_intercept,
        browser_navigate,
        browser_press_key,
        browser_screenshot,
        browser_select_option,
        browser_set_cookies,
        browser_submit_form,
        browser_switch_frame,
        browser_type,
        browser_wait_for,
    )

if _enabled("websocket"):
    from src.tools.websocket import (
        ws_close,
        ws_connect,
        ws_fuzz,
        ws_send,
    )

if _enabled("headers"):
    from src.tools.headers import scan_tls

if _enabled("ratelimit"):
    from src.tools.ratelimit import test_rate_limit

if _enabled("oob"):
    from src.tools.oob import get_oob_url, retrieve_oob_results, oob_status, disconnect_oob

if _enabled("jwt"):
    from src.tools.jwt import jwt_decode, jwt_encode


mcp = FastMCP(
    "plum",
    instructions=(
        "Web application security testing transport tools. Provides HTTP request execution "
        "with credential management and response indicator detection, browser automation via "
        "Playwright for client-side testing and screenshot evidence capture, WebSocket "
        "connect/send/fuzz, security header and TLS scanning, rate limit detection, "
        "and OOB callback server. "
        "Use tool_http_request() to probe endpoints, tool_browser_navigate() for JS-heavy "
        "apps, and tool_browser_screenshot() to capture PoC evidence. "
        "For client-side testing, use the tool_browser_* MCP tools — do NOT attempt to "
        "import or use Playwright directly. Credentials are managed via the creds_role "
        "parameter on HTTP tools — no external credential setup is needed."
    ),
)

# ── HTTP client tools ─────────────────────────────────────

if _enabled("http"):
    @mcp.tool(description="Execute a single HTTP request. Pass a full URL (https://...) or a relative path (resolved against TARGET_URL if set). Returns status, headers, truncated body, elapsed time, and auto-detected indicators (sqli_error, auth_bypass, cors_wildcard, status_anomaly, connection_error, timeout). Set creds_role to send authenticated requests: 'attacker', 'user', or 'admin'. Leave empty for unauthenticated. Set follow_redirects=false to stop at the first redirect. audit_unit is required (pass the finding ID).")
    def tool_http_request(
        method: str,
        path: str,
        headers: str = "{}",
        body: str = "",
        purpose: str = "",
        creds_role: str = "",
        audit_unit: str = "",
        follow_redirects: bool = True,
    ) -> str:
        return http_request(method, path, headers, body or None, purpose, creds_role, audit_unit, follow_redirects)

    @mcp.tool(description="Execute an ordered sequence of HTTP requests. Input is a JSON array of request objects with method, path, headers, body, purpose, creds_role fields. Stops on error. audit_unit is required.")
    def tool_http_request_sequence(requests_json: str, audit_unit: str = "") -> str:
        return http_request_sequence(requests_json, audit_unit)

    @mcp.tool(description="Test CORS configuration by sending OPTIONS preflight and GET with Origin header. Pass the full target URL to test. Returns preflight response, GET response, and analysis (is_wildcard, reflects_origin, allows_credentials). audit_unit is required.")
    def tool_check_cors(url: str = "", origin: str = "https://evil.example.com", audit_unit: str = "") -> str:
        return check_cors(url, origin, audit_unit)

    @mcp.tool(description="Test authentication requirements by sending the same request with and without credentials. Set creds_role to 'attacker', 'user', or 'admin'. Returns both responses and analysis (auth_required, unauth_succeeds). audit_unit is required.")
    def tool_check_auth(path: str, method: str = "GET", body: str = "", creds_role: str = "attacker", audit_unit: str = "") -> str:
        return check_auth(path, method, body or None, creds_role, audit_unit)

    @mcp.tool(description="Set credentials for a role at runtime. Call this after obtaining a token from the application's login API. Subsequent tool_http_request calls with the same creds_role will use this value. Accepts: token:XXX, cookie:name=value, header:Name=Value. Roles: attacker, user, admin.")
    def tool_set_credentials(role: str, value: str) -> str:
        return set_credentials(role, value)


# ── Browser automation tools ─────────────────────────────

if _enabled("browser"):
    @mcp.tool(description="Navigate to a URL in a headless browser. Returns page title, rendered text content, and a screenshot. Use wait_for to control when the page is considered loaded: 'load' (default), 'networkidle', or 'domcontentloaded'.")
    async def tool_browser_navigate(url: str, wait_for: str = "load") -> str:
        return await browser_navigate(url, wait_for)

    @mcp.tool(description="Click an element by CSS selector. Returns page state after click and a screenshot.")
    async def tool_browser_click(selector: str) -> str:
        return await browser_click(selector)

    @mcp.tool(description="Fill an input field by CSS selector with the given value. For <select> dropdowns, use tool_browser_select_option instead.")
    async def tool_browser_fill(selector: str, value: str) -> str:
        return await browser_fill(selector, value)

    @mcp.tool(description="Select an option in a <select> dropdown by CSS selector. value is the option value or label to select.")
    async def tool_browser_select_option(selector: str, value: str) -> str:
        return await browser_select_option(selector, value)

    @mcp.tool(description="Press a keyboard key. Use for dismissing modals (Escape), submitting forms (Enter), tabbing between fields (Tab), or keyboard shortcuts (e.g., 'Control+a'). Key names follow Playwright conventions: Enter, Escape, Tab, Backspace, Delete, ArrowUp, ArrowDown, etc.")
    async def tool_browser_press_key(key: str) -> str:
        return await browser_press_key(key)

    @mcp.tool(description="Wait for a CSS selector to appear in the DOM. Use after navigation or actions that trigger async content loading in SPAs. Returns {found, visible, selector}. Default timeout 10s.")
    async def tool_browser_wait_for(selector: str, timeout: int = 10000) -> str:
        return await browser_wait_for(selector, timeout)

    @mcp.tool(description="Navigate to a URL, fill form fields, and submit. form_data is a JSON object mapping CSS selectors to values. Returns response after submission and a screenshot.")
    async def tool_browser_submit_form(url: str, form_data: str, submit_selector: str = "") -> str:
        return await browser_submit_form(url, form_data, submit_selector)

    @mcp.tool(description="Take a deliberate screenshot of the current page for evidence. finding_id is required — the finding this screenshot belongs to (e.g., 'f201'). The finding ID is included in the filename for traceability. Use description to label what the screenshot proves (e.g., 'xss-payload-executed', 'unauthorized-admin-panel'). Returns {path, finding_id, base64}. After capturing, link the path to the finding via update_finding with evidence_type='screenshot'.")
    async def tool_browser_screenshot(finding_id: str, description: str = "screenshot") -> str:
        return await browser_screenshot(finding_id, description)

    @mcp.tool(description="Get all cookies for the current browser session. Returns JSON array of cookies.")
    async def tool_browser_get_cookies() -> str:
        return await browser_get_cookies()

    @mcp.tool(description="Set cookies in the browser session. Input is a JSON array of cookie objects with name, value, domain, path fields. Use for session replay or credential switching.")
    async def tool_browser_set_cookies(cookies_json: str) -> str:
        return await browser_set_cookies(cookies_json)

    @mcp.tool(description="Execute JavaScript in the current page context. Returns the result as a string. Use for XSS verification (check if injected script ran), DOM inspection, or extracting page state.")
    async def tool_browser_execute_js(script: str) -> str:
        return await browser_execute_js(script)

    @mcp.tool(description="Hover over an element by CSS selector. Use to trigger hover menus, tooltips, or reveal hidden elements.")
    async def tool_browser_hover(selector: str) -> str:
        return await browser_hover(selector)

    @mcp.tool(description="Type text character-by-character into a focused element. Unlike fill (which sets the value directly), this fires keydown/keypress/keyup events for each character. Use when the app validates on each keystroke. delay is milliseconds between keystrokes (default 50).")
    async def tool_browser_type(selector: str, text: str, delay: int = 50) -> str:
        return await browser_type(selector, text, delay)

    @mcp.tool(description="Drag an element to another element. source and target are CSS selectors. Use for file upload testing, reordering, or UI manipulation.")
    async def tool_browser_drag_drop(source: str, target: str) -> str:
        return await browser_drag_drop(source, target)

    @mcp.tool(description="List all frames (iframes) on the current page. Returns name, URL, and whether each is the main frame. Use to identify iframes for clickjacking testing or to find embedded content.")
    async def tool_browser_get_frames() -> str:
        return await browser_get_frames()

    @mcp.tool(description="Switch browser context to an iframe by its name or URL. Returns the frame's title and text content. Use after get_frames to interact with content inside iframes (OAuth popups, embedded widgets). execute_js and other tools will operate on the main frame unless you use this.")
    async def tool_browser_switch_frame(name_or_url: str) -> str:
        return await browser_switch_frame(name_or_url)

    @mcp.tool(description="Get the browser's network log (resource timing entries). Returns URLs, types (xhr, fetch, script, css), durations, and transfer sizes for all resources loaded by the page. Use to discover hidden API calls, auth tokens in requests, or data exfiltration from XSS.")
    async def tool_browser_get_network_log() -> str:
        return await browser_get_network_log()

    @mcp.tool(description="Intercept requests matching a URL pattern and return a custom response. Use to tamper with API responses and test client-side trust assumptions. url_pattern supports glob (**/api/*) or regex. Call clear_intercepts to remove all intercepts.")
    async def tool_browser_intercept(url_pattern: str, response_body: str = "", status: int = 200, headers_json: str = "{}") -> str:
        return await browser_intercept(url_pattern, response_body, status, headers_json)

    @mcp.tool(description="Remove all request intercepts set by tool_browser_intercept.")
    async def tool_browser_clear_intercepts() -> str:
        return await browser_clear_intercepts()

    @mcp.tool(description="Get the full HTML source of the current page.")
    async def tool_browser_get_page_source() -> str:
        return await browser_get_page_source()

    @mcp.tool(description="Close the browser session and release resources.")
    async def tool_browser_close() -> str:
        return await browser_close()

# ── WebSocket testing tools ──────────────────────────────

if _enabled("websocket"):
    @mcp.tool(description="Establish a WebSocket connection. Returns connection_id for subsequent ws_send/ws_fuzz/ws_close calls. headers: optional JSON object. cookies: optional cookie string.")
    async def tool_ws_connect(url: str, headers: str = "", cookies: str = "") -> str:
        return await ws_connect(url, headers, cookies)

    @mcp.tool(description="Send a message on an established WebSocket connection. Returns server response(s) within timeout (default 3s). connection_id from tool_ws_connect.")
    async def tool_ws_send(connection_id: str, message: str, timeout: float = 3.0) -> str:
        return await ws_send(connection_id, message, timeout)

    @mcp.tool(description="Fuzz a WebSocket endpoint. Sends message_template with {FUZZ} replaced by each payload. Returns raw responses for each payload. payloads_json: JSON array of payload strings.")
    async def tool_ws_fuzz(connection_id: str, message_template: str, payloads_json: str) -> str:
        return await ws_fuzz(connection_id, message_template, payloads_json)

    @mcp.tool(description="Close a WebSocket connection and release resources. connection_id from tool_ws_connect.")
    async def tool_ws_close(connection_id: str) -> str:
        return await ws_close(connection_id)

# ── TLS analysis tools ───────────────────────────────────

if _enabled("headers"):
    @mcp.tool(description="Test TLS configuration: protocol versions, cipher suites, certificate chain validity, weak protocol support. Probes for TLS 1.0/1.1 acceptance, weak ciphers, expired/mismatched certificates.")
    async def tool_scan_tls(hostname: str, port: int = 443) -> str:
        return await scan_tls(hostname, port)

# ── Rate limiting testing tools ──────────────────────────

if _enabled("ratelimit"):
    @mcp.tool(description="Test rate limiting by sending rapid sequential requests. Detects HTTP 429, delayed responses, and CAPTCHAs. Returns response timeline with threshold detection. count: number of requests (max 200). interval_ms: delay between requests in milliseconds.")
    async def tool_test_rate_limit(url: str, method: str, count: int, interval_ms: int, headers: str = "", body: str = "") -> str:
        return await test_rate_limit(url, method, count, interval_ms, headers, body)

# ── OOB callback server tools ────────────────────────────

if _enabled("oob"):
    @mcp.tool(description="Generate a unique OOB callback URL. Inject this URL as a payload in SSRF, blind XSS, XXE, or other blind vulnerability tests. Use label to track which test triggered a callback (e.g., 'ssrf-user-avatar', 'xxe-import'). Auto-connects to the pre-deployed interactsh server (PLUM_OOB_URL/PLUM_OOB_TOKEN) on first call.")
    async def tool_oob_url(label: str = "") -> str:
        result = await get_oob_url(label)
        if result["status"] == "error":
            return result["message"]
        return f"URL: {result['url']}\nLabel: {result['label']}\n{result['message']}"

    @mcp.tool(description="Retrieve OOB interaction results from the pre-deployed interactsh server. Returns details of each callback: protocol, remote address, timestamp, raw request. Optionally filter by label. Call after injecting an OOB URL and waiting a few seconds. Auto-connects on first call.")
    async def tool_oob_retrieve_results(label: str = "") -> str:
        result = await retrieve_oob_results(label)
        if result["status"] == "error":
            return result["message"]
        lines = [f"Interactions: {result['count']}"]
        for i, interaction in enumerate(result["interactions"], 1):
            lines.append(f"\n--- Interaction {i} ---")
            for key in ("protocol", "remote-address", "timestamp", "raw-request", "label"):
                if key in interaction:
                    lines.append(f"  {key}: {interaction[key]}")
        if not result["interactions"]:
            lines.append("No callbacks detected yet.")
        return "\n".join(lines)

    @mcp.tool(description="Check OOB connection status — whether connected, server URL, and active tracking labels.")
    async def tool_oob_status() -> str:
        result = await oob_status()
        lines = [f"Status: {result['status']}"]
        if result.get("server_url"):
            lines.append(f"Server URL: {result['server_url']}")
        if result.get("labels"):
            lines.append(f"Active labels: {result['labels']}")
        if result.get("message"):
            lines.append(result["message"])
        return "\n".join(lines)

    @mcp.tool(description="Disconnect from the OOB server and deregister the client. Call when blind testing is complete.")
    async def tool_oob_disconnect() -> str:
        result = await disconnect_oob()
        return f"Status: {result['status']}\n{result['message']}"


# ── JWT tools ────────────────────────────────────────────

if _enabled("jwt"):
    @mcp.tool(description="Decode a JWT without verification. Returns header (algorithm, type), payload (claims), signature status, and expiration check. Use to inspect tokens from Authorization headers or cookies.")
    def tool_jwt_decode(token: str) -> str:
        return jwt_decode(token)

    @mcp.tool(description="Encode a JWT for security testing. algorithm='none' with empty key creates an unsigned token (alg:none attack). algorithm='HS256' with a public key PEM as key tests algorithm confusion (RS256→HS256). algorithm='HS256' with a guessed secret tests weak signing keys. header_json overrides the JWT header if provided.")
    def tool_jwt_encode(payload_json: str, algorithm: str = "none", key: str = "", header_json: str = "") -> str:
        return jwt_encode(payload_json, algorithm, key, header_json)


if __name__ == "__main__":
    mcp.run(transport="stdio")
