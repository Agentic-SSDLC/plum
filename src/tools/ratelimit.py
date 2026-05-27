from __future__ import annotations

import asyncio
import json
import time

import httpx

from src.tools.scope import check_scope, is_dry_run, log_request

REQUEST_TIMEOUT = 10.0


async def test_rate_limit(
    url: str,
    method: str,
    count: int,
    interval_ms: int,
    headers: str = "",
    body: str = "",
) -> str:
    check_scope(url)
    if is_dry_run():
        return json.dumps({
            "dry_run": True,
            "would_send": count,
            "interval_ms": interval_ms,
            "url": url,
        })

    extra_headers = json.loads(headers) if headers else {}
    interval_s = interval_ms / 1000.0
    count = min(count, 200)
    timeline = []

    async with httpx.AsyncClient(timeout=REQUEST_TIMEOUT, verify=False) as client:
        for i in range(count):
            t0 = time.monotonic()
            log_request(method, url, "test_rate_limit")
            try:
                resp = await client.request(
                    method, url, headers=extra_headers,
                    content=body if body else None,
                )
                elapsed = time.monotonic() - t0
                timeline.append({
                    "request": i + 1,
                    "status": resp.status_code,
                    "elapsed_ms": round(elapsed * 1000),
                    "size": len(resp.content),
                })
            except httpx.RequestError as e:
                elapsed = time.monotonic() - t0
                timeline.append({
                    "request": i + 1,
                    "error": str(e),
                    "elapsed_ms": round(elapsed * 1000),
                })

            if interval_s > 0 and i < count - 1:
                await asyncio.sleep(interval_s)

    # analyze
    statuses = [t.get("status") for t in timeline if t.get("status")]
    rate_limited_at = None
    for t in timeline:
        if t.get("status") == 429:
            rate_limited_at = t["request"]
            break

    delayed = [t for t in timeline if t.get("elapsed_ms", 0) > 2000]
    captcha = [t for t in timeline if t.get("size", 0) > 0 and t.get("status") == 200 and t.get("elapsed_ms", 0) > 3000]

    status_counts = {}
    for s in statuses:
        status_counts[s] = status_counts.get(s, 0) + 1

    lines = [f"## Rate Limit Test: {method} {url}\n"]
    lines.append(f"Sent {count} requests at {interval_ms}ms intervals.\n")
    lines.append(f"Status distribution: {json.dumps(status_counts)}")

    if rate_limited_at:
        lines.append(f"\n**Rate limiting detected at request #{rate_limited_at}** (HTTP 429)")
        lines.append(f"Threshold: ~{rate_limited_at - 1} requests before limiting kicks in")
    elif delayed:
        lines.append(f"\n**Possible throttling**: {len(delayed)} requests took >2s (may indicate server-side delays)")
    else:
        lines.append(f"\n**No rate limiting detected** after {count} requests")
        lines.append("⚠ Endpoint may be vulnerable to brute-force or abuse")

    # show timeline summary
    lines.append("\n### Timeline (first 10 + rate-limit transition)\n")
    lines.append("| # | Status | Elapsed (ms) |")
    lines.append("|---|--------|-------------|")
    shown = set()
    for t in timeline[:10]:
        lines.append(f"| {t['request']} | {t.get('status', 'ERR')} | {t.get('elapsed_ms', '?')} |")
        shown.add(t["request"])
    if rate_limited_at and rate_limited_at not in shown:
        # show the transition
        if rate_limited_at > 1:
            prev = timeline[rate_limited_at - 2]
            if prev["request"] not in shown:
                lines.append(f"| {prev['request']} | {prev.get('status', 'ERR')} | {prev.get('elapsed_ms', '?')} |")
        rl = timeline[rate_limited_at - 1]
        lines.append(f"| {rl['request']} | **{rl.get('status', 'ERR')}** | {rl.get('elapsed_ms', '?')} |")

    return "\n".join(lines)
