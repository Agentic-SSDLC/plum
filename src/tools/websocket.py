from __future__ import annotations

import asyncio
import json
import uuid
from urllib.parse import urlparse

import websockets
from websockets.asyncio.client import ClientConnection

from src.tools.scope import check_scope, is_dry_run, log_request

RECV_TIMEOUT = 3.0
CONNECT_TIMEOUT = 10.0

_connections: dict[str, ClientConnection] = {}


async def ws_connect(url: str, headers: str = "", cookies: str = "") -> str:
    check_scope(url)
    if is_dry_run():
        return json.dumps({"dry_run": True, "would_connect": url})

    extra_headers = {}
    if headers:
        extra_headers.update(json.loads(headers))
    if cookies:
        extra_headers["Cookie"] = cookies

    log_request("WS_CONNECT", url, "ws_connect")

    try:
        ws = await asyncio.wait_for(
            websockets.connect(url, additional_headers=extra_headers, open_timeout=CONNECT_TIMEOUT),
            timeout=CONNECT_TIMEOUT + 2,
        )
        conn_id = str(uuid.uuid4())[:8]
        _connections[conn_id] = ws
        return json.dumps({
            "connection_id": conn_id,
            "status": "connected",
            "url": url,
            "response_headers": dict(ws.response_headers) if ws.response_headers else {},
        })
    except Exception as e:
        return json.dumps({"status": "failed", "error": str(e)})


async def ws_send(connection_id: str, message: str, timeout: float = RECV_TIMEOUT) -> str:
    ws = _connections.get(connection_id)
    if not ws:
        return json.dumps({"error": f"No connection with ID {connection_id}"})

    if is_dry_run():
        return json.dumps({"dry_run": True, "would_send": message[:200]})

    log_request("WS_SEND", str(ws.remote_address), "ws_send")

    try:
        await ws.send(message)
    except Exception as e:
        return json.dumps({"error": f"Send failed: {e}"})

    responses = []
    try:
        while True:
            resp = await asyncio.wait_for(ws.recv(), timeout=timeout)
            responses.append(str(resp))
            if len(responses) >= 10:
                break
    except asyncio.TimeoutError:
        pass
    except Exception as e:
        responses.append(f"[recv error: {e}]")

    return json.dumps({
        "sent": message,
        "responses": responses,
        "count": len(responses),
    })


async def ws_fuzz(connection_id: str, message_template: str, payloads_json: str) -> str:
    ws = _connections.get(connection_id)
    if not ws:
        return json.dumps({"error": f"No connection with ID {connection_id}"})

    payloads = json.loads(payloads_json)
    if is_dry_run():
        return json.dumps({
            "dry_run": True,
            "template": message_template,
            "payload_count": len(payloads),
        })

    results = []
    for i, payload in enumerate(payloads):
        message = message_template.replace("{FUZZ}", str(payload))
        log_request("WS_SEND", f"fuzz#{i}", "ws_fuzz")

        try:
            await ws.send(message)
            resp = await asyncio.wait_for(ws.recv(), timeout=RECV_TIMEOUT)
            resp_str = str(resp)
            results.append({
                "payload": str(payload),
                "response_length": len(resp_str),
                "response": resp_str[:500],
            })
        except asyncio.TimeoutError:
            results.append({"payload": str(payload), "response": "timeout"})
        except Exception as e:
            results.append({"payload": str(payload), "error": str(e)})
            break

    return json.dumps({"template": message_template, "results": results}, indent=2)


async def ws_close(connection_id: str) -> str:
    ws = _connections.pop(connection_id, None)
    if not ws:
        return json.dumps({"error": f"No connection with ID {connection_id}"})

    try:
        await ws.close()
    except Exception:
        pass
    return json.dumps({"status": "closed", "connection_id": connection_id})
