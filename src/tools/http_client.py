from __future__ import annotations

import json
import os
import re
import sys
import time
from base64 import b64encode
from collections import defaultdict
from urllib.parse import urlparse

import httpx

from src.tools.scope import check_scope, log_request, ScopeViolation

MAX_BODY_SIZE = 4096
REQUEST_TIMEOUT = 10.0
RATE_LIMIT_DELAY = 0.1
MAX_REQUESTS_PER_AU = 5000

_request_counts: dict[str, int] = defaultdict(int)
_token_cache: dict[str, str] = {}
_runtime_creds: dict[str, str] = {}

SQLI_ERROR_PATTERNS = [
    r"sqlite3\.OperationalError",
    r"sqlite3\.IntegrityError",
    r"near \".*?\": syntax error",
    r"unrecognized token",
    r"no such column",
    r"no such table",
    r"SQL syntax.*?MySQL",
    r"PostgreSQL.*?ERROR",
    r"ORA-\d{5}",
    r"Microsoft.*?ODBC.*?SQL Server",
    r"Unclosed quotation mark",
    r"ProgrammingError",
    r"OperationalError",
]

SQLI_ERROR_RE = re.compile("|".join(SQLI_ERROR_PATTERNS), re.IGNORECASE)


def _target_url() -> str | None:
    val = os.environ.get("TARGET_URL", "").strip()
    return val.rstrip("/") if val else None


_ROLE_ENV_MAP = {
    "attacker": "CREDS_ATTACKER",
    "user": "CREDS_USER",
    "admin": "CREDS_ADMIN",
}


def _auth_type() -> str:
    return os.environ.get("AUTH_TYPE", "auto").lower()


def _exchange_oauth2_cc(client_id: str, client_secret: str) -> str | None:
    cache_key = f"oauth2-cc\x00{client_id}"
    if cache_key in _token_cache:
        return _token_cache[cache_key]

    token_url = os.environ.get("PLUM_TOKEN_URL", "").strip()
    if not token_url:
        print("[plum] OAuth2 CC: PLUM_TOKEN_URL not set", file=sys.stderr)
        return None

    try:
        with httpx.Client(timeout=10.0, verify=False) as client:
            resp = client.post(
                token_url,
                data={"grant_type": "client_credentials"},
                auth=(client_id, client_secret),
            )
            if resp.status_code == 200:
                token = resp.json().get("access_token")
                if token:
                    _token_cache[cache_key] = token
                    print(f"[plum] OAuth2 CC token acquired for {client_id}", file=sys.stderr)
                    return token
            print(f"[plum] OAuth2 CC failed: {resp.status_code} {resp.text[:200]}", file=sys.stderr)
    except Exception as e:
        print(f"[plum] OAuth2 CC exchange failed: {e}", file=sys.stderr)
    return None


def _exchange_oidc(username: str, password: str) -> str | None:
    cache_key = f"oidc\x00{username}\x00{password}"
    if cache_key in _token_cache:
        return _token_cache[cache_key]

    issuer = os.environ.get("PLUM_OIDC_ISSUER", "").strip()
    if not issuer:
        return None

    client_id = os.environ.get("PLUM_OIDC_CLIENT_ID", "plum").strip()
    client_secret = os.environ.get("PLUM_OIDC_CLIENT_SECRET", "").strip()

    try:
        with httpx.Client(timeout=10.0, verify=False) as client:
            disco = client.get(f"{issuer.rstrip('/')}/.well-known/openid-configuration")
            if disco.status_code != 200:
                print(f"[plum] OIDC discovery failed: {disco.status_code}", file=sys.stderr)
                return None
            token_endpoint = disco.json().get("token_endpoint")
            if not token_endpoint:
                print("[plum] OIDC discovery: no token_endpoint in response", file=sys.stderr)
                return None

            data = {
                "grant_type": "password",
                "username": username,
                "password": password,
                "client_id": client_id,
            }
            if client_secret:
                data["client_secret"] = client_secret

            resp = client.post(token_endpoint, data=data)
            if resp.status_code == 200:
                token = resp.json().get("access_token")
                if token:
                    _token_cache[cache_key] = token
                    print(f"[plum] OIDC token acquired for {username}", file=sys.stderr)
                    return token
            print(f"[plum] OIDC token exchange failed: {resp.status_code} {resp.text[:200]}", file=sys.stderr)
    except Exception as e:
        print(f"[plum] OIDC exchange failed: {e}", file=sys.stderr)
    return None


def set_credentials(role: str, value: str) -> str:
    """Set credentials for a role at runtime.

    Call this after obtaining a token from the application's login API.
    Subsequent tool_http_request calls with the same creds_role will
    use this value instead of the env var.

    Accepts the same formats as CREDS_* env vars:
    token:XXX, cookie:name=value, header:Name=Value, or username:password.
    """
    if role not in _ROLE_ENV_MAP:
        return json.dumps({"error": f"Unknown role: {role}. Valid: {', '.join(_ROLE_ENV_MAP)}"})
    if not value.strip():
        return json.dumps({"error": "Empty credential value"})
    _runtime_creds[role] = value.strip()
    _token_cache.clear()
    display = value[:20] + "..." if len(value) > 20 else value
    print(f"[plum] Runtime credential set for {role}: {display}", file=sys.stderr)
    return json.dumps({"status": "ok", "role": role})


def _parse_creds(role: str = "attacker") -> dict[str, str] | None:
    if role not in _ROLE_ENV_MAP:
        return None
    if role in _runtime_creds:
        creds = _runtime_creds[role]
    else:
        env_var = _ROLE_ENV_MAP[role]
        creds = os.environ.get(env_var, "").strip()
    if not creds:
        return None
    if creds.startswith("token:"):
        return {"Authorization": f"Bearer {creds[6:]}"}
    if creds.startswith("cookie:"):
        return {"Cookie": creds[7:]}
    if creds.startswith("header:"):
        name, _, value = creds[7:].partition("=")
        if name and value:
            return {name: value}
        return None
    if ":" in creds:
        auth = _auth_type()
        username, password = creds.split(":", 1)
        if auth == "oidc":
            token = _exchange_oidc(username, password)
            if token:
                return {"Authorization": f"Bearer {token}"}
            print(f"[plum] OIDC exchange failed for {username} (PLUM_OIDC_ISSUER={'set' if os.environ.get('PLUM_OIDC_ISSUER') else 'not set'}), no fallback", file=sys.stderr)
            return None
        if auth == "oauth2-cc":
            token = _exchange_oauth2_cc(username, password)
            if token:
                return {"Authorization": f"Bearer {token}"}
            return None
        if auth == "auto":
            if os.environ.get("PLUM_OIDC_ISSUER"):
                token = _exchange_oidc(username, password)
                if token:
                    return {"Authorization": f"Bearer {token}"}
            if os.environ.get("PLUM_TOKEN_URL"):
                token = _exchange_oauth2_cc(username, password)
                if token:
                    return {"Authorization": f"Bearer {token}"}
        encoded = b64encode(creds.encode()).decode()
        return {"Authorization": f"Basic {encoded}"}
    return None


def _truncate_body(body: str) -> str:
    if len(body) <= MAX_BODY_SIZE:
        return body
    return body[:MAX_BODY_SIZE] + f"\n[TRUNCATED — {len(body)} bytes total]"


def _detect_indicators(
    method: str,
    status_code: int,
    headers: dict[str, str],
    body: str,
    creds_role: str,
) -> list[str]:
    indicators = []

    if SQLI_ERROR_RE.search(body):
        indicators.append("sqli_error")

    if method in ("POST", "PUT", "DELETE") and 200 <= status_code < 300 and not creds_role:
        indicators.append("auth_bypass")

    acao = headers.get("access-control-allow-origin", "")
    if acao == "*":
        indicators.append("cors_wildcard")

    if status_code >= 500:
        indicators.append("status_anomaly")

    return indicators


def _build_response(
    resp: httpx.Response | None,
    method: str,
    creds_role: str = "",
    error: str | None = None,
) -> dict:
    if error:
        indicator = "timeout" if "timeout" in error.lower() else "connection_error"
        return {
            "status_code": -1,
            "headers": {},
            "body": error,
            "elapsed_ms": 0,
            "indicators": [indicator],
        }

    headers = dict(resp.headers)
    body = resp.text
    elapsed_ms = resp.elapsed.total_seconds() * 1000

    indicators = _detect_indicators(method, resp.status_code, headers, body, creds_role)

    return {
        "status_code": resp.status_code,
        "headers": headers,
        "body": _truncate_body(body),
        "elapsed_ms": round(elapsed_ms, 1),
        "indicators": indicators,
    }


def http_request(
    method: str,
    path: str,
    headers: str = "{}",
    body: str | None = None,
    purpose: str = "",
    creds_role: str = "",
    audit_unit: str = "",
    follow_redirects: bool = True,
) -> str:
    if not audit_unit:
        return json.dumps({"error": "audit_unit is required — pass the finding ID (e.g., audit_unit='f001')"})
    _request_counts[audit_unit] += 1
    if _request_counts[audit_unit] > MAX_REQUESTS_PER_AU:
        return json.dumps({
            "error": f"Request budget exhausted for {audit_unit} ({MAX_REQUESTS_PER_AU} max)"
        })

    if path.startswith(("http://", "https://")):
        url = path
    else:
        base = _target_url()
        if not base:
            return json.dumps({"error": "Relative path requires TARGET_URL to be set, or pass a full URL"})
        if not path.startswith("/"):
            path = "/" + path
        url = base + path

    try:
        check_scope(url)
    except ScopeViolation as e:
        return json.dumps({"error": str(e)})

    req_headers = json.loads(headers) if isinstance(headers, str) else headers

    if creds_role:
        cred_headers = _parse_creds(creds_role)
        if cred_headers:
            req_headers.update(cred_headers)

    time.sleep(RATE_LIMIT_DELAY)
    log_request(method.upper(), url, "http_request", audit_unit)

    try:
        with httpx.Client(timeout=REQUEST_TIMEOUT, follow_redirects=False, verify=False) as client:
            resp = None
            redirect_chain = []
            current_url = url
            for _ in range(5):
                resp = client.request(
                    method=method.upper(),
                    url=current_url,
                    headers=req_headers,
                    content=body,
                )
                if resp.status_code not in (301, 302, 303, 307, 308):
                    break
                location = resp.headers.get("location", "")
                if not location:
                    break
                redirect_chain.append({
                    "status": resp.status_code,
                    "location": location,
                    "headers": dict(resp.headers),
                })
                if not follow_redirects:
                    break
                redirect_parsed = urlparse(location)
                if redirect_parsed.scheme and redirect_parsed.hostname:
                    try:
                        check_scope(location)
                    except ScopeViolation:
                        break
                    current_url = location
                else:
                    origin = urlparse(url)
                    current_url = f"{origin.scheme}://{origin.netloc}{location}"
            result = _build_response(resp, method.upper(), creds_role)
            if redirect_chain:
                result["redirect_chain"] = redirect_chain
            return json.dumps(result)
    except httpx.TimeoutException:
        return json.dumps(_build_response(None, method.upper(), creds_role, error=f"Timeout after {REQUEST_TIMEOUT}s for {method} {url}"))
    except httpx.ConnectError as e:
        return json.dumps(_build_response(None, method.upper(), creds_role, error=f"Connection error: {e}"))
    except Exception as e:
        return json.dumps(_build_response(None, method.upper(), creds_role, error=f"Request failed: {e}"))


def http_request_sequence(requests_json: str, audit_unit: str = "") -> str:
    try:
        requests = json.loads(requests_json)
    except json.JSONDecodeError as e:
        return json.dumps({"error": f"Invalid JSON: {e}"})

    results = []
    for req in requests:
        result_str = http_request(
            method=req.get("method", "GET"),
            path=req.get("path", "/"),
            headers=json.dumps(req.get("headers", {})),
            body=req.get("body"),
            purpose=req.get("purpose", ""),
            creds_role=req.get("creds_role", ""),
            audit_unit=audit_unit,
        )
        results.append(json.loads(result_str))
        if "error" in results[-1]:
            break
    return json.dumps(results, indent=2)


def check_cors(url: str = "", origin: str = "https://evil.example.com", audit_unit: str = "") -> str:
    if not url:
        base = _target_url()
        if not base:
            return json.dumps({"error": "url parameter required when TARGET_URL is not set"})
        url = base + "/"
    headers = {
        "Origin": origin,
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "Content-Type",
    }

    results = {}

    preflight_str = http_request(
        method="OPTIONS",
        path=url,
        headers=json.dumps(headers),
        purpose=f"CORS preflight with origin {origin}",
        audit_unit=audit_unit,
    )
    preflight = json.loads(preflight_str)
    results["preflight"] = preflight

    get_str = http_request(
        method="GET",
        path=url,
        headers=json.dumps({"Origin": origin}),
        purpose=f"GET with Origin header {origin}",
        audit_unit=audit_unit,
    )
    get_resp = json.loads(get_str)
    results["get_with_origin"] = get_resp

    acao = get_resp.get("headers", {}).get("access-control-allow-origin", "")
    results["analysis"] = {
        "allow_origin": acao,
        "is_wildcard": acao == "*",
        "reflects_origin": acao == origin,
        "allows_credentials": get_resp.get("headers", {}).get("access-control-allow-credentials", "") == "true",
    }

    return json.dumps(results, indent=2)


def check_auth(path: str, method: str = "GET", body: str | None = None, creds_role: str = "attacker", audit_unit: str = "") -> str:
    unauth_str = http_request(
        method=method,
        path=path,
        body=body,
        purpose=f"Unauthenticated {method} {path}",
        audit_unit=audit_unit,
    )
    unauth = json.loads(unauth_str)

    auth_str = http_request(
        method=method,
        path=path,
        body=body,
        purpose=f"Authenticated ({creds_role}) {method} {path}",
        creds_role=creds_role,
        audit_unit=audit_unit,
    )
    auth = json.loads(auth_str)

    analysis = {
        "creds_role": creds_role,
        "unauth_status": unauth.get("status_code"),
        "auth_status": auth.get("status_code"),
        "auth_required": unauth.get("status_code") in (401, 403),
        "unauth_succeeds": 200 <= unauth.get("status_code", 0) < 300,
    }

    return json.dumps({
        "unauthenticated": unauth,
        "authenticated": auth,
        "analysis": analysis,
    }, indent=2)
