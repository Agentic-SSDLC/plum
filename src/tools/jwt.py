from __future__ import annotations

import json
import time

import jwt


def jwt_decode(token: str) -> str:
    """Decode a JWT without verification. Returns header, payload, and signature status."""
    try:
        header = jwt.get_unverified_header(token)
    except jwt.exceptions.DecodeError as e:
        return json.dumps({"error": f"Invalid JWT header: {e}"})

    try:
        payload = jwt.decode(token, options={"verify_signature": False}, algorithms=["HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512", "none"])
    except jwt.exceptions.DecodeError as e:
        return json.dumps({"error": f"Invalid JWT payload: {e}"})

    parts = token.split(".")
    has_signature = len(parts) == 3 and len(parts[2]) > 0

    result = {
        "header": header,
        "payload": payload,
        "has_signature": has_signature,
    }

    exp = payload.get("exp")
    if exp:
        result["expired"] = exp < time.time()
        result["expires_at"] = exp

    return json.dumps(result, indent=2, default=str)


def jwt_encode(
    payload_json: str,
    algorithm: str = "none",
    key: str = "",
    header_json: str = "",
) -> str:
    """Encode a JWT with the given algorithm and key.

    For security testing:
    - algorithm="none", key="" → unsigned token (alg:none attack)
    - algorithm="HS256", key=<public_key_pem> → algorithm confusion attack
    - algorithm="HS256", key=<secret> → sign with known/guessed secret
    """
    try:
        payload = json.loads(payload_json)
    except json.JSONDecodeError as e:
        return json.dumps({"error": f"Invalid payload JSON: {e}"})

    headers = None
    if header_json:
        try:
            headers = json.loads(header_json)
        except json.JSONDecodeError as e:
            return json.dumps({"error": f"Invalid header JSON: {e}"})

    try:
        if algorithm.lower() == "none":
            if headers is None:
                headers = {"alg": "none", "typ": "JWT"}
            token = jwt.encode(payload, key="", algorithm="none", headers=headers)
        else:
            signing_key = key if key else ""
            token = jwt.encode(payload, key=signing_key, algorithm=algorithm, headers=headers)
    except Exception as e:
        return json.dumps({"error": f"Encoding failed: {e}"})

    return json.dumps({"token": token})
