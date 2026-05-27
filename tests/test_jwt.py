from __future__ import annotations

import json
import time

import jwt as pyjwt

from src.tools.jwt import jwt_decode, jwt_encode


def _make_token(payload, algorithm="HS256", key="secret", headers=None):
    return pyjwt.encode(payload, key=key, algorithm=algorithm, headers=headers)


class TestJwtDecode:
    def test_decode_valid_hs256(self):
        token = _make_token({"sub": "user1", "role": "admin"})
        result = json.loads(jwt_decode(token))
        assert result["header"]["alg"] == "HS256"
        assert result["payload"]["sub"] == "user1"
        assert result["payload"]["role"] == "admin"

    def test_decode_expired_token(self):
        token = _make_token({"sub": "u", "exp": int(time.time()) - 3600})
        result = json.loads(jwt_decode(token))
        assert result["expired"] is True

    def test_decode_not_expired(self):
        token = _make_token({"sub": "u", "exp": int(time.time()) + 3600})
        result = json.loads(jwt_decode(token))
        assert result["expired"] is False

    def test_decode_no_exp_claim(self):
        token = _make_token({"sub": "u"})
        result = json.loads(jwt_decode(token))
        assert "expired" not in result
        assert "expires_at" not in result

    def test_decode_unsigned_token(self):
        token = pyjwt.encode({"sub": "u"}, key="", algorithm="none")
        result = json.loads(jwt_decode(token))
        assert result["payload"]["sub"] == "u"
        assert result["header"]["alg"] == "none"

    def test_decode_has_signature_true(self):
        token = _make_token({"sub": "u"})
        result = json.loads(jwt_decode(token))
        assert result["has_signature"] is True

    def test_decode_has_signature_false(self):
        token = pyjwt.encode({"sub": "u"}, key="", algorithm="none")
        result = json.loads(jwt_decode(token))
        assert result["has_signature"] is False

    def test_decode_invalid_token(self):
        result = json.loads(jwt_decode("not-a-jwt"))
        assert "error" in result

    def test_decode_returns_json_string(self):
        token = _make_token({"sub": "u"})
        raw = jwt_decode(token)
        assert isinstance(raw, str)
        json.loads(raw)


class TestJwtEncode:
    def test_encode_none_algorithm(self):
        result = json.loads(jwt_encode('{"sub": "test"}', algorithm="none"))
        assert "token" in result
        decoded = json.loads(jwt_decode(result["token"]))
        assert decoded["header"]["alg"] == "none"
        assert decoded["payload"]["sub"] == "test"

    def test_encode_hs256(self):
        result = json.loads(
            jwt_encode('{"sub": "test"}', algorithm="HS256", key="mysecret")
        )
        assert "token" in result
        decoded = json.loads(jwt_decode(result["token"]))
        assert decoded["header"]["alg"] == "HS256"
        assert decoded["has_signature"] is True

    def test_encode_with_custom_header(self):
        result = json.loads(
            jwt_encode(
                '{"sub": "test"}',
                algorithm="HS256",
                key="secret",
                header_json='{"kid": "key-123"}',
            )
        )
        decoded = json.loads(jwt_decode(result["token"]))
        assert decoded["header"]["kid"] == "key-123"

    def test_encode_invalid_payload_json(self):
        result = json.loads(jwt_encode("not json"))
        assert "error" in result
        assert "payload" in result["error"].lower() or "JSON" in result["error"]

    def test_encode_invalid_header_json(self):
        result = json.loads(
            jwt_encode('{"sub":"u"}', algorithm="HS256", key="s", header_json="bad")
        )
        assert "error" in result

    def test_encode_returns_token_key(self):
        result = json.loads(jwt_encode('{"sub": "u"}'))
        assert "token" in result
        assert isinstance(result["token"], str)

    def test_roundtrip_encode_decode(self):
        payload = {"sub": "roundtrip", "iat": 1234567890}
        encoded = json.loads(
            jwt_encode(json.dumps(payload), algorithm="HS256", key="key")
        )
        decoded = json.loads(jwt_decode(encoded["token"]))
        assert decoded["payload"]["sub"] == "roundtrip"
        assert decoded["payload"]["iat"] == 1234567890

    def test_encode_empty_key_hs256_errors(self):
        result = json.loads(
            jwt_encode('{"sub": "u"}', algorithm="HS256", key="")
        )
        assert "error" in result
