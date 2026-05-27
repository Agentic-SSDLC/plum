"""OOB callback client — connects to a pre-deployed interactsh server.

Deploy the server with oob-deploy.sh, pass PLUM_OOB_URL and PLUM_OOB_TOKEN
as env vars. The client auto-connects on first use.
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import uuid
from typing import Any

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

CORR_ID_LEN = 20
NONCE_LEN = 13

_state: dict[str, Any] = {}


def _random_alnum(length: int) -> str:
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    return "".join(secrets.choice(alphabet) for _ in range(length))


class _InteractshClient:
    """Interactsh register/poll/deregister client using RSA-OAEP + AES-CTR."""

    def __init__(self, server_url: str, token: str):
        self.server_url = server_url.rstrip("/")
        self.token = token
        self._private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self._public_key = self._private_key.public_key()
        self.correlation_id = _random_alnum(CORR_ID_LEN)
        self.secret = str(uuid.uuid4())
        self._labels: dict[str, str] = {}

    def _headers(self) -> dict[str, str]:
        h: dict[str, str] = {}
        if self.token:
            h["Authorization"] = self.token
        return h

    async def register(self) -> None:
        pub_pem = self._public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.post(
                f"{self.server_url}/register",
                json={
                    "public-key": base64.b64encode(pub_pem).decode(),
                    "secret-key": self.secret,
                    "correlation-id": self.correlation_id,
                },
                headers=self._headers(),
            )
            resp.raise_for_status()

    def generate_url(self, label: str = "") -> str:
        nonce = _random_alnum(NONCE_LEN)
        if label:
            self._labels[nonce] = label
        return f"{self.server_url}/{self.correlation_id}{nonce}"

    async def poll(self, label: str = "") -> list[dict[str, Any]]:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.get(
                f"{self.server_url}/poll",
                params={"id": self.correlation_id, "secret": self.secret},
                headers=self._headers(),
            )
            resp.raise_for_status()

        data = resp.json()
        interactions = self._decrypt(data)

        if label:
            interactions = [i for i in interactions if i.get("label") == label]
        return interactions

    def _decrypt(self, data: dict[str, Any]) -> list[dict[str, Any]]:
        interactions: list[dict[str, Any]] = []

        for item_b64 in data.get("extra", []):
            try:
                parsed = json.loads(item_b64) if isinstance(item_b64, str) else item_b64
                self._tag_label(parsed)
                interactions.append(parsed)
            except Exception:
                pass

        aes_key_enc = data.get("aes_key", "")
        if not aes_key_enc or not data.get("data"):
            return interactions

        try:
            aes_key = self._private_key.decrypt(
                base64.b64decode(aes_key_enc),
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None,
                ),
            )
        except Exception:
            return interactions

        for item_b64 in data.get("data", []):
            try:
                raw = base64.b64decode(item_b64)
                iv, ciphertext = raw[:16], raw[16:]
                cipher = Cipher(algorithms.AES(aes_key), modes.CTR(iv))
                decryptor = cipher.decryptor()
                plaintext = decryptor.update(ciphertext) + decryptor.finalize()
                parsed = json.loads(plaintext)
                self._tag_label(parsed)
                interactions.append(parsed)
            except Exception:
                pass

        return interactions

    def _tag_label(self, interaction: dict[str, Any]) -> None:
        raw = json.dumps(interaction).lower()
        for nonce, lbl in self._labels.items():
            if nonce in raw:
                interaction["label"] = lbl
                return

    async def deregister(self) -> None:
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                await client.post(
                    f"{self.server_url}/deregister",
                    json={
                        "correlation-id": self.correlation_id,
                        "secret-key": self.secret,
                    },
                    headers=self._headers(),
                )
        except Exception:
            pass


async def _ensure_connected() -> _InteractshClient | None:
    """Lazy-connect to the interactsh server on first use."""
    client: _InteractshClient | None = _state.get("client")
    if client:
        return client

    server_url = os.environ.get("PLUM_OOB_URL", "")
    token = os.environ.get("PLUM_OOB_TOKEN", "")
    if not server_url or not token:
        return None

    client = _InteractshClient(server_url, token)
    await client.register()
    _state.update({"client": client, "server_url": server_url, "token": token})
    return client


async def get_oob_url(label: str = "") -> dict[str, Any]:
    """Generate a callback URL with optional tracking label."""
    try:
        client = await _ensure_connected()
    except Exception as e:
        return {"status": "error", "url": "", "message": f"Failed to connect to OOB server: {e}"}

    if not client:
        return {"status": "error", "url": "", "message": "PLUM_OOB_URL and PLUM_OOB_TOKEN env vars not set. Deploy interactsh with oob-deploy.sh first."}

    url = client.generate_url(label)
    return {"status": "ok", "url": url, "label": label or "(unlabeled)", "message": f"Inject this URL as payload: {url}"}


async def retrieve_oob_results(label: str = "") -> dict[str, Any]:
    """Poll the OOB server for interactions. Optionally filter by label."""
    try:
        client = await _ensure_connected()
    except Exception as e:
        return {"status": "error", "interactions": [], "count": 0, "message": f"Failed to connect to OOB server: {e}"}

    if not client:
        return {"status": "error", "interactions": [], "count": 0, "message": "PLUM_OOB_URL and PLUM_OOB_TOKEN env vars not set. Deploy interactsh with oob-deploy.sh first."}

    try:
        interactions = await client.poll(label)
    except Exception as e:
        return {"status": "error", "interactions": [], "count": 0, "message": f"Poll failed: {e}"}

    return {"status": "ok", "interactions": interactions, "count": len(interactions), "message": f"{len(interactions)} interaction(s) detected"}


async def oob_status() -> dict[str, Any]:
    """Check OOB connection status."""
    client: _InteractshClient | None = _state.get("client")
    if not client:
        server_url = os.environ.get("PLUM_OOB_URL", "")
        if server_url:
            return {"status": "configured", "server_url": server_url, "labels": 0, "message": "OOB server configured but not yet connected (connects on first use)"}
        return {"status": "not_configured", "server_url": "", "labels": 0, "message": "PLUM_OOB_URL and PLUM_OOB_TOKEN env vars not set"}

    return {
        "status": "connected",
        "server_url": _state.get("server_url", ""),
        "labels": len(client._labels),
        "correlation_id": client.correlation_id,
    }


async def disconnect_oob() -> dict[str, Any]:
    """Deregister from the OOB server."""
    client: _InteractshClient | None = _state.get("client")
    if not client:
        return {"status": "not_connected", "message": "Not connected to any OOB server"}

    await client.deregister()
    _state.clear()
    return {"status": "disconnected", "message": "Deregistered from OOB server"}
