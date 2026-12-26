"""Minimal step-ca client for the gateway provisioner."""

import asyncio
import datetime as dt
import ssl
from typing import Any
from uuid import uuid4

import httpx
from jwcrypto import jwa, jwe, jwk, jwt
from jwcrypto.common import json_encode

from app.core.config import Settings

# step-ca derives its key-encryption key with 600k iterations; jwcrypto refuses that
# many by default to protect servers from hostile tokens. This JWE is our own CA's.
jwa.default_max_pbkdf2_iterations = 1_000_000


class StepCAError(RuntimeError):
    pass


class StepCAClient:
    def __init__(self, settings: Settings):
        self._url = settings.step_ca_url.rstrip("/")
        self._provisioner = settings.step_ca_provisioner
        self._password = settings.step_ca_provisioner_password
        self._ttl = settings.renew_token_ttl_seconds
        self._key: jwk.JWK | None = None
        self._http = httpx.AsyncClient(
            verify=ssl.create_default_context(cafile=str(settings.mqtt_ca_cert_path)), timeout=10
        )

    async def _request(self, method: str, path: str, **kwargs: Any) -> dict[str, Any]:
        try:
            response = await self._http.request(method, self._url + path, **kwargs)
            response.raise_for_status()
            return response.json()
        except httpx.HTTPStatusError as exc:
            # The body explains the refusal and never echoes the token.
            raise StepCAError(
                f"step-ca returned {exc.response.status_code}: {exc.response.text[:300]}"
            ) from exc
        except (httpx.HTTPError, ValueError) as exc:
            raise StepCAError(f"step-ca request failed: {type(exc).__name__}") from exc

    async def _signing_key(self) -> jwk.JWK:
        """step-ca publishes the provisioner key encrypted under its password."""
        if self._key is None:
            listing = await self._request("GET", "/1.0/provisioners")
            encrypted = next(
                (
                    p["encryptedKey"]
                    for p in listing["provisioners"]
                    if p["name"] == self._provisioner
                ),
                None,
            )
            if encrypted is None:
                raise StepCAError(f"provisioner {self._provisioner} not found")

            def decrypt() -> jwk.JWK:
                token = jwe.JWE()
                token.deserialize(encrypted)
                token.decrypt(jwk.JWK.from_password(self._password.get_secret_value()))
                return jwk.JWK.from_json(token.payload.decode())

            try:
                self._key = await asyncio.to_thread(decrypt)
            except Exception as exc:
                raise StepCAError("cannot decrypt the provisioner key; wrong password?") from exc
        return self._key

    async def _token(self, operation: str, subject: str, **claims: Any) -> str:
        key = await self._signing_key()
        now = int(dt.datetime.now(dt.UTC).timestamp())
        token = jwt.JWT(
            header=json_encode({"alg": "ES256", "typ": "JWT", "kid": key["kid"]}),
            claims=json_encode(
                {
                    "iss": self._provisioner,
                    "aud": f"{self._url}/1.0/{operation}",
                    "sub": subject,
                    "iat": now,
                    "nbf": now,
                    "exp": now + self._ttl,
                    "jti": str(uuid4()),  # step-ca refuses to accept the same jti twice
                    **claims,
                }
            ),
        )
        token.make_signed_token(key)
        return token.serialize()

    async def mint_device_token(self, device_id: str) -> str:
        """Single-use authorization for one certificate naming exactly this device."""
        return await self._token("sign", device_id, sans=[device_id])

    async def sign_csr(self, device_id: str, csr: str, lifetime: str | None = None) -> str:
        """Exchange a device's CSR for a certificate bundle, without handing out a token."""
        body = {"csr": csr, "ott": await self.mint_device_token(device_id)}
        if lifetime:
            body["notAfter"] = lifetime
        return "".join((await self._request("POST", "/1.0/sign", json=body))["certChain"])

    async def revoke(self, serial: str, reason: str) -> None:
        token = await self._token("revoke", serial)
        await self._request(
            "POST",
            "/1.0/revoke",
            json={
                "serial": serial,
                "ott": token,
                "reasonCode": 0,
                "reason": reason,
                "passive": True,
            },
        )

    async def healthy(self) -> bool:
        try:
            return (await self._request("GET", "/health")).get("status") == "ok"
        except StepCAError:
            return False
