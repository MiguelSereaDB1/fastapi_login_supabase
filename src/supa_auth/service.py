"""Boundary do Supabase Auth (GoTrue): conhece o *protocolo* do GoTrue.

Backend-proxied (B1): o FastAPI fala com o Supabase; o browser nunca toca no
Supabase direto. Este módulo sabe só o protocolo — paths (`/signup`, `/token`,
`/logout`), `grant_type`, forma do corpo — e delega toda a plumbing HTTP (cliente,
timeout, headers, falha de rede) ao `Transport`. Com o transport injetado, o
protocolo agora é testável sem rede (antes só validado ponta a ponta contra o real).

`error_from_response` é o seam de *entrada* do vocabulário AuthError: absorve a
forma do erro do GoTrue e o classifica. Fica aqui (concern do boundary), não no
transport, que só normaliza falha de transporte.
"""

from __future__ import annotations

from fastapi import Depends
from typing_extensions import Annotated

from supa_auth.config import AuthSettings, get_settings
from supa_auth.exceptions import (
    AuthError,
    InvalidCredentials,
    RateLimited,
    UserAlreadyExists,
)
from supa_auth.transport import Transport, get_transport


def error_from_response(status_code: int, body: dict) -> AuthError:
    """Mapeia uma resposta de erro do GoTrue para uma exceção de domínio."""
    code = str(body.get("error_code") or "")
    msg = body.get("msg") or body.get("error_description") or str(body)
    if status_code == 429 or code.startswith("over_"):
        return RateLimited(msg)
    if code == "user_already_exists" or "already registered" in msg.lower():
        return UserAlreadyExists(msg)
    return InvalidCredentials(msg)


class AuthService:
    def __init__(self, transport: Transport) -> None:
        self._transport = transport

    async def _post(self, path: str, *, json: dict, params: dict | None = None) -> dict:
        reply = await self._transport.post(path, json=json, params=params)
        if reply.status >= 400:
            raise error_from_response(reply.status, reply.body)
        return reply.body

    async def sign_up(self, email: str, password: str) -> dict:
        return await self._post("/signup", json={"email": email, "password": password})

    async def sign_in(self, email: str, password: str) -> dict:
        return await self._post(
            "/token",
            params={"grant_type": "password"},
            json={"email": email, "password": password},
        )

    async def refresh_session(self, refresh_token: str) -> dict:
        return await self._post(
            "/token",
            params={"grant_type": "refresh_token"},
            json={"refresh_token": refresh_token},
        )

    async def sign_out(self, access_token: str) -> None:
        # Passa pelo mesmo seam (não reimplementa headers na mão). Pode levantar
        # AuthError se o upstream cair; quem trata como best-effort é o /logout.
        await self._transport.post("/logout", bearer=access_token)


def get_auth_service(
    settings: Annotated[AuthSettings, Depends(get_settings)],
) -> AuthService:
    return AuthService(get_transport(base=settings.auth_base, apikey=settings.anon_key))
