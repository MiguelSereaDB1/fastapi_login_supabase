"""Seam do HttpxTransport: plumbing HTTP + normalização de falha de transporte.

O `client_factory` injeta um `httpx.MockTransport`, então a montagem do request
(URL, headers, params, corpo) e o tratamento de falha de rede rodam sem rede.
A correção do seam: uma falha de transporte (conexão/timeout) não vaza mais como
exceção crua do httpx — vira AuthError (upstream indisponível -> 500).
"""

from __future__ import annotations

import httpx
import pytest

from supa_auth.exceptions import AuthError
from supa_auth.transport import HttpxTransport


def _transport(handler, **kw) -> HttpxTransport:
    return HttpxTransport(
        base="https://proj.supabase.co/auth/v1",
        apikey="ANON",
        client_factory=lambda: httpx.AsyncClient(
            transport=httpx.MockTransport(handler)
        ),
        **kw,
    )


async def test_post_monta_url_headers_params_e_corpo():
    seen: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["apikey"] = request.headers.get("apikey")
        seen["content_type"] = request.headers.get("content-type")
        seen["body"] = request.content
        return httpx.Response(200, json={"ok": True})

    reply = await _transport(handler).post(
        "/token", json={"email": "a@x.com"}, params={"grant_type": "password"}
    )

    assert reply.status == 200
    assert reply.body == {"ok": True}
    assert seen["url"] == (
        "https://proj.supabase.co/auth/v1/token?grant_type=password"
    )
    assert seen["apikey"] == "ANON"
    assert b'"email"' in seen["body"]


async def test_post_com_bearer_manda_authorization():
    seen: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["auth"] = request.headers.get("authorization")
        return httpx.Response(204)

    await _transport(handler).post("/logout", bearer="ACCESS-XYZ")
    assert seen["auth"] == "Bearer ACCESS-XYZ"


async def test_get_faz_join_da_base():
    seen: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        return httpx.Response(200, json={"keys": []})

    reply = await _transport(handler).get("/.well-known/jwks.json")
    assert reply.body == {"keys": []}
    assert seen["url"].endswith("/auth/v1/.well-known/jwks.json")


async def test_falha_de_rede_vira_autherror():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    with pytest.raises(AuthError):
        await _transport(handler).post("/token", json={})


async def test_corpo_nao_json_cai_no_fallback_msg():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="upstream boom", headers={"content-type": "text/plain"})

    reply = await _transport(handler).post("/token", json={})
    assert reply.status == 500
    assert reply.body == {"msg": "upstream boom"}
