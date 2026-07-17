"""Seam get_optional_user: a mesma decisão do authenticate, mas devolvendo
`UserClaims | None` em vez de levantar 401.

Adapter irmão de `get_current_user` sobre o mesmo core (authenticate). A única
diferença é o tratamento do "não autenticado": aqui vira None (rota que serve
anônimo e logado), lá vira 401. O auto-refresh (F2) tem paridade: quando um
access expirado é revalidado via refresh, os cookies novos são regravados.
"""

from __future__ import annotations

import datetime as dt
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import Depends, FastAPI
from httpx import ASGITransport, AsyncClient
from typing_extensions import Annotated

from supa_auth.dependencies import get_auth_service, get_optional_user
from supa_auth.jwks import KeyProvider, get_key_provider
from supa_auth.schemas import UserClaims
from supa_auth.session import CookiePolicy, get_cookie_policy

TEST_KID = "test-kid"


@pytest.fixture
def opt_app(ec_keypair, fake_service) -> FastAPI:
    """App com uma rota que aceita usuário opcional (anônimo permitido)."""
    _, pub = ec_keypair
    application = FastAPI()

    @application.get("/maybe-me")
    async def maybe_me(
        user: Annotated[UserClaims | None, Depends(get_optional_user)],
    ) -> dict[str, Any]:
        return {"user": user.model_dump() if user else None}

    async def _fetch() -> dict:
        return {TEST_KID: pub}

    provider = KeyProvider(_fetch)
    application.dependency_overrides[get_key_provider] = lambda: provider
    application.dependency_overrides[get_auth_service] = lambda: fake_service
    application.dependency_overrides[get_cookie_policy] = lambda: CookiePolicy()
    return application


@pytest.fixture
async def opt_client(opt_app):
    transport = ASGITransport(app=opt_app)
    async with AsyncClient(transport=transport, base_url="http://test") as c:
        yield c


async def test_sem_cookie_retorna_user_none(opt_client):
    resp = await opt_client.get("/maybe-me")
    assert resp.status_code == 200
    assert resp.json() == {"user": None}


async def test_token_valido_retorna_claims(opt_client, mint_token):
    opt_client.cookies.set(
        "access_token", mint_token(sub="abc-1", email="ana@example.com")
    )
    resp = await opt_client.get("/maybe-me")
    assert resp.status_code == 200
    assert resp.json()["user"]["sub"] == "abc-1"


async def test_token_invalido_retorna_none_e_nao_401(opt_client):
    # Assinado por outra chave: get_current_user daria 401; o opcional dá None.
    intruso = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    forjado = jwt.encode(
        {
            "sub": "x",
            "role": "authenticated",
            "aud": "authenticated",
            "exp": int((now + dt.timedelta(hours=1)).timestamp()),
        },
        intruso,
        algorithm="ES256",
        headers={"kid": TEST_KID},
    )
    opt_client.cookies.set("access_token", forjado)
    resp = await opt_client.get("/maybe-me")
    assert resp.status_code == 200
    assert resp.json() == {"user": None}


async def test_access_expirado_com_refresh_recusado_retorna_none(opt_client, mint_token):
    # Refresh recusado pelo Supabase (o fake sem refresh_result levanta
    # InvalidCredentials): get_current_user daria 401; o opcional dá None.
    opt_client.cookies.set("access_token", mint_token(expires_in=-10))
    opt_client.cookies.set("refresh_token", "refresh-ruim")
    resp = await opt_client.get("/maybe-me")
    assert resp.status_code == 200
    assert resp.json() == {"user": None}


async def test_access_expirado_com_refresh_regrava_cookies(
    opt_client, mint_token, fake_service
):
    expirado = mint_token(expires_in=-10)
    novo_access = mint_token(sub="abc-9", expires_in=3600)
    fake_service.refresh_result = {
        "access_token": novo_access,
        "refresh_token": "refresh-rotacionado",
    }
    opt_client.cookies.set("access_token", expirado)
    opt_client.cookies.set("refresh_token", "refresh-antigo")

    resp = await opt_client.get("/maybe-me")

    assert resp.status_code == 200
    assert resp.json()["user"]["sub"] == "abc-9"
    set_cookies = "; ".join(resp.headers.get_list("set-cookie"))
    assert novo_access in set_cookies
    assert "refresh-rotacionado" in set_cookies
