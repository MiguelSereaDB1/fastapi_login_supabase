"""Seam 1 — get_current_user: validação JWKS (ES256) + auto-refresh."""

from __future__ import annotations

import datetime as dt

import jwt
from cryptography.hazmat.primitives.asymmetric import ec


async def test_sem_cookie_retorna_401(client):
    resp = await client.get("/me")
    assert resp.status_code == 401


async def test_token_valido_retorna_claims(client, mint_token):
    token = mint_token(sub="abc-1", email="ana@example.com", role="authenticated")
    client.cookies.set("access_token", token)
    resp = await client.get("/me")
    assert resp.status_code == 200
    body = resp.json()
    assert body["sub"] == "abc-1"
    assert body["email"] == "ana@example.com"
    assert body["role"] == "authenticated"


async def test_assinatura_invalida_retorna_401(client):
    # Token assinado por OUTRA chave, mas com o kid que o keyset conhece.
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
        headers={"kid": "test-kid"},
    )
    client.cookies.set("access_token", forjado)
    resp = await client.get("/me")
    assert resp.status_code == 401


async def test_kid_desconhecido_retorna_401(client, mint_token):
    token = mint_token(kid="kid-que-nao-existe")
    client.cookies.set("access_token", token)
    resp = await client.get("/me")
    assert resp.status_code == 401


async def test_access_expirado_com_refresh_valido_faz_auto_refresh(
    client, mint_token, fake_service
):
    expirado = mint_token(expires_in=-10)  # já expirou
    novo_access = mint_token(sub="abc-1", email="ana@example.com", expires_in=3600)
    fake_service.refresh_result = {
        "access_token": novo_access,
        "refresh_token": "refresh-rotacionado",
    }

    client.cookies.set("access_token", expirado)
    client.cookies.set("refresh_token", "refresh-antigo")
    resp = await client.get("/me")

    # passou usando o refresh
    assert resp.status_code == 200
    assert resp.json()["sub"] == "abc-1"
    assert fake_service.refresh_calls == ["refresh-antigo"]
    # regravou os cookies com os tokens novos
    set_cookies = "; ".join(resp.headers.get_list("set-cookie"))
    assert "access_token=" in set_cookies
    assert novo_access in set_cookies
    assert "refresh-rotacionado" in set_cookies


async def test_access_expirado_com_refresh_invalido_retorna_401(client, mint_token):
    expirado = mint_token(expires_in=-10)
    client.cookies.set("access_token", expirado)
    client.cookies.set(
        "refresh_token", "refresh-ruim"
    )  # fake_service devolve None -> erro
    resp = await client.get("/me")
    assert resp.status_code == 401
