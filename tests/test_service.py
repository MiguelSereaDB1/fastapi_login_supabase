"""Seam do AuthService: o *protocolo* do GoTrue, agora testável sem rede.

Injeta um Transport fake e afirma o que o AuthService monta — path, params
(`grant_type`), corpo, bearer — e que um 4xx do upstream vira o AuthError certo
via `error_from_response`. Antes do seam do transport, nada disto rodava em CI
(só "validado ponta a ponta contra o Supabase real").
"""

from __future__ import annotations

from dataclasses import dataclass, field

import pytest

from supa_auth.exceptions import InvalidCredentials, RateLimited, UserAlreadyExists
from supa_auth.service import AuthService
from supa_auth.transport import Reply


@dataclass
class FakeTransport:
    """Transport em memória: registra as chamadas e devolve um Reply fixo."""

    reply: Reply = field(default_factory=lambda: Reply(200, {}))
    calls: list[tuple] = field(default_factory=list)

    async def post(self, path, *, json=None, params=None, bearer=None) -> Reply:
        self.calls.append(("POST", path, json, params, bearer))
        return self.reply

    async def get(self, path) -> Reply:
        self.calls.append(("GET", path, None, None, None))
        return self.reply


async def test_sign_in_posta_token_com_grant_password():
    t = FakeTransport(Reply(200, {"access_token": "A", "refresh_token": "B"}))
    body = await AuthService(t).sign_in("ana@x.com", "senha")
    assert t.calls == [
        ("POST", "/token", {"email": "ana@x.com", "password": "senha"},
         {"grant_type": "password"}, None)
    ]
    assert body == {"access_token": "A", "refresh_token": "B"}


async def test_sign_up_posta_signup():
    t = FakeTransport(Reply(200, {"user": {"id": "u1"}}))
    await AuthService(t).sign_up("novo@x.com", "senha123")
    assert t.calls == [
        ("POST", "/signup", {"email": "novo@x.com", "password": "senha123"}, None, None)
    ]


async def test_refresh_posta_token_com_grant_refresh():
    t = FakeTransport(Reply(200, {"access_token": "A", "refresh_token": "B"}))
    await AuthService(t).refresh_session("OLDREF")
    assert t.calls == [
        ("POST", "/token", {"refresh_token": "OLDREF"},
         {"grant_type": "refresh_token"}, None)
    ]


async def test_sign_out_posta_logout_com_bearer():
    t = FakeTransport(Reply(204, {}))
    await AuthService(t).sign_out("ACCESS-XYZ")
    assert t.calls == [("POST", "/logout", None, None, "ACCESS-XYZ")]


async def test_4xx_credencial_vira_invalid_credentials():
    t = FakeTransport(Reply(400, {"error_code": "invalid_credentials", "msg": "no"}))
    with pytest.raises(InvalidCredentials):
        await AuthService(t).sign_in("ana@x.com", "errada")


async def test_signup_email_existente_vira_user_already_exists():
    t = FakeTransport(Reply(422, {"error_code": "user_already_exists", "msg": "x"}))
    with pytest.raises(UserAlreadyExists):
        await AuthService(t).sign_up("ana@x.com", "senha123")


async def test_429_vira_rate_limited():
    t = FakeTransport(Reply(429, {"error_code": "over_email_send_rate_limit"}))
    with pytest.raises(RateLimited):
        await AuthService(t).sign_in("ana@x.com", "x")
