"""Seam do ciclo de vida da sessão: open_session / close_session.

A sequência (sign_in -> grava cookies; lê access -> revoga upstream -> limpa
cookies) agora tem dono. Testada na interface com um Response, um Request-stub e
o AuthService fake do conftest — sem app FastAPI, sem rede. O foco: `close_session`
sempre limpa os cookies E revoga o upstream quando há access (a divergência que o
logout HTML do demo tinha — limpar sem revogar — não pode reaparecer).
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from fastapi import Response

from supa_auth.exceptions import AuthError, InvalidCredentials
from supa_auth.lifecycle import close_session, open_session
from supa_auth.session import CookiePolicy


def _request(**cookies: str) -> SimpleNamespace:
    """Stub mínimo: Session.read só toca request.cookies."""
    return SimpleNamespace(cookies=cookies)


def _set_cookies(response: Response) -> str:
    return "; ".join(
        v.decode() for k, v in response.raw_headers if k == b"set-cookie"
    ).lower()


# ------------------------------ open_session ------------------------------


async def test_open_session_autentica_escreve_cookies_e_retorna_result(fake_service):
    fake_service.signin_result = {
        "access_token": "ACC",
        "refresh_token": "REF",
        "user": {"id": "u1", "email": "ana@x.com"},
    }
    resp = Response()

    result = await open_session(
        resp, fake_service, CookiePolicy(), email="ana@x.com", password="s"
    )

    assert fake_service.signin_calls == [("ana@x.com", "s")]
    assert result["user"] == {"id": "u1", "email": "ana@x.com"}
    cookies = _set_cookies(resp)
    assert "access_token=acc" in cookies
    assert "refresh_token=ref" in cookies
    assert "httponly" in cookies


async def test_open_session_credencial_ruim_propaga_e_nao_grava_cookies(fake_service):
    fake_service.signin_ok = False
    resp = Response()

    with pytest.raises(InvalidCredentials):
        await open_session(
            resp, fake_service, CookiePolicy(), email="a@x.com", password="ruim"
        )
    assert _set_cookies(resp) == ""  # sign_in falhou antes de qualquer write


async def test_open_session_resposta_malformada_propaga_autherror(fake_service):
    fake_service.signin_result = {"user": {"id": "u1"}}  # sem par de tokens
    resp = Response()

    with pytest.raises(AuthError):
        await open_session(
            resp, fake_service, CookiePolicy(), email="a@x.com", password="s"
        )
    assert _set_cookies(resp) == ""


# ------------------------------ close_session -----------------------------


async def test_close_session_revoga_upstream_e_limpa_cookies(fake_service):
    resp = Response()

    await close_session(_request(access_token="ACC"), resp, fake_service, CookiePolicy())

    assert fake_service.signout_calls == ["ACC"]
    cookies = _set_cookies(resp)
    assert 'access_token=""' in cookies or "access_token=;" in cookies
    assert 'refresh_token=""' in cookies or "refresh_token=;" in cookies


async def test_close_session_sem_access_nao_revoga_mas_limpa(fake_service):
    resp = Response()

    await close_session(_request(), resp, fake_service, CookiePolicy())

    assert fake_service.signout_calls == []  # nada a revogar
    cookies = _set_cookies(resp)
    assert 'access_token=""' in cookies or "access_token=;" in cookies


async def test_close_session_upstream_fora_ainda_limpa(fake_service):
    # Supabase inalcançável -> sign_out levanta AuthError. O logout autoritativo
    # é limpar os cookies httponly, então close_session não pode propagar.
    fake_service.signout_error = AuthError("supabase fora do ar")
    resp = Response()

    await close_session(_request(access_token="ACC"), resp, fake_service, CookiePolicy())

    assert fake_service.signout_calls == ["ACC"]
    cookies = _set_cookies(resp)
    assert 'access_token=""' in cookies or "access_token=;" in cookies
