"""Seam do módulo Session: from_gotrue absorve a forma da resposta do GoTrue."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from fastapi import Response

from supa_auth.exceptions import AuthError
from supa_auth.session import CookiePolicy, CookieTokens, Session, get_cookie_policy


def _request(**cookies: str) -> SimpleNamespace:
    """Stub mínimo: read só toca request.cookies."""
    return SimpleNamespace(cookies=cookies)


def test_from_gotrue_extrai_o_par_de_tokens():
    session = Session.from_gotrue(
        {"access_token": "ACC", "refresh_token": "REF", "user": {"id": "u1"}}
    )
    assert session == Session(access="ACC", refresh="REF")


def test_from_gotrue_sem_access_levanta_autherror():
    with pytest.raises(AuthError):
        Session.from_gotrue({"refresh_token": "REF"})


def test_from_gotrue_sem_refresh_levanta_autherror():
    with pytest.raises(AuthError):
        Session.from_gotrue({"access_token": "ACC"})


def test_from_gotrue_token_vazio_levanta_autherror():
    with pytest.raises(AuthError):
        Session.from_gotrue({"access_token": "", "refresh_token": "REF"})


# --- read: o lado de leitura do seam dos cookies (simétrico a write/clear) ---


def test_read_extrai_o_par_dos_cookies():
    tokens = Session.read(_request(access_token="ACC", refresh_token="REF"))
    assert tokens == CookieTokens(access="ACC", refresh="REF")
    assert tokens.access == "ACC"
    assert tokens.refresh == "REF"


def test_read_sem_cookies_retorna_par_de_none():
    tokens = Session.read(_request())
    assert tokens == CookieTokens(access=None, refresh=None)


def test_read_parcial_so_refresh():
    tokens = Session.read(_request(refresh_token="REF"))
    assert tokens == CookieTokens(access=None, refresh="REF")


# --- write/clear aplicam a política de cookies do deployment (candidato 2) ---


def _set_cookies(response: Response) -> str:
    return "; ".join(
        v.decode() for k, v in response.raw_headers if k == b"set-cookie"
    ).lower()


def test_write_default_e_seguro():
    resp = Response()
    Session(access="A", refresh="B").write(resp)
    cookies = _set_cookies(resp)
    assert "httponly" in cookies
    assert "secure" in cookies
    assert "samesite=lax" in cookies


def test_write_policy_dev_http_omite_secure_mas_mantem_httponly():
    resp = Response()
    Session(access="A", refresh="B").write(resp, CookiePolicy(secure=False))
    cookies = _set_cookies(resp)
    assert "secure" not in cookies  # dev local sobre http: browser não descarta
    assert "httponly" in cookies  # httponly é invariante, não configurável


def test_write_policy_samesite_none_para_spa_cross_site():
    resp = Response()
    Session(access="A", refresh="B").write(resp, CookiePolicy(samesite="none"))
    assert "samesite=none" in _set_cookies(resp)


def test_clear_espelha_a_policy():
    resp = Response()
    Session.clear(resp, CookiePolicy(secure=False, samesite="strict"))
    cookies = _set_cookies(resp)
    assert "access_token=" in cookies
    assert "refresh_token=" in cookies


def test_get_cookie_policy_deriva_das_settings():
    from supa_auth.config import AuthSettings

    settings = AuthSettings(
        url="https://x.supabase.co",
        anon_key="k",
        cookie_secure=False,
        cookie_samesite="none",
    )
    policy = get_cookie_policy(settings)
    assert policy == CookiePolicy(secure=False, samesite="none")
