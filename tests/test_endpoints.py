"""Seam 2 — endpoints /auth (register/login/logout/refresh).

Supabase substituído por fake via dependency_overrides (boundary externo).
"""

from __future__ import annotations


async def test_register_cria_usuario_201(api_client, fake_service):
    resp = await api_client.post(
        "/auth/register", json={"email": "novo@example.com", "password": "segredo123"}
    )
    assert resp.status_code == 201
    assert fake_service.signup_calls == [("novo@example.com", "segredo123")]


async def test_login_ok_seta_cookies_httponly(api_client, fake_service):
    fake_service.signin_result = {
        "access_token": "ACC123",
        "refresh_token": "REF123",
        "user": {"id": "u1", "email": "ana@example.com"},
    }
    resp = await api_client.post(
        "/auth/login", json={"email": "ana@example.com", "password": "x"}
    )
    assert resp.status_code == 200
    cookies = "; ".join(resp.headers.get_list("set-cookie")).lower()
    assert "access_token=acc123" in cookies
    assert "refresh_token=ref123" in cookies
    assert "httponly" in cookies


async def test_login_credencial_ruim_retorna_401(api_client, fake_service):
    fake_service.signin_ok = False
    resp = await api_client.post(
        "/auth/login", json={"email": "ana@example.com", "password": "errada"}
    )
    assert resp.status_code == 401


async def test_logout_limpa_cookies(api_client, fake_service):
    api_client.cookies.set("access_token", "ACC")
    resp = await api_client.post("/auth/logout")
    assert resp.status_code == 200
    assert fake_service.signout_calls == ["ACC"]
    cookies = "; ".join(resp.headers.get_list("set-cookie")).lower()
    assert 'access_token=""' in cookies or "access_token=;" in cookies


async def test_logout_com_upstream_fora_ainda_limpa_cookies(api_client, fake_service):
    # Supabase inalcançável -> sign_out levanta AuthError (falha de transporte).
    # O logout autoritativo é limpar os cookies httponly, então ainda deve 200.
    from supa_auth.exceptions import AuthError

    fake_service.signout_error = AuthError("supabase fora do ar")
    api_client.cookies.set("access_token", "ACC")
    resp = await api_client.post("/auth/logout")
    assert resp.status_code == 200
    assert fake_service.signout_calls == ["ACC"]
    cookies = "; ".join(resp.headers.get_list("set-cookie")).lower()
    assert 'access_token=""' in cookies or "access_token=;" in cookies


async def test_refresh_rotaciona_tokens(api_client, fake_service):
    fake_service.refresh_result = {"access_token": "NEWACC", "refresh_token": "NEWREF"}
    api_client.cookies.set("refresh_token", "OLDREF")
    resp = await api_client.post("/auth/refresh")
    assert resp.status_code == 200
    assert fake_service.refresh_calls == ["OLDREF"]
    cookies = "; ".join(resp.headers.get_list("set-cookie")).lower()
    assert "access_token=newacc" in cookies
    assert "refresh_token=newref" in cookies


async def test_refresh_sem_cookie_retorna_401(api_client):
    resp = await api_client.post("/auth/refresh")
    assert resp.status_code == 401


# --- Seam AuthError -> HTTP (handler dono do módulo) ---


async def test_register_email_ja_existe_retorna_409(api_client, fake_service):
    from supa_auth.exceptions import UserAlreadyExists

    fake_service.signup_error = UserAlreadyExists("already registered")
    resp = await api_client.post(
        "/auth/register", json={"email": "ana@example.com", "password": "segredo123"}
    )
    assert resp.status_code == 409
    assert resp.json() == {"detail": "User already exists"}


async def test_login_rate_limited_retorna_429(api_client, fake_service):
    from supa_auth.exceptions import RateLimited

    fake_service.signin_error = RateLimited("over_email_send_rate_limit")
    resp = await api_client.post(
        "/auth/login", json={"email": "ana@example.com", "password": "x"}
    )
    assert resp.status_code == 429
    assert resp.json() == {"detail": "Too many requests"}


async def test_login_resposta_gotrue_malformada_retorna_500(api_client, fake_service):
    # Sem par de tokens completo -> Session.from_gotrue levanta AuthError base.
    fake_service.signin_result = {"user": {"id": "u1", "email": "ana@example.com"}}
    resp = await api_client.post(
        "/auth/login", json={"email": "ana@example.com", "password": "x"}
    )
    assert resp.status_code == 500
    assert resp.json() == {"detail": "Authentication error"}


async def test_refresh_sem_cookie_detalhe_not_authenticated(api_client):
    resp = await api_client.post("/auth/refresh")
    assert resp.status_code == 401
    assert resp.json() == {"detail": "Not authenticated"}
