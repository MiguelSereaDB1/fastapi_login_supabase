"""Mapeamento de erros do GoTrue -> exceções de domínio (função pura)."""

from __future__ import annotations

from supa_auth.exceptions import InvalidCredentials, RateLimited, UserAlreadyExists
from supa_auth.service import error_from_response


def test_429_vira_rate_limited():
    exc = error_from_response(
        429,
        {
            "error_code": "over_email_send_rate_limit",
            "msg": "email rate limit exceeded",
        },
    )
    assert isinstance(exc, RateLimited)


def test_over_prefix_vira_rate_limited_mesmo_sem_429():
    exc = error_from_response(
        400, {"error_code": "over_request_rate_limit", "msg": "slow down"}
    )
    assert isinstance(exc, RateLimited)


def test_usuario_ja_existe_por_error_code():
    exc = error_from_response(
        422, {"error_code": "user_already_exists", "msg": "User already registered"}
    )
    assert isinstance(exc, UserAlreadyExists)


def test_usuario_ja_existe_por_mensagem():
    exc = error_from_response(400, {"msg": "User already registered"})
    assert isinstance(exc, UserAlreadyExists)


def test_credencial_invalida_como_fallback():
    exc = error_from_response(
        400, {"error_code": "invalid_credentials", "msg": "Invalid login credentials"}
    )
    assert isinstance(exc, InvalidCredentials)
