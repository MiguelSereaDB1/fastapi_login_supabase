"""Seam AuthError -> HTTP, testado direto na tabela do adapter.

O handler mapeia cada subclasse de AuthError para (status, detail). Os casos do
family de token e o AuthError base não alcançam os endpoints (o guard os trata),
então são fixados aqui — a tabela é a fonte de verdade.
"""

from __future__ import annotations

import pytest

from supa_auth.errors import status_for
from supa_auth.exceptions import (
    AuthError,
    InvalidCredentials,
    InvalidToken,
    NotAuthenticated,
    RateLimited,
    TokenExpired,
    UserAlreadyExists,
)


@pytest.mark.parametrize(
    ("exc", "status", "detail"),
    [
        (InvalidCredentials("x"), 401, "Invalid credentials"),
        (UserAlreadyExists("x"), 409, "User already exists"),
        (RateLimited("x"), 429, "Too many requests"),
        (InvalidToken("x"), 401, "Not authenticated"),
        (TokenExpired("x"), 401, "Not authenticated"),
        (NotAuthenticated("x"), 401, "Not authenticated"),
    ],
)
def test_tabela_mapeia_cada_subclasse(exc, status, detail):
    assert status_for(exc) == (status, detail)


def test_autherror_base_cai_no_default_500():
    assert status_for(AuthError("upstream malformado")) == (500, "Authentication error")


def test_subclasse_desconhecida_cai_no_default_500():
    class NovaFalha(AuthError):
        pass

    assert status_for(NovaFalha("nova")) == (500, "Authentication error")
