"""Adapter de saída: AuthError -> resposta HTTP.

Gêmeo de `error_from_response` (service.py), que faz o caminho de entrada
(erro do GoTrue -> AuthError). Aqui vai o de saída: uma tabela única mapeia cada
subclasse de AuthError para (status, detail), e um handler dono do módulo a
aplica. Com isso, os endpoints só levantam exceções de domínio — nenhum deles
volta a traduzir erro em status na mão, e nenhum AuthError escapa como 500 não
intencional.

Interface (o test surface): `status_for(exc) -> (status, detail)` é o núcleo
puro; `install_error_handlers(app)` pluga o handler na app do consumidor.
"""

from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from supa_auth.exceptions import (
    AuthError,
    InvalidCredentials,
    InvalidToken,
    NotAuthenticated,
    RateLimited,
    TokenExpired,
    UserAlreadyExists,
)

# type(exc) -> (HTTP status, detail seguro). O detail é curado por nós: nunca
# vaza o texto que o GoTrue escreveu na exceção. Subclasse não listada (ou o
# AuthError base) cai no default 500 — falha de upstream, não credencial ruim.
_MAPPING: dict[type[AuthError], tuple[int, str]] = {
    InvalidCredentials: (401, "Invalid credentials"),
    UserAlreadyExists: (409, "User already exists"),
    RateLimited: (429, "Too many requests"),
    InvalidToken: (401, "Not authenticated"),
    TokenExpired: (401, "Not authenticated"),
    NotAuthenticated: (401, "Not authenticated"),
}

_DEFAULT: tuple[int, str] = (500, "Authentication error")


def status_for(exc: AuthError) -> tuple[int, str]:
    """Resolve (status, detail) de um AuthError pela tabela; 500 por default."""
    return _MAPPING.get(type(exc), _DEFAULT)


async def auth_error_handler(request: Request, exc: AuthError) -> JSONResponse:
    status, detail = status_for(exc)
    return JSONResponse(status_code=status, content={"detail": detail})


def install_error_handlers(app: FastAPI) -> None:
    """Registra o handler de AuthError na app.

    Chame junto com `app.include_router(auth_router)`. Sem isso, um AuthError que
    escape de um endpoint vira 500 genérico do FastAPI. Registrar na base
    AuthError basta: o Starlette despacha toda subclasse para este handler.
    """
    app.add_exception_handler(AuthError, auth_error_handler)
