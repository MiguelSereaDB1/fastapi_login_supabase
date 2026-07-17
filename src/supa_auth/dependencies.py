"""Dependencies de autenticação: get_current_user e get_optional_user.

Dois adapters finos sobre `authenticate` (authenticator.py) via um core comum
(`_resolve_user`): lê os tokens dos cookies, delega a decisão, e regrava os
cookies no auto-refresh. A única diferença é o "não autenticado" — o mesmo
`None` que o authenticate já produz: `get_current_user` levanta 401 (rota
protegida), `get_optional_user` devolve None (rota que serve anônimo e logado).
Toda a lógica de verify/refresh vive no authenticator.
"""

from __future__ import annotations

from fastapi import Depends, HTTPException, Request, Response, status
from typing_extensions import Annotated

from supa_auth.authenticator import authenticate
from supa_auth.jwks import KeyProvider, get_key_provider
from supa_auth.schemas import UserClaims
from supa_auth.service import AuthService, get_auth_service
from supa_auth.session import CookiePolicy, Session, get_cookie_policy

_UNAUTHENTICATED = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="Not authenticated",
    headers={"WWW-Authenticate": "Bearer"},
)


async def _resolve_user(
    request: Request,
    response: Response,
    keys: KeyProvider,
    auth: AuthService,
    policy: CookiePolicy,
) -> UserClaims | None:
    """Core comum aos dois adapters: decide e regrava cookies, sem levantar.

    Devolve None para "não autenticado" — o mesmo valor que o `authenticate`
    produz. Quem transforma None em 401 (ou o mantém) é o adapter.
    """
    tokens = Session.read(request)
    outcome = await authenticate(
        access=tokens.access,
        refresh=tokens.refresh,
        keys=keys,
        refresher=auth.refresh_session,
    )
    if outcome is None:
        return None
    if outcome.session is not None:  # auto-refresh gerou tokens novos
        outcome.session.write(response, policy)
    return outcome.claims


async def get_current_user(
    request: Request,
    response: Response,
    keys: Annotated[KeyProvider, Depends(get_key_provider)],
    auth: Annotated[AuthService, Depends(get_auth_service)],
    policy: Annotated[CookiePolicy, Depends(get_cookie_policy)],
) -> UserClaims:
    """Rota protegida: 401 quando não há sessão utilizável."""
    user = await _resolve_user(request, response, keys, auth, policy)
    if user is None:
        raise _UNAUTHENTICATED
    return user


async def get_optional_user(
    request: Request,
    response: Response,
    keys: Annotated[KeyProvider, Depends(get_key_provider)],
    auth: Annotated[AuthService, Depends(get_auth_service)],
    policy: Annotated[CookiePolicy, Depends(get_cookie_policy)],
) -> UserClaims | None:
    """Rota que serve anônimo e logado: None quando não há sessão utilizável."""
    return await _resolve_user(request, response, keys, auth, policy)
