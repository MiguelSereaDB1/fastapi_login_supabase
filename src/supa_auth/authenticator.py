"""A decisão de autenticação, pura — sem FastAPI.

Concentra a máquina de estados que `get_current_user` executava embutida no
shell HTTP: valida o access (ES256 via JWKS); se expirou, tenta auto-refresh
(F2) e revalida; senão, falha. O resultado é um valor (`Authenticated | None`),
não efeitos colaterais — quem escreve cookies / levanta 401 é o adapter.

Interface (o test surface): `authenticate(access, refresh, keys, refresher)`.
`rotate` é o kernel "refresh -> Session" compartilhado com o endpoint /refresh.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass

import jwt

from supa_auth.exceptions import InvalidCredentials, InvalidToken, TokenExpired
from supa_auth.jwks import KeyProvider
from supa_auth.schemas import UserClaims
from supa_auth.session import Session

# aud fixo dos tokens de usuário do Supabase (GoTrue) — não é configurável.
AUDIENCE = "authenticated"
ALGORITHMS = ["ES256", "RS256"]

# Rotaciona um refresh token num par de tokens cru do GoTrue (ex.: AuthService.
# refresh_session). Levanta InvalidCredentials se o refresh for recusado.
Refresher = Callable[[str], Awaitable[dict]]


@dataclass(frozen=True, slots=True)
class Authenticated:
    """Autenticação bem-sucedida.

    `session` só vem preenchida quando um auto-refresh gerou tokens novos que o
    adapter precisa regravar nos cookies; None quando o access vigente bastou.
    """

    claims: UserClaims
    session: Session | None


async def _verify(token: str, keys: KeyProvider) -> UserClaims:
    """Valida assinatura + claims do JWT do Supabase.

    Levanta TokenExpired se só expirou, InvalidToken para o resto.
    """
    try:
        kid = jwt.get_unverified_header(token).get("kid")
    except jwt.InvalidTokenError as exc:
        raise InvalidToken(str(exc)) from exc
    key = await keys.key_for(kid)  # InvalidToken (kid desconhecido) propaga
    try:
        payload = jwt.decode(token, key, algorithms=ALGORITHMS, audience=AUDIENCE)
    except jwt.ExpiredSignatureError as exc:
        raise TokenExpired(str(exc)) from exc
    except jwt.InvalidTokenError as exc:
        raise InvalidToken(str(exc)) from exc
    return UserClaims(
        sub=payload["sub"],
        email=payload.get("email"),
        role=payload["role"],
        user_metadata=payload.get("user_metadata", {}),
    )


async def rotate(refresh: str, refresher: Refresher) -> Session:
    """Rotaciona um refresh token numa Session nova.

    Propaga InvalidCredentials (refresh recusado) e AuthError (resposta do
    Supabase malformada, via Session.from_gotrue) para o adapter mapear.
    """
    return Session.from_gotrue(await refresher(refresh))


async def authenticate(
    *,
    access: str | None,
    refresh: str | None,
    keys: KeyProvider,
    refresher: Refresher,
) -> Authenticated | None:
    """Decide a autenticação a partir do par de tokens.

    Retorna None para "não autenticado". Um access inválido (não apenas
    expirado) falha direto — não cai no refresh.
    """
    if access is None and refresh is None:
        return None

    if access is not None:
        try:
            return Authenticated(await _verify(access, keys), session=None)
        except TokenExpired:
            pass  # elegível a auto-refresh abaixo
        except InvalidToken:
            return None

    if refresh is not None:
        try:
            session = await rotate(refresh, refresher)
        except InvalidCredentials:
            return None
        try:
            claims = await _verify(session.access, keys)
        except (InvalidToken, TokenExpired):
            return None
        return Authenticated(claims, session=session)

    return None
