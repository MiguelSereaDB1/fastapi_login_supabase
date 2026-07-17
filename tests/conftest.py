"""Infra de teste do seam 1 (get_current_user).

Assinamos tokens ES256 de verdade com um par de chaves EC de teste e injetamos
a chave pública no lugar do JWKS real (override de dependency). Assim o PyJWT
valida assinatura de verdade, sem rede. O Supabase (refresh) é um fake.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from typing import Any, Callable

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import Depends, FastAPI
from httpx import ASGITransport, AsyncClient
from typing_extensions import Annotated

from supa_auth.dependencies import get_auth_service, get_current_user
from supa_auth.jwks import KeyProvider, get_key_provider
from supa_auth.schemas import UserClaims
from supa_auth.session import CookiePolicy, get_cookie_policy

TEST_KID = "test-kid"


@pytest.fixture(scope="session")
def ec_keypair() -> tuple[ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey]:
    priv = ec.generate_private_key(ec.SECP256R1())
    return priv, priv.public_key()


@pytest.fixture
def mint_token(ec_keypair) -> Callable[..., str]:
    priv, _ = ec_keypair

    def _mint(
        *,
        sub: str = "user-123",
        email: str = "user@example.com",
        role: str = "authenticated",
        expires_in: int = 3600,
        kid: str = TEST_KID,
        user_metadata: dict | None = None,
    ) -> str:
        now = dt.datetime.now(dt.timezone.utc)
        payload = {
            "sub": sub,
            "email": email,
            "role": role,
            "aud": "authenticated",
            "iat": int(now.timestamp()),
            "exp": int((now + dt.timedelta(seconds=expires_in)).timestamp()),
            "user_metadata": user_metadata or {},
        }
        return jwt.encode(payload, priv, algorithm="ES256", headers={"kid": kid})

    return _mint


@dataclass
class FakeAuthService:
    """Fake do boundary Supabase. Configurável por teste."""

    refresh_result: dict[str, str] | None = None
    signin_result: dict[str, Any] | None = None
    signup_result: dict[str, Any] | None = None
    signin_ok: bool = True
    # AuthError a levantar em vez de responder (simula recusa do GoTrue).
    signup_error: Exception | None = None
    signin_error: Exception | None = None
    signout_error: Exception | None = None
    refresh_calls: list[str] = field(default_factory=list)
    signup_calls: list[tuple[str, str]] = field(default_factory=list)
    signin_calls: list[tuple[str, str]] = field(default_factory=list)
    signout_calls: list[str] = field(default_factory=list)

    async def sign_up(self, email: str, password: str) -> dict[str, Any]:
        self.signup_calls.append((email, password))
        if self.signup_error is not None:
            raise self.signup_error
        return self.signup_result or {"user": {"id": "new-user", "email": email}}

    async def sign_in(self, email: str, password: str) -> dict[str, Any]:
        self.signin_calls.append((email, password))
        if self.signin_error is not None:
            raise self.signin_error
        if not self.signin_ok:
            from supa_auth.exceptions import InvalidCredentials

            raise InvalidCredentials("credenciais inválidas")
        return self.signin_result or {
            "access_token": "acc",
            "refresh_token": "ref",
            "user": {"id": "u1", "email": email},
        }

    async def sign_out(self, access_token: str) -> None:
        self.signout_calls.append(access_token)
        if self.signout_error is not None:
            raise self.signout_error

    async def refresh_session(self, refresh_token: str) -> dict[str, str]:
        self.refresh_calls.append(refresh_token)
        if self.refresh_result is None:
            from supa_auth.exceptions import InvalidCredentials

            raise InvalidCredentials("refresh token inválido")
        return self.refresh_result


@pytest.fixture
def fake_service() -> FakeAuthService:
    return FakeAuthService()


@pytest.fixture
def app(ec_keypair, fake_service) -> FastAPI:
    """App de teste com uma rota protegida por get_current_user."""
    _, pub = ec_keypair

    application = FastAPI()

    @application.get("/me")
    async def me(
        user: Annotated[UserClaims, Depends(get_current_user)],
    ) -> dict[str, Any]:
        return user.model_dump()

    async def _fetch() -> dict:
        return {TEST_KID: pub}

    provider = KeyProvider(_fetch)
    application.dependency_overrides[get_key_provider] = lambda: provider
    application.dependency_overrides[get_auth_service] = lambda: fake_service
    application.dependency_overrides[get_cookie_policy] = lambda: CookiePolicy()
    return application


@pytest.fixture
async def client(app):
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as c:
        yield c


@pytest.fixture
def api_app(fake_service) -> FastAPI:
    """App com o router /auth montado, Supabase substituído por fake."""
    from supa_auth.dependencies import get_auth_service
    from supa_auth.errors import install_error_handlers
    from supa_auth.router import router

    application = FastAPI()
    application.include_router(router)
    install_error_handlers(application)
    application.dependency_overrides[get_auth_service] = lambda: fake_service
    application.dependency_overrides[get_cookie_policy] = lambda: CookiePolicy()
    return application


@pytest.fixture
async def api_client(api_app):
    transport = ASGITransport(app=api_app)
    async with AsyncClient(transport=transport, base_url="http://test") as c:
        yield c
