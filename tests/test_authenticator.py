"""Seam do Authenticator: a decisão verify -> auto-refresh -> re-verify, pura.

Sem app FastAPI, sem Request/Response — a decisão é testada na sua interface.
Reusa `ec_keypair` e `mint_token` do conftest para assinar JWTs de verdade.
"""

from __future__ import annotations

import pytest

from supa_auth.authenticator import Authenticated, authenticate, rotate
from supa_auth.exceptions import AuthError, InvalidCredentials
from supa_auth.jwks import KeyProvider
from supa_auth.session import Session

TEST_KID = "test-kid"


@pytest.fixture
def keys(ec_keypair) -> KeyProvider:
    _, pub = ec_keypair

    async def fetch() -> dict:
        return {TEST_KID: pub}

    return KeyProvider(fetch)


class SpyRefresher:
    """Refresher fake: registra chamadas, devolve um resultado ou levanta."""

    def __init__(self, *, result: dict | None = None, error: Exception | None = None):
        self._result = result
        self._error = error
        self.calls: list[str] = []

    async def __call__(self, refresh_token: str) -> dict:
        self.calls.append(refresh_token)
        if self._error is not None:
            raise self._error
        assert self._result is not None
        return self._result


# --------------------------- authenticate ---------------------------


async def test_access_valido_autentica_sem_refresh(keys, mint_token):
    refresher = SpyRefresher()
    outcome = await authenticate(
        access=mint_token(sub="u1", email="a@x.com"),
        refresh=None,
        keys=keys,
        refresher=refresher,
    )
    assert isinstance(outcome, Authenticated)
    assert outcome.claims.sub == "u1"
    assert outcome.session is None  # nada a regravar
    assert refresher.calls == []  # não tocou no refresh


async def test_sem_cookies_e_nao_autenticado(keys):
    outcome = await authenticate(
        access=None, refresh=None, keys=keys, refresher=SpyRefresher()
    )
    assert outcome is None


async def test_access_invalido_nao_cai_no_refresh(keys, mint_token):
    # token forjado (assinatura de outra chave) NÃO deve disparar refresh.
    from datetime import datetime, timedelta, timezone

    import jwt
    from cryptography.hazmat.primitives.asymmetric import ec

    intruso = ec.generate_private_key(ec.SECP256R1())
    forjado = jwt.encode(
        {
            "sub": "x",
            "role": "authenticated",
            "aud": "authenticated",
            "exp": int((datetime.now(timezone.utc) + timedelta(hours=1)).timestamp()),
        },
        intruso,
        algorithm="ES256",
        headers={"kid": TEST_KID},
    )
    refresher = SpyRefresher(result={"access_token": "x", "refresh_token": "y"})
    outcome = await authenticate(
        access=forjado, refresh="algum-refresh", keys=keys, refresher=refresher
    )
    assert outcome is None
    assert refresher.calls == []  # access inválido != expirado: não refresca


async def test_access_expirado_com_refresh_valido_refresca(keys, mint_token):
    novo_access = mint_token(sub="u9", email="nine@x.com", expires_in=3600)
    refresher = SpyRefresher(
        result={"access_token": novo_access, "refresh_token": "NEWREF"}
    )
    outcome = await authenticate(
        access=mint_token(expires_in=-10),
        refresh="OLDREF",
        keys=keys,
        refresher=refresher,
    )
    assert isinstance(outcome, Authenticated)
    assert outcome.claims.sub == "u9"
    assert outcome.session == Session(access=novo_access, refresh="NEWREF")
    assert refresher.calls == ["OLDREF"]


async def test_access_expirado_com_refresh_ruim_e_nao_autenticado(keys, mint_token):
    refresher = SpyRefresher(error=InvalidCredentials("nope"))
    outcome = await authenticate(
        access=mint_token(expires_in=-10),
        refresh="OLDREF",
        keys=keys,
        refresher=refresher,
    )
    assert outcome is None


async def test_so_refresh_sem_access_refresca(keys, mint_token):
    novo_access = mint_token(sub="u2")
    refresher = SpyRefresher(
        result={"access_token": novo_access, "refresh_token": "R2"}
    )
    outcome = await authenticate(
        access=None, refresh="R", keys=keys, refresher=refresher
    )
    assert isinstance(outcome, Authenticated)
    assert outcome.claims.sub == "u2"
    assert outcome.session == Session(access=novo_access, refresh="R2")


async def test_access_expirado_sem_refresh_e_nao_autenticado(keys, mint_token):
    outcome = await authenticate(
        access=mint_token(expires_in=-10),
        refresh=None,
        keys=keys,
        refresher=SpyRefresher(),
    )
    assert outcome is None


async def test_refresh_com_resposta_malformada_propaga_autherror(keys, mint_token):
    refresher = SpyRefresher(result={"access_token": "só-access"})  # sem refresh_token
    with pytest.raises(AuthError):
        await authenticate(
            access=None, refresh="R", keys=keys, refresher=refresher
        )


# ------------------------------- rotate -------------------------------


async def test_rotate_constroi_session():
    refresher = SpyRefresher(result={"access_token": "A", "refresh_token": "B"})
    session = await rotate("OLD", refresher)
    assert session == Session(access="A", refresh="B")
    assert refresher.calls == ["OLD"]


async def test_rotate_propaga_invalid_credentials():
    refresher = SpyRefresher(error=InvalidCredentials("nope"))
    with pytest.raises(InvalidCredentials):
        await rotate("OLD", refresher)
