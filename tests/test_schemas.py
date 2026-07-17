"""UserClaims.from_payload — o tipo é dono da forma das claims do JWT do Supabase.

Espelha o papel de Session.from_gotrue: absorve a forma upstream num só lugar,
testável direto no tipo (sem minerar JWT nem passar pelo authenticator).
"""

from __future__ import annotations

import pytest

from supa_auth.schemas import UserClaims


def test_from_payload_extrai_todas_as_claims():
    claims = UserClaims.from_payload(
        {
            "sub": "user-123",
            "email": "ana@example.com",
            "role": "authenticated",
            "user_metadata": {"nome": "Ana"},
        }
    )
    assert claims.sub == "user-123"
    assert claims.email == "ana@example.com"
    assert claims.role == "authenticated"
    assert claims.user_metadata == {"nome": "Ana"}


def test_from_payload_email_e_metadata_sao_opcionais():
    claims = UserClaims.from_payload({"sub": "u1", "role": "authenticated"})
    assert claims.email is None
    assert claims.user_metadata == {}


def test_from_payload_sem_sub_falha():
    # sub/role são obrigatórios: payload sem eles é malformado.
    with pytest.raises(KeyError):
        UserClaims.from_payload({"role": "authenticated"})


def test_from_payload_sem_role_falha():
    with pytest.raises(KeyError):
        UserClaims.from_payload({"sub": "u1"})
