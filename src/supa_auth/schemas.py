"""Schemas públicos do módulo auth."""

from __future__ import annotations

from pydantic import BaseModel, EmailStr, Field


class UserClaims(BaseModel):
    """Identidade derivada do JWT do Supabase. Fonte de verdade: Supabase (A1)."""

    sub: str
    email: EmailStr | None = None
    role: str
    user_metadata: dict = Field(default_factory=dict)

    @classmethod
    def from_payload(cls, payload: dict) -> UserClaims:
        """Constrói a identidade a partir do payload verificado do JWT do Supabase.

        Absorve a *forma* das claims do Supabase num só lugar — o tipo que as
        modela —, espelhando `Session.from_gotrue` (que absorve a forma da
        resposta do GoTrue). O caller (`authenticator._verify`) só entrega o
        payload já decodificado; `sub`/`role` são obrigatórios, `email` e
        `user_metadata` podem faltar.
        """
        return cls(
            sub=payload["sub"],
            email=payload.get("email"),
            role=payload["role"],
            user_metadata=payload.get("user_metadata", {}),
        )


class RegisterIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=6)


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1)
