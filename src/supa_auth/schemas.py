"""Schemas públicos do módulo auth."""

from __future__ import annotations

from pydantic import BaseModel, EmailStr, Field


class UserClaims(BaseModel):
    """Identidade derivada do JWT do Supabase. Fonte de verdade: Supabase (A1)."""

    sub: str
    email: EmailStr | None = None
    role: str
    user_metadata: dict = Field(default_factory=dict)


class RegisterIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=6)


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1)
