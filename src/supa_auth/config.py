"""Configuração do módulo auth (uma BaseSettings por domínio)."""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import AnyHttpUrl
from pydantic_settings import BaseSettings, SettingsConfigDict


class AuthSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SUPABASE_", env_file=".env", extra="ignore"
    )

    url: AnyHttpUrl
    anon_key: str

    # Política de cookies por deployment (ver CookiePolicy em session.py).
    # httponly é invariante e NÃO é configurável. secure=False é necessário em
    # dev local sobre http; samesite="none" para SPA cross-site.
    cookie_secure: bool = True
    cookie_samesite: Literal["lax", "strict", "none"] = "lax"

    @property
    def auth_base(self) -> str:
        return f"{str(self.url).rstrip('/')}/auth/v1"

    @property
    def jwks_url(self) -> str:
        return f"{self.auth_base}/.well-known/jwks.json"


@lru_cache
def get_settings() -> AuthSettings:
    return AuthSettings()  # type: ignore[call-arg]
