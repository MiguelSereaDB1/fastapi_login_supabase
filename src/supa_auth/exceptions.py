"""Exceções de domínio do módulo auth."""

from __future__ import annotations


class AuthError(Exception):
    """Base das exceções de auth."""


class NotAuthenticated(AuthError):
    """Requisição sem sessão válida (nenhum token utilizável)."""


class InvalidToken(AuthError):
    """Token presente mas inválido (assinatura, formato, kid desconhecido)."""


class TokenExpired(AuthError):
    """Access token expirado (assinatura ok). Elegível a auto-refresh."""


class InvalidCredentials(AuthError):
    """Credenciais rejeitadas pelo Supabase (login/refresh)."""


class UserAlreadyExists(AuthError):
    """Tentativa de cadastro com e-mail já registrado."""


class RateLimited(AuthError):
    """Supabase recusou por limite de requisições/e-mails (HTTP 429)."""
