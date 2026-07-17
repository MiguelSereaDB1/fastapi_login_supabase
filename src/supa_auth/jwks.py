"""Provedor de chaves de verificação (JWKS) do Supabase, resiliente a rotação.

Boundary externo. Um `KeyProvider` busca as chaves públicas ES256/RS256 no
endpoint JWKS do projeto e cacheia por instância (o estado NÃO é global de
módulo). Se um `kid` desconhecido aparecer — o Supabase rotacionou a chave de
assinatura — o provider refaz o fetch uma vez antes de falhar. Sem isso, uma
rotação derrubaria toda requisição com 401 até reiniciar o processo.

Interface: `await provider.key_for(kid) -> chave`. Fetch, cache e proteção
contra stampede vivem atrás dela; os callers só perguntam "qual a chave desse
kid?". O fetch de produção (httpx + PyJWKSet) é validado ponta a ponta contra o
Supabase real; nos testes injeta-se um `fetch` em memória.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from functools import lru_cache
from typing import Any

import jwt
from fastapi import Depends
from typing_extensions import Annotated

from supa_auth.config import AuthSettings, get_settings
from supa_auth.exceptions import AuthError, InvalidToken
from supa_auth.transport import Transport, get_transport

# Path do JWKS relativo à base do auth (auth_base) — o transport faz o join.
JWKS_PATH = "/.well-known/jwks.json"

# kid -> objeto de chave pública aceito pelo PyJWT em jwt.decode
KeyMap = dict[str, Any]
Fetch = Callable[[], Awaitable[KeyMap]]


class KeyProvider:
    """Cache de chaves JWKS por kid, com refetch sob rotação."""

    def __init__(self, fetch: Fetch) -> None:
        self._fetch = fetch
        self._keys: KeyMap = {}
        self._lock = asyncio.Lock()

    async def key_for(self, kid: str | None) -> Any:
        if kid is None:
            raise InvalidToken("token sem kid")

        key = self._keys.get(kid)
        if key is not None:
            return key

        # Falta no cache: (re)busca uma vez sob lock. O lock coalesce misses
        # concorrentes — quem chega depois re-checa e reusa o fetch de quem
        # chegou antes, em vez de todos baterem no JWKS.
        async with self._lock:
            key = self._keys.get(kid)
            if key is None:
                self._keys = await self._fetch()
                key = self._keys.get(kid)

        if key is None:
            raise InvalidToken(f"kid desconhecido: {kid!r}")
        return key


def _parse_jwks(data: dict) -> KeyMap:
    jwkset = jwt.PyJWKSet.from_dict(data)
    return {k.key_id: k.key for k in jwkset.keys}


def _http_fetch(transport: Transport) -> Fetch:
    async def fetch() -> KeyMap:
        reply = await transport.get(JWKS_PATH)
        if reply.status >= 400:
            # JWKS indisponível é falha de upstream, não credencial ruim -> 500.
            raise AuthError(f"JWKS indisponível: HTTP {reply.status}")
        return _parse_jwks(reply.body)

    return fetch


@lru_cache
def _provider_for(base: str, apikey: str) -> KeyProvider:
    """Um KeyProvider de longa vida por projeto (cache sobrevive requests)."""
    return KeyProvider(_http_fetch(get_transport(base=base, apikey=apikey)))


def get_key_provider(
    settings: Annotated[AuthSettings, Depends(get_settings)],
) -> KeyProvider:
    return _provider_for(settings.auth_base, settings.anon_key)
