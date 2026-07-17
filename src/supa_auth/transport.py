"""O transporte HTTP para o Supabase — o seam único de "falar com o upstream".

Módulo profundo: concentra num só lugar (a) o ciclo de vida do cliente httpx,
(b) o timeout, (c) o join de base + path, (d) os headers padrão (apikey) e (e) a
normalização de falha de rede numa exceção de domínio. Antes disso, cada caller
(`service._post`, `service.sign_out`, `jwks._http_fetch`) montava um
`httpx.AsyncClient` na mão — três cópias da mesma plumbing, e uma falha de
conexão vazava como exceção crua do httpx (500 com traceback) em vez de AuthError.

Interface (o test surface): `post(path, json, params, bearer)` / `get(path)`,
ambos devolvendo um `Reply(status, body)`. A *classificação* do erro do GoTrue
(status/body -> AuthError específico) NÃO vive aqui — continua em
`service.error_from_response`, o seam de entrada do vocabulário AuthError. Aqui
só se normaliza a falha de *transporte* (rede/timeout), que não é credencial
ruim: vira AuthError base -> 500.

Dois adapters justificam o seam: `HttpxTransport` em produção; um transport
em memória nos testes, que agora exercitam o protocolo do GoTrue (paths,
grant_type, headers) sem rede — antes só validado ponta a ponta contra o real.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from functools import lru_cache
from typing import Protocol

import httpx

from supa_auth.exceptions import AuthError


@dataclass(frozen=True, slots=True)
class Reply:
    """A resposta crua de uma chamada: status + corpo já parseado.

    `body` é o JSON da resposta; se o corpo não for JSON (ex.: erro em texto
    puro do proxy), cai no fallback `{"msg": <texto>}` — a mesma forma que
    `error_from_response` já espera consumir.
    """

    status: int
    body: dict


class Transport(Protocol):
    """O seam: o que `service` e `jwks` precisam saber para falar com o Supabase."""

    async def post(
        self,
        path: str,
        *,
        json: dict | None = None,
        params: dict | None = None,
        bearer: str | None = None,
    ) -> Reply: ...

    async def get(self, path: str) -> Reply: ...


ClientFactory = Callable[[], httpx.AsyncClient]


class HttpxTransport:
    """Adapter de produção do Transport, sobre httpx.

    O `client_factory` é injetável só para teste (um `httpx.MockTransport`
    entra por aqui); em produção usa o default, que aplica o timeout do módulo.
    """

    def __init__(
        self,
        *,
        base: str,
        apikey: str,
        timeout: float = 10.0,
        client_factory: ClientFactory | None = None,
    ) -> None:
        self._base = base
        self._apikey = apikey
        self._client_factory = client_factory or (
            lambda: httpx.AsyncClient(timeout=timeout)
        )

    async def _send(
        self,
        method: str,
        path: str,
        *,
        json: dict | None = None,
        params: dict | None = None,
        bearer: str | None = None,
    ) -> Reply:
        headers = {"apikey": self._apikey, "Content-Type": "application/json"}
        if bearer is not None:
            headers["Authorization"] = f"Bearer {bearer}"
        try:
            async with self._client_factory() as client:
                resp = await client.request(
                    method,
                    f"{self._base}{path}",
                    json=json,
                    params=params,
                    headers=headers,
                )
        except httpx.HTTPError as exc:
            # Falha de transporte (rede/timeout/DNS): não é credencial ruim, é
            # upstream indisponível -> AuthError base -> 500 (não 401).
            raise AuthError(f"falha de transporte com o Supabase: {exc}") from exc
        try:
            body = resp.json()
        except ValueError:
            body = {"msg": resp.text}
        return Reply(status=resp.status_code, body=body)

    async def post(
        self,
        path: str,
        *,
        json: dict | None = None,
        params: dict | None = None,
        bearer: str | None = None,
    ) -> Reply:
        return await self._send(
            "POST", path, json=json, params=params, bearer=bearer
        )

    async def get(self, path: str) -> Reply:
        return await self._send("GET", path)


@lru_cache
def get_transport(*, base: str, apikey: str) -> HttpxTransport:
    """Um transport de longa vida por (base, apikey), compartilhado por service e jwks."""
    return HttpxTransport(base=base, apikey=apikey)
