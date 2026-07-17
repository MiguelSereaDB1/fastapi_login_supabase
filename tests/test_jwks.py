"""Seam do KeyProvider: cache por instância + refetch resiliente a rotação.

O `fetch` é injetado (in-memory), então testamos a lógica de cache/refetch sem
rede. O fetch de produção (httpx + PyJWKSet) é validado ponta a ponta.
"""

from __future__ import annotations

import pytest

from supa_auth.exceptions import InvalidToken
from supa_auth.jwks import KeyProvider


class RecordingFetch:
    """Fetch fake: devolve um snapshot por chamada (o último persiste)."""

    def __init__(self, *snapshots: dict[str, str]) -> None:
        self._snapshots = list(snapshots)
        self.calls = 0

    async def __call__(self) -> dict[str, str]:
        self.calls += 1
        return self._snapshots[min(self.calls - 1, len(self._snapshots) - 1)]


async def test_carrega_na_primeira_falta_e_cacheia():
    fetch = RecordingFetch({"k1": "KEY1"})
    kp = KeyProvider(fetch)

    assert await kp.key_for("k1") == "KEY1"
    assert await kp.key_for("k1") == "KEY1"
    assert fetch.calls == 1  # segunda vez veio do cache


async def test_kid_desconhecido_dispara_refetch_e_resolve_rotacao():
    # Supabase rotacionou: k2 aparece só no segundo fetch.
    fetch = RecordingFetch({"k1": "KEY1"}, {"k1": "KEY1", "k2": "KEY2"})
    kp = KeyProvider(fetch)

    assert await kp.key_for("k1") == "KEY1"  # calls == 1
    assert await kp.key_for("k2") == "KEY2"  # miss -> refetch -> achou
    assert fetch.calls == 2


async def test_kid_realmente_desconhecido_levanta_invalid_token():
    fetch = RecordingFetch({"k1": "KEY1"})
    kp = KeyProvider(fetch)

    await kp.key_for("k1")
    with pytest.raises(InvalidToken):
        await kp.key_for("inexistente")
    assert fetch.calls == 2  # tentou o refetch antes de desistir


async def test_kid_none_levanta_invalid_token_sem_fetch():
    fetch = RecordingFetch({"k1": "KEY1"})
    kp = KeyProvider(fetch)

    with pytest.raises(InvalidToken):
        await kp.key_for(None)
    assert fetch.calls == 0


async def test_misses_concorrentes_para_o_mesmo_kid_fazem_um_fetch():
    import asyncio

    fetch = RecordingFetch({"k1": "KEY1"})
    kp = KeyProvider(fetch)

    results = await asyncio.gather(*(kp.key_for("k1") for _ in range(5)))
    assert results == ["KEY1"] * 5
    assert fetch.calls == 1  # lock coalesce a rajada de first-load
