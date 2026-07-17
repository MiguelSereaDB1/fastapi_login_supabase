"""A sessão como par de tokens (access + refresh) e seus cookies httponly.

Módulo profundo: concentra num só lugar (a) o *nome* dos cookies, (b) a
*política* dos cookies (httponly/secure/samesite/path) e (c) a *forma* da
resposta do GoTrue. Nenhum caller volta a indexar `resp["access_token"]` nem a
escrever o nome do cookie na mão.

O `user` do GoTrue NÃO faz parte da sessão — é concern de resposta do /login e
/register, servido direto no JSON. A identidade em requisições autenticadas vem
das claims do JWT (`UserClaims`), nunca de um user guardado em cookie.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import NamedTuple

from fastapi import Depends, Request, Response
from typing_extensions import Annotated

from supa_auth.config import AuthSettings, get_settings
from supa_auth.exceptions import AuthError


@dataclass(frozen=True, slots=True)
class CookiePolicy:
    """Política de deployment dos cookies de sessão — a configuração do seam.

    `httponly` é invariante de segurança (sempre True) e NÃO entra aqui. O que
    varia por deployment é `secure`/`samesite`: dev local sobre http precisa de
    `secure=False` (senão o browser descarta o cookie e a auth falha em
    silêncio); SPA cross-site precisa de `samesite="none"`. Vem de AuthSettings
    (SUPABASE_COOKIE_SECURE / SUPABASE_COOKIE_SAMESITE) via `get_cookie_policy`.
    """

    secure: bool = True
    samesite: str = "lax"
    path: str = "/"

    def _set_kwargs(self) -> dict:
        # httponly fixo: os cookies de sessão nunca são legíveis por JS.
        return {
            "httponly": True,
            "secure": self.secure,
            "samesite": self.samesite,
            "path": self.path,
        }


class CookieTokens(NamedTuple):
    """O par lido dos cookies — parcial ou ausente (ao contrário de Session).

    `read` devolve isto, não uma Session: no momento da leitura um dos tokens (ou
    ambos) pode faltar, o que não é uma Session válida (`from_gotrue` exige os
    dois). Quem decide o que fazer com a ausência é o caller.
    """

    access: str | None
    refresh: str | None


@dataclass(frozen=True, slots=True)
class Session:
    """Par de tokens de uma sessão backend-proxied (B1)."""

    access: str
    refresh: str

    ACCESS_COOKIE = "access_token"
    REFRESH_COOKIE = "refresh_token"

    @classmethod
    def from_gotrue(cls, data: dict) -> "Session":
        """Constrói a sessão a partir da resposta do GoTrue (sign_in/refresh).

        Absorve a forma da resposta upstream. Se faltar qualquer um dos tokens,
        a resposta do Supabase está malformada -> AuthError (propaga como 500,
        não como 401: não é credencial inválida, é falha de upstream).
        """
        access = data.get("access_token")
        refresh = data.get("refresh_token")
        if not access or not refresh:
            raise AuthError("resposta do Supabase sem par de tokens completo")
        return cls(access=access, refresh=refresh)

    @classmethod
    def read(cls, request: Request) -> CookieTokens:
        """Lê o par dos cookies (lado de leitura do seam, simétrico a write).

        Nenhum caller volta a nomear os cookies na mão. Tokens ausentes viram
        None — a leitura é parcial por natureza, então devolve CookieTokens, não
        uma Session.
        """
        return CookieTokens(
            access=request.cookies.get(cls.ACCESS_COOKIE),
            refresh=request.cookies.get(cls.REFRESH_COOKIE),
        )

    def write(self, response: Response, policy: CookiePolicy = CookiePolicy()) -> None:
        """Grava o par como cookies httponly. A política vem do deployment.

        O default é seguro (secure=True, samesite=lax) para o caso de um caller
        esquecer de injetar; os endpoints passam a política derivada das settings.
        """
        response.set_cookie(self.ACCESS_COOKIE, self.access, **policy._set_kwargs())
        response.set_cookie(self.REFRESH_COOKIE, self.refresh, **policy._set_kwargs())

    @classmethod
    def clear(cls, response: Response, policy: CookiePolicy = CookiePolicy()) -> None:
        """Apaga o par. Espelha secure/samesite/path da política para a deleção
        casar com os cookies gravados (alguns browsers exigem atributos iguais).
        """
        for name in (cls.ACCESS_COOKIE, cls.REFRESH_COOKIE):
            response.delete_cookie(
                name, path=policy.path, secure=policy.secure, samesite=policy.samesite
            )


def get_cookie_policy(
    settings: Annotated[AuthSettings, Depends(get_settings)],
) -> CookiePolicy:
    """Deriva a política de cookies do deployment a partir das settings."""
    return CookiePolicy(secure=settings.cookie_secure, samesite=settings.cookie_samesite)
