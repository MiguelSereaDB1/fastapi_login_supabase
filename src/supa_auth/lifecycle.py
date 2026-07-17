"""O ciclo de vida da sessão backend-proxied: abrir e fechar.

Módulo profundo que concentra num só lugar a *ordenação* das ações de sessão que
os endpoints e o demo antes montavam à mão — e que já haviam divergido (o logout
HTML do demo limpava os cookies sem revogar o access no GoTrue). Abrir = sign_in
-> grava a Session nos cookies. Fechar = revoga o access no upstream (best-effort)
-> limpa os cookies. Com a sequência aqui, não dá mais para limpar sem revogar.

Adapter no nível do FastAPI (toca Response/Request), irmão de `dependencies.py` e
`router.py`: a *decisão* pura de auth vive no `authenticator`; aqui é a sequência
com efeito. Interface (o test surface): `open_session` / `close_session`,
exercitadas com um Response, um Request-stub e um AuthService fake — sem rede.
"""

from __future__ import annotations

from fastapi import Request, Response

from supa_auth.exceptions import AuthError
from supa_auth.service import AuthService
from supa_auth.session import CookiePolicy, Session


async def open_session(
    response: Response,
    auth: AuthService,
    policy: CookiePolicy,
    *,
    email: str,
    password: str,
) -> dict:
    """Autentica e abre a sessão nos cookies; devolve a resposta crua do GoTrue.

    Propaga AuthError (credencial recusada, rate limit, resposta malformada);
    nesses casos nenhum cookie é gravado, pois o write só ocorre depois de o
    sign_in e o `Session.from_gotrue` terem sucesso. O caller decide o que fazer
    com o resultado (JSON com o `user`, ou um redirect que o ignora).
    """
    result = await auth.sign_in(email, password)
    Session.from_gotrue(result).write(response, policy)
    return result


async def close_session(
    request: Request,
    response: Response,
    auth: AuthService,
    policy: CookiePolicy,
) -> None:
    """Encerra a sessão: revoga o access no GoTrue (best-effort) e limpa os cookies.

    O logout autoritativo é limpar os cookies httponly; se o upstream estiver fora
    (AuthError), ainda assim limpamos — a exceção não propaga. Sem access nos
    cookies não há o que revogar, então só limpa.
    """
    access = Session.read(request).access
    if access:
        try:
            await auth.sign_out(access)
        except AuthError:
            pass  # upstream fora: o logout autoritativo é limpar os cookies
    Session.clear(response, policy)
