# supa_auth

Login plug-and-play para SaaS FastAPI, autenticando contra o Supabase Auth (GoTrue), backend-proxied (o FastAPI fala com o Supabase; o browser nunca toca no Supabase direto), com validação de JWT assimétrica via JWKS (ES256).

## Language

**Session**:
O par de tokens de uma sessão autenticada — `access` + `refresh` — carregado em cookies httponly. É a unidade que cruza o seam dos cookies: quem a possui (`session.py`) é dono do nome dos cookies, da lógica de gravar/ler/limpar e da forma da resposta do GoTrue (`from_gotrue`). O seam é simétrico — `write`/`clear` do lado de escrita, `read` do lado de leitura: nenhum caller nomeia um cookie na mão. A *política* dos cookies (secure/samesite) não é mais constante: entra em `write`/`clear` como [[CookiePolicy]], mantendo a lógica na Session mas a config no deployment. Não inclui o `user`.
_Avoid_: token pair, credentials, auth state

**CookiePolicy**:
A política de deployment dos cookies de sessão — `secure`/`samesite`/`path` — passada a `Session.write`/`clear`. `httponly` é invariante de segurança (sempre True) e NÃO entra aqui: os cookies de sessão nunca são legíveis por JS. `secure`/`samesite` variam por ambiente (dev local em http precisa de `secure=False`; SPA cross-site precisa de `samesite="none"`), então vêm de `AuthSettings` (`SUPABASE_COOKIE_SECURE` / `SUPABASE_COOKIE_SAMESITE`) via `get_cookie_policy`. A lógica de I/O continua na [[Session]] — a política é só o dado que ela recebe, não um objeto separado que grava cookies.
_Avoid_: cookie config, cookie writer, session gateway

**CookieTokens**:
O par lido dos cookies por `Session.read` — `access`/`refresh` possivelmente ausentes (`None`). Distinto da Session: é leitura parcial e não validada; `from_gotrue` exige os dois tokens, `read` não. Quem trata a ausência é o caller (`get_current_user` -> None; `/refresh` -> `NotAuthenticated`).
_Avoid_: Session, token pair

**UserClaims**:
A identidade derivada das claims do JWT do Supabase (`sub`, `email`, `role`, `user_metadata`). É o que uma rota protegida recebe; a fonte de verdade é o Supabase. Distinta da Session: vem da assinatura verificada do access token, não dos cookies.
_Avoid_: User, Account, Principal

**GoTrue**:
O serviço de autenticação do Supabase, acessado como boundary externo via REST assíncrono (httpx). A forma das suas respostas não vaza além de `service.py` (o boundary) e de `Session.from_gotrue` (que a absorve).
_Avoid_: Supabase Auth API, auth backend

**Authenticate**:
A decisão pura de autenticação a partir do par de tokens: valida o access; se expirou, tenta auto-refresh (F2) e revalida; senão falha. Produz um valor (`Authenticated(claims, session?)` ou nada), não efeitos colaterais — quem regrava cookies ou levanta 401 é o adapter. Vive em `authenticator.py`, fora do shell FastAPI. Dois adapters finos, sobre um core comum, consomem essa decisão: `get_current_user` transforma o `None` em 401 (rota protegida); `get_optional_user` mantém o `None` (rota que serve anônimo e logado, ex.: uma home que redireciona ela mesma em vez de depender de um handler de 401). Ambos regravam os cookies no auto-refresh — a única diferença é o tratamento do não-autenticado.
_Avoid_: auth middleware, guard, login check

**Rotate**:
Trocar um refresh token por uma Session nova (chamando o GoTrue). Kernel único compartilhado pelo endpoint `/auth/refresh` e pelo auto-refresh do Authenticate.
_Avoid_: renew, reissue, token swap

**Session lifecycle**:
A *sequência* de abrir e fechar uma sessão, com dono único em `lifecycle.py` — antes montada à mão em cada consumidor (o router JSON e o demo HTML), que já haviam divergido: o logout HTML limpava os cookies sem revogar o access no GoTrue. `open_session` = sign_in -> grava a [[Session]] nos cookies, devolvendo a resposta crua do GoTrue (o `user`). `close_session` = lê o access dos cookies -> revoga no GoTrue best-effort (upstream fora não impede o logout) -> limpa os cookies. É um adapter no nível do FastAPI (toca Response/Request), irmão de `get_current_user`: a *decisão* pura vive no [[Authenticate]], aqui é a sequência com efeito. Como o `close` é atômico, não dá mais para limpar sem revogar. O `/auth/refresh` continua fora deste módulo (usa [[Rotate]] direto).
_Avoid_: session manager, login service, auth flow

**Transport**:
O seam único de "falar com o Supabase por HTTP" (`transport.py`). Concentra o ciclo de vida do cliente httpx, o timeout, o join de base+path, os headers padrão (apikey) e a normalização de falha de *transporte* (rede/timeout) num AuthError base (500 — upstream indisponível, não credencial ruim). Interface: `post`/`get` devolvendo `Reply(status, body)`. Compartilhado por `service.py` (protocolo GoTrue) e `jwks.py` (busca de chaves) — antes cada um montava o `httpx.AsyncClient` na mão. A *classificação* do erro do GoTrue NÃO vive aqui: continua em `error_from_response` (o seam de entrada do [[AuthError]]). Dois adapters: `HttpxTransport` em produção, um transport em memória nos testes, que agora exercitam o protocolo do GoTrue sem rede.
_Avoid_: http client, gateway, api client

**AuthError**:
O vocabulário de falha do domínio (`InvalidCredentials`, `UserAlreadyExists`, `RateLimited`, `TokenExpired`, ...), independente de transporte. Cruza dois seams simétricos: na entrada, `error_from_response` (`service.py`) absorve a forma do erro do GoTrue e o classifica num AuthError; na saída, a tabela de `errors.py` mapeia cada AuthError para `(status, detail)` HTTP, aplicada por um handler dono do módulo (`install_error_handlers`). Os endpoints só levantam AuthError — nenhum traduz erro em status na mão. Subclasse não mapeada -> 500 (falha de upstream, não credencial ruim).
_Avoid_: HTTP error, exception, 4xx
