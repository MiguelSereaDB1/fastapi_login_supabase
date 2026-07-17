# supa-auth — login plug-and-play para SaaS FastAPI

Módulo de autenticação reutilizável que autentica contra o **Supabase Auth**.
Backend-proxied (o FastAPI é dono do fluxo, tokens em cookie httponly), com
validação de JWT **assimétrica via JWKS** (ES256/RS256, sem secret compartilhado)
e **auto-refresh transparente**. O Supabase é a única fonte de verdade da
identidade — não há tabela de usuário local.

## Decisões (por que é assim)

| # | Decisão | |
|---|---|---|
| A1 | Supabase é o dono da identidade | sem tabela `User` espelho / sincronização |
| B1 | Backend-proxied | tokens em cookie httponly, casa com HTML server-side |
| C2 | Validação por JWKS assimétrico | zero secret simétrico no backend |
| D1 | Pacote importável `supa_auth` | instalável via pip |
| F2 | Auto-refresh na dependency | 401 por expiração some do app hospedeiro |

## Estrutura

- `src/supa_auth/` — o pacote reutilizável (instalável via pip). Sem HTML.
- `demo.py` + `templates/` — app-demo que consome o pacote (exemplo de integração).

## Como plugar numa SaaS

```python
from fastapi import Depends, FastAPI
from typing_extensions import Annotated

from supa_auth import UserClaims, get_current_user, install_error_handlers
from supa_auth import router as auth_router

app = FastAPI()
app.include_router(auth_router)  # expõe POST /auth/register|login|logout|refresh
install_error_handlers(app)      # AuthError -> status HTTP (409/429/401/500)

@app.get("/privado")
async def privado(user: Annotated[UserClaims, Depends(get_current_user)]):
    return {"ola": user.email, "sub": user.sub}
```

Sem `install_error_handlers`, um erro de domínio que escape de um endpoint
(ex.: e-mail já cadastrado) vira **500** genérico em vez de **409**.

Config por env (prefixo `SUPABASE_`): `SUPABASE_URL`, `SUPABASE_ANON_KEY`.
Pré-requisito no projeto Supabase: **JWT Signing Keys assimétricas ativadas**
(Authentication > JWT Keys).

## Rodar o demo

```powershell
uv sync                    # instala o pacote supa_auth (editável) + deps
cp .env.example .env       # preencha com seu projeto Supabase

# opção A (mais simples):
uv run python -m uvicorn demo:app --reload

# opção B (fastapi CLI; no Windows force UTF-8 por causa do banner):
$env:PYTHONUTF8="1"; uv run fastapi dev demo.py

# abra http://127.0.0.1:8000/  -> redireciona para /login
```

> Nota Windows/OneDrive: se `uv run uvicorn ...` der `os error 5` (acesso negado
> ao `.exe`), use a forma `uv run python -m uvicorn ...`. Mover o projeto para
> fora do OneDrive (ex.: `C:\dev\login_supa`) elimina isso e o warning de hardlink.

## Testes

```bash
uv run python -m pytest -q     # 12 testes: validação JWKS + auto-refresh + endpoints
uv run ruff check src tests
```

Os testes assinam tokens ES256 reais com uma chave EC de teste (validação de
assinatura de verdade, sem rede) e substituem o boundary Supabase por um fake
via `dependency_overrides`.

## Superfície e limites (hoje)

- **Implementado:** email/senha, logout, refresh, `get_current_user`.
- **Extensão documentada (não implementado):** reset de senha, magic link,
  social login (Google/GitHub), MFA. Todos apoiam no mesmo Supabase Auth.
- `src/supa_auth/` não tem HTML — a UI Jinja vive só no demo (`demo.py` +
  `templates/`), para o módulo permanecer plugável em qualquer SaaS.
