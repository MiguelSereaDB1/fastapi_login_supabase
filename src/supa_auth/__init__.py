"""Login plug-and-play para SaaS FastAPI, autenticando contra Supabase Auth.

Superfície pública para plugar numa SaaS:

    from supa_auth import (
        router as auth_router,
        get_current_user,
        install_error_handlers,
    )

    app.include_router(auth_router)
    install_error_handlers(app)  # AuthError -> status HTTP consistente

    @app.get("/privado")
    async def privado(user: Annotated[UserClaims, Depends(get_current_user)]):
        return {"ola": user.email}

Sem `install_error_handlers`, um AuthError que escape de um endpoint (ex.: e-mail
já cadastrado) vira 500 genérico. Config por env (prefixo SUPABASE_):
SUPABASE_URL, SUPABASE_ANON_KEY.
"""

from supa_auth.dependencies import get_current_user, get_optional_user
from supa_auth.errors import install_error_handlers
from supa_auth.router import router
from supa_auth.schemas import UserClaims

__all__ = [
    "router",
    "get_current_user",
    "get_optional_user",
    "install_error_handlers",
    "UserClaims",
]
