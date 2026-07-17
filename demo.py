"""App-demo: mostra como plugar o módulo `auth` numa SaaS FastAPI.

- Monta o router `/auth/*` (a API JSON reutilizável — o "produto").
- Adiciona telas Jinja + rotas de formulário server-side (B1) que reusam o
  AuthService e os helpers de cookie do módulo, provando o fluxo ponta a ponta.
"""

from __future__ import annotations

from pathlib import Path

from fastapi import Depends, FastAPI, Form, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from typing_extensions import Annotated

from supa_auth import UserClaims, get_optional_user, install_error_handlers
from supa_auth import router as auth_router
from supa_auth.exceptions import InvalidCredentials, RateLimited, UserAlreadyExists
from supa_auth.lifecycle import close_session, open_session
from supa_auth.service import AuthService, get_auth_service
from supa_auth.session import CookiePolicy, get_cookie_policy

BASE = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=str(BASE / "templates"))

app = FastAPI(title="supa-auth demo")
app.include_router(auth_router)  # /auth/* — a API plug-and-play
install_error_handlers(app)  # AuthError -> status HTTP nos endpoints JSON

Service = Annotated[AuthService, Depends(get_auth_service)]
Policy = Annotated[CookiePolicy, Depends(get_cookie_policy)]


@app.get("/", response_class=HTMLResponse)
async def home(
    request: Request, user: Annotated[UserClaims | None, Depends(get_optional_user)]
):
    # Rota que serve anônimo e logado: sem sessão, manda pro login (não 401).
    if user is None:
        return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
    return templates.TemplateResponse(request, "home.html", {"user": user})


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    return templates.TemplateResponse(request, "login.html", {"error": None})


@app.post("/login")
async def login_submit(
    request: Request,
    auth: Service,
    policy: Policy,
    email: Annotated[str, Form()],
    password: Annotated[str, Form()],
):
    resp = RedirectResponse("/", status_code=status.HTTP_303_SEE_OTHER)
    try:
        await open_session(resp, auth, policy, email=email, password=password)
    except RateLimited:
        return templates.TemplateResponse(
            request,
            "login.html",
            {"error": "Muitas tentativas. Aguarde alguns minutos e tente de novo."},
            status_code=429,
        )
    except InvalidCredentials:
        return templates.TemplateResponse(
            request,
            "login.html",
            {"error": "E-mail ou senha incorretos (ou conta ainda não confirmada)."},
            status_code=401,
        )
    return resp


@app.get("/register", response_class=HTMLResponse)
async def register_page(request: Request):
    return templates.TemplateResponse(request, "register.html", {"error": None})


@app.post("/register")
async def register_submit(
    request: Request,
    auth: Service,
    email: Annotated[str, Form()],
    password: Annotated[str, Form()],
):
    try:
        await auth.sign_up(email, password)
    except UserAlreadyExists:
        return templates.TemplateResponse(
            request,
            "register.html",
            {"error": "Este e-mail já tem conta. Faça login."},
            status_code=409,
        )
    except RateLimited:
        return templates.TemplateResponse(
            request,
            "register.html",
            {
                "error": "Limite de e-mails do Supabase atingido (~1h). "
                "Desligue a confirmação de e-mail no dashboard ou aguarde."
            },
            status_code=429,
        )
    except InvalidCredentials as exc:
        return templates.TemplateResponse(
            request, "register.html", {"error": str(exc)}, status_code=400
        )
    return templates.TemplateResponse(
        request, "login.html", {"error": "Conta criada. Faça login."}
    )


@app.post("/logout")
async def logout_submit(request: Request, auth: Service, policy: Policy):
    resp = RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
    await close_session(request, resp, auth, policy)  # revoga upstream + limpa
    return resp
