"""Endpoints de autenticação (backend-proxied contra o Supabase)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Response, status
from typing_extensions import Annotated

from supa_auth.authenticator import rotate
from supa_auth.exceptions import NotAuthenticated
from supa_auth.lifecycle import close_session, open_session
from supa_auth.schemas import LoginIn, RegisterIn
from supa_auth.service import AuthService, get_auth_service
from supa_auth.session import CookiePolicy, Session, get_cookie_policy

router = APIRouter(prefix="/auth", tags=["auth"])

Service = Annotated[AuthService, Depends(get_auth_service)]
Policy = Annotated[CookiePolicy, Depends(get_cookie_policy)]


@router.post("/register", status_code=status.HTTP_201_CREATED, summary="Cria usuário")
async def register(data: RegisterIn, auth: Service) -> dict:
    result = await auth.sign_up(data.email, data.password)
    return {"user": result.get("user")}


@router.post("/login", summary="Autentica e abre sessão em cookie")
async def login(data: LoginIn, response: Response, auth: Service, policy: Policy) -> dict:
    result = await open_session(
        response, auth, policy, email=data.email, password=data.password
    )
    return {"user": result.get("user")}


@router.post("/logout", summary="Encerra a sessão")
async def logout(
    request: Request, response: Response, auth: Service, policy: Policy
) -> dict:
    await close_session(request, response, auth, policy)
    return {"detail": "signed out"}


@router.post("/refresh", summary="Rotaciona os tokens da sessão")
async def refresh(
    request: Request, response: Response, auth: Service, policy: Policy
) -> dict:
    token = Session.read(request).refresh
    if not token:
        raise NotAuthenticated()
    session = await rotate(token, auth.refresh_session)
    session.write(response, policy)
    return {"detail": "refreshed"}
