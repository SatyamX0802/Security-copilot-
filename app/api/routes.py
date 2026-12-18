from __future__ import annotations

import time
from collections import defaultdict, deque
from collections.abc import Callable

from fastapi import APIRouter, Depends, Header, HTTPException, Request

from app.core.auth import AuthError, AuthSettings, Principal, verify_token
from app.core.context import ContextDenied, ContextUnavailable
from app.schemas import ChatRequest, CopilotResponse, SessionRequest, SessionResponse

NOT_FOUND = HTTPException(status_code=404, detail="Not found")
UNAUTHORIZED = HTTPException(status_code=401, detail="Unauthorized", headers={"WWW-Authenticate": "Bearer"})


class RateLimiter:
    """Per-instance sliding window. Cloud Run runs several instances, so the effective limit is per instance."""

    def __init__(self, per_minute: int):
        self.per_minute = per_minute
        self.hits: dict[str, deque] = defaultdict(deque)

    def check(self, key: str) -> None:
        now, q = time.monotonic(), self.hits[key]
        while q and now - q[0] > 60:
            q.popleft()
        if len(q) >= self.per_minute:
            raise HTTPException(status_code=429, detail="Too many requests")
        q.append(now)


def _bearer(authorization: str | None) -> str:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise UNAUTHORIZED
    return authorization[7:].strip()


def _verify(token: str, settings: AuthSettings) -> Principal:
    try:
        return verify_token(token, settings)
    except AuthError:
        raise UNAUTHORIZED from None


def domain_router(domain: str) -> APIRouter:
    router = APIRouter(prefix=f"/v1/{domain}", tags=[domain])

    def principal(request: Request, authorization: str | None = Header(default=None)) -> Principal:
        c = request.app.state.container
        p = _verify(_bearer(authorization), c.auth[domain])
        request.app.state.limiter.check(f"{domain}:{p.tenant_id}:{p.analyst_id}")
        return p

    def copilot(request: Request):
        return request.app.state.container.copilots[domain]

    @router.post("/sessions", response_model=SessionResponse)
    def start_session(body: SessionRequest, p: Principal = Depends(principal), cp=Depends(copilot)):
        try:
            return cp.start_session(p, body.incident_id)
        except ContextDenied:
            raise NOT_FOUND from None
        except ContextUnavailable:
            raise HTTPException(status_code=503, detail="Incident context unavailable") from None

    @router.post("/chat", response_model=CopilotResponse)
    def chat(body: ChatRequest, p: Principal = Depends(principal), cp=Depends(copilot)):
        try:
            return cp.chat(p, body)
        except ContextDenied:
            raise NOT_FOUND from None

    @router.get("/sessions/{conversation_id}/suggestions")
    def suggestions(conversation_id: str, incident_id: str, p: Principal = Depends(principal), cp=Depends(copilot)):
        try:
            return {"suggested_questions": cp.suggestions(p, conversation_id, incident_id)}
        except ContextDenied:
            raise NOT_FOUND from None
        except ContextUnavailable:
            raise HTTPException(status_code=503, detail="Incident context unavailable") from None

    return router


def admin_router() -> APIRouter:
    router = APIRouter(prefix="/v1/admin", tags=["admin"])

    def admin(request: Request, authorization: str | None = Header(default=None)) -> Principal:
        c = request.app.state.container
        token = _bearer(authorization)
        for settings in c.auth.values():  # an admin token from either platform is accepted
            try:
                p = verify_token(token, settings)
            except AuthError:
                continue
            if c.admin_role not in p.roles:
                raise HTTPException(status_code=403, detail="Forbidden")
            return p
        raise UNAUTHORIZED

    @router.post("/knowledge/ingest")
    def ingest(request: Request, p: Principal = Depends(admin)):
        return request.app.state.container.knowledge.ingest()

    @router.get("/knowledge/status")
    def status(request: Request, p: Principal = Depends(admin)):
        return {"sources": request.app.state.container.knowledge.status()}

    return router


def health_router(ready: Callable[[], bool]) -> APIRouter:
    router = APIRouter(tags=["health"])

    @router.get("/health")
    def health():
        return {"status": "ok"}

    @router.get("/ready")
    def readiness():
        try:
            ok = ready()
        except Exception:
            ok = False
        if not ok:
            raise HTTPException(status_code=503, detail="Not ready")
        return {"status": "ready"}

    return router
