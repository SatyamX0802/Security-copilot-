from __future__ import annotations

import logging
import uuid
from collections.abc import Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path

from fastapi import FastAPI, Request

from app.api.routes import RateLimiter, admin_router, domain_router, health_router
from app.core.auth import AuthSettings
from app.core.copilot import Copilot, request_id


@dataclass
class Container:
    copilots: dict[str, Copilot]
    auth: dict[str, AuthSettings]
    knowledge: object  # exposes ingest() and status()
    admin_role: str
    rate_limit_per_minute: int
    ready: Callable[[], bool]
    shutdown: Callable[[], None] = lambda: None


class KnowledgeService:
    def __init__(self, store, retrievers, copilots, embedder, root: Path):
        self.store, self.retrievers, self.copilots, self.embedder, self.root = (store, retrievers, copilots, embedder,
                                                                                 root)

    def ingest(self) -> dict:
        from app.ingestion.pipeline import run_ingestion
        report = run_ingestion(self.store, self.root, self.embedder)
        self.refresh()
        return report

    def refresh(self) -> None:
        catalog, names = self.store.load_mitre(), self.store.playbook_names()
        for cp in self.copilots.values():
            cp.catalog = catalog
        for r in self.retrievers:
            r.playbook_names = names

    def status(self) -> list[dict]:
        return self.store.status()


def build_container() -> Container:
    from app.config import get_settings
    from app.core.context import IncidentContextClient
    from app.core.copilot import Limits
    from app.core.llm import GeminiClient
    from app.domains import DOMAINS
    from app.ingestion.mitre_parser import MitreCatalog
    from app.store import Database, KnowledgeStore, PgConversations, PgRetriever

    s = get_settings()
    db = Database(s.database_url)
    db.migrate(s.embedding_dim)
    PgConversations(db).purge_older_than(s.conversation_retention_days)
    llm, store = GeminiClient(s), KnowledgeStore(db)
    limits = Limits(s.history_turns, s.max_evidence_items, s.max_evidence_chars)
    role_scopes = {role: tuple(scopes) for role, scopes in s.role_scopes.items()}
    copilots, auth, retrievers = {}, {}, []
    for name in ("itdr", "secops"):
        ds = getattr(s, name)
        auth[name] = AuthSettings(issuer=ds.jwt_issuer, audience=ds.jwt_audience, jwks_url=ds.jwks_url,
                                  hs256_secret=ds.jwt_hs256_secret, tenant_claim=ds.tenant_claim,
                                  roles_claim=ds.roles_claim)
        retriever = PgRetriever(db, llm, set(), s.retrieval_candidates, s.retrieval_max_chunks,
                                s.retrieval_max_chars, s.retrieval_min_similarity)
        retrievers.append(retriever)
        context = IncidentContextClient(ds.context_url_template, name, s.context_max_age_seconds,
                                        s.context_timeout_seconds, ds.context_id_token_audience)
        copilots[name] = Copilot(DOMAINS[name], context, retriever, llm, PgConversations(db), MitreCatalog([]),
                                 role_scopes, limits)
    knowledge = KnowledgeService(store, retrievers, copilots, llm, Path(s.knowledge_root).resolve())
    knowledge.refresh()
    return Container(copilots=copilots, auth=auth, knowledge=knowledge, admin_role=s.admin_role,
                     rate_limit_per_minute=s.rate_limit_per_minute, ready=db.ping,
                     shutdown=db.pool.close)


def create_app(container_factory: Callable[[], Container] = build_container) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        logging.basicConfig(level=logging.INFO, format="%(message)s")
        app.state.container = container_factory()
        app.state.limiter = RateLimiter(app.state.container.rate_limit_per_minute)
        yield
        app.state.container.shutdown()

    app = FastAPI(title="Security Copilot", version="1.0.0", lifespan=lifespan)

    @app.middleware("http")
    async def correlation_id(request: Request, call_next):
        rid = request.headers.get("x-request-id", "")
        rid = rid if rid.replace("-", "").isalnum() and len(rid) <= 64 else str(uuid.uuid4())
        token = request_id.set(rid)
        try:
            response = await call_next(request)
        finally:
            request_id.reset(token)
        response.headers["X-Request-ID"] = rid
        return response

    app.include_router(health_router(lambda: app.state.container.ready()))
    app.include_router(domain_router("itdr"))
    app.include_router(domain_router("secops"))
    app.include_router(admin_router())
    return app
