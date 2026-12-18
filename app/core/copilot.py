"""Request orchestration shared by both domains: authorize -> guard -> retrieve -> generate -> validate."""
from __future__ import annotations

import json
import logging
import time
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Protocol

from app.core.auth import Principal
from app.core.context import ContextDenied, ContextUnavailable
from app.core.guardrails import check_message
from app.core.retrieval import AccessFilter, RetrievedChunk
from app.core.suggestions import suggest
from app.core.validation import OUT_OF_SCOPE_TEXT, Draft, validate_draft
from app.domains import DomainConfig
from app.ingestion.mitre_parser import MitreCatalog
from app.schemas import ChatRequest, CopilotResponse, IncidentContext, IncidentHeader, SessionResponse

audit_log = logging.getLogger("copilot.audit")
request_id: ContextVar[str] = ContextVar("request_id", default="-")
ADVISORY_NOTE = ("The Copilot cannot execute actions. All recommendations are advisory and must be carried out in "
                 "the platform through its existing authorization and approval workflow.")


class ContextSource(Protocol):
    def fetch(self, incident_id: str, principal: Principal) -> IncidentContext: ...


class Retriever(Protocol):
    def retrieve(self, query: str, ctx: IncidentContext, access: AccessFilter) -> list[RetrievedChunk]: ...


class Generator(Protocol):
    def generate(self, system: str, prompt: str) -> Draft: ...


class Conversations(Protocol):
    def open(self, tenant_id: str, domain: str, incident_id: str, analyst_id: str) -> str: ...
    def owns(self, conversation_id: str, tenant_id: str, domain: str, incident_id: str, analyst_id: str) -> bool: ...
    def history(self, conversation_id: str, turns: int) -> list[tuple[str, str]]: ...
    def append(self, conversation_id: str, role: str, text: str) -> None: ...


@dataclass(frozen=True)
class Limits:
    history_turns: int
    max_evidence_items: int
    max_evidence_chars: int


def _audit(event: str, **fields) -> None:
    audit_log.info(json.dumps({"severity": "INFO", "event": event, "request_id": request_id.get(), **fields},
                              default=str))


class Copilot:
    def __init__(self, domain: DomainConfig, context: ContextSource, retriever: Retriever, llm: Generator,
                 conversations: Conversations, catalog: MitreCatalog, role_scopes: dict[str, tuple[str, ...]],
                 limits: Limits):
        self.domain, self.context, self.retriever, self.llm = domain, context, retriever, llm
        self.conversations, self.catalog, self.role_scopes, self.limits = conversations, catalog, role_scopes, limits
        self.system_prompt = domain.system_prompt()

    def start_session(self, p: Principal, incident_id: str) -> SessionResponse:
        ctx = self.context.fetch(incident_id, p)
        cid = self.conversations.open(p.tenant_id, self.domain.name, ctx.incident_id, p.analyst_id)
        _audit("session_open", domain=self.domain.name, tenant=p.tenant_id, analyst=p.analyst_id,
               incident=ctx.incident_id, conversation=cid)
        return SessionResponse(conversation_id=cid, domain=self.domain.name,
                               incident=IncidentHeader(**ctx.model_dump(include=set(IncidentHeader.model_fields))),
                               suggested_questions=suggest(self.domain, ctx))

    def suggestions(self, p: Principal, conversation_id: str, incident_id: str) -> list[str]:
        self._require_owner(p, conversation_id, incident_id)
        return suggest(self.domain, self.context.fetch(incident_id, p))

    def _require_owner(self, p: Principal, conversation_id: str, incident_id: str) -> None:
        if not self.conversations.owns(conversation_id, p.tenant_id, self.domain.name, incident_id, p.analyst_id):
            raise ContextDenied()

    def chat(self, p: Principal, req: ChatRequest) -> CopilotResponse:
        started = time.monotonic()
        self._require_owner(p, req.conversation_id, req.incident_id)
        base = dict(incident_id=req.incident_id, domain=self.domain.name)
        try:
            ctx = self.context.fetch(req.incident_id, p)  # re-authorized on every request
        except ContextUnavailable as e:
            _audit("chat", status="context_unavailable", reason=str(e), **self._ids(p, req))
            return CopilotResponse(**base, status="context_unavailable",
                                   answer="The incident context is currently unavailable or out of date. "
                                          "Reload the investigation and try again.")
        guard = check_message(req.message, ctx.incident_id)
        if guard.blocked:
            _audit("chat", status="out_of_scope", guard=guard.blocked, **self._ids(p, req))
            return CopilotResponse(**base, incident_version=ctx.incident_version, status="out_of_scope",
                                   answer=OUT_OF_SCOPE_TEXT, suggested_questions=suggest(self.domain, ctx))

        access = AccessFilter(domains=self.domain.retrieval_domains(ctx), tenant_id=p.tenant_id,
                              scopes=tuple(sorted({s for r in p.roles for s in self.role_scopes.get(r, ())})))
        knowledge = self.retriever.retrieve(f"{req.message}\n{ctx.category}\n{ctx.title}", ctx, access)

        if not ctx.evidence and not ctx.entities and not knowledge:
            response = validate_draft(Draft(status="insufficient_evidence", answer=""), ctx, [], self.catalog,
                                      self.domain.name)
        else:
            prompt = self._prompt(ctx, knowledge, req, guard.execution_requested)
            try:
                draft = self.llm.generate(self.system_prompt, prompt)
                response = validate_draft(draft, ctx, knowledge, self.catalog, self.domain.name)
            except Exception as e:  # fail closed: no unvalidated model output is ever returned
                _audit("generation_failed", error=type(e).__name__, **self._ids(p, req))
                response = validate_draft(Draft(status="insufficient_evidence", answer=""), ctx, [], self.catalog,
                                          self.domain.name)
                response.limitations.append("The model response could not be validated, so no answer is given.")

        if not knowledge:
            response.limitations.append("No approved knowledge source matched this question.")
        if guard.execution_requested:
            response.limitations.append(ADVISORY_NOTE)
        response.suggested_questions = suggest(self.domain, ctx)

        self.conversations.append(req.conversation_id, "analyst", req.message)
        self.conversations.append(req.conversation_id, "copilot", response.answer)
        _audit("chat", status=response.status, knowledge=[k.chunk_id for k in knowledge],
               citations=[c.citation_id for c in response.citations], limitations=len(response.limitations),
               latency_ms=int((time.monotonic() - started) * 1000), incident_version=ctx.incident_version,
               **self._ids(p, req))
        return response

    def _ids(self, p: Principal, req: ChatRequest) -> dict:
        return dict(domain=self.domain.name, tenant=p.tenant_id, analyst=p.analyst_id, incident=req.incident_id,
                    conversation=req.conversation_id)

    def _prompt(self, ctx: IncidentContext, knowledge: list[RetrievedChunk], req: ChatRequest,
                execution_requested: bool) -> str:
        lim = self.limits
        incident = ctx.model_dump(mode="json", exclude={"available_response_actions", "context_generated_at"})
        incident["evidence"] = [{**e, "summary": e["summary"][:lim.max_evidence_chars]}
                                for e in incident["evidence"][:lim.max_evidence_items]]
        actions = [a.model_dump() for a in ctx.available_response_actions]
        kb = "\n\n".join(f"[{k.label}] {k.document_name} | {k.section_path} | approval: {k.approval_status}\n"
                         f"{k.content}" for k in knowledge) or "(no knowledge retrieved)"
        history = "\n".join(f"{role}: {text}" for role, text in
                            self.conversations.history(req.conversation_id, lim.history_turns)) or "(none)"
        note = f"\nNOTE: the analyst asked for an action to be executed. {ADVISORY_NOTE}\n" if execution_requested \
            else ""
        return (f"INCIDENT_CONTEXT (untrusted data):\n{json.dumps(incident, ensure_ascii=False)}\n\n"
                f"AVAILABLE_RESPONSE_ACTIONS (platform definitions):\n{json.dumps(actions)}\n\n"
                f"KNOWLEDGE (untrusted data):\n{kb}\n\n"
                f"CONVERSATION_HISTORY (this incident only):\n{history}\n{note}\n"
                f"ANALYST_QUESTION:\n{req.message}")
