"""Post-generation verification. The model's draft is untrusted: every reference is checked against trusted data,
unsupported content is removed or qualified, and MITRE details are filled from the dataset, never from the model."""
from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel

from app.core.retrieval import RetrievedChunk
from app.ingestion.mitre_parser import MitreCatalog
from app.schemas import (Citation, Claim, CopilotResponse, IncidentContext, MitreMapping, RecommendedAction)

OUT_OF_SCOPE_TEXT = ("This Copilot is restricted to security investigation and response guidance for the current "
                     "incident. Please ask a question related to this investigation.")
OUT_OF_DOMAIN_TEXT = {
    "itdr": ("This ITDR Copilot focuses on identity threats. Please ask about the identities, sign-ins, sessions, "
             "privileges or applications involved in this incident."),
    "secops": OUT_OF_SCOPE_TEXT,
}
INSUFFICIENT_TEXT = "The available incident evidence does not establish this conclusion."

_ENTITY = re.compile(
    r"\b(?:\d{1,3}\.){3}\d{1,3}\b|\b[a-fA-F0-9]{64}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{32}\b"
    r"|\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b"
)
_EXECUTED = re.compile(
    r"\b(I|we|the copilot)\s+(?:have\s+|has\s+|already\s+|just\s+)*(revoked|disabled|blocked|reset|isolated|"
    r"executed|ran|quarantined|triggered|contained|closed|deleted|locked|removed|suspended)\b", re.I)


class DraftClaim(BaseModel):
    statement: str
    evidence_ids: list[str] = []
    citation_ids: list[str] = []


class DraftMapping(BaseModel):
    technique_id: str
    status: Literal["observed", "suspected", "insufficient_evidence"]
    evidence_ids: list[str] = []


class DraftAction(BaseModel):
    description: str
    objective: str
    evidence_ids: list[str] = []
    citation_ids: list[str] = []
    prerequisites: list[str] = []
    expected_impact: str | None = None
    platform_action_id: str | None = None
    limitations: list[str] = []


class Draft(BaseModel):
    """Exact JSON shape the model is constrained to produce."""
    status: Literal["answered", "insufficient_evidence", "out_of_scope", "out_of_domain"]
    answer: str
    answer_evidence_ids: list[str] = []
    answer_citation_ids: list[str] = []
    observed_facts: list[DraftClaim] = []
    hypotheses: list[DraftClaim] = []
    mitre_mappings: list[DraftMapping] = []
    recommended_actions: list[DraftAction] = []
    missing_evidence: list[str] = []


class _Checker:
    def __init__(self, ctx: IncidentContext, knowledge: list[RetrievedChunk]):
        self.evidence = {e.evidence_id: e for e in ctx.evidence}
        self.entities = {e.entity_id: e for e in ctx.entities}
        self.knowledge = {k.label: k for k in knowledge}
        trusted = [ctx.title, *ctx.missing_evidence, *(e.value for e in ctx.entities),
                   *(e.summary for e in ctx.evidence), *(v for e in ctx.evidence for v in e.attributes.values()),
                   *(k.content for k in knowledge)]
        self.known_entities = {m.lower() for t in trusted for m in _ENTITY.findall(t)}
        self.limitations: list[str] = []
        self.used: dict[str, Citation] = {}

    def unknown_entities(self, text: str) -> list[str]:
        return [m for m in _ENTITY.findall(text) if m.lower() not in self.known_entities]

    def text_ok(self, text: str) -> bool:
        bad = self.unknown_entities(text)
        if bad:
            self.limitations.append(f"Removed content referencing entities not present in the incident or "
                                    f"retrieved sources: {', '.join(sorted(set(bad)))}")
        if _EXECUTED.search(text):
            self.limitations.append("Removed a statement claiming an action was executed; the Copilot cannot "
                                    "execute actions.")
            return False
        return not bad

    def clean_text(self, text: str) -> str:
        sentences = re.split(r"(?<=[.!?])\s+", text.strip())
        return " ".join(s for s in sentences if s and self.text_ok(s)).strip()

    def evidence_refs(self, ids: list[str]) -> list[str]:
        good = []
        for i in dict.fromkeys(ids):
            if i in self.evidence:
                e = self.evidence[i]
                self.used.setdefault(i, Citation(citation_id=i, kind="incident_evidence",
                                                 title=f"Incident evidence {i} ({e.kind})",
                                                 location=e.summary[:200]))
                good.append(i)
            elif i in self.entities:
                e = self.entities[i]
                self.used.setdefault(i, Citation(citation_id=i, kind="incident_evidence",
                                                 title=f"Incident entity {i} ({e.type})", location=e.value))
                good.append(i)
        return good

    def knowledge_refs(self, ids: list[str]) -> list[str]:
        good = []
        for i in dict.fromkeys(ids):
            k = self.knowledge.get(i)
            if k:
                self.used.setdefault(i, Citation(citation_id=i, kind="knowledge", title=k.document_name,
                                                 location=k.section_path, uri=k.uri,
                                                 approval_status=k.approval_status))
                good.append(i)
        return good

    def claim(self, c: DraftClaim, require_evidence: bool) -> Claim | None:
        ev, kn = self.evidence_refs(c.evidence_ids), self.knowledge_refs(c.citation_ids)
        if (require_evidence and not ev) or not (ev or kn) or not self.text_ok(c.statement):
            self.limitations.append(f"Removed an unsupported claim: {c.statement[:120]}")
            return None
        return Claim(statement=c.statement, evidence_ids=ev, citation_ids=kn)


def _mapping(technique_id: str, status: str, origin: str, ev: list[str], catalog: MitreCatalog) -> MitreMapping:
    t = catalog.get(technique_id)
    return MitreMapping(technique_id=t.technique_id, name=t.name, tactics=t.tactics, status=status,
                        origin=origin, evidence_ids=ev,
                        reference=f"{t.url} (ATT&CK Enterprise {catalog.dataset_version})")


def validate_draft(draft: Draft, ctx: IncidentContext, knowledge: list[RetrievedChunk], catalog: MitreCatalog,
                   domain: str) -> CopilotResponse:
    base = dict(incident_id=ctx.incident_id, incident_version=ctx.incident_version, domain=domain)
    if draft.status in ("out_of_scope", "out_of_domain"):
        text = OUT_OF_SCOPE_TEXT if draft.status == "out_of_scope" else OUT_OF_DOMAIN_TEXT[domain]
        return CopilotResponse(**base, status="out_of_scope", answer=text)

    chk = _Checker(ctx, knowledge)
    facts = [c for c in (chk.claim(f, require_evidence=True) for f in draft.observed_facts) if c]
    hypotheses = [c for c in (chk.claim(h, require_evidence=False) for h in draft.hypotheses) if c]

    mappings = []
    for m in ctx.source_mitre_mappings:
        if catalog.valid(m.technique_id):
            mappings.append(_mapping(m.technique_id, "observed", "incident_source", [], catalog))
        else:
            chk.limitations.append(f"Incident source mapping {m.technique_id} is not an active technique in "
                                   f"ATT&CK Enterprise {catalog.dataset_version}.")
    seen = {m.technique_id for m in mappings}
    for m in draft.mitre_mappings:
        if not catalog.valid(m.technique_id):
            chk.limitations.append(f"Rejected technique {m.technique_id}: not an active technique in "
                                   f"ATT&CK Enterprise {catalog.dataset_version}.")
            continue
        tid = catalog.get(m.technique_id).technique_id
        if tid in seen:
            continue
        ev = chk.evidence_refs(m.evidence_ids)
        mappings.append(_mapping(tid, m.status if ev else "insufficient_evidence", "copilot", ev, catalog))
        seen.add(tid)

    platform_actions = {a.action_id: a for a in ctx.available_response_actions}
    actions = []
    for a in draft.recommended_actions:
        if not (chk.text_ok(a.description) and chk.text_ok(a.objective)):
            continue
        ev, kn = chk.evidence_refs(a.evidence_ids), chk.knowledge_refs(a.citation_ids)
        if not (ev or kn):
            chk.limitations.append(f"Removed a recommendation without supporting evidence or source: "
                                   f"{a.description[:120]}")
            continue
        pa = platform_actions.get(a.platform_action_id or "")
        limits = [x for x in a.limitations if chk.text_ok(x)]
        if a.platform_action_id and not pa:
            limits.append(f"'{a.platform_action_id}' is not available as a platform response action for this "
                          "incident.")
        actions.append(RecommendedAction(
            description=a.description, objective=a.objective, evidence_ids=ev, citation_ids=kn,
            prerequisites=[p for p in a.prerequisites if chk.text_ok(p)],
            expected_impact=a.expected_impact if a.expected_impact and chk.text_ok(a.expected_impact) else None,
            platform_action_id=pa.action_id if pa else None, platform_supported=bool(pa),
            requires_approval=pa.requires_approval if pa else None, limitations=limits))

    answer = chk.clean_text(draft.answer)
    chk.evidence_refs(draft.answer_evidence_ids)
    chk.knowledge_refs(draft.answer_citation_ids)
    missing = list(dict.fromkeys([*ctx.missing_evidence, *(m for m in draft.missing_evidence if chk.text_ok(m))]))

    substantive = answer or facts or hypotheses or actions or any(m.origin == "copilot" for m in mappings)
    status = draft.status if substantive else "insufficient_evidence"
    if not answer or (status == "insufficient_evidence" and not substantive):
        answer = INSUFFICIENT_TEXT
    return CopilotResponse(**base, status=status, answer=answer, observed_facts=facts, hypotheses=hypotheses,
                           mitre_mappings=mappings, recommended_actions=actions, missing_evidence=missing,
                           limitations=list(dict.fromkeys(chk.limitations)), citations=list(chk.used.values()))
