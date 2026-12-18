"""Shared data contracts. Every model forbids unknown fields so untrusted input cannot smuggle data."""
from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Domain = Literal["itdr", "secops"]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


# ---------- knowledge ----------

class KnowledgeChunk(Strict):
    chunk_id: str
    source_id: str
    section_path: str
    content: str
    content_hash: str
    incident_categories: list[str] = []
    mitre_ids: list[str] = []


class KnowledgeSource(Strict):
    source_id: str
    document_name: str
    source_type: Literal["playbook", "mitre_attack", "guideline", "vendor_documentation", "platform_capability"]
    collection: str
    domains: list[Literal["common", "itdr", "secops"]]
    version: str
    content_hash: str
    access_scope: str = "internal"
    approval_status: Literal["approved", "unverified", "deployed_not_approved"] = "unverified"
    tenant_id: str | None = None
    uri: str | None = None


# ---------- incident context (contract the platforms must serve) ----------

class EvidenceItem(Strict):
    evidence_id: str
    kind: str = Field(max_length=64)  # alert, signin, ueba, threat_intel, malware, agent_finding, timeline ...
    summary: str = Field(max_length=4000)
    observed_at: datetime | None = None
    source: str | None = None
    attributes: dict[str, str] = {}


class Entity(Strict):
    entity_id: str
    type: str  # account, host, ip, url, file_hash, domain, application, service_principal ...
    value: str


class ResponseActionDef(Strict):
    action_id: str
    name: str
    requires_approval: bool
    description: str | None = None


class SourceMitreMapping(Strict):
    technique_id: str
    origin: str  # e.g. detection rule or agent that supplied it


class IncidentContext(Strict):
    tenant_id: str
    platform_domain: Domain
    incident_id: str
    incident_version: str
    title: str
    category: str
    severity: str
    status: str
    context_generated_at: datetime
    risk_score: str | None = None
    entities: list[Entity] = []
    evidence: list[EvidenceItem] = []
    source_mitre_mappings: list[SourceMitreMapping] = []
    available_response_actions: list[ResponseActionDef] = []
    missing_evidence: list[str] = []
    investigation_stage: str | None = None


# ---------- API ----------

class SessionRequest(Strict):
    incident_id: str = Field(min_length=1, max_length=200)


class ChatRequest(Strict):
    conversation_id: str = Field(min_length=1, max_length=64)
    incident_id: str = Field(min_length=1, max_length=200)
    message: str = Field(min_length=1, max_length=4000)


class Citation(Strict):
    citation_id: str
    kind: Literal["incident_evidence", "knowledge"]
    title: str
    location: str
    uri: str | None = None
    approval_status: str | None = None


class Claim(Strict):
    statement: str
    evidence_ids: list[str] = []
    citation_ids: list[str] = []


class MitreMapping(Strict):
    technique_id: str
    name: str
    tactics: list[str]
    status: Literal["observed", "suspected", "insufficient_evidence"]
    origin: Literal["incident_source", "copilot"]
    evidence_ids: list[str] = []
    reference: str


class RecommendedAction(Strict):
    description: str
    objective: str
    evidence_ids: list[str] = []
    citation_ids: list[str] = []
    prerequisites: list[str] = []
    expected_impact: str | None = None
    platform_action_id: str | None = None
    platform_supported: bool = False
    requires_approval: bool | None = None  # None = unknown; set only from platform action definitions
    limitations: list[str] = []
    advisory: Literal[True] = True


Status = Literal["answered", "insufficient_evidence", "out_of_scope", "context_unavailable"]


class CopilotResponse(Strict):
    incident_id: str
    incident_version: str | None = None
    domain: Domain
    status: Status
    answer: str
    observed_facts: list[Claim] = []
    hypotheses: list[Claim] = []
    mitre_mappings: list[MitreMapping] = []
    recommended_actions: list[RecommendedAction] = []
    missing_evidence: list[str] = []
    limitations: list[str] = []
    citations: list[Citation] = []
    suggested_questions: list[str] = []


class IncidentHeader(Strict):
    incident_id: str
    incident_version: str
    title: str
    category: str
    severity: str
    status: str


class SessionResponse(Strict):
    conversation_id: str
    domain: Domain
    incident: IncidentHeader
    suggested_questions: list[str]
