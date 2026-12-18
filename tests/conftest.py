from datetime import datetime, timezone
from pathlib import Path

import pytest

from app.core.retrieval import RetrievedChunk
from app.ingestion.mitre_parser import MitreCatalog, parse_stix_bundle
from app.schemas import Entity, EvidenceItem, IncidentContext, ResponseActionDef, SourceMitreMapping

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="session")
def catalog():
    return MitreCatalog(parse_stix_bundle(ROOT / "knowledge_base" / "sources" / "mitre" / "enterprise-attack.json"))


def make_context(**overrides) -> IncidentContext:
    base = dict(
        tenant_id="t1", platform_domain="itdr", incident_id="INC-1001", incident_version="v3",
        title="Suspected password spraying against finance users", category="Password spraying",
        severity="High", status="Active", context_generated_at=datetime.now(timezone.utc),
        entities=[Entity(entity_id="ent-1", type="account", value="alice@contoso.example"),
                  Entity(entity_id="ent-2", type="ip", value="203.0.113.7")],
        evidence=[EvidenceItem(evidence_id="ev-1", kind="signin",
                               summary="42 failed sign-ins from 203.0.113.7 across 30 accounts in 10 minutes")],
        source_mitre_mappings=[SourceMitreMapping(technique_id="T1110.003", origin="analytics rule")],
        available_response_actions=[ResponseActionDef(action_id="revoke_sessions", name="Revoke sign-in sessions",
                                                      requires_approval=True)],
        missing_evidence=["MFA logs for affected accounts"],
    )
    base.update(overrides)
    return IncidentContext(**base)


@pytest.fixture
def ctx():
    return make_context()


@pytest.fixture
def knowledge():
    return [RetrievedChunk(label="K1", chunk_id="playbook:Revoke:abc", source_id="playbook:Revoke",
                           document_name="Revoke-EntraIDSignIn-Session-EntityTrigger", source_type="playbook",
                           section_path="/properties/definition", content="Revokes sign-in sessions",
                           uri="knowledge_base/sources/playbooks/PLATFORM_Revoke.json",
                           approval_status="deployed_not_approved", score=0.9)]
