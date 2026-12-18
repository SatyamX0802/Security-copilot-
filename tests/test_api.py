import time

import jwt
import pytest
from fakes import FakeContextClient, FakeLLM, FakeRetriever, MemoryConversations
from fastapi.testclient import TestClient

from app.core.auth import AuthSettings
from app.core.copilot import Copilot, Limits
from app.core.validation import Draft, DraftClaim
from app.domains import DOMAINS
from app.main import Container, create_app

SECRET = "api-test-secret-0123456789abcdef0123456789"


def tok(domain="itdr", roles=("analyst",), sub="a1"):
    return jwt.encode({"iss": f"https://{domain}.example", "aud": "copilot", "sub": sub, "tenant_id": "t1",
                       "roles": list(roles), "exp": int(time.time()) + 300}, SECRET, algorithm="HS256")


class FakeKnowledge:
    def __init__(self):
        self.ingested = 0

    def ingest(self):
        self.ingested += 1
        return {"sources": 29}

    def status(self):
        return [{"source_id": "mitre:enterprise-attack", "chunks": 700}]


@pytest.fixture
def client(catalog):
    copilots = {d: Copilot(DOMAINS[d], FakeContextClient(), FakeRetriever(),
                           FakeLLM(Draft(status="answered", answer="Spray observed.",
                                         observed_facts=[DraftClaim(statement="42", evidence_ids=["ev-1"])])),
                           MemoryConversations(), catalog, {"analyst": ("internal",)}, Limits(3, 50, 1000))
                for d in ("itdr", "secops")}
    auth = {d: AuthSettings(issuer=f"https://{d}.example", audience="copilot", hs256_secret=SECRET,
                            tenant_claim="tenant_id", roles_claim="roles") for d in ("itdr", "secops")}
    knowledge = FakeKnowledge()
    app = create_app(lambda: Container(copilots=copilots, auth=auth, knowledge=knowledge, admin_role="admin",
                                       rate_limit_per_minute=5, ready=lambda: True))
    with TestClient(app) as c:
        c.knowledge = knowledge
        yield c


def h(t):
    return {"Authorization": f"Bearer {t}"}


def test_missing_or_foreign_token_is_401(client):
    assert client.post("/v1/itdr/sessions", json={"incident_id": "INC-1001"}).status_code == 401
    assert client.post("/v1/itdr/sessions", json={"incident_id": "INC-1001"},
                       headers=h(tok("secops"))).status_code == 401


def test_session_then_chat(client):
    s = client.post("/v1/itdr/sessions", json={"incident_id": "INC-1001"}, headers=h(tok()))
    assert s.status_code == 200
    body = s.json()
    r = client.post("/v1/itdr/chat", headers=h(tok()), json={"conversation_id": body["conversation_id"],
                                                             "incident_id": "INC-1001", "message": "What happened?"})
    assert r.status_code == 200 and r.json()["status"] == "answered"
    assert r.headers["x-request-id"]


def test_denied_and_missing_incidents_look_identical(client):
    r = client.post("/v1/itdr/sessions", json={"incident_id": "INC-404"}, headers=h(tok()))
    assert (r.status_code, r.json()) == (404, {"detail": "Not found"})


def test_other_analysts_conversation_is_not_found(client):
    cid = client.post("/v1/itdr/sessions", json={"incident_id": "INC-1001"}, headers=h(tok())).json()["conversation_id"]
    r = client.post("/v1/itdr/chat", headers=h(tok(sub="a2")),
                    json={"conversation_id": cid, "incident_id": "INC-1001", "message": "hi"})
    assert (r.status_code, r.json()) == (404, {"detail": "Not found"})


def test_oversized_message_and_extra_fields_are_rejected(client):
    base = {"conversation_id": "x", "incident_id": "INC-1001"}
    assert client.post("/v1/itdr/chat", headers=h(tok()), json={**base, "message": "x" * 4001}).status_code == 422
    assert client.post("/v1/itdr/chat", headers=h(tok()),
                       json={**base, "message": "hi", "tenant_id": "t2"}).status_code == 422


def test_rate_limit(client):
    codes = [client.post("/v1/itdr/sessions", json={"incident_id": "INC-1001"}, headers=h(tok())).status_code
             for _ in range(6)]
    assert codes[-1] == 429


def test_suggestions_require_bound_conversation(client):
    cid = client.post("/v1/itdr/sessions", json={"incident_id": "INC-1001"}, headers=h(tok())).json()["conversation_id"]
    ok = client.get(f"/v1/itdr/sessions/{cid}/suggestions", params={"incident_id": "INC-1001"}, headers=h(tok()))
    assert ok.status_code == 200 and ok.json()["suggested_questions"]
    bad = client.get(f"/v1/itdr/sessions/{cid}/suggestions", params={"incident_id": "INC-1002"}, headers=h(tok()))
    assert bad.status_code == 404


def test_admin_endpoints_require_admin_role(client):
    assert client.post("/v1/admin/knowledge/ingest", headers=h(tok())).status_code == 403
    r = client.post("/v1/admin/knowledge/ingest", headers=h(tok(roles=("admin",))))
    assert r.status_code == 200 and client.knowledge.ingested == 1
    assert client.get("/v1/admin/knowledge/status", headers=h(tok(roles=("admin",)))).status_code == 200


def test_health_and_ready(client):
    assert client.get("/health").json() == {"status": "ok"}
    assert client.get("/ready").status_code == 200
