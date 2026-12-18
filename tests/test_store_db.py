"""Integration tests against a real PostgreSQL + pgvector database. Set TEST_DATABASE_URL to run them."""
import hashlib
import os

import pytest
from conftest import make_context

from app.core.retrieval import AccessFilter
from app.schemas import KnowledgeChunk, KnowledgeSource

URL = os.environ.get("TEST_DATABASE_URL")
pytestmark = [pytest.mark.db, pytest.mark.skipif(not URL, reason="TEST_DATABASE_URL not set")]
DIM = 8


class HashEmbedder:
    def __init__(self):
        self.calls = 0

    def embed(self, texts, task_type):
        self.calls += len(texts)
        return [[b / 255 for b in hashlib.sha256(t.encode()).digest()[:DIM]] for t in texts]


def source(sid, domains=("common",), tenant=None, scope="internal"):
    return KnowledgeSource(source_id=sid, document_name=sid, source_type="guideline", collection="common/x",
                           domains=list(domains), version="1", content_hash=sid, access_scope=scope,
                           tenant_id=tenant)


def chunk(sid, text):
    h = hashlib.sha256(text.encode()).hexdigest()
    return KnowledgeChunk(chunk_id=f"{sid}:{h[:8]}", source_id=sid, section_path="s", content=text, content_hash=h)


@pytest.fixture
def db():
    import psycopg

    from app.store import Database
    with psycopg.connect(URL, autocommit=True) as conn:
        conn.execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public;")
    d = Database(URL)
    d.migrate(DIM)
    return d


def test_resync_embeds_only_changed_chunks(db):
    from app.store import KnowledgeStore
    store, emb = KnowledgeStore(db), HashEmbedder()
    items = [(source("doc:a"), [chunk("doc:a", "password spraying guidance"), chunk("doc:a", "mfa fatigue")])]
    assert store.sync(items, emb)["chunks_embedded"] == 2
    items = [(source("doc:a"), [chunk("doc:a", "password spraying guidance"), chunk("doc:a", "token theft")])]
    report = store.sync(items, emb)
    assert (report["chunks_embedded"], report["chunks_unchanged"], report["chunks_removed"]) == (1, 1, 1)
    assert emb.calls == 3


def test_retrieval_enforces_tenant_domain_and_scope(db):
    from app.store import KnowledgeStore, PgRetriever
    store, emb = KnowledgeStore(db), HashEmbedder()
    store.sync([
        (source("doc:shared"), [chunk("doc:shared", "password spraying investigation steps")]),
        (source("doc:t2", tenant="t2"), [chunk("doc:t2", "password spraying tenant two runbook")]),
        (source("doc:secops", domains=("secops",)), [chunk("doc:secops", "password spraying secops note")]),
        (source("doc:restricted", scope="restricted"), [chunk("doc:restricted", "password spraying restricted")]),
    ], emb)
    r = PgRetriever(db, emb, set(), candidates=20, max_chunks=10, max_chars=10_000, min_similarity=2.0)
    got = r.retrieve("password spraying", make_context(),
                     AccessFilter(domains=("common", "itdr"), tenant_id="t1", scopes=("internal",)))
    assert {c.source_id for c in got} == {"doc:shared"}


def test_conversations_are_bound_to_incident_and_analyst(db):
    from app.store import PgConversations
    conv = PgConversations(db)
    cid = conv.open("t1", "itdr", "INC-1", "a1")
    assert conv.open("t1", "itdr", "INC-1", "a1") == cid
    assert conv.owns(cid, "t1", "itdr", "INC-1", "a1")
    assert not conv.owns(cid, "t1", "itdr", "INC-2", "a1")
    assert not conv.owns(cid, "t1", "itdr", "INC-1", "a2")
    assert not conv.owns("not-a-uuid", "t1", "itdr", "INC-1", "a1")
    conv.append(cid, "analyst", "q1")
    conv.append(cid, "copilot", "a1")
    assert conv.history(cid, 1) == [("analyst", "q1"), ("copilot", "a1")]
