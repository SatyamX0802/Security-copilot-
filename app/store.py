"""PostgreSQL + pgvector persistence: knowledge, MITRE catalog, and incident-bound conversations."""
from __future__ import annotations

import uuid
from pathlib import Path
from typing import Protocol

from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from app.core.retrieval import (EXACT_SQL, LEXICAL_SQL, SEMANTIC_SQL, AccessFilter, RetrievedChunk, exact_terms,
                                rrf_merge, select_context)
from app.ingestion.mitre_parser import MitreCatalog, MitreTechnique
from app.schemas import IncidentContext, KnowledgeChunk, KnowledgeSource

MIGRATIONS = Path(__file__).resolve().parents[1] / "migrations"


class Embedder(Protocol):
    def embed(self, texts: list[str], task_type: str) -> list[list[float]]: ...


def _vec(v: list[float]) -> str:
    return "[" + ",".join(repr(float(x)) for x in v) + "]"


class Database:
    def __init__(self, url: str):
        self.pool = ConnectionPool(url, min_size=1, max_size=10, open=True, kwargs={"row_factory": dict_row})

    def migrate(self, embedding_dim: int) -> None:
        with self.pool.connection() as conn, conn.transaction():
            conn.execute("SELECT pg_advisory_xact_lock(7314)")
            conn.execute("CREATE TABLE IF NOT EXISTS schema_migrations (name text PRIMARY KEY, "
                         "applied_at timestamptz NOT NULL DEFAULT now())")
            done = {r["name"] for r in conn.execute("SELECT name FROM schema_migrations")}
            for f in sorted(MIGRATIONS.glob("*.sql")):
                if f.name not in done:
                    conn.execute(f.read_text().replace("{embedding_dim}", str(int(embedding_dim))))
                    conn.execute("INSERT INTO schema_migrations (name) VALUES (%s)", (f.name,))

    def ping(self) -> bool:
        with self.pool.connection() as conn:
            return conn.execute("SELECT 1 AS ok").fetchone()["ok"] == 1


class KnowledgeStore:
    def __init__(self, db: Database):
        self.db = db

    def sync(self, items: list[tuple[KnowledgeSource, list[KnowledgeChunk]]], embedder: Embedder) -> dict:
        """Upsert sources; embed only chunks whose content hash is new; delete chunks that disappeared."""
        report = {"sources": 0, "chunks_embedded": 0, "chunks_unchanged": 0, "chunks_removed": 0}
        for source, chunks in items:
            with self.db.pool.connection() as conn, conn.transaction():
                conn.execute(
                    """INSERT INTO knowledge_sources (source_id, document_name, source_type, collection, domains,
                         version, content_hash, access_scope, approval_status, tenant_id, uri)
                       VALUES (%(source_id)s, %(document_name)s, %(source_type)s, %(collection)s, %(domains)s,
                         %(version)s, %(content_hash)s, %(access_scope)s, %(approval_status)s, %(tenant_id)s, %(uri)s)
                       ON CONFLICT (source_id) DO UPDATE SET document_name = EXCLUDED.document_name,
                         source_type = EXCLUDED.source_type, collection = EXCLUDED.collection,
                         domains = EXCLUDED.domains, version = EXCLUDED.version,
                         content_hash = EXCLUDED.content_hash, access_scope = EXCLUDED.access_scope,
                         approval_status = EXCLUDED.approval_status, tenant_id = EXCLUDED.tenant_id,
                         uri = EXCLUDED.uri, ingested_at = now()""", source.model_dump())
                existing = {r["chunk_id"] for r in conn.execute(
                    "SELECT chunk_id FROM knowledge_chunks WHERE source_id = %s", (source.source_id,))}
                wanted = {c.chunk_id: c for c in chunks}
                stale = existing - wanted.keys()
                if stale:
                    conn.execute("DELETE FROM knowledge_chunks WHERE chunk_id = ANY(%s)", (list(stale),))
                for c in chunks:  # categories may change without content changing
                    if c.chunk_id in existing:
                        conn.execute("UPDATE knowledge_chunks SET incident_categories = %s WHERE chunk_id = %s",
                                     (c.incident_categories, c.chunk_id))
                new = [c for cid, c in wanted.items() if cid not in existing]
                vectors = embedder.embed([c.content for c in new], "RETRIEVAL_DOCUMENT") if new else []
                for c, v in zip(new, vectors, strict=True):
                    conn.execute(
                        """INSERT INTO knowledge_chunks (chunk_id, source_id, section_path, content, content_hash,
                             incident_categories, mitre_ids, embedding)
                           VALUES (%s, %s, %s, %s, %s, %s, %s, %s::vector)""",
                        (c.chunk_id, c.source_id, c.section_path, c.content, c.content_hash,
                         c.incident_categories, c.mitre_ids, _vec(v)))
            report["sources"] += 1
            report["chunks_embedded"] += len(new)
            report["chunks_unchanged"] += len(wanted.keys() & existing)
            report["chunks_removed"] += len(stale)
        return report

    def save_mitre(self, techniques: list[MitreTechnique]) -> None:
        with self.db.pool.connection() as conn, conn.transaction():
            conn.execute("DELETE FROM mitre_techniques")
            for t in MitreCatalog(techniques).techniques.values():
                conn.execute("INSERT INTO mitre_techniques (technique_id, data) VALUES (%s, %s::jsonb)",
                             (t.technique_id, t.model_dump_json()))

    def load_mitre(self) -> MitreCatalog:
        with self.db.pool.connection() as conn:
            rows = conn.execute("SELECT data FROM mitre_techniques").fetchall()
        return MitreCatalog([MitreTechnique.model_validate(r["data"]) for r in rows])

    def playbook_names(self) -> set[str]:
        with self.db.pool.connection() as conn:
            return {r["document_name"] for r in conn.execute(
                "SELECT document_name FROM knowledge_sources WHERE source_type = 'playbook'")}

    def status(self) -> list[dict]:
        with self.db.pool.connection() as conn:
            return conn.execute(
                """SELECT s.source_id, s.document_name, s.source_type, s.collection, s.domains, s.version,
                          s.approval_status, s.ingested_at, count(c.chunk_id) AS chunks
                   FROM knowledge_sources s LEFT JOIN knowledge_chunks c USING (source_id)
                   GROUP BY s.source_id ORDER BY s.source_id""").fetchall()


class PgRetriever:
    def __init__(self, db: Database, embedder: Embedder, playbook_names: set[str], candidates: int,
                 max_chunks: int, max_chars: int, min_similarity: float):
        self.db, self.embedder, self.playbook_names = db, embedder, playbook_names
        self.candidates, self.max_chunks, self.max_chars, self.min_similarity = (candidates, max_chunks, max_chars,
                                                                                min_similarity)

    def retrieve(self, query: str, ctx: IncidentContext, access: AccessFilter) -> list[RetrievedChunk]:
        params = {"domains": list(access.domains), "tenant_id": access.tenant_id, "scopes": list(access.scopes),
                  "limit": self.candidates, "query": query[:2000]}
        ids, names = exact_terms(query, self.playbook_names)
        with self.db.pool.connection() as conn:
            semantic = [RetrievedChunk(**r) for r in conn.execute(
                SEMANTIC_SQL, {**params, "embedding": _vec(self.embedder.embed([query], "RETRIEVAL_QUERY")[0])})]
            lexical = [RetrievedChunk(**r) for r in conn.execute(LEXICAL_SQL, params)]
            exact = [RetrievedChunk(**r) for r in conn.execute(EXACT_SQL, {**params, "ids": ids, "names": names})] \
                if ids or names else []
        return select_context(rrf_merge([exact, semantic, lexical]), semantic, lexical, exact,
                              self.min_similarity, self.max_chunks, self.max_chars)


class PgConversations:
    def __init__(self, db: Database):
        self.db = db

    def open(self, tenant_id: str, domain: str, incident_id: str, analyst_id: str) -> str:
        with self.db.pool.connection() as conn:
            row = conn.execute(
                """INSERT INTO conversations (conversation_id, tenant_id, domain, incident_id, analyst_id)
                   VALUES (%s, %s, %s, %s, %s)
                   ON CONFLICT (tenant_id, domain, incident_id, analyst_id) DO UPDATE SET tenant_id = EXCLUDED.tenant_id
                   RETURNING conversation_id""",
                (uuid.uuid4(), tenant_id, domain, incident_id, analyst_id)).fetchone()
        return str(row["conversation_id"])

    def owns(self, conversation_id: str, tenant_id: str, domain: str, incident_id: str, analyst_id: str) -> bool:
        try:
            cid = uuid.UUID(conversation_id)
        except ValueError:
            return False
        with self.db.pool.connection() as conn:
            return conn.execute(
                """SELECT 1 FROM conversations WHERE conversation_id = %s AND tenant_id = %s AND domain = %s
                   AND incident_id = %s AND analyst_id = %s""",
                (cid, tenant_id, domain, incident_id, analyst_id)).fetchone() is not None

    def history(self, conversation_id: str, turns: int) -> list[tuple[str, str]]:
        with self.db.pool.connection() as conn:
            rows = conn.execute(
                """SELECT role, content FROM (SELECT id, role, content FROM conversation_messages
                   WHERE conversation_id = %s ORDER BY id DESC LIMIT %s) t ORDER BY id""",
                (uuid.UUID(conversation_id), 2 * turns)).fetchall()
        return [(r["role"], r["content"]) for r in rows]

    def append(self, conversation_id: str, role: str, text: str) -> None:
        with self.db.pool.connection() as conn:
            conn.execute("INSERT INTO conversation_messages (conversation_id, role, content) VALUES (%s, %s, %s)",
                         (uuid.UUID(conversation_id), role, text))

    def purge_older_than(self, days: int) -> int:
        with self.db.pool.connection() as conn:
            return conn.execute("DELETE FROM conversations WHERE created_at < now() - make_interval(days => %s)",
                                (days,)).rowcount
