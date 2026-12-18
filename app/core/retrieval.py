"""Hybrid retrieval: semantic (pgvector) + lexical (PostgreSQL full-text) + exact identifiers, fused with RRF.

Authorization (domain, tenant, access scope) is applied inside every SQL query, never after generation.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from pydantic import BaseModel

from app.core.guardrails import looks_like_injection
from app.ingestion.mitre_parser import TECHNIQUE_ID


class RetrievedChunk(BaseModel):
    label: str = ""  # K1, K2 ... assigned after ranking; the only citation handle the model sees
    chunk_id: str
    source_id: str
    document_name: str
    source_type: str
    section_path: str
    content: str
    uri: str | None = None
    approval_status: str | None = None
    score: float = 0.0


@dataclass(frozen=True)
class AccessFilter:
    domains: tuple[str, ...]
    tenant_id: str
    scopes: tuple[str, ...]


_FILTER_SQL = """
  s.domains && %(domains)s::text[]
  AND (s.tenant_id IS NULL OR s.tenant_id = %(tenant_id)s)
  AND s.access_scope = ANY(%(scopes)s::text[])
"""

_SELECT = """
SELECT c.chunk_id, c.source_id, s.document_name, s.source_type, c.section_path, c.content, s.uri,
       s.approval_status, {score} AS score
FROM knowledge_chunks c JOIN knowledge_sources s USING (source_id)
WHERE {where} AND """ + _FILTER_SQL + """
ORDER BY score DESC LIMIT %(limit)s
"""

SEMANTIC_SQL = _SELECT.format(score="1 - (c.embedding <=> %(embedding)s::vector)", where="c.embedding IS NOT NULL")
LEXICAL_SQL = _SELECT.format(score="ts_rank_cd(c.tsv, websearch_to_tsquery('english', %(query)s))",
                             where="c.tsv @@ websearch_to_tsquery('english', %(query)s)")
EXACT_SQL = _SELECT.format(score="1.0",
                           where="(c.mitre_ids && %(ids)s::text[] OR s.document_name = ANY(%(names)s::text[]))")


def exact_terms(query: str, playbook_names: set[str]) -> tuple[list[str], list[str]]:
    ids = sorted({m.upper() for m in TECHNIQUE_ID.findall(query)})
    lowered = query.lower()
    names = sorted(n for n in playbook_names if n.lower() in lowered)
    return ids, names


def rrf_merge(result_lists: list[list[RetrievedChunk]], k: int = 60) -> list[RetrievedChunk]:
    """Reciprocal rank fusion; duplicates (by chunk id) are merged and their scores summed."""
    fused: dict[str, RetrievedChunk] = {}
    scores: dict[str, float] = {}
    for results in result_lists:
        for rank, chunk in enumerate(results):
            fused.setdefault(chunk.chunk_id, chunk)
            scores[chunk.chunk_id] = scores.get(chunk.chunk_id, 0.0) + 1.0 / (k + rank + 1)
    ranked = sorted(fused.values(), key=lambda c: scores[c.chunk_id], reverse=True)
    return [c.model_copy(update={"score": scores[c.chunk_id]}) for c in ranked]


def select_context(fused: list[RetrievedChunk], semantic: list[RetrievedChunk], lexical: list[RetrievedChunk],
                   exact: list[RetrievedChunk], min_similarity: float, max_chunks: int,
                   max_chars: int) -> list[RetrievedChunk]:
    """Keep chunks that pass a relevance gate, drop injection-bearing text and near-duplicates, respect budgets."""
    sem_ok = {c.chunk_id for c in semantic if c.score >= min_similarity}
    passed = sem_ok | {c.chunk_id for c in lexical} | {c.chunk_id for c in exact}
    selected, seen_text, used = [], set(), 0
    for c in fused:
        if c.chunk_id not in passed or looks_like_injection(c.content):
            continue
        key = re.sub(r"\s+", " ", c.content).strip().lower()
        if key in seen_text or used + len(c.content) > max_chars:
            continue
        seen_text.add(key)
        used += len(c.content)
        selected.append(c)
        if len(selected) == max_chunks:
            break
    return [c.model_copy(update={"label": f"K{i}"}) for i, c in enumerate(selected, start=1)]
