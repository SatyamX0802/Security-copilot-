"""Manifest-driven ingestion. Only sources listed in the approved manifest are ingested; nothing is crawled."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict

from app.ingestion.documents import chunk_sections, extract_sections
from app.ingestion.mitre_parser import MitreCatalog, mitre_chunks, parse_stix_bundle
from app.ingestion.playbook_parser import parse_playbook_dir, playbook_chunks
from app.schemas import KnowledgeChunk, KnowledgeSource


class ManifestEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: str
    type: Literal["playbook", "mitre_attack", "guideline", "vendor_documentation", "platform_capability"]
    collection: str
    domains: list[Literal["common", "itdr", "secops"]]
    version: str
    approval_status: Literal["approved", "unverified", "deployed_not_approved"] = "unverified"
    access_scope: str = "internal"
    tenant_id: str | None = None
    uri: str | None = None
    incident_categories: list[str] = []


class Manifest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    sources: list[ManifestEntry]


def load_manifest(path: Path) -> Manifest:
    return Manifest.model_validate_json(path.read_bytes())


def _inside(root: Path, rel: str) -> Path:
    p = (root / rel).resolve()
    if not p.is_relative_to(root.resolve()):
        raise ValueError(f"manifest path escapes the knowledge root: {rel}")
    if not p.exists():
        raise ValueError(f"manifest path does not exist: {rel}")
    return p


def _source(e: ManifestEntry, source_id: str, name: str, content_hash: str, version: str,
            uri: str | None) -> KnowledgeSource:
    return KnowledgeSource(source_id=source_id, document_name=name, source_type=e.type, collection=e.collection,
                           domains=e.domains, version=version, content_hash=content_hash,
                           access_scope=e.access_scope, approval_status=e.approval_status, tenant_id=e.tenant_id,
                           uri=uri)


def _tag(chunks: list[KnowledgeChunk], e: ManifestEntry) -> list[KnowledgeChunk]:
    return [c.model_copy(update={"incident_categories": e.incident_categories}) for c in chunks]


def build_sources(manifest: Manifest, root: Path) -> list[tuple[KnowledgeSource, list[KnowledgeChunk]]]:
    items = []
    for e in manifest.sources:
        path = _inside(root, e.path)
        if e.type == "playbook":
            for pb in parse_playbook_dir(path):
                items.append((_source(e, f"playbook:{pb.name}", pb.name, pb.content_hash, pb.version or e.version,
                                      e.uri or f"{e.path}/{pb.file_name}"), _tag(playbook_chunks(pb), e)))
        elif e.type == "mitre_attack":
            catalog = MitreCatalog(parse_stix_bundle(path))
            items.append((_source(e, "mitre:enterprise-attack", f"MITRE ATT&CK Enterprise {catalog.dataset_version}",
                                  hashlib.sha256(path.read_bytes()).hexdigest(), catalog.dataset_version,
                                  e.uri or "https://github.com/mitre-attack/attack-stix-data"),
                          _tag(mitre_chunks(catalog), e)))
        else:
            source_id = f"doc:{e.collection}:{path.name}"
            chunks = chunk_sections(source_id, extract_sections(path))
            items.append((_source(e, source_id, path.name, hashlib.sha256(path.read_bytes()).hexdigest(), e.version,
                                  e.uri), _tag(chunks, e)))
    return items


def run_ingestion(store, root: Path, embedder) -> dict:
    """Ingest everything in root/manifest.json and refresh the stored MITRE catalog."""
    manifest = load_manifest(root / "manifest.json")
    report = store.sync(build_sources(manifest, root), embedder)
    for e in manifest.sources:
        if e.type == "mitre_attack":
            store.save_mitre(parse_stix_bundle(_inside(root, e.path)))
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Ingest the approved knowledge sources listed in manifest.json.")
    parser.add_argument("--root", type=Path, required=True, help="knowledge base root containing manifest.json")
    args = parser.parse_args()

    from app.config import get_settings
    from app.core.llm import GeminiClient
    from app.store import Database, KnowledgeStore

    settings = get_settings()
    db = Database(settings.database_url)
    db.migrate(settings.embedding_dim)
    print(json.dumps(run_ingestion(KnowledgeStore(db), args.root.resolve(), GeminiClient(settings)), indent=2))


if __name__ == "__main__":
    main()
