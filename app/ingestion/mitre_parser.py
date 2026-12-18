"""Parser for the official MITRE ATT&CK Enterprise STIX 2.1 bundle (github.com/mitre-attack/attack-stix-data)."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from pydantic import BaseModel

from app.schemas import KnowledgeChunk

TECHNIQUE_ID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.I)


class MitreTechnique(BaseModel):
    technique_id: str
    name: str
    tactics: list[str]
    description: str
    platforms: list[str]
    is_subtechnique: bool
    parent_id: str | None
    revoked: bool
    deprecated: bool
    url: str
    mitigations: list[tuple[str, str]]
    detection_strategies: list[tuple[str, str]]
    dataset_version: str


def _attack_ref(obj: dict) -> tuple[str | None, str | None]:
    for r in obj.get("external_references", []):
        if r.get("source_name") == "mitre-attack":
            return r.get("external_id"), r.get("url")
    return None, None


def parse_stix_bundle(path: Path) -> list[MitreTechnique]:
    objects = json.loads(path.read_bytes())["objects"]
    by_id = {o["id"]: o for o in objects}
    version = next((o.get("x_mitre_version", "unknown") for o in objects if o["type"] == "x-mitre-collection"),
                   "unknown")
    tactic_names = {o["x_mitre_shortname"]: o["name"] for o in objects if o["type"] == "x-mitre-tactic"}

    mitigations: dict[str, list[tuple[str, str]]] = {}
    detections: dict[str, list[tuple[str, str]]] = {}
    for r in objects:
        if r["type"] != "relationship" or r.get("revoked") or r.get("x_mitre_deprecated"):
            continue
        src = by_id.get(r["source_ref"])
        if not src or src.get("revoked") or src.get("x_mitre_deprecated"):
            continue
        target = mitigations if r["relationship_type"] == "mitigates" else (
            detections if r["relationship_type"] == "detects" else None)
        if target is not None:
            ext_id, _ = _attack_ref(src)
            target.setdefault(r["target_ref"], []).append((ext_id or src["id"], src.get("name", "")))

    techniques = []
    for o in objects:
        if o["type"] != "attack-pattern":
            continue
        tid, url = _attack_ref(o)
        if not tid:
            continue
        techniques.append(MitreTechnique(
            technique_id=tid,
            name=o.get("name", ""),
            tactics=[tactic_names.get(p["phase_name"], p["phase_name"])
                     for p in o.get("kill_chain_phases", []) if p.get("kill_chain_name") == "mitre-attack"],
            description=o.get("description", ""),
            platforms=o.get("x_mitre_platforms", []),
            is_subtechnique=bool(o.get("x_mitre_is_subtechnique")),
            parent_id=tid.split(".")[0] if "." in tid else None,
            revoked=bool(o.get("revoked")),
            deprecated=bool(o.get("x_mitre_deprecated")),
            url=url or "",
            mitigations=sorted(set(mitigations.get(o["id"], []))),
            detection_strategies=sorted(set(detections.get(o["id"], []))),
            dataset_version=version,
        ))
    return techniques


class MitreCatalog:
    """Authoritative technique lookup. Revoked/deprecated entries are kept for labeling but never valid."""

    def __init__(self, techniques: list[MitreTechnique]):
        # An ID can appear on both a revoked and an active object; the active one wins.
        self.techniques: dict[str, MitreTechnique] = {}
        for t in sorted(techniques, key=lambda t: not (t.revoked or t.deprecated)):
            self.techniques[t.technique_id] = t
        self.dataset_version = techniques[0].dataset_version if techniques else "unknown"

    def get(self, technique_id: str) -> MitreTechnique | None:
        return self.techniques.get(technique_id.strip().upper())

    def valid(self, technique_id: str) -> bool:
        t = self.get(technique_id)
        return bool(t and not t.revoked and not t.deprecated)


def mitre_chunks(catalog: MitreCatalog) -> list[KnowledgeChunk]:
    chunks = []
    for t in catalog.techniques.values():
        if t.revoked or t.deprecated:
            continue
        content = "\n".join([
            f"MITRE ATT&CK Enterprise {t.dataset_version} technique {t.technique_id}: {t.name}",
            f"Tactics: {', '.join(t.tactics)}",
            f"Platforms: {', '.join(t.platforms)}",
            f"Reference: {t.url}",
            t.description,
            "Mitigations: " + ("; ".join(f"{i} {n}" for i, n in t.mitigations) or "none listed"),
            "Detection strategies: " + ("; ".join(f"{i} {n}" for i, n in t.detection_strategies) or "none listed"),
        ])
        h = hashlib.sha256(content.encode()).hexdigest()
        chunks.append(KnowledgeChunk(chunk_id=f"mitre:{t.technique_id}", source_id="mitre:enterprise-attack",
                                     section_path=t.technique_id, content=content, content_hash=h,
                                     mitre_ids=[t.technique_id]))
    return chunks
