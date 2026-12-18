import json

import pytest
from conftest import ROOT

from app.ingestion.pipeline import build_sources, load_manifest

KB = ROOT / "knowledge_base"


def test_shipped_manifest_builds_playbook_and_mitre_sources():
    items = build_sources(load_manifest(KB / "manifest.json"), KB)
    by_type = {}
    for source, chunks in items:
        by_type.setdefault(source.source_type, []).append((source, chunks))
    assert len(by_type["playbook"]) == 28
    assert all(s.approval_status == "deployed_not_approved" for s, _ in by_type["playbook"])
    (mitre_source, mitre_chunks), = by_type["mitre_attack"]
    assert mitre_source.version == "20.1" and len(mitre_chunks) > 600


def test_paths_outside_the_knowledge_root_are_refused(tmp_path):
    m = tmp_path / "manifest.json"
    m.write_text(json.dumps({"sources": [{"path": "../../etc/passwd", "type": "guideline", "collection": "common/x",
                                          "domains": ["common"], "version": "1"}]}))
    with pytest.raises(ValueError):
        build_sources(load_manifest(m), tmp_path)


def test_unknown_manifest_fields_are_rejected(tmp_path):
    m = tmp_path / "manifest.json"
    m.write_text(json.dumps({"sources": [{"path": "x.md", "type": "guideline", "collection": "common/x",
                                          "domains": ["common"], "version": "1", "auto_crawl": True}]}))
    with pytest.raises(ValueError):
        load_manifest(m)


def test_document_entry_carries_metadata(tmp_path):
    (tmp_path / "nist.md").write_text("# Respond\nContain the incident.")
    m = tmp_path / "manifest.json"
    m.write_text(json.dumps({"sources": [{"path": "nist.md", "type": "guideline", "collection": "common/nist_guidelines",
                                          "domains": ["common"], "version": "r3", "approval_status": "approved",
                                          "uri": "https://csrc.nist.gov/pubs/sp/800/61/r3/final",
                                          "incident_categories": ["all"]}]}))
    (source, chunks), = build_sources(load_manifest(m), tmp_path)
    assert source.document_name == "nist.md" and source.uri.startswith("https://csrc.nist.gov")
    assert chunks[0].incident_categories == ["all"] and "Contain the incident." in chunks[0].content
