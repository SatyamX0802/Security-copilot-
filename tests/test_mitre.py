from pathlib import Path

import pytest

from app.ingestion.mitre_parser import MitreCatalog, mitre_chunks, parse_stix_bundle

STIX = Path(__file__).resolve().parents[1] / "knowledge_base" / "sources" / "mitre" / "enterprise-attack.json"


@pytest.fixture(scope="module")
def catalog():
    return MitreCatalog(parse_stix_bundle(STIX))


def test_dataset_version_is_read_from_collection(catalog):
    assert catalog.dataset_version == "20.1"


def test_subtechnique_has_parent_tactics_and_reference(catalog):
    t = catalog.get("T1110.003")
    assert t.name == "Password Spraying"
    assert t.tactics == ["Credential Access"]
    assert t.parent_id == "T1110"
    assert t.url == "https://attack.mitre.org/techniques/T1110/003"


def test_mitigations_and_detection_strategies_come_from_relationships(catalog):
    t = catalog.get("T1110.003")
    assert t.mitigations and all(m.startswith("M") for m, _ in t.mitigations)
    assert t.detection_strategies


def test_unknown_id_is_rejected(catalog):
    assert catalog.get("T9999") is None
    assert catalog.valid("T9999") is False


def test_revoked_and_deprecated_are_kept_but_invalid(catalog):
    flagged = [t for t in catalog.techniques.values() if t.revoked or t.deprecated]
    assert flagged
    assert all(catalog.valid(t.technique_id) is False for t in flagged)


def test_chunks_only_for_active_techniques(catalog):
    chunks = mitre_chunks(catalog)
    active = [t for t in catalog.techniques.values() if not (t.revoked or t.deprecated)]
    assert len(chunks) == len(active)
    c = next(c for c in chunks if c.mitre_ids == ["T1110.003"])
    assert "Password Spraying" in c.content and "Credential Access" in c.content
