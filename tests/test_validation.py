from conftest import make_context

from app.core.validation import Draft, DraftAction, DraftClaim, DraftMapping, validate_draft


def run(draft, ctx, knowledge, catalog, domain="itdr"):
    return validate_draft(draft, ctx, knowledge, catalog, domain)


def test_fact_with_unknown_evidence_is_dropped(ctx, knowledge, catalog):
    d = Draft(status="answered", answer="Evidence reviewed.",
              observed_facts=[DraftClaim(statement="Alice was phished", evidence_ids=["ev-404"])])
    r = run(d, ctx, knowledge, catalog)
    assert r.observed_facts == []
    assert any("unsupported" in lim for lim in r.limitations)


def test_supported_fact_is_kept_with_incident_citation(ctx, knowledge, catalog):
    d = Draft(status="answered", answer="Spray pattern observed.",
              observed_facts=[DraftClaim(statement="42 failed sign-ins", evidence_ids=["ev-1"])])
    r = run(d, ctx, knowledge, catalog)
    assert r.observed_facts[0].evidence_ids == ["ev-1"]
    assert r.citations[0].citation_id == "ev-1" and r.citations[0].kind == "incident_evidence"


def test_invented_technique_is_rejected_and_names_come_from_dataset(knowledge, catalog):
    ctx = make_context(source_mitre_mappings=[])
    d = Draft(status="answered", answer="Mapped.", mitre_mappings=[
        DraftMapping(technique_id="T9999", status="suspected", evidence_ids=["ev-1"]),
        DraftMapping(technique_id="T1110.003", status="observed", evidence_ids=["ev-1"]),
    ])
    r = run(d, ctx, knowledge, catalog)
    copilot = [m for m in r.mitre_mappings if m.origin == "copilot"]
    assert [m.technique_id for m in copilot] == ["T1110.003"]
    assert copilot[0].name == "Password Spraying" and copilot[0].tactics == ["Credential Access"]
    assert any("T9999" in lim for lim in r.limitations)


def test_observed_mapping_without_evidence_is_downgraded(ctx, knowledge, catalog):
    d = Draft(status="answered", answer="Mapped.",
              mitre_mappings=[DraftMapping(technique_id="T1078", status="observed", evidence_ids=[])])
    m = run(d, ctx, knowledge, catalog).mitre_mappings
    assert next(x for x in m if x.technique_id == "T1078").status == "insufficient_evidence"


def test_copilot_duplicate_of_source_mapping_is_not_repeated(ctx, knowledge, catalog):
    d = Draft(status="answered", answer="Mapped.",
              mitre_mappings=[DraftMapping(technique_id="T1110.003", status="observed", evidence_ids=["ev-1"])])
    assert [(m.technique_id, m.origin) for m in run(d, ctx, knowledge, catalog).mitre_mappings] == [
        ("T1110.003", "incident_source")]


def test_source_mappings_are_labelled_by_origin(ctx, knowledge, catalog):
    r = run(Draft(status="answered", answer="ok"), ctx, knowledge, catalog)
    assert [(m.technique_id, m.origin) for m in r.mitre_mappings] == [("T1110.003", "incident_source")]


def test_action_support_and_approval_come_from_platform_definitions(ctx, knowledge, catalog):
    d = Draft(status="answered", answer="Consider containment.", recommended_actions=[
        DraftAction(description="Revoke sessions", objective="contain", evidence_ids=["ev-1"],
                    platform_action_id="revoke_sessions"),
        DraftAction(description="Wipe laptop", objective="contain", evidence_ids=["ev-1"],
                    platform_action_id="wipe_device"),
    ])
    a, b = run(d, ctx, knowledge, catalog).recommended_actions
    assert (a.platform_supported, a.requires_approval) == (True, True)
    assert (b.platform_supported, b.requires_approval, b.platform_action_id) == (False, None, None)
    assert any("not available" in lim for lim in b.limitations)


def test_invented_entity_sentence_is_removed(ctx, knowledge, catalog):
    d = Draft(status="answered", answer="The source was 203.0.113.7. It also contacted 198.51.100.99.")
    r = run(d, ctx, knowledge, catalog)
    assert "203.0.113.7" in r.answer and "198.51.100.99" not in r.answer
    assert any("198.51.100.99" in lim for lim in r.limitations)


def test_claims_of_executed_actions_are_removed(ctx, knowledge, catalog):
    d = Draft(status="answered", answer="Spraying is likely. I have revoked the user's sessions.")
    r = run(d, ctx, knowledge, catalog)
    assert "revoked" not in r.answer


def test_out_of_scope_uses_fixed_text_and_drops_content(ctx, knowledge, catalog):
    d = Draft(status="out_of_scope", answer="Here is a poem", observed_facts=[DraftClaim(statement="x", evidence_ids=["ev-1"])])
    r = run(d, ctx, knowledge, catalog)
    assert r.status == "out_of_scope" and r.observed_facts == [] and r.answer.startswith("This Copilot is restricted")


def test_out_of_domain_itdr_redirects_to_identity(ctx, knowledge, catalog):
    r = run(Draft(status="out_of_domain", answer="x"), ctx, knowledge, catalog)
    assert r.status == "out_of_scope" and "identity" in r.answer


def test_answer_with_nothing_supported_becomes_insufficient(ctx, knowledge, catalog):
    d = Draft(status="answered", answer="I have blocked 198.51.100.99.")
    r = run(d, ctx, knowledge, catalog)
    assert r.status == "insufficient_evidence"
    assert r.answer == "The available incident evidence does not establish this conclusion."


def test_knowledge_citations_come_from_retrieval_metadata(ctx, knowledge, catalog):
    d = Draft(status="answered", answer="A playbook applies.", recommended_actions=[
        DraftAction(description="Review playbook", objective="contain", citation_ids=["K1", "K9"])])
    r = run(d, ctx, knowledge, catalog)
    assert r.recommended_actions[0].citation_ids == ["K1"]
    c = next(c for c in r.citations if c.citation_id == "K1")
    assert (c.title, c.location, c.approval_status) == (
        "Revoke-EntraIDSignIn-Session-EntityTrigger", "/properties/definition", "deployed_not_approved")
