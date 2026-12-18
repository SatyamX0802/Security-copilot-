from conftest import make_context

from app.core.suggestions import suggest
from app.domains import DOMAINS


def test_itdr_password_spray_questions_are_incident_specific(ctx):
    qs = suggest(DOMAINS["itdr"], ctx)
    assert qs == [
        "What evidence supports the suspected password spraying activity?",
        "Which identities require further investigation?",
        "What identity response actions should be considered?",
    ]


def test_secops_questions_differ_and_never_exceed_three():
    ctx = make_context(platform_domain="secops", category="Malware infection", available_response_actions=[])
    qs = suggest(DOMAINS["secops"], ctx)
    assert 2 <= len(qs) <= 3
    assert qs[0] == "Which findings indicate the suspected malware infection activity?"
    assert "Which MITRE ATT&CK techniques and playbooks are relevant?" in qs


def test_without_evidence_questions_do_not_presume_support():
    ctx = make_context(evidence=[], entities=[], available_response_actions=[], missing_evidence=[])
    qs = suggest(DOMAINS["itdr"], ctx)
    assert qs[0] == "What evidence is available so far for this password spraying incident?"
    assert len(qs) >= 2
