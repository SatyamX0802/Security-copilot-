import json
from pathlib import Path

import pytest

from app.ingestion.playbook_parser import parse_playbook, parse_playbook_dir, playbook_chunks

PLAYBOOK_DIR = Path(__file__).resolve().parents[1] / "knowledge_base" / "sources" / "playbooks"


@pytest.fixture(scope="module")
def corpus():
    return {p.name: p for p in parse_playbook_dir(PLAYBOOK_DIR)}


def test_parses_all_28_supplied_definitions(corpus):
    assert len(corpus) == 28


def test_empty_definition_is_reported_incomplete_not_guessed(corpus):
    pb = corpus["AbuseIP-BlacklistIP_to_TI"]
    assert pb.incomplete is True
    assert pb.triggers == [] and pb.steps == []
    assert "definition has no triggers" in pb.unresolved
    assert "definition has no actions" in pb.unresolved


def test_block_hash_extracts_trigger_integrations_and_write_call(corpus):
    pb = corpus["Block-Hash-in-Defender"]
    assert pb.triggers[0].type == "ApiConnectionWebhook"
    assert pb.triggers[0].detail == "/incident-creation"
    assert {"azuresentinel", "keyvault"} <= set(pb.integrations)
    ioc = next(s for s in pb.steps if s.name == "HTTP_-_Add_Defender_IOC")
    assert ioc.method == "POST"
    assert ioc.json_path == (
        "/properties/definition/actions/For_each/actions/Condition_-_Check_File_Hash_Type"
        "/actions/HTTP_-_Add_Defender_IOC"
    )
    assert ioc in pb.write_method_calls


def test_nested_workflow_dependencies_are_resolved_against_corpus(corpus):
    pb = corpus["STAT-Coordinator"]
    names = {d.name for d in pb.dependencies}
    assert names == {
        "Base-Module", "Run-KQLQuery", "Get-RelatedAlerts", "Run-Playbook",
        "Calculate-RiskScore", "Get-ThreatIntel", "Get_Vulnerabilities",
    }
    assert all(d.resolved for d in pb.dependencies)


def test_kql_is_extracted_verbatim(corpus):
    pb = corpus["Get_Vulnerabilities"]
    queries = {s.name: s.kql for s in pb.steps if s.kql}
    assert queries["Run_query_and_list_results"].startswith("Tenable_VM_Vuln_CL_CL\n| where asset_ipv4")


def test_api_connection_steps_resolve_to_managed_api(corpus):
    pb = corpus["Revoke-EntraIDSignIn-Session-EntityTrigger"]
    comment = next(s for s in pb.steps if s.type == "ApiConnection")
    assert comment.integration == "azuresentinel"
    assert not any("not resolvable" in u for u in pb.unresolved)


def test_redacted_endpoints_are_reported_unresolved(corpus):
    pb = corpus["Revoke-EntraIDSignIn-Session-EntityTrigger"]
    assert any("redacted endpoint" in u for u in pb.unresolved)


def test_parameter_values_and_headers_never_reach_chunks(tmp_path):
    secret = "SuperSecretValue123"
    doc = {
        "name": "Synthetic",
        "properties": {
            "parameters": {"API Key": {"value": secret}},
            "definition": {
                "parameters": {"API Key": {"type": "securestring", "defaultValue": secret}},
                "triggers": {"manual": {"type": "Request", "inputs": {"schema": {"properties": {"ip": {"type": "string"}}}}}},
                "actions": {
                    "Call": {
                        "type": "Http",
                        "runAfter": {},
                        "inputs": {"method": "GET", "uri": "https://example.test/api",
                                   "headers": {"x-apikey": secret, "Authorization": f"Bearer {secret}"}},
                    }
                },
            },
        },
    }
    path = tmp_path / "Synthetic.json"
    path.write_text(json.dumps(doc))
    pb = parse_playbook(path)
    text = json.dumps([c.model_dump() for c in playbook_chunks(pb)])
    assert secret not in text
    assert pb.parameter_names == ["API Key"]
    assert pb.inputs == ["ip"]


def test_error_handling_branches_are_captured(tmp_path):
    doc = {"properties": {"definition": {
        "triggers": {"manual": {"type": "Request", "inputs": {}}},
        "actions": {
            "Step": {"type": "Compose", "runAfter": {}, "inputs": "x"},
            "OnFail": {"type": "Terminate", "runAfter": {"Step": ["Failed", "TimedOut"]},
                       "inputs": {"runStatus": "Failed"}},
        }}}}
    path = tmp_path / "E.json"
    path.write_text(json.dumps(doc))
    pb = parse_playbook(path)
    on_fail = next(s for s in pb.steps if s.name == "OnFail")
    assert on_fail.run_after == {"Step": ["Failed", "TimedOut"]}
    assert on_fail in pb.error_handlers


def test_chunks_carry_source_paths_and_hash(corpus):
    chunks = playbook_chunks(corpus["Block-Hash-in-Defender"])
    assert chunks[0].section_path == "/properties/definition"
    assert all(c.section_path.startswith("/properties/definition") for c in chunks)
    assert len({c.content_hash for c in chunks}) == len(chunks)
    assert "Deterministically extracted" in chunks[0].content
