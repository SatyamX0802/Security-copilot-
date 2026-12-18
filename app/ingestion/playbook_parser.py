"""Deterministic parser for Azure Logic Apps (Workflow Definition Language) playbooks.

It reads JSON only. Expressions are recorded as text and never evaluated; no action is executed.
Parameter values and HTTP headers are never read into the output, because they can hold secrets.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from pydantic import BaseModel

from app.schemas import KnowledgeChunk

DEF_PATH = "/properties/definition"
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
REDACTED = "[REDACTED"
_KQL_PATHS = ("/queryData", "/queryDataV2")


class Trigger(BaseModel):
    name: str
    type: str
    detail: str | None = None
    json_path: str


class Step(BaseModel):
    name: str
    type: str
    json_path: str
    run_after: dict[str, list[str]] = {}
    method: str | None = None
    target: str | None = None  # API path or URI exactly as written (may contain expressions)
    integration: str | None = None
    kql: str | None = None
    expression: str | None = None  # condition / switch / foreach expression, as text
    child_workflow: str | None = None


class Dependency(BaseModel):
    name: str
    via_step: str
    resolved: bool = False


class Playbook(BaseModel):
    name: str
    file_name: str
    content_hash: str
    version: str | None = None
    incomplete: bool
    triggers: list[Trigger]
    inputs: list[str]
    parameter_names: list[str]
    integrations: list[str]
    steps: list[Step]
    outputs: list[str]
    dependencies: list[Dependency]
    unresolved: list[str]

    @property
    def write_method_calls(self) -> list[Step]:
        return [s for s in self.steps if s.method in WRITE_METHODS and s.type in ("Http", "ApiConnection")]

    @property
    def error_handlers(self) -> list[Step]:
        return [s for s in self.steps if any(set(v) - {"Succeeded"} for v in s.run_after.values())]


def _connection_apis(properties: dict) -> dict[str, str]:
    """Map $connections keys to managed API names (last segment of the managed API id)."""
    conns = ((properties.get("parameters") or {}).get("$connections") or {}).get("value") or {}
    return {k: str(v.get("id", k)).rsplit("/", 1)[-1].lower() for k, v in conns.items() if isinstance(v, dict)}


def _connection_key(inputs: dict) -> str | None:
    name = str(((inputs.get("host") or {}).get("connection") or {}).get("name", ""))
    m = re.search(r"'\$connections'\)\['([^']+)'\]", name)
    return m.group(1) if m else None


def _children(action: dict, path: str):
    if isinstance(action.get("actions"), dict):
        yield action["actions"], f"{path}/actions"
    if isinstance(action.get("else"), dict) and isinstance(action["else"].get("actions"), dict):
        yield action["else"]["actions"], f"{path}/else/actions"
    for case_name, case in (action.get("cases") or {}).items():
        if isinstance(case, dict) and isinstance(case.get("actions"), dict):
            yield case["actions"], f"{path}/cases/{case_name}/actions"
    if isinstance(action.get("default"), dict) and isinstance(action["default"].get("actions"), dict):
        yield action["default"]["actions"], f"{path}/default/actions"


def _walk(actions: dict, path: str, apis: dict[str, str], out: list[Step]) -> None:
    for name, action in actions.items():
        if not isinstance(action, dict):
            continue
        step_path = f"{path}/{name}"
        inputs = action.get("inputs") if isinstance(action.get("inputs"), dict) else {}
        atype = str(action.get("type", ""))
        step = Step(name=name, type=atype, json_path=step_path,
                    run_after={k: list(v) for k, v in (action.get("runAfter") or {}).items()})
        if atype in ("Http", "ApiConnection"):
            step.method = str(inputs.get("method", "")).upper() or None
            step.target = inputs.get("uri") if atype == "Http" else inputs.get("path")
            key = _connection_key(inputs)
            step.integration = apis.get(key, key) if key else None
            body = inputs.get("body")
            if isinstance(body, dict):
                q = body.get("query", body.get("Query"))
                step.kql = q if isinstance(q, str) else None
            elif isinstance(body, str) and str(step.target or "").endswith(_KQL_PATHS):
                step.kql = body
        if atype in ("If", "Switch", "Foreach", "Until"):
            expr = action.get("expression", action.get("foreach"))
            step.expression = expr if isinstance(expr, str) else json.dumps(expr, sort_keys=True)
        if atype == "Workflow":
            wf_id = str(((inputs.get("host") or {}).get("workflow") or {}).get("id", ""))
            step.child_workflow = wf_id.rsplit("/", 1)[-1] or None
        out.append(step)
        for child_actions, child_path in _children(action, step_path):
            _walk(child_actions, child_path, apis, out)


def parse_playbook(path: Path) -> Playbook:
    raw = path.read_bytes()
    doc = json.loads(raw.decode("utf-8-sig"))
    props = doc.get("properties") or {}
    definition = props.get("definition") or {}
    apis = _connection_apis(props)
    unresolved: list[str] = []

    triggers = []
    for tname, t in (definition.get("triggers") or {}).items():
        tin = t.get("inputs") or {}
        triggers.append(Trigger(name=tname, type=str(t.get("type")),
                                detail=tin.get("path") if isinstance(tin.get("path"), str) else None,
                                json_path=f"{DEF_PATH}/triggers/{tname}"))
    inputs = sorted(
        k for t in (definition.get("triggers") or {}).values()
        for k in (((t.get("inputs") or {}).get("schema") or {}).get("properties") or {})
    )

    steps: list[Step] = []
    _walk(definition.get("actions") or {}, f"{DEF_PATH}/actions", apis, steps)

    if not triggers:
        unresolved.append("definition has no triggers")
    if not steps:
        unresolved.append("definition has no actions")
    for s in steps:
        if s.target and REDACTED in s.target:
            unresolved.append(f"redacted endpoint in step {s.name} ({s.json_path})")
        if s.integration is None and s.type == "ApiConnection":
            unresolved.append(f"connection for step {s.name} not resolvable")
        if s.type == "ApiConnection" and s.target and "/workflows/" in s.target:
            unresolved.append(f"step {s.name} invokes a workflow by trigger URL; target workflow not identified")

    deps = [Dependency(name=s.child_workflow, via_step=s.name) for s in steps if s.child_workflow]
    integrations = sorted({s.integration for s in steps if s.integration} | set(apis.values()))
    outputs = sorted((definition.get("outputs") or {}).keys())

    return Playbook(
        name=str(doc.get("name") or path.stem),
        file_name=path.name,
        content_hash=hashlib.sha256(raw).hexdigest(),
        version=props.get("version"),
        incomplete=not triggers or not steps,
        triggers=triggers,
        inputs=inputs,
        parameter_names=sorted(k for k in (definition.get("parameters") or {}) if k != "$connections"),
        integrations=integrations,
        steps=steps,
        outputs=outputs,
        dependencies=deps,
        unresolved=unresolved,
    )


def parse_playbook_dir(directory: Path) -> list[Playbook]:
    playbooks = [parse_playbook(p) for p in sorted(directory.glob("*.json"))]
    names = {p.name for p in playbooks}
    for pb in playbooks:
        for d in pb.dependencies:
            d.resolved = d.name in names
            if not d.resolved:
                pb.unresolved.append(f"dependent playbook {d.name} not present in corpus")
    return playbooks


def _step_line(s: Step) -> str:
    parts = [f"- {s.name} [{s.type}] at {s.json_path}"]
    if s.run_after:
        parts.append(f"  runs after: {json.dumps(s.run_after, sort_keys=True)}")
    if s.method or s.target:
        parts.append(f"  call: {s.method or ''} {s.target or ''} (integration: {s.integration or 'unknown'})")
    if s.expression:
        parts.append(f"  expression: {s.expression}")
    if s.child_workflow:
        parts.append(f"  invokes playbook: {s.child_workflow}")
    if s.kql:
        parts.append(f"  KQL:\n{s.kql}")
    return "\n".join(parts)


def _chunk(pb: Playbook, section_path: str, content: str) -> KnowledgeChunk:
    h = hashlib.sha256(f"{pb.content_hash}|{section_path}|{content}".encode()).hexdigest()
    return KnowledgeChunk(chunk_id=f"playbook:{pb.name}:{h[:16]}", source_id=f"playbook:{pb.name}",
                          section_path=section_path, content=content, content_hash=h)


def playbook_chunks(pb: Playbook, max_chars: int = 6000) -> list[KnowledgeChunk]:
    """One overview chunk plus one chunk per top-level action subtree (keeps step relationships together)."""
    writes = [f"{s.method} {s.target} ({s.name})" for s in pb.write_method_calls]
    overview = "\n".join([
        f"Organizational playbook: {pb.name} (file {pb.file_name})",
        "Deterministically extracted workflow facts; purpose and approval status are not stated in the definition.",
        f"Complete definition: {'no' if pb.incomplete else 'yes'}",
        "Triggers: " + ("; ".join(f"{t.type} {t.detail or ''} ({t.name})" for t in pb.triggers) or "none"),
        "Inputs: " + (", ".join(pb.inputs) or "none declared"),
        "Integrations: " + (", ".join(pb.integrations) or "none"),
        "Calls using write-capable HTTP methods (method alone does not prove a state change): "
        + ("; ".join(writes) or "none"),
        "Invokes playbooks: " + (", ".join(f"{d.name}{'' if d.resolved else ' (not in corpus)'}"
                                         for d in pb.dependencies) or "none"),
        "Error handling steps: " + (", ".join(s.name for s in pb.error_handlers) or "none"),
        "Outputs: " + (", ".join(pb.outputs) or "none declared"),
        "Required permissions: not documented in the definition",
        "Unresolved: " + ("; ".join(pb.unresolved) or "none"),
        f"Step count: {len(pb.steps)}",
    ])
    chunks = [_chunk(pb, DEF_PATH, overview)]

    top_prefix = f"{DEF_PATH}/actions/"
    groups: dict[str, list[Step]] = {}
    for s in pb.steps:
        top = s.json_path[len(top_prefix):].split("/", 1)[0]
        groups.setdefault(f"{top_prefix}{top}", []).append(s)
    for path, group in groups.items():
        header = f"Playbook {pb.name} — steps under {path}\n"
        body, part = "", 0
        for line in (_step_line(s) for s in group):
            if body and len(header) + len(body) + len(line) > max_chars:
                chunks.append(_chunk(pb, f"{path}#part{part}" if part else path, header + body))
                body, part = "", part + 1
            body += line + "\n"
        chunks.append(_chunk(pb, f"{path}#part{part}" if part else path, header + body))
    return chunks
