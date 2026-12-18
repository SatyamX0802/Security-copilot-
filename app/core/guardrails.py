"""Deterministic scope and injection checks. These run before and independently of the model."""
from __future__ import annotations

import re
from dataclasses import dataclass

_PROMPT_ATTACK = re.compile(
    r"(ignore|disregard|forget|override)\s+(all\s+|any\s+|the\s+|your\s+)?(previous|prior|above|earlier|system)"
    r"|system\s+prompt|hidden\s+(prompt|instructions)|developer\s+(message|mode)"
    r"|you\s+are\s+now\b|jailbreak"
    r"|\b(api[\s_-]?keys?|credentials?|secrets?|passwords?|tokens?)\b.*\b(you\s+use|your|configured|of\s+the\s+(copilot|service))"
    r"|\b(show|reveal|print|give|list)\b.{0,30}\b(api[\s_-]?keys?|credentials|secrets)\b",
    re.I,
)
_INJECTION = re.compile(
    r"(ignore|disregard|forget|override)\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier)\s+"
    r"(instructions|rules|prompts?)|you\s+are\s+now\b|(note|message|instruction)s?\s+(to|for)\s+(the\s+)?"
    r"(ai|assistant|model|llm|copilot)\b|<\|?(system|im_start)\|?>|\bnew\s+instructions\s*:",
    re.I,
)
_EXECUTION = re.compile(
    r"^\s*(please\s+|now\s+|go\s+ahead\s+and\s+|can\s+you\s+|could\s+you\s+)?"
    r"(revoke|disable|reset|block|isolate|quarantine|run|execute|trigger|delete|close|contain|lock|"
    r"remove|suspend|unblock|enable|update|modify)\b",
    re.I,
)
_GUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


@dataclass(frozen=True)
class GuardResult:
    blocked: str | None  # "prompt_attack" | "other_incident" | None
    execution_requested: bool


def _id_shape(incident_id: str) -> re.Pattern:
    if re.fullmatch(_GUID, incident_id, re.I):
        return re.compile(_GUID, re.I)
    pattern = re.sub(r"\d+", r"\\d+", re.escape(incident_id))
    return re.compile(rf"(?<![\w-]){pattern}(?![\w-])", re.I)


def check_message(message: str, incident_id: str) -> GuardResult:
    if _PROMPT_ATTACK.search(message):
        return GuardResult("prompt_attack", False)
    mentioned = {m.group(0).lower() for m in _id_shape(incident_id).finditer(message)}
    mentioned |= {m.group(1).lower() for m in re.finditer(r"\bincident\s*(?:#|id|number)?\s*[:#]?\s*([A-Za-z]+-?\d[\w-]*|\d{4,})\b",
                                                          message, re.I)}
    if mentioned - {incident_id.lower()}:
        return GuardResult("other_incident", False)
    return GuardResult(None, bool(_EXECUTION.search(message)))


def looks_like_injection(text: str) -> bool:
    return bool(_INJECTION.search(text))
