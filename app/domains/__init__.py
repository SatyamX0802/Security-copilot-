"""Domain modules share the core and differ only in configuration: prompt, retrieval scope and suggestion rules."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from app.schemas import IncidentContext

PROMPTS = Path(__file__).resolve().parents[1] / "prompts"
Rule = Callable[[IncidentContext], str | None]


@dataclass(frozen=True)
class DomainConfig:
    name: str
    title: str
    prompt_file: str
    retrieval_domains: Callable[[IncidentContext], tuple[str, ...]]
    suggestion_rules: tuple[Rule, ...]

    def system_prompt(self) -> str:
        return (PROMPTS / "shared.md").read_text() + "\n\n" + (PROMPTS / self.prompt_file).read_text()


def category(ctx: IncidentContext) -> str:
    return ctx.category.strip().lower()


def has_entities(ctx: IncidentContext, types: set[str]) -> bool:
    return any(e.type.lower() in types for e in ctx.entities)


from app.domains import itdr, secops  # noqa: E402

DOMAINS: dict[str, DomainConfig] = {"itdr": itdr.CONFIG, "secops": secops.CONFIG}
