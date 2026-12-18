from app import domains as d
from app.domains.itdr import IDENTITY_ENTITY_TYPES, IDENTITY_TERMS

ASSET_ENTITY_TYPES = {"host", "device", "ip", "url", "domain", "file", "file_hash", "process", "mailbox", "cloud_resource"}


def _identity_related(ctx) -> bool:
    return d.has_entities(ctx, IDENTITY_ENTITY_TYPES) or any(t in d.category(ctx) for t in IDENTITY_TERMS)


def _evidence(ctx):
    if ctx.evidence:
        return f"Which findings indicate the suspected {d.category(ctx)} activity?"
    return f"What evidence is available so far for this {d.category(ctx)} incident?"


CONFIG = d.DomainConfig(
    name="secops",
    title="SecOps Copilot",
    prompt_file="secops.md",
    # Identity knowledge is retrieved only when the active incident involves identities.
    retrieval_domains=lambda ctx: ("common", "secops", "itdr") if _identity_related(ctx) else ("common", "secops"),
    suggestion_rules=(
        _evidence,
        lambda ctx: "Which MITRE ATT&CK techniques and playbooks are relevant?",
        lambda ctx: "Which affected assets and destinations should be investigated?"
        if d.has_entities(ctx, ASSET_ENTITY_TYPES) else None,
        lambda ctx: "What evidence is required before recommending containment?" if ctx.missing_evidence else None,
        lambda ctx: "What containment options are supported by this incident's evidence?"
        if ctx.available_response_actions else None,
    ),
)
