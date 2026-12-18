from app import domains as d

IDENTITY_ENTITY_TYPES = {"account", "user", "service_principal", "application", "oauth_app", "group", "role"}
IDENTITY_TERMS = ("account", "sign-in", "signin", "travel", "password", "brute", "mfa", "token", "oauth",
                  "consent", "privilege", "role", "service principal", "permission", "identity", "credential",
                  "session", "insider")


def _evidence(ctx):
    if ctx.evidence:
        return f"What evidence supports the suspected {d.category(ctx)} activity?"
    return f"What evidence is available so far for this {d.category(ctx)} incident?"


CONFIG = d.DomainConfig(
    name="itdr",
    title="ITDR Copilot",
    prompt_file="itdr.md",
    retrieval_domains=lambda ctx: ("common", "itdr"),
    suggestion_rules=(
        _evidence,
        lambda ctx: "Which identities require further investigation?"
        if d.has_entities(ctx, IDENTITY_ENTITY_TYPES) else None,
        lambda ctx: "What identity response actions should be considered?" if ctx.available_response_actions else None,
        lambda ctx: "What identity evidence is still missing?" if ctx.missing_evidence else None,
        lambda ctx: "Which MITRE ATT&CK techniques may apply, and what evidence would confirm them?",
    ),
)
