from app.domains import DomainConfig
from app.schemas import IncidentContext


def suggest(domain: DomainConfig, ctx: IncidentContext, limit: int = 3) -> list[str]:
    """Deterministic, incident-specific questions; rules only phrase facts present in the verified context."""
    questions = [q for q in (rule(ctx) for rule in domain.suggestion_rules) if q]
    return list(dict.fromkeys(questions))[:limit]
