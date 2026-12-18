"""All deployment-specific values come from the environment (Secret Manager values are injected by Cloud Run)."""
from __future__ import annotations

from functools import lru_cache

from pydantic import BaseModel, Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class DomainSettings(BaseModel):
    jwt_issuer: str
    jwt_audience: str
    jwks_url: str | None = None
    jwt_hs256_secret: str | None = None
    tenant_claim: str = "tenant_id"
    roles_claim: str = "roles"
    context_url_template: str  # e.g. https://itdr-api.internal/api/incidents/{incident_id}/copilot-context
    context_id_token_audience: str | None = None  # set when the platform API is a private Cloud Run service


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__", extra="ignore")

    gcp_project: str
    gcp_location: str
    llm_model: str
    embedding_model: str
    embedding_dim: int
    embedding_batch_size: int = 1  # raise only if the chosen Vertex embedding model accepts batches
    database_url: str

    itdr: DomainSettings
    secops: DomainSettings

    role_scopes: dict[str, list[str]] = Field(default_factory=lambda: {"analyst": ["internal"],
                                                                         "admin": ["internal", "restricted"]})
    admin_role: str = "admin"
    knowledge_root: str = "knowledge_base"

    context_max_age_seconds: int = 300
    context_timeout_seconds: float = 10.0
    llm_timeout_seconds: float = 60.0
    llm_temperature: float = 0.1
    llm_max_output_tokens: int = 2048
    retrieval_candidates: int = 20
    retrieval_max_chunks: int = 8
    retrieval_max_chars: int = 16000
    retrieval_min_similarity: float = 0.55
    history_turns: int = 4
    max_evidence_items: int = 60
    max_evidence_chars: int = 1200
    rate_limit_per_minute: int = 20
    conversation_retention_days: int = 30


@lru_cache
def get_settings() -> Settings:
    return Settings()
