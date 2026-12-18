from app.config import Settings

REQUIRED = {
    "GCP_PROJECT": "p", "GCP_LOCATION": "l", "LLM_MODEL": "m", "EMBEDDING_MODEL": "e", "EMBEDDING_DIM": "768",
    "DATABASE_URL": "postgresql://x",
    "ITDR__JWT_ISSUER": "https://itdr", "ITDR__JWT_AUDIENCE": "copilot", "ITDR__CONTEXT_URL_TEMPLATE": "https://i/{incident_id}",
    "SECOPS__JWT_ISSUER": "https://secops", "SECOPS__JWT_AUDIENCE": "copilot", "SECOPS__CONTEXT_URL_TEMPLATE": "https://s/{incident_id}",
}


def test_domain_settings_come_only_from_prefixed_variables(monkeypatch):
    for k, v in REQUIRED.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("JWT_ISSUER", "https://unprefixed-should-be-ignored")
    s = Settings()
    assert (s.itdr.jwt_issuer, s.secops.jwt_issuer) == ("https://itdr", "https://secops")
    assert s.embedding_dim == 768


def test_missing_domain_value_is_not_filled_from_unprefixed_variable(monkeypatch):
    import pydantic
    import pytest
    for k, v in REQUIRED.items():
        if k != "SECOPS__JWT_ISSUER":
            monkeypatch.setenv(k, v)
    monkeypatch.setenv("JWT_ISSUER", "https://unprefixed")
    with pytest.raises(pydantic.ValidationError):
        Settings()
