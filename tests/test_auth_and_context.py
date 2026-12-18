import time
from datetime import datetime, timedelta, timezone

import httpx
import jwt
import pytest
from conftest import make_context

from app.core.auth import AuthError, AuthSettings, Principal, verify_token
from app.core.context import ContextDenied, ContextUnavailable, IncidentContextClient

SECRET = "test-signing-secret-of-adequate-length-0123456789"
AUTH = AuthSettings(issuer="https://itdr.example", audience="security-copilot", hs256_secret=SECRET,
                    tenant_claim="tenant_id", roles_claim="roles")


def token(**claims):
    base = {"iss": "https://itdr.example", "aud": "security-copilot", "sub": "analyst-7", "tenant_id": "t1",
            "roles": ["analyst"], "exp": int(time.time()) + 300}
    base.update(claims)
    return jwt.encode({k: v for k, v in base.items() if v is not None}, SECRET, algorithm="HS256")


def test_valid_token_yields_principal():
    p = verify_token(token(), AUTH)
    assert p == Principal(analyst_id="analyst-7", tenant_id="t1", roles=("analyst",), token=p.token)


@pytest.mark.parametrize("claims", [
    {"exp": int(time.time()) - 10}, {"aud": "other"}, {"iss": "https://evil"}, {"tenant_id": None}, {"sub": None},
])
def test_invalid_tokens_are_rejected(claims):
    with pytest.raises(AuthError):
        verify_token(token(**claims), AUTH)


def test_unsigned_token_is_rejected():
    unsigned = jwt.encode({"sub": "x", "tenant_id": "t1", "aud": "security-copilot", "iss": "https://itdr.example",
                           "exp": int(time.time()) + 60}, key=None, algorithm="none")
    with pytest.raises(AuthError):
        verify_token(unsigned, AUTH)


PRINCIPAL = Principal(analyst_id="analyst-7", tenant_id="t1", roles=("analyst",), token="analyst-jwt")


def client(handler, **kw):
    return IncidentContextClient(url_template="https://itdr.internal/api/incidents/{incident_id}/copilot-context",
                                 domain="itdr", max_age_seconds=kw.get("max_age", 300), timeout_seconds=2,
                                 transport=httpx.MockTransport(handler), id_token_audience=None)


def ok(ctx):
    return lambda req: httpx.Response(200, content=ctx.model_dump_json())


def test_fetch_forwards_analyst_token_and_escapes_id():
    seen = {}

    def handler(req):
        seen["auth"] = req.headers["authorization"]
        seen["path"] = req.url.raw_path
        return httpx.Response(200, content=make_context(incident_id="INC/1").model_dump_json())

    ctx = client(handler).fetch("INC/1", PRINCIPAL)
    assert ctx.incident_id == "INC/1"
    assert seen == {"auth": "Bearer analyst-jwt", "path": b"/api/incidents/INC%2F1/copilot-context"}


@pytest.mark.parametrize("status", [401, 403, 404])
def test_platform_denial_is_denied(status):
    with pytest.raises(ContextDenied):
        client(lambda r: httpx.Response(status)).fetch("INC-1001", PRINCIPAL)


@pytest.mark.parametrize("override", [{"tenant_id": "t2"}, {"platform_domain": "secops"}, {"incident_id": "INC-9"}])
def test_context_not_matching_request_is_denied(override):
    with pytest.raises(ContextDenied):
        client(ok(make_context(**override))).fetch("INC-1001", PRINCIPAL)


def test_stale_context_is_unavailable():
    old = make_context(context_generated_at=datetime.now(timezone.utc) - timedelta(minutes=10))
    with pytest.raises(ContextUnavailable):
        client(ok(old), max_age=60).fetch("INC-1001", PRINCIPAL)


def test_server_errors_retry_once_then_unavailable():
    calls = []

    def handler(req):
        calls.append(1)
        return httpx.Response(503)

    with pytest.raises(ContextUnavailable):
        client(handler).fetch("INC-1001", PRINCIPAL)
    assert len(calls) == 2


def test_malformed_context_is_unavailable():
    with pytest.raises(ContextUnavailable):
        client(lambda r: httpx.Response(200, json={"incident_id": "INC-1001", "permissions": "admin"})).fetch(
            "INC-1001", PRINCIPAL)
