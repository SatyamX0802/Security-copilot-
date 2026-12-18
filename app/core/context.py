"""Backend-to-backend retrieval of the authorized incident context from the owning platform.

The analyst's token is forwarded so the platform's own RBAC decides access on every request. The frontend never
supplies incident evidence, tenant or permissions.
"""
from __future__ import annotations

from datetime import datetime, timezone
from urllib.parse import quote

import httpx
from pydantic import ValidationError

from app.core.auth import Principal
from app.schemas import IncidentContext


class ContextDenied(Exception):
    """Not found or not authorized; callers must not reveal which."""


class ContextUnavailable(Exception):
    pass


class IncidentContextClient:
    def __init__(self, url_template: str, domain: str, max_age_seconds: int, timeout_seconds: float,
                 id_token_audience: str | None, transport: httpx.BaseTransport | None = None):
        self.url_template = url_template
        self.domain = domain
        self.max_age = max_age_seconds
        self.id_token_audience = id_token_audience
        self.http = httpx.Client(timeout=timeout_seconds, transport=transport)

    def _service_headers(self) -> dict[str, str]:
        if not self.id_token_audience:
            return {}
        import google.auth.transport.requests
        import google.oauth2.id_token
        tok = google.oauth2.id_token.fetch_id_token(google.auth.transport.requests.Request(), self.id_token_audience)
        return {"X-Serverless-Authorization": f"Bearer {tok}"}

    def fetch(self, incident_id: str, principal: Principal) -> IncidentContext:
        url = self.url_template.format(incident_id=quote(incident_id, safe=""))
        headers = {"Authorization": f"Bearer {principal.token}", **self._service_headers()}
        resp = None
        for _ in range(2):  # one bounded retry for transient failures
            try:
                resp = self.http.get(url, headers=headers)
            except httpx.HTTPError:
                resp = None
                continue
            if resp.status_code < 500:
                break
        if resp is None or resp.status_code >= 500:
            raise ContextUnavailable("incident platform unavailable")
        if resp.status_code in (401, 403, 404):
            raise ContextDenied()
        if resp.status_code != 200:
            raise ContextUnavailable(f"unexpected status {resp.status_code}")
        try:
            ctx = IncidentContext.model_validate_json(resp.content)
        except ValidationError as e:
            raise ContextUnavailable("incident context does not match the contract") from e
        if (ctx.tenant_id, ctx.platform_domain, ctx.incident_id) != (principal.tenant_id, self.domain, incident_id):
            raise ContextDenied()
        generated = ctx.context_generated_at
        if generated.tzinfo is None:
            generated = generated.replace(tzinfo=timezone.utc)
        if (datetime.now(timezone.utc) - generated).total_seconds() > self.max_age:
            raise ContextUnavailable("incident context is stale")
        return ctx
