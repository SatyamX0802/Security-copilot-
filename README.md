# Security Copilot

One FastAPI microservice that serves an incident-bound, evidence-grounded assistant to two platforms: the ITDR
platform (`/v1/itdr/*`) and the SecOps platform (`/v1/secops/*`). Both use one shared core. The two domains differ only in
configuration: prompt extension, retrieval scope and suggested-question rules.

```
Analyst question ─► verify analyst token ─► conversation bound to (tenant, domain, incident, analyst)?
   ─► fetch incident context from the owning platform with the analyst's token (re-authorized on every request)
   ─► deterministic scope guard (prompt attacks, other incidents, execution requests)
   ─► hybrid retrieval with authorization in SQL (pgvector + full-text + exact MITRE IDs/playbook names, RRF fusion,
      relevance gate, injection filter, budget)
   ─► one Gemini call constrained to a JSON schema
   ─► validator: evidence IDs, citation labels, MITRE IDs (dataset), entities, action support, executed-action claims
   ─► structured response, audit log
```

## Layout

| Path | Purpose |
|---|---|
| `app/schemas.py` | All contracts: incident context, API requests and responses, knowledge records |
| `app/core/` | Shared core: `auth`, `context`, `guardrails`, `retrieval`, `validation`, `suggestions`, `copilot`, `llm` |
| `app/domains/itdr.py`, `secops.py` | Domain modules: retrieval scope and suggestion rules |
| `app/prompts/*.md` | Versioned system prompts (shared, ITDR and SecOps extensions) |
| `app/ingestion/` | Logic Apps playbook parser, MITRE STIX parser, PDF/DOCX/HTML/MD extraction, manifest pipeline |
| `app/store.py`, `migrations/` | PostgreSQL + pgvector persistence |
| `app/api/routes.py`, `app/main.py` | HTTP API and wiring |
| `knowledge_base/` | `manifest.json` (the approved source list) and the source files |
| `frontend/` | `CopilotPanel` React component for both investigation pages |
| `docs/incident-context-contract.md` | What each platform must serve to the Copilot |

## Knowledge base

Only files listed in `knowledge_base/manifest.json` are ingested. The shipped manifest contains:

- **MITRE ATT&CK Enterprise 20.1** (official STIX bundle). Revoked and deprecated techniques are stored but never
  accepted as valid mappings.
- **28 Logic Apps playbooks.** They are parsed deterministically and never executed. Three have no trigger or actions
  (AbuseIP-BlacklistIP_to_TI, GTI_Sentinel_Connector, ThreatIntelligence) and are marked incomplete. Their
  approval status is `deployed_not_approved`, because a deployed playbook does not prove organizational approval.

To add the external documents (NIST SP 800-61r3, Entra ID Protection guides, Graph permissions reference, Sentinel
playbook triggers and actions, Defender Advanced Hunting schema), put the PDF, DOCX, HTML or MD files under
`knowledge_base/sources/docs/` and add one entry per file, for example:

```json
{ "path": "sources/docs/nist.sp.800-61r3.pdf", "type": "guideline", "collection": "common/nist_guidelines",
  "domains": ["common"], "version": "r3", "approval_status": "approved",
  "uri": "https://csrc.nist.gov/pubs/sp/800/61/r3/final" }
```

Use `"domains": ["itdr"]` for Entra and Graph material, `["secops"]` for Sentinel, Defender and Splunk material, and
`["common"]` for material that both use. A document applicable to both is stored once. To move a playbook into an
identity collection, list that playbook's file as its own entry with `"domains": ["itdr"]`. Re-running ingestion
embeds only chunks whose content changed.

## Run the tests

RUN LOCALLY
```bash
pip install -r requirements-dev.txt
pytest                                   # database tests skip unless TEST_DATABASE_URL is set
TEST_DATABASE_URL=postgresql://... pytest -m db   # needs PostgreSQL with the pgvector extension
cd frontend && npm install && npm test && npm run typecheck
```

## Integrating the platforms

1. **Incident context endpoint.** Each platform backend implements `GET .../copilot-context` as described in
   `docs/incident-context-contract.md`.
2. **Tokens.** The Copilot verifies each platform's analyst token. Set `<DOMAIN>__JWT_ISSUER`, `__JWT_AUDIENCE`, and
   either `__JWKS_URL` (RS256/ES256) or `__JWT_HS256_SECRET` (from Secret Manager). Also set the claim names for tenant
   and roles.
3. **Panel.**
   ```tsx
   import { CopilotPanel } from "@security-copilot/panel";
   <CopilotPanel domain="itdr" incidentId={incident.id} apiBaseUrl="/api/copilot" getToken={getAccessToken} />
   ```
   The panel takes the host page's font, and colour tokens such as `--color-text`, `--color-surface`, `--color-border`
   and `--color-info`, and falls back to its own palette. Model text is shown as plain text, so no HTML is ever
   rendered.
4. **Network path (recommended).** Have each platform backend proxy `/api/copilot/*` to the Copilot, forwarding
   the analyst's `Authorization` header and adding its own Google ID token in `X-Serverless-Authorization`. The
   Copilot service can then remain IAM-protected (no `allUsers` invoker).

## Deploy to Cloud Run

RUN IN GOOGLE CLOUD SHELL (set the variables first; nothing here is hardcoded). `env.yaml` holds the non-secret variables from `.env.example` in YAML form.
```bash
PROJECT=...; REGION=...; SA=security-copilot@$PROJECT.iam.gserviceaccount.com; SQL=$PROJECT:$REGION:copilot-db
gcloud iam service-accounts create security-copilot
for ROLE in roles/aiplatform.user roles/cloudsql.client; do
  gcloud projects add-iam-policy-binding $PROJECT --member=serviceAccount:$SA --role=$ROLE; done
# Grant secretAccessor on each specific secret only, objectViewer on the knowledge bucket only, and
# roles/run.invoker on the platforms' context APIs if they are private Cloud Run services.

gcloud builds submit --tag $REGION-docker.pkg.dev/$PROJECT/copilot/security-copilot
gcloud run deploy security-copilot --image $REGION-docker.pkg.dev/$PROJECT/copilot/security-copilot \
  --region $REGION --service-account $SA --no-allow-unauthenticated --ingress internal-and-cloud-load-balancing \
  --add-cloudsql-instances $SQL --env-vars-file env.yaml \
  --set-secrets DATABASE_URL=copilot-database-url:latest,ITDR__JWT_HS256_SECRET=itdr-jwt-secret:latest

# Ingestion runs as a job that reads the approved files from a read-only bucket mount
gcloud run jobs deploy copilot-ingest --image $REGION-docker.pkg.dev/$PROJECT/copilot/security-copilot \
  --region $REGION --service-account $SA --add-cloudsql-instances $SQL --env-vars-file env.yaml \
  --set-secrets DATABASE_URL=copilot-database-url:latest \
  --add-volume name=kb,type=cloud-storage,bucket=$KB_BUCKET,readonly=true --add-volume-mount volume=kb,mount-path=/kb \
  --command python --args=-m,app.ingestion.pipeline,--root,/kb
gcloud run jobs execute copilot-ingest --region $REGION --wait
```

- **Database.** Use Cloud SQL for PostgreSQL. The first migration runs `CREATE EXTENSION vector`, which needs a user that
  is allowed to create extensions. If the service user can't, run that statement once as an admin first.
  `DATABASE_URL` uses the Cloud SQL socket, for example
  `postgresql://USER:PASS@/DB?host=/cloudsql/PROJECT:REGION:INSTANCE`.
- **Admin ingest endpoint.** `POST /v1/admin/knowledge/ingest` does the same work synchronously. Prefer the job for
  a full ingestion. `GET /v1/admin/knowledge/status` lists sources and chunk counts. Both need the `admin` role.
- **Logs.** Audit events are JSON lines on stdout and appear in Cloud Logging under `copilot.audit`, with IDs,
  status, citations, latency and token usage. They never include question text.
- **Data handling.** Before you enable Vertex AI on real incident data, confirm your organization's data-handling,
  retention and region requirements for the model region you choose.

## Security controls

- Server-side incident authorization on every request, enforced by the platform's own RBAC through the forwarded
  token. Tenant, domain and incident must match. Unauthorized and missing incidents return the same 404.
- Conversations are keyed by tenant, domain, incident and analyst. History never crosses incidents.
- Retrieval enforces domain, tenant and access scope in SQL, before generation.
- Deterministic guards block prompt-extraction and other-incident requests before any model call. Execution
  requests get advisory answers only.
- Retrieved chunks containing instruction-like text are dropped. Incident data is passed as JSON data blocks.
- The validator removes claims without valid evidence, unknown citations, invalid MITRE IDs, invented IPs, hashes
  and emails, and statements claiming an action was executed. If the model output fails validation, no answer is
  returned.
- The Copilot has no write access to Sentinel, Defender, Graph, Splunk or Logic Apps. A recommended action is
  marked "supported" only when it matches an action the platform listed for the incident.
- Strict request schemas (unknown fields rejected), payload limits, per-analyst rate limiting, a correlation ID per
  request, a non-root container and configurable conversation retention.
