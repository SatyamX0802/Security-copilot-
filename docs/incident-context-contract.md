# Incident context contract (each platform must implement this)

The Copilot never accepts incident evidence, tenant IDs or permissions from the browser. For every session and every
chat message it calls the owning platform's backend:

```
GET {CONTEXT_URL_TEMPLATE with {incident_id} URL-encoded}
Authorization: Bearer <the analyst's own platform token, forwarded unchanged>
X-Serverless-Authorization: Bearer <Google ID token of the Copilot service>   (only when the platform API is a private Cloud Run service)
```

The platform must:

1. Authorize the analyst for that incident with its existing RBAC. Return `401`, `403` or `404` when it is not
   allowed. The Copilot reports all three as "Not found", so it never reveals whether an incident exists.
2. Return `200` with a JSON body that matches `incident-context.schema.json`. Unknown fields are rejected, so
   nothing extra (such as permissions) can be smuggled in.
3. Set `tenant_id`, `platform_domain` and `incident_id` to match the analyst's token tenant, the calling
   domain (`itdr` or `secops`) and the requested incident. If any of them differ, access is denied.
4. Set `context_generated_at` to the time the data was assembled. Context older than `CONTEXT_MAX_AGE_SECONDS` is
   treated as unavailable.
5. Change `incident_version` whenever evidence materially changes. The panel uses it to refresh suggested questions.
6. List in `available_response_actions` only the actions the platform can actually perform for this incident, with
   their real `requires_approval` flag. The Copilot marks a recommendation as "supported" only when it matches one of
   these, and it never executes anything.
7. Give every `evidence` item and `entity` a stable ID. Answers cite these IDs, and any claim without a valid
   ID is removed.
8. Omit secrets and send only what investigation needs. Anonymize anything that policy requires.

Fields (see the schema for types): `tenant_id`, `platform_domain`, `incident_id`, `incident_version`, `title`,
`category`, `severity`, `status`, `context_generated_at`, `risk_score` (platform's own score, shown as-is),
`entities[]`, `evidence[]` (alerts, sign-ins, UEBA, threat intel, malware analysis, agent findings, timeline
entries), `source_mitre_mappings[]` (mappings from detection rules or agents, labelled with their origin),
`available_response_actions[]`, `missing_evidence[]`, `investigation_stage`.
