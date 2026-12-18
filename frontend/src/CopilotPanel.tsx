import { FormEvent, useState } from "react";
import { Citation, CopilotResponse, Domain } from "./api";
import { useCopilot } from "./useCopilot";
import "./copilot.css";

export interface CopilotPanelProps {
  domain: Domain;
  incidentId: string;
  /** Base URL of the Copilot API, ideally a same-origin proxy route on the platform backend. */
  apiBaseUrl: string;
  /** Returns the analyst's current platform access token. */
  getToken: () => Promise<string>;
}

const TITLES: Record<Domain, string> = { itdr: "ITDR Copilot", secops: "SecOps Copilot" };
const STATUS: Record<CopilotResponse["status"], string> = {
  answered: "Answered from incident evidence",
  insufficient_evidence: "Not enough evidence",
  out_of_scope: "Outside this Copilot's scope",
  context_unavailable: "Incident data unavailable",
};
const MAPPING: Record<string, string> = { observed: "Observed", suspected: "Suspected", insufficient_evidence: "Not established" };

function Refs({ ids, turn }: { ids: string[]; turn: number }) {
  if (!ids.length) return null;
  return (
    <span className="cp-refs">
      {ids.map((id) => /^K\d+$/.test(id)
        ? <a key={id} className="cp-ref cp-ref-source" href={`#cp-${turn}-${id}`}>{id}</a>
        : <span key={id} className="cp-ref" title="Incident evidence ID">{id}</span>)}
    </span>
  );
}

function asText(r: CopilotResponse): string {
  const lines = [r.answer];
  r.observed_facts.forEach((f) => lines.push(`- ${f.statement} [${[...f.evidence_ids, ...f.citation_ids].join(", ")}]`));
  r.hypotheses.forEach((h) => lines.push(`- Possible: ${h.statement}`));
  r.recommended_actions.forEach((a) => lines.push(`- Advisory step: ${a.description}`));
  r.missing_evidence.forEach((m) => lines.push(`- Evidence gap: ${m}`));
  return lines.join("\n");
}

function SourceItem({ c, turn }: { c: Citation; turn: number }) {
  const approval = c.approval_status === "deployed_not_approved" ? "Deployed playbook; organizational approval not recorded"
    : c.approval_status === "approved" ? "Approved source" : c.approval_status ? "Approval not verified" : null;
  return (
    <li id={`cp-${turn}-${c.citation_id}`}>
      <span className="cp-ref">{c.citation_id}</span> {c.title}
      <div className="cp-muted">{c.location}{approval ? `. ${approval}` : ""}</div>
      {c.uri && /^https:\/\//.test(c.uri) && <a href={c.uri} target="_blank" rel="noopener noreferrer">Open source</a>}
    </li>
  );
}

function Answer({ r, turn }: { r: CopilotResponse; turn: number }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    await navigator.clipboard.writeText(asText(r));
    setCopied(true);
  };
  return (
    <article className={`cp-answer cp-status-${r.status}`} aria-label={STATUS[r.status]}>
      <p className="cp-status">{STATUS[r.status]}</p>
      <p className="cp-text">{r.answer}</p>

      {r.observed_facts.length > 0 && <section>
        <h4>What the evidence shows</h4>
        <ul>{r.observed_facts.map((f, i) => <li key={i}>{f.statement} <Refs ids={[...f.evidence_ids, ...f.citation_ids]} turn={turn} /></li>)}</ul>
      </section>}

      {r.hypotheses.length > 0 && <section className="cp-hypotheses">
        <h4>Possibilities to confirm</h4>
        <ul>{r.hypotheses.map((h, i) => <li key={i}>{h.statement} <Refs ids={[...h.evidence_ids, ...h.citation_ids]} turn={turn} /></li>)}</ul>
      </section>}

      {r.mitre_mappings.length > 0 && <section>
        <h4>MITRE ATT&amp;CK</h4>
        <ul className="cp-techniques">{r.mitre_mappings.map((m) => (
          <li key={m.technique_id} title={m.reference}>
            <span className="cp-technique">{m.technique_id}</span> {m.name}
            <span className="cp-muted"> {m.tactics.join(", ")}. {MAPPING[m.status]}, {m.origin === "incident_source" ? "from the incident source" : "proposed by the Copilot"}</span>
            <Refs ids={m.evidence_ids} turn={turn} />
          </li>))}
        </ul>
      </section>}

      {r.recommended_actions.length > 0 && <section className="cp-actions">
        <h4>Suggested next steps <span className="cp-advisory">Advisory: carry out actions in the platform</span></h4>
        <ul>{r.recommended_actions.map((a, i) => (
          <li key={i}>
            <strong>{a.description}</strong> <Refs ids={[...a.evidence_ids, ...a.citation_ids]} turn={turn} />
            <div className="cp-muted">{a.objective}</div>
            {a.prerequisites.length > 0 && <div className="cp-muted">Before this: {a.prerequisites.join("; ")}</div>}
            {a.expected_impact && <div className="cp-muted">Impact: {a.expected_impact}</div>}
            <div className="cp-muted">
              {a.platform_supported ? `Available in the platform${a.requires_approval ? ", needs approval" : ""}` : "Not available as a platform action"}
            </div>
            {a.limitations.map((l, j) => <div key={j} className="cp-muted">{l}</div>)}
          </li>))}
        </ul>
      </section>}

      {r.missing_evidence.length > 0 && <section className="cp-gaps">
        <h4>Evidence gaps</h4>
        <ul>{r.missing_evidence.map((m, i) => <li key={i}>{m}</li>)}</ul>
      </section>}

      {r.limitations.length > 0 && <details className="cp-limits">
        <summary>Limitations ({r.limitations.length})</summary>
        <ul>{r.limitations.map((l, i) => <li key={i}>{l}</li>)}</ul>
      </details>}

      {r.citations.length > 0 && <details className="cp-sources">
        <summary>Sources ({r.citations.length})</summary>
        <ul>{r.citations.map((c) => <SourceItem key={c.citation_id} c={c} turn={turn} />)}</ul>
      </details>}

      <button type="button" className="cp-link" onClick={copy}>{copied ? "Copied" : "Copy answer"}</button>
    </article>
  );
}

export function CopilotPanel({ domain, incidentId, apiBaseUrl, getToken }: CopilotPanelProps) {
  const { phase, session, turns, suggestions, pending, ask, stop } = useCopilot({ domain, apiBaseUrl, getToken }, incidentId);
  const [draft, setDraft] = useState("");
  const [open, setOpen] = useState(true);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    ask(draft);
    setDraft("");
  };

  return (
    <aside className="cp-panel" aria-label={TITLES[domain]}>
      <header className="cp-header">
        <div className="cp-header-row">
          <h2>{TITLES[domain]}</h2>
          <button type="button" className="cp-link" aria-expanded={open} onClick={() => setOpen(!open)}>{open ? "Hide" : "Show"}</button>
        </div>
        {session ? <>
          <p className="cp-incident"><span className="cp-incident-id">{session.incident.incident_id}</span></p>
          <p className="cp-incident-title">{session.incident.title}</p>
          <p className="cp-muted">{session.incident.severity} severity, {session.incident.status.toLowerCase()}. Answers use this incident only.</p>
        </> : <p className="cp-muted">{incidentId}</p>}
      </header>

      {open && <div className="cp-body">
        {phase === "loading" && <p className="cp-muted" role="status">Loading incident context…</p>}
        {phase === "denied" && <p className="cp-error" role="alert">This incident isn't available to you, or it doesn't exist.</p>}
        {phase === "error" && <p className="cp-error" role="alert">The incident context couldn't be loaded. Reload the investigation to try again.</p>}

        {phase === "ready" && <>
          {turns.length === 0 && <p className="cp-muted">Start with a suggested question or ask your own.</p>}
          {turns.length > 0 && <ol className="cp-thread" aria-live="polite">
            {turns.map((t, i) => <li key={i} className={`cp-turn cp-turn-${t.role}`}>
              {t.role === "copilot" ? <Answer r={t.response} turn={i} /> : <p>{t.text}</p>}
            </li>)}
            {pending && <li className="cp-turn cp-muted" role="status">Checking the evidence…</li>}
          </ol>}

          {!pending && suggestions.length > 0 && <div className="cp-suggestions" aria-label="Suggested questions">
            {suggestions.map((q) => <button key={q} type="button" onClick={() => ask(q)}>{q}</button>)}
          </div>}
          {turns.length === 0 && <div className="cp-spacer" />}

          <form className="cp-composer" onSubmit={submit}>
            <label htmlFor="cp-input" className="cp-visually-hidden">Ask about this incident</label>
            <textarea id="cp-input" value={draft} maxLength={4000} rows={2} disabled={pending}
              placeholder="Ask about this incident"
              onChange={(e) => setDraft(e.target.value)}
              onKeyDown={(e) => { if (e.key === "Enter" && !e.shiftKey) submit(e); }} />
            {pending
              ? <button type="button" onClick={stop}>Stop</button>
              : <button type="submit" disabled={!draft.trim()}>Send</button>}
          </form>
          <p className="cp-muted cp-footnote">Recommendations are advisory. The Copilot can't run actions or change the incident.</p>
        </>}
      </div>}
    </aside>
  );
}
