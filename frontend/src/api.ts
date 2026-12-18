export type Domain = "itdr" | "secops";
export type Status = "answered" | "insufficient_evidence" | "out_of_scope" | "context_unavailable";

export interface IncidentHeader {
  incident_id: string;
  incident_version: string;
  title: string;
  category: string;
  severity: string;
  status: string;
}

export interface SessionResponse {
  conversation_id: string;
  domain: Domain;
  incident: IncidentHeader;
  suggested_questions: string[];
}

export interface Claim { statement: string; evidence_ids: string[]; citation_ids: string[] }
export interface Citation {
  citation_id: string;
  kind: "incident_evidence" | "knowledge";
  title: string;
  location: string;
  uri: string | null;
  approval_status: string | null;
}
export interface MitreMapping {
  technique_id: string;
  name: string;
  tactics: string[];
  status: "observed" | "suspected" | "insufficient_evidence";
  origin: "incident_source" | "copilot";
  evidence_ids: string[];
  reference: string;
}
export interface RecommendedAction {
  description: string;
  objective: string;
  evidence_ids: string[];
  citation_ids: string[];
  prerequisites: string[];
  expected_impact: string | null;
  platform_action_id: string | null;
  platform_supported: boolean;
  requires_approval: boolean | null;
  limitations: string[];
  advisory: true;
}
export interface CopilotResponse {
  incident_id: string;
  incident_version: string | null;
  domain: Domain;
  status: Status;
  answer: string;
  observed_facts: Claim[];
  hypotheses: Claim[];
  mitre_mappings: MitreMapping[];
  recommended_actions: RecommendedAction[];
  missing_evidence: string[];
  limitations: string[];
  citations: Citation[];
  suggested_questions: string[];
}

export class ApiError extends Error {
  constructor(public status: number) {
    super(`Request failed with status ${status}`);
  }
}

export interface ApiConfig {
  apiBaseUrl: string;
  domain: Domain;
  getToken: () => Promise<string>;
}

async function post<T>(cfg: ApiConfig, path: string, body: unknown, signal: AbortSignal): Promise<T> {
  const res = await fetch(`${cfg.apiBaseUrl}/v1/${cfg.domain}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${await cfg.getToken()}` },
    body: JSON.stringify(body),
    signal,
  });
  if (!res.ok) throw new ApiError(res.status);
  return res.json() as Promise<T>;
}

export const startSession = (cfg: ApiConfig, incident_id: string, signal: AbortSignal) =>
  post<SessionResponse>(cfg, "/sessions", { incident_id }, signal);

export const sendChat = (cfg: ApiConfig, conversation_id: string, incident_id: string, message: string,
  signal: AbortSignal) => post<CopilotResponse>(cfg, "/chat", { conversation_id, incident_id, message }, signal);
