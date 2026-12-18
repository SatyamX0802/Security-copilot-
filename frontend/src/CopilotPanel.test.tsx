import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { CopilotPanel } from "./CopilotPanel";

const session = (incident_id: string, title: string) => ({
  conversation_id: `conv-${incident_id}`,
  domain: "itdr",
  incident: { incident_id, incident_version: "v1", title, category: "Password spraying", severity: "High", status: "Active" },
  suggested_questions: ["What evidence supports the suspected password spraying activity?", "Which identities require further investigation?"],
});

const answer = (incident_id: string, extra: Record<string, unknown> = {}) => ({
  incident_id, incident_version: "v1", domain: "itdr", status: "answered", answer: "Spray pattern observed.",
  observed_facts: [{ statement: "42 failed sign-ins", evidence_ids: ["ev-1"], citation_ids: [] }],
  hypotheses: [], mitre_mappings: [], missing_evidence: ["MFA logs for affected accounts"], limitations: [],
  recommended_actions: [{ description: "Revoke sessions", objective: "Contain", evidence_ids: ["ev-1"], citation_ids: ["K1"],
    prerequisites: [], expected_impact: null, platform_action_id: "revoke_sessions", platform_supported: true,
    requires_approval: true, limitations: [], advisory: true }],
  citations: [{ citation_id: "K1", kind: "knowledge", title: "Revoke-EntraIDSignIn-Session-EntityTrigger",
    location: "/properties/definition", uri: null, approval_status: "deployed_not_approved" }],
  suggested_questions: ["Which identities require further investigation?"],
  ...extra,
});

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

function mockFetch(handler: (url: string, init: RequestInit) => Promise<Response>) {
  const fn = vi.fn(handler);
  vi.stubGlobal("fetch", fn);
  return fn;
}

const props = { domain: "itdr" as const, apiBaseUrl: "/api/copilot", getToken: async () => "tok" };

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

describe("CopilotPanel", () => {
  it("shows the bound incident and its suggested questions", async () => {
    mockFetch(async () => json(session("INC-1001", "Suspected password spraying")));
    render(<CopilotPanel {...props} incidentId="INC-1001" />);
    expect(await screen.findByText("INC-1001")).toBeTruthy();
    expect(screen.getByText("Suspected password spraying")).toBeTruthy();
    expect(screen.getAllByRole("button", { name: /\?$/ })).toHaveLength(2);
  });

  it("leads with the suggested questions before the first message", async () => {
    mockFetch(async () => json(session("INC-1001", "Spray")));
    render(<CopilotPanel {...props} incidentId="INC-1001" />);
    expect(await screen.findByText("Start with a suggested question or ask your own.")).toBeTruthy();
    expect(document.querySelector(".cp-thread")).toBeNull();
  });

  it("sends a suggested question as a normal chat request and shows evidence provenance", async () => {
    const fetchFn = mockFetch(async (url) =>
      url.endsWith("/sessions") ? json(session("INC-1001", "Spray")) : json(answer("INC-1001")));
    render(<CopilotPanel {...props} incidentId="INC-1001" />);
    fireEvent.click(await screen.findByRole("button", { name: "Which identities require further investigation?" }));
    expect(await screen.findByText("Spray pattern observed.")).toBeTruthy();
    const [, init] = fetchFn.mock.calls[1];
    expect(JSON.parse(init.body as string)).toEqual({ conversation_id: "conv-INC-1001", incident_id: "INC-1001",
      message: "Which identities require further investigation?" });
    expect((init.headers as Record<string, string>).Authorization).toBe("Bearer tok");
    expect(screen.getAllByText("ev-1").length).toBeGreaterThan(0);
    expect(screen.getByText(/Advisory/)).toBeTruthy();
    expect(screen.getByText("MFA logs for affected accounts")).toBeTruthy();
  });

  it("renders model text as plain text, never as HTML", async () => {
    mockFetch(async (url) => url.endsWith("/sessions") ? json(session("INC-1001", "Spray"))
      : json(answer("INC-1001", { answer: "<img src=x onerror=alert(1)>" })));
    const { container } = render(<CopilotPanel {...props} incidentId="INC-1001" />);
    fireEvent.change(await screen.findByLabelText("Ask about this incident"), { target: { value: "hi" } });
    fireEvent.click(screen.getByRole("button", { name: "Send" }));
    expect(await screen.findByText("<img src=x onerror=alert(1)>")).toBeTruthy();
    expect(container.querySelector("img")).toBeNull();
  });

  it("drops a late answer that belongs to the previous incident", async () => {
    let release!: () => void;
    const late = new Promise<void>((r) => { release = r; });
    mockFetch(async (url, init) => {
      if (url.endsWith("/sessions")) return json(session(JSON.parse(init.body as string).incident_id, "t"));
      await late;
      return json(answer("INC-1001", { answer: "stale answer" }));
    });
    const { rerender } = render(<CopilotPanel {...props} incidentId="INC-1001" />);
    fireEvent.change(await screen.findByLabelText("Ask about this incident"), { target: { value: "q" } });
    fireEvent.click(screen.getByRole("button", { name: "Send" }));
    rerender(<CopilotPanel {...props} incidentId="INC-2002" />);
    expect(await screen.findByText("INC-2002")).toBeTruthy();
    await act(async () => { release(); await late; });
    expect(screen.queryByText("stale answer")).toBeNull();
    expect(screen.queryByText("q")).toBeNull();
  });

  it("explains a denied incident without revealing whether it exists", async () => {
    mockFetch(async () => json({ detail: "Not found" }, 404));
    render(<CopilotPanel {...props} incidentId="INC-9" />);
    expect(await screen.findByText("This incident isn't available to you, or it doesn't exist.")).toBeTruthy();
  });

  it("stop cancels the pending answer", async () => {
    mockFetch((url, init) => url.endsWith("/sessions") ? Promise.resolve(json(session("INC-1001", "t")))
      : new Promise((_, reject) => init.signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")))));
    render(<CopilotPanel {...props} incidentId="INC-1001" />);
    fireEvent.change(await screen.findByLabelText("Ask about this incident"), { target: { value: "q" } });
    fireEvent.click(screen.getByRole("button", { name: "Send" }));
    fireEvent.click(await screen.findByRole("button", { name: "Stop" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Send" })).toBeTruthy());
    expect(screen.getByText("Stopped. No answer was generated.")).toBeTruthy();
  });
});
