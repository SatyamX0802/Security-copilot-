import { useCallback, useEffect, useRef, useState } from "react";
import { ApiConfig, ApiError, CopilotResponse, SessionResponse, sendChat, startSession } from "./api";

export type Turn =
  | { role: "analyst"; text: string }
  | { role: "copilot"; response: CopilotResponse }
  | { role: "notice"; text: string };

type Phase = "loading" | "ready" | "denied" | "error";

const errorText = (e: unknown) =>
  e instanceof ApiError && e.status === 429 ? "Too many questions in a short time. Wait a minute and ask again."
  : e instanceof ApiError && e.status === 503 ? "The incident data is unavailable right now. Reload the investigation and try again."
  : "The question couldn't be answered. Check your connection and try again.";

/** One conversation bound to one incident. Changing incidentId discards everything from the previous incident. */
export function useCopilot(cfg: ApiConfig, incidentId: string) {
  const [phase, setPhase] = useState<Phase>("loading");
  const [session, setSession] = useState<SessionResponse | null>(null);
  const [turns, setTurns] = useState<Turn[]>([]);
  const [suggestions, setSuggestions] = useState<string[]>([]);
  const [pending, setPending] = useState(false);
  const generation = useRef(0);
  const inflight = useRef<AbortController | null>(null);
  const cfgRef = useRef(cfg);
  cfgRef.current = cfg;

  useEffect(() => {
    const gen = ++generation.current;
    inflight.current?.abort();
    inflight.current = null;
    const controller = new AbortController();
    setPhase("loading"); setSession(null); setTurns([]); setSuggestions([]); setPending(false);
    startSession(cfgRef.current, incidentId, controller.signal).then(
      (s) => {
        if (gen !== generation.current) return;
        setSession(s); setSuggestions(s.suggested_questions); setPhase("ready");
      },
      (e) => {
        if (gen !== generation.current || controller.signal.aborted) return;
        setPhase(e instanceof ApiError && (e.status === 401 || e.status === 403 || e.status === 404) ? "denied" : "error");
      });
    return () => controller.abort();
  }, [incidentId, cfg.domain, cfg.apiBaseUrl]);

  const ask = useCallback(async (message: string) => {
    const text = message.trim();
    if (!session || pending || !text) return;
    const gen = generation.current;
    const controller = new AbortController();
    inflight.current = controller;
    setPending(true);
    setTurns((t) => [...t, { role: "analyst", text }]);
    try {
      const r = await sendChat(cfgRef.current, session.conversation_id, session.incident.incident_id, text, controller.signal);
      if (gen !== generation.current || r.incident_id !== session.incident.incident_id) return;
      setTurns((t) => [...t, { role: "copilot", response: r }]);
      if (r.suggested_questions.length) setSuggestions(r.suggested_questions);
    } catch (e) {
      if (gen !== generation.current) return;
      setTurns((t) => [...t, { role: "notice", text: controller.signal.aborted ? "Stopped. No answer was generated." : errorText(e) }]);
    } finally {
      if (gen === generation.current) { setPending(false); inflight.current = null; }
    }
  }, [session, pending]);

  const stop = useCallback(() => inflight.current?.abort(), []);

  return { phase, session, turns, suggestions, pending, ask, stop };
}
