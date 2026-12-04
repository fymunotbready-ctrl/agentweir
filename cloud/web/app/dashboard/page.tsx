"use client";
import { useEffect, useMemo, useRef, useState } from "react";
import { demoSessions, DemoEvent, DemoSession } from "./demoData";
import { downloadExport } from "../lib/download";

type Session = DemoSession;

const API = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

function outcomeClass(decision: string) {
  if (decision === "deny") return "badge bad";
  if (decision === "allow") return "badge ok";
  return "badge";
}

export default function Dashboard() {
  const [sessions, setSessions] = useState<Session[]>([]);
  const [selected, setSelected] = useState<Session | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [demo, setDemo] = useState(false);

  const [q, setQ] = useState("");
  const [agent, setAgent] = useState("all");
  const [outcome, setOutcome] = useState("all");
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");

  useEffect(() => {
    const token = localStorage.getItem("agentweir_token");
    if (!token) {
      setDemo(true);
      setSessions(demoSessions);
      setSelected(demoSessions[0]);
      setLoading(false);
      return;
    }
    fetch(`${API}/api/v1/sessions?limit=100`, { headers: { Authorization: `Bearer ${token}` } })
      .then((r) => { if (!r.ok) throw new Error(`HTTP ${r.status}`); return r.json(); })
      .then((data) => {
        const list = (Array.isArray(data) ? data : []).map((s: any) => ({ ...s, events: [] }));
        setSessions(list);
        if (list.length) setSelected(list[0]);
      })
      .catch((e) => setError(String(e)))
      .finally(() => setLoading(false));
  }, []);

  const agentOptions = useMemo(
    () => Array.from(new Set(sessions.map((s) => s.agent).filter(Boolean))).sort(),
    [sessions]
  );

  const filteredSessions = useMemo(() => {
    return sessions.filter((s) => {
      if (agent !== "all" && s.agent !== agent) return false;
      if (q && !(s.name || s.id).toLowerCase().includes(q.toLowerCase())) return false;
      const d = new Date(s.created_at).getTime();
      if (from && d < new Date(from).getTime()) return false;
      if (to && d > new Date(to).getTime() + 86400000) return false;
      // Live sessions load their events only when selected, so an outcome
      // filter can only rule a session out once we have seen its events.
      if (outcome !== "all" && s.events?.length) {
        if (!s.events.some((e) => e.decision === outcome)) return false;
      }
      return true;
    });
  }, [sessions, agent, q, from, to, outcome]);

  // The timeline follows the visible selection: a filter can hide the session
  // that was selected, in which case the first match is shown instead.
  const active = useMemo(
    () => filteredSessions.find((s) => s.id === selected?.id) ?? filteredSessions[0] ?? null,
    [filteredSessions, selected]
  );

  // A session can legitimately have no events; without this guard an empty
  // response would re-render `active` and fetch again forever.
  const requested = useRef(new Set<string>());

  useEffect(() => {
    if (demo || !active || active.events.length) return;
    const id = active.id;
    if (requested.current.has(id)) return;
    requested.current.add(id);
    const token = localStorage.getItem("agentweir_token");
    if (!token) return;
    fetch(`${API}/api/v1/sessions/${id}/events?limit=10000`, {
      headers: { Authorization: `Bearer ${token}` },
    })
      .then((r) => r.json())
      .then((d) => {
        const events = (Array.isArray(d) ? d : []).map((e: any) => ({
          id: e.id || `${e.seq}`,
          ts: e.ts,
          type: e.event_type || e.type,
          decision: e.decision,
          tool: e.rule || e.tool,
          host: e.host,
          reason: e.reason,
        }));
        // The timeline is built from `sessions`, so the loaded events have to
        // land there as well as on the selected copy.
        setSessions((cur) => cur.map((s) => (s.id === id ? { ...s, events } : s)));
        setSelected((cur) => (cur && cur.id === id ? { ...cur, events } : cur));
      })
      .catch(() => requested.current.delete(id));
  }, [active, demo]);

  const timeline = useMemo(() => {
    const events: (DemoEvent & { sessionId: string; sessionName: string })[] = [];
    for (const s of filteredSessions) {
      for (const e of s.events || []) {
        if (outcome !== "all" && e.decision !== outcome) continue;
        if (q) {
          const hay = `${e.tool || ""} ${e.host || ""} ${e.reason || ""}`.toLowerCase();
          if (!hay.includes(q.toLowerCase())) continue;
        }
        const d = new Date(e.ts).getTime();
        if (from && d < new Date(from).getTime()) continue;
        if (to && d > new Date(to).getTime() + 86400000) continue;
        events.push({ ...e, sessionId: s.id, sessionName: s.name || s.id });
      }
    }
    return events.sort((a, b) => new Date(b.ts).getTime() - new Date(a.ts).getTime());
  }, [filteredSessions, outcome, q, from, to]);

  return (
    <div className="container">
      <div className="nav" style={{ margin: "-32px -24px 24px", borderRadius: 0 }}>
        <span className="brand">AgentWeir Cloud</span>
        <a href="/dashboard">Dashboard</a>
        <a href="/policies">Policies</a>
        <a href="/orgs">Orgs</a>
        <a href="/approvals">Approvals</a>
      </div>
      <h1>Sessions</h1>
      {demo && (
        <p className="badge" style={{ background: "rgba(108,140,255,.15)", color: "var(--accent)" }}>
          Read-only demo — sample data, not real sessions. Sign in to see your own.
        </p>
      )}
      <p className="muted">Audit logs pushed from your agents.</p>
      {error && <p style={{ color: "var(--danger)" }}>{error}</p>}

      <div className="card" style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "end" }}>
        <label style={{ flex: 1, minWidth: 180 }}>
          <div className="muted" style={{ fontSize: 12 }}>Search</div>
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="agent, tool, host, reason" style={{ width: "100%" }} />
        </label>
        <label>
          <div className="muted" style={{ fontSize: 12 }}>Agent</div>
          <select value={agent} onChange={(e) => setAgent(e.target.value)}>
            <option value="all">All agents</option>
            {agentOptions.map((a) => <option key={a} value={a}>{a}</option>)}
          </select>
        </label>
        <label>
          <div className="muted" style={{ fontSize: 12 }}>Outcome</div>
          <select value={outcome} onChange={(e) => setOutcome(e.target.value)}>
            <option value="all">All outcomes</option>
            <option value="allow">Allowed</option>
            <option value="deny">Blocked / denied</option>
          </select>
        </label>
        <label>
          <div className="muted" style={{ fontSize: 12 }}>From</div>
          <input type="date" value={from} onChange={(e) => setFrom(e.target.value)} />
        </label>
        <label>
          <div className="muted" style={{ fontSize: 12 }}>To</div>
          <input type="date" value={to} onChange={(e) => setTo(e.target.value)} />
        </label>
      </div>

      {loading && <p className="muted">Loading…</p>}
      {!loading && filteredSessions.length === 0 && (
        <p className="muted">No sessions match. Run: agentweir push --log audit.jsonl</p>
      )}

      <div style={{ display: "grid", gridTemplateColumns: "260px 1fr", gap: 16, marginTop: 16 }}>
        <div>
          {filteredSessions.map((s) => (
            <div
              className="card"
              key={s.id}
              onClick={() => setSelected(s)}
              style={{ cursor: "pointer", borderColor: active?.id === s.id ? "var(--accent)" : undefined }}
            >
              <strong>{s.name || s.id}</strong>
              <div className="muted" style={{ fontSize: 12 }}>agent: {s.agent || "—"}</div>
              <div style={{ marginTop: 6 }}>
                <span className="badge">{s.event_count} events</span>{" "}
                <span className={s.hash_chain_valid ? "badge ok" : "badge bad"}>
                  {s.hash_chain_valid ? "chain valid" : "chain INVALID"}
                </span>
              </div>
              <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>
                {new Date(s.created_at).toLocaleString()}
              </div>
            </div>
          ))}
        </div>

        <div className="card">
          <h2 style={{ marginTop: 0 }}>Timeline</h2>
          {!active && <p className="muted">Select a session.</p>}
          {active && (
            <>
              <p className="muted" style={{ fontSize: 13 }}>
                {active.name || active.id} · {timeline.filter((e) => e.sessionId === active.id).length} events shown
                {!demo && (
                  <>
                    {" · "}
                    <a href="#" onClick={(ev) => { ev.preventDefault(); void downloadExport(active.id, "json").catch((err) => setError(String(err))); }}>export JSON</a>{" · "}
                    <a href="#" onClick={(ev) => { ev.preventDefault(); void downloadExport(active.id, "csv").catch((err) => setError(String(err))); }}>export CSV</a>
                  </>
                )}
              </p>
              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                {timeline
                  .filter((e) => e.sessionId === active.id)
                  .map((e) => (
                    <div key={e.id} style={{ display: "flex", gap: 10, alignItems: "baseline", borderBottom: "1px solid rgba(255,255,255,.06)", paddingBottom: 6 }}>
                      <span className="muted" style={{ fontSize: 12, minWidth: 150 }}>
                        {new Date(e.ts).toLocaleString()}
                      </span>
                      <span className={outcomeClass(e.decision)}>{e.decision}</span>
                      <span style={{ fontSize: 13 }}>{e.type}</span>
                      {e.tool && <code>{e.tool}</code>}
                      {e.host && <code>{e.host}</code>}
                      <span className="muted" style={{ fontSize: 12 }}>{e.reason}</span>
                    </div>
                  ))}
                {timeline.filter((e) => e.sessionId === active.id).length === 0 && (
                  <p className="muted">No events match the filters.</p>
                )}
              </div>
              {demo && <p className="muted" style={{ fontSize: 12, marginTop: 12 }}>Demo mode: export and live data require sign-in.</p>}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
