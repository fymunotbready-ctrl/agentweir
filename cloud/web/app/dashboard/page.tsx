"use client";
import { useEffect, useState } from "react";

type Session = {
  id: string;
  name?: string;
  agent?: string;
  event_count: number;
  hash_chain_valid: boolean;
  created_at: string;
};

export default function Dashboard() {
  const [sessions, setSessions] = useState<Session[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const token = localStorage.getItem("agentweir_token");
    if (!token) { window.location.href = "/"; return; }
    const api = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";
    fetch(`${api}/api/v1/sessions?limit=100`, { headers: { Authorization: `Bearer ${token}` } })
      .then((r) => { if (!r.ok) throw new Error(`HTTP ${r.status}`); return r.json(); })
      .then((data) => setSessions(Array.isArray(data) ? data : []))
      .catch((e) => setError(String(e)))
      .finally(() => setLoading(false));
  }, []);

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
      <p className="muted">Audit logs pushed from your agents.</p>
      {error && <p style={{ color: "var(--danger)" }}>{error}</p>}
      {loading && <p className="muted">Loading…</p>}
      {!loading && sessions.length === 0 && <p className="muted">No sessions yet. Run: agentweir push --log audit.jsonl</p>}
      {sessions.map((s) => (
        <div className="card" key={s.id}>
          <a href={`/sessions/${s.id}`}><strong>{s.name || s.id}</strong></a>
          {s.agent ? <span className="muted"> — agent: {s.agent}</span> : null}
          <div style={{ marginTop: 8 }}>
            <span className="badge" style={{ background: "rgba(108,140,255,.15)", color: "var(--accent)" }}>{s.event_count} events</span>{" "}
            <span className={`badge ${s.hash_chain_valid ? "ok" : "bad"}`}>{s.hash_chain_valid ? "chain valid" : "chain INVALID"}</span>
          </div>
          <div className="muted" style={{ marginTop: 6, fontSize: 12 }}>{new Date(s.created_at).toLocaleString()}</div>
        </div>
      ))}
    </div>
  );
}