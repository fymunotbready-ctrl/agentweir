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
    if (!token) {
      window.location.href = "/";
      return;
    }
    const api = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";
    fetch(`${api}/api/v1/sessions?limit=100`, {
      headers: { Authorization: `Bearer ${token}` },
    })
      .then((r) => {
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        return r.json();
      })
      .then((data) => setSessions(Array.isArray(data) ? data : []))
      .catch((e) => setError(String(e)))
      .finally(() => setLoading(false));
  }, []);

  return (
    <main style={{ padding: 40, maxWidth: 960, margin: "0 auto" }}>
      <h1>Dashboard</h1>
      {error && <p style={{ color: "red" }}>{error}</p>}
      {loading && <p>Loading…</p>}
      {!loading && sessions.length === 0 && (
        <p>No sessions yet. Run: agentweir push --log audit.jsonl</p>
      )}
      <ul style={{ listStyle: "none", padding: 0 }}>
        {sessions.map((s) => (
          <li
            key={s.id}
            style={{ border: "1px solid #ddd", borderRadius: 8, padding: 16, marginBottom: 12 }}
          >
            <a href={`/sessions/${s.id}`}><strong>{s.name || s.id}</strong></a>
            {s.agent ? ` — agent: ${s.agent}` : ""}
            <br />
            {s.event_count} events — chain {s.hash_chain_valid ? "valid" : "INVALID"}
            <br />
            <small style={{ color: "#666" }}>{new Date(s.created_at).toLocaleString()}</small>
          </li>
        ))}
      </ul>
    </main>
  );
}
