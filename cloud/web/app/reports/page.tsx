"use client";
import { useEffect, useState } from "react";

export default function Reports() {
  const [sessions, setSessions] = useState<any[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const token = localStorage.getItem("agentweir_token");
    if (!token) { window.location.href = "/"; return; }
    const api = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";
    fetch(`${api}/api/v1/sessions`, { headers: { Authorization: `Bearer ${token}` } })
      .then((r) => r.json())
      .then((d) => setSessions(Array.isArray(d) ? d : []))
      .catch((e) => setError(String(e)));
  }, []);

  return (
    <div className="container">
      <div className="nav" style={{ margin: "-32px -24px 24px", borderRadius: 0 }}>
        <span className="brand">AgentWeir Cloud</span>
        <a href="/dashboard">Dashboard</a>
        <a href="/policies">Policies</a>
        <a href="/reports">Reports</a>
      </div>
      <h1>Evidence reports</h1>
      <p className="muted">Per-session evidence reports. Print any session page to save as PDF, or run <code>agentweir evidence LOG --out report.html</code>.</p>
      {error && <p style={{ color: "var(--danger)" }}>{error}</p>}
      <div className="card">
        <table className="table">
          <thead><tr><th>session</th><th>agent</th><th>events</th><th>chain</th><th></th></tr></thead>
          <tbody>
            {sessions.map((s: any) => (
              <tr key={s.id}>
                <td>{s.name || s.id}</td>
                <td>{s.agent || "—"}</td>
                <td>{s.event_count}</td>
                <td><span className={s.hash_chain_valid ? "badge ok" : "badge bad"}>{s.hash_chain_valid ? "valid" : "INVALID"}</span></td>
                <td><a href={`/sessions/${s.id}`}>Open report</a></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
