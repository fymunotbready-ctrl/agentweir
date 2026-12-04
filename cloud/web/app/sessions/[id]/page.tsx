"use client";
import { useEffect, useState } from "react";
import { useParams } from "next/navigation";
import { downloadExport } from "../../lib/download";

export default function SessionDetail() {
  const params = useParams();
  const id = params?.id as string;
  const [session, setSession] = useState<any>(null);
  const [events, setEvents] = useState<any[]>([]);
  const [hosts, setHosts] = useState<any[]>([]);
  const [summary, setSummary] = useState<any>(null);
  const [hall, setHall] = useState<any>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const token = localStorage.getItem("agentweir_token");
    if (!token) { window.location.href = "/"; return; }
    const api = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";
    const h = { Authorization: `Bearer ${token}` };
    fetch(`${api}/api/v1/sessions/${id}`, { headers: h }).then((r) => r.json()).then(setSession).catch((e) => setError(String(e)));
    fetch(`${api}/api/v1/sessions/${id}/events?limit=10000`, { headers: h }).then((r) => r.json()).then((d) => setEvents(Array.isArray(d) ? d : []));
    fetch(`${api}/api/v1/sessions/${id}/hosts`, { headers: h }).then((r) => r.json()).then((d) => setHosts(Array.isArray(d) ? d : []));
    fetch(`${api}/api/v1/sessions/${id}/summary`, { headers: h }).then((r) => r.json()).then(setSummary);
    fetch(`${api}/api/v1/sessions/${id}/hall`, { headers: h }).then((r) => r.json()).then(setHall);
  }, [id]);

  if (error) return <div className="container"><p style={{ color: "var(--danger)" }}>{error}</p></div>;
  if (!session) return <div className="container"><p className="muted">Loading…</p></div>;

  return (
    <div className="container">
      <div className="nav" style={{ margin: "-32px -24px 24px", borderRadius: 0 }}>
        <span className="brand">AgentWeir Cloud</span>
        <a href="/dashboard">Dashboard</a>
        <a href="/policies">Policies</a>
      </div>
      <h1>{session.name || session.id}</h1>
      <p className="muted">
        agent: {session.agent || "—"} · events: {session.event_count} · chain:{" "}
        <span className={session.hash_chain_valid ? "badge ok" : "badge bad"}>{session.hash_chain_valid ? "valid" : "INVALID"}</span>
        {session.checkpoint_valid !== null && session.checkpoint_valid !== undefined && (
          <> · checkpoint: <span className={session.checkpoint_valid ? "badge ok" : "badge bad"}>{session.checkpoint_valid ? "matches" : "MISMATCH"}</span></>
        )}
      </p>
      <div style={{ margin: "8px 0" }}>
        <button className="btn" onClick={() => downloadExport(id, "json").catch((e) => setError(String(e)))}>Export JSON</button>{" "}
        <button className="btn" onClick={() => downloadExport(id, "csv").catch((e) => setError(String(e)))}>Export CSV</button>
        <span className="muted" style={{ marginLeft: 8, fontSize: 12 }}>verify offline: agentweir verify &lt;file&gt;</span>
      </div>

      {hall && (
        <div className="card">
          <h2>Hall monitor</h2>
          <div className="grid">
            {hall.items.map((it: any, i: number) => (
              <div className="kpi" key={i}>
                <div className="label">{it.flag}</div>
                <div className="value" style={{ color: it.status === "ok" ? "var(--ok)" : "var(--danger)" }}>{it.count}</div>
              </div>
            ))}
          </div>
          <p style={{ marginTop: 12 }} className={hall.pass ? "badge ok" : "badge bad"}>{hall.pass ? "PASS" : `${hall.flags} flags`}</p>
        </div>
      )}

      {summary && (
        <div className="card">
          <h2>Summary</h2>
          <div className="grid">
            {Object.entries(summary.types || {}).map(([k, v]) => (
              <div className="kpi" key={k}><div className="label">{k}</div><div className="value">{String(v)}</div></div>
            ))}
          </div>
        </div>
      )}

      <div className="card">
        <h2>Hosts</h2>
        <table className="table">
          <thead><tr><th>host</th><th>port</th><th>connects</th><th>blocked</th><th>allowed</th></tr></thead>
          <tbody>
            {hosts.map((h: any, i: number) => (
              <tr key={i}>
                <td>{h.host}</td><td>{h.port}</td><td>{h.connects}</td>
                <td style={{ color: h.blocked ? "var(--danger)" : "inherit" }}>{h.blocked}</td>
                <td>{h.allowed}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="card">
        <h2>Timeline ({events.length})</h2>
        <ul className="timeline">
          {events.slice(0, 500).map((e: any, i: number) => (
            <li key={i}>
              <span className="seq">{e.seq}</span>
              <span className="type">{e.event_type}</span>
              <span>{e.host ? `${e.host}:${e.port}` : ""}</span>
              <span className="muted">{e.decision || ""}</span>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}