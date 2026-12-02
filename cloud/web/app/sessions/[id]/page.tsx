"use client";
import { useEffect, useState } from "react";
import { useParams } from "next/navigation";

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
    fetch(`${api}/api/v1/sessions/${id}`, { headers: h })
      .then((r) => r.json()).then(setSession).catch((e) => setError(String(e)));
    fetch(`${api}/api/v1/sessions/${id}/events?limit=10000`, { headers: h })
      .then((r) => r.json()).then((d) => setEvents(Array.isArray(d) ? d : []));
    fetch(`${api}/api/v1/sessions/${id}/hosts`, { headers: h })
      .then((r) => r.json()).then((d) => setHosts(Array.isArray(d) ? d : []));
    fetch(`${api}/api/v1/sessions/${id}/summary`, { headers: h })
      .then((r) => r.json()).then(setSummary);
    fetch(`${api}/api/v1/sessions/${id}/hall`, { headers: h })
      .then((r) => r.json()).then(setHall);
  }, [id]);

  if (error) return <main style={{ padding: 40 }}><p style={{ color: "red" }}>{error}</p></main>;
  if (!session) return <main style={{ padding: 40 }}><p>Loading…</p></main>;

  return (
    <main style={{ padding: 40, maxWidth: 1100, margin: "0 auto" }}>
      <h1>{session.name || session.id}</h1>
      <p>agent: {session.agent || "—"} · events: {session.event_count} · chain: {session.hash_chain_valid ? "valid" : "INVALID"}</p>

      {hall && (
        <section style={{ marginTop: 20 }}>
          <h2>Hall monitor: {hall.pass ? "PASS" : `${hall.flags} flags`}</h2>
          <ul>
            {hall.items.map((it: any, i: number) => (
              <li key={i}>{it.status === "ok" ? "✓" : "⚠"} {it.flag}: {it.count}</li>
            ))}
          </ul>
        </section>
      )}

      {summary && (
        <section style={{ marginTop: 20 }}>
          <h2>Summary</h2>
          <pre style={{ background: "#f5f5f5", padding: 12, borderRadius: 6, overflow: "auto" }}>
            {JSON.stringify(summary.types, null, 2)}
          </pre>
        </section>
      )}

      <section style={{ marginTop: 20 }}>
        <h2>Hosts</h2>
        <table style={{ width: "100%", borderCollapse: "collapse" }}>
          <thead><tr><th align="left">host</th><th>port</th><th>connects</th><th>blocked</th><th>allowed</th></tr></thead>
          <tbody>
            {hosts.map((h: any, i: number) => (
              <tr key={i}>
                <td>{h.host}</td><td>{h.port}</td><td>{h.connects}</td><td>{h.blocked}</td><td>{h.allowed}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <section style={{ marginTop: 20 }}>
        <h2>Timeline ({events.length})</h2>
        <ul style={{ listStyle: "none", padding: 0, fontFamily: "monospace", fontSize: 12 }}>
          {events.slice(0, 500).map((e: any, i: number) => (
            <li key={i} style={{ borderBottom: "1px solid #eee", padding: "4px 0" }}>
              <strong>{e.seq}</strong> {e.event_type} {e.host ? `${e.host}:${e.port}` : ""} {e.decision || ""}
            </li>
          ))}
        </ul>
      </section>
    </main>
  );
}