"use client";
import { useEffect, useState } from "react";

type Org = { id: string; name: string; slug: string; plan?: string };

export default function OrgsPage() {
  const [orgs, setOrgs] = useState<Org[]>([]);
  const [selected, setSelected] = useState<string>("");
  const [summary, setSummary] = useState<any>(null);
  const [alerts, setAlerts] = useState<any[]>([]);
  const [billing, setBilling] = useState<any>(null);
  const [error, setError] = useState<string | null>(null);

  const api = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

  useEffect(() => {
    const token = localStorage.getItem("agentweir_token");
    if (!token) { window.location.href = "/"; return; }
    fetch(`${api}/api/v1/orgs`, { headers: { Authorization: `Bearer ${token}` } })
      .then((r) => r.json()).then((d) => {
        const list = Array.isArray(d) ? d : [];
        setOrgs(list);
        if (list.length) setSelected(list[0].id);
      }).catch((e) => setError(String(e)));
  }, []);

  useEffect(() => {
    if (!selected) return;
    const token = localStorage.getItem("agentweir_token")!;
    const h = { Authorization: `Bearer ${token}` };
    fetch(`${api}/api/v1/orgs/${selected}/summary`, { headers: h }).then((r) => r.json()).then(setSummary).catch((e) => setError(String(e)));
    fetch(`${api}/api/v1/alerts?org_id=${selected}`, { headers: h }).then((r) => r.json()).then((d) => setAlerts(Array.isArray(d) ? d : [])).catch(() => {});
    fetch(`${api}/api/v1/billing/${selected}/status`, { headers: h }).then((r) => r.json()).then(setBilling).catch(() => {});
  }, [selected]);

  return (
    <div className="container">
      <div className="nav" style={{ margin: "-32px -24px 24px", borderRadius: 0 }}>
        <span className="brand">AgentWeir Cloud</span>
        <a href="/dashboard">Dashboard</a>
        <a href="/policies">Policies</a>
        <a href="/orgs">Orgs</a>
      </div>
      <h1>Organization dashboard</h1>
      {error && <p style={{ color: "var(--danger)" }}>{error}</p>}
      <div style={{ marginBottom: 16 }}>
        <select className="input" value={selected} onChange={(e) => setSelected(e.target.value)} style={{ maxWidth: 320 }}>
          {orgs.map((o) => <option key={o.id} value={o.id}>{o.name} ({o.slug})</option>)}
        </select>
      </div>
      {summary && (
        <div className="card">
          <h2>{summary.org_name}</h2>
          <p className="muted">{summary.sessions} sessions · {summary.event_count} events · {summary.blocked} blocked · {summary.allowed} allowed</p>
          <h3>Top hosts</h3>
          <ul>{summary.top_hosts.map((h: any) => <li key={h.host}>{h.host} ({h.count})</li>)}</ul>
          {summary.blocked_hosts.length > 0 && (
            <>
              <h3>Blocked hosts</h3>
              <ul>{summary.blocked_hosts.map((h: string) => <li key={h} style={{ color: "var(--danger)" }}>{h}</li>)}</ul>
            </>
          )}
        </div>
      )}
      {billing && (
        <div className="card">
          <h2>Plan: {billing.plan}</h2>
          <p className="muted">Limits: {JSON.stringify(billing.limits)}</p>
          <p className="muted">{billing.message}</p>
        </div>
      )}
      <div className="card">
        <h2>Alerts</h2>
        {alerts.length === 0 && <p className="muted">No alerts.</p>}
        {alerts.map((a: any) => (
          <div key={a.id} style={{ marginBottom: 8 }}>
            <strong style={{ color: a.severity === "critical" ? "var(--danger)" : "inherit" }}>[{a.severity}]</strong> {a.message}
            <span className="muted" style={{ marginLeft: 8 }}>{new Date(a.created_at).toLocaleString()}</span>
          </div>
        ))}
      </div>
    </div>
  );
}