"use client";
import { useEffect, useState } from "react";

export default function ApprovalsPage() {
  const [items, setItems] = useState<any[]>([]);
  const [error, setError] = useState<string | null>(null);
  const api = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

  const [pending, setPending] = useState(0);
  const load = () => {
    const token = localStorage.getItem("agentweir_token");
    if (!token) { window.location.href = "/"; return; }
    const orgId = localStorage.getItem("agentweir_org");
    if (!orgId) { setError("No org selected"); return; }
    fetch(`${api}/api/v1/approvals?org_id=${orgId}`, { headers: { Authorization: `Bearer ${token}` } })
      .then((r) => r.json()).then((d) => setItems(Array.isArray(d) ? d : [])).catch((e) => setError(String(e)));
    fetch(`${api}/api/v1/approvals/count?org_id=${orgId}&status=pending`, { headers: { Authorization: `Bearer ${token}` } })
      .then((r) => r.json()).then((d) => setPending(d.count || 0)).catch(() => {});
  };

  useEffect(() => { load(); }, []);

  const decide = async (id: string, decision: string) => {
    const reason = window.prompt(`Reason for ${decision} (optional):`) || "";
    const token = localStorage.getItem("agentweir_token")!;
    await fetch(`${api}/api/v1/approvals/${id}/decide`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ decision, reason }),
    });
    load();
  };

  return (
    <div className="container">
      <div className="nav" style={{ margin: "-32px -24px 24px", borderRadius: 0 }}>
        <span className="brand">AgentWeir Cloud</span>
        <a href="/dashboard">Dashboard</a>
        <a href="/policies">Policies</a>
        <a href="/orgs">Orgs</a>
        <a href="/approvals">Approvals</a>
      </div>
      <h1>Approval inbox</h1>
      <p className="muted">Pending: {pending}</p>
      {error && <p style={{ color: "var(--danger)" }}>{error}</p>}
      {items.length === 0 && <p className="muted">No pending approvals.</p>}
      {items.map((a: any) => (
        <div key={a.id} className="card">
          <strong>{a.action_type}</strong>
          <p className="muted">{a.payload}</p>
          <p className="muted">Status: {a.status} · {new Date(a.created_at).toLocaleString()}</p>
          {a.status === "pending" && (
            <div style={{ display: "flex", gap: 8 }}>
              <button className="btn" onClick={() => decide(a.id, "approved")}>Approve</button>
              <button className="btn" style={{ background: "var(--danger)" }} onClick={() => decide(a.id, "denied")}>Deny</button>
            </div>
          )}
        </div>
      ))}
    </div>
  );
}