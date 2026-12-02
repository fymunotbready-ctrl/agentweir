"use client";
import { useEffect, useState } from "react";

export default function PoliciesPage() {
  const [policies, setPolicies] = useState<any[]>([]);
  const [name, setName] = useState("");
  const [content, setContent] = useState("mode = enforce\nallow = example.com\nallow_ports = 443\n");
  const [error, setError] = useState<string | null>(null);

  const load = () => {
    const token = localStorage.getItem("agentweir_token");
    if (!token) { window.location.href = "/"; return; }
    const api = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";
    fetch(`${api}/api/v1/policies`, { headers: { Authorization: `Bearer ${token}` } })
      .then((r) => r.json()).then((d) => setPolicies(Array.isArray(d) ? d : []))
      .catch((e) => setError(String(e)));
  };

  useEffect(load, []);

  const create = async () => {
    const token = localStorage.getItem("agentweir_token")!;
    const api = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";
    const r = await fetch(`${api}/api/v1/policies`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ name, content }),
    });
    if (!r.ok) { setError(await r.text()); return; }
    setName("");
    load();
  };

  const remove = async (id: string) => {
    const token = localStorage.getItem("agentweir_token")!;
    const api = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";
    await fetch(`${api}/api/v1/policies/${id}`, { method: "DELETE", headers: { Authorization: `Bearer ${token}` } });
    load();
  };

  return (
    <div className="container">
      <div className="nav" style={{ margin: "-32px -24px 24px", borderRadius: 0 }}>
        <span className="brand">AgentWeir Cloud</span>
        <a href="/dashboard">Dashboard</a>
        <a href="/policies">Policies</a>
      </div>
      <h1>Policies</h1>
      <p className="muted">Manage egress policies for your agents.</p>
      {error && <p style={{ color: "var(--danger)" }}>{error}</p>}
      <div className="card">
        <h2>New policy</h2>
        <input className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="name" style={{ marginBottom: 8 }} />
        <textarea className="textarea" value={content} onChange={(e) => setContent(e.target.value)} rows={6} />
        <div style={{ marginTop: 10 }}><button className="btn" onClick={create}>Create</button></div>
      </div>
      {policies.map((p: any) => (
        <div className="card" key={p.id}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <strong>{p.name}</strong>
            <span className="muted">v{p.version}</span>
            <button className="btn danger" onClick={() => remove(p.id)}>Delete</button>
          </div>
          <pre style={{ background: "var(--panel-2)", padding: 12, borderRadius: 8, marginTop: 10, overflow: "auto" }}>{p.content}</pre>
        </div>
      ))}
    </div>
  );
}