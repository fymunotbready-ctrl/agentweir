"use client";
import { useEffect, useState } from "react";

type Policy = { id: string; name: string; content: string; version: number; org_id?: string | null };

function parseHosts(content: string): string[] {
  const hosts: string[] = [];
  for (const line of content.split(/\n/)) {
    const m = line.trim().match(/^allow\s*=\s*(.+)$/i);
    if (m) {
      m[1].split(/[,\s]+/).forEach((h) => { if (h) hosts.push(h); });
    }
  }
  return Array.from(new Set(hosts));
}

function validate(content: string): string | null {
  const lines = content.split(/\n/);
  let modeSeen = false;
  for (const raw of lines) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    if (/^mode\s*=/.test(line)) { modeSeen = true; continue; }
    if (/^(allow|allow_ports|deny|block)\s*=/.test(line)) continue;
    return `Unrecognized line: ${line}`;
  }
  if (!modeSeen) return "Missing 'mode = enforce|monitor'";
  return null;
}

export default function PoliciesPage() {
  const [policies, setPolicies] = useState<Policy[]>([]);
  const [name, setName] = useState("");
  const [content, setContent] = useState("mode = enforce\nallow = example.com\nallow_ports = 443\n");
  const [editingId, setEditingId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const api = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

  const load = () => {
    const token = localStorage.getItem("agentweir_token");
    if (!token) { window.location.href = "/"; return; }
    fetch(`${api}/api/v1/policies`, { headers: { Authorization: `Bearer ${token}` } })
      .then((r) => r.json()).then((d) => setPolicies(Array.isArray(d) ? d : []))
      .catch((e) => setError(String(e)));
  };

  useEffect(load, []);

  const reset = () => { setName(""); setContent("mode = enforce\nallow = example.com\nallow_ports = 443\n"); setEditingId(null); };

  const submit = async () => {
    const token = localStorage.getItem("agentweir_token")!;
    const v = validate(content);
    if (v) { setError(v); return; }
    setSaving(true); setError(null);
    const r = await fetch(`${api}/api/v1/policies${editingId ? "/" + editingId : ""}`, {
      method: editingId ? "PUT" : "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ name, content }),
    });
    setSaving(false);
    if (!r.ok) { setError(await r.text()); return; }
    reset();
    load();
  };

  const edit = (p: Policy) => { setEditingId(p.id); setName(p.name); setContent(p.content); };
  const remove = async (id: string) => {
    const token = localStorage.getItem("agentweir_token")!;
    await fetch(`${api}/api/v1/policies/${id}`, { method: "DELETE", headers: { Authorization: `Bearer ${token}` } });
    load();
  };

  const hosts = parseHosts(content);
  const vErr = validate(content);

  return (
    <div className="container">
      <div className="nav" style={{ margin: "-32px -24px 24px", borderRadius: 0 }}>
        <span className="brand">AgentWeir Cloud</span>
        <a href="/dashboard">Dashboard</a>
        <a href="/policies">Policies</a>
      </div>
      <h1>Policies</h1>
      <p className="muted">Author and manage egress policies for your agents.</p>
      {error && <p style={{ color: "var(--danger)" }}>{error}</p>}
      <div className="card">
        <h2>{editingId ? "Edit policy" : "New policy"}</h2>
        <input className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="name" style={{ marginBottom: 8 }} />
        <textarea className="textarea" value={content} onChange={(e) => setContent(e.target.value)} rows={8} />
        <div style={{ marginTop: 8 }}>
          <span className="muted">Allowed hosts: </span>
          {hosts.length ? hosts.map((h) => <code key={h} style={{ marginRight: 6 }}>{h}</code>) : <span className="muted">(none)</span>}
        </div>
        {vErr && <p style={{ color: "var(--danger)", marginTop: 6 }}>{vErr}</p>}
        <div style={{ marginTop: 10, display: "flex", gap: 8 }}>
          <button className="btn" onClick={submit} disabled={!!vErr || saving || !name}>{saving ? "Saving..." : (editingId ? "Update" : "Create")}</button>
          {editingId && <button className="btn" onClick={reset}>Cancel</button>}
        </div>
      </div>
      {policies.map((p) => (
        <div className="card" key={p.id}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <strong>{p.name}</strong>
            <span className="muted">v{p.version}</span>
            <div style={{ display: "flex", gap: 8 }}>
              <button className="btn" onClick={() => edit(p)}>Edit</button>
              <button className="btn danger" onClick={() => remove(p.id)}>Delete</button>
            </div>
          </div>
          <pre style={{ background: "var(--panel-2)", padding: 12, borderRadius: 8, marginTop: 10, overflow: "auto" }}>{p.content}</pre>
        </div>
      ))}
    </div>
  );
}