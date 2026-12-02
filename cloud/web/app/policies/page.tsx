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
    <main style={{ padding: 40, maxWidth: 960, margin: "0 auto" }}>
      <h1>Policies</h1>
      {error && <p style={{ color: "red" }}>{error}</p>}
      <section style={{ marginBottom: 24 }}>
        <input value={name} onChange={(e) => setName(e.target.value)} placeholder="name" style={{ marginRight: 8 }} />
        <button onClick={create}>Create</button>
        <textarea value={content} onChange={(e) => setContent(e.target.value)} rows={6} style={{ width: "100%", marginTop: 8, fontFamily: "monospace" }} />
      </section>
      <ul style={{ listStyle: "none", padding: 0 }}>
        {policies.map((p: any) => (
          <li key={p.id} style={{ border: "1px solid #ddd", borderRadius: 8, padding: 16, marginBottom: 12 }}>
            <strong>{p.name}</strong> v{p.version}
            <button onClick={() => remove(p.id)} style={{ marginLeft: 12 }}>Delete</button>
            <pre style={{ background: "#f5f5f5", padding: 8, marginTop: 8, overflow: "auto" }}>{p.content}</pre>
          </li>
        ))}
      </ul>
    </main>
  );
}