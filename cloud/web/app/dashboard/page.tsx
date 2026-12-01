"use client";
import { useEffect, useState } from "react";

export default function Dashboard() {
  const [sessions, setSessions] = useState<any[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const token = localStorage.getItem("agentweir_token");
    if (!token) {
      window.location.href = "/";
      return;
    }
    const api = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";
    fetch(`${api}/api/v1/sessions`, {
      headers: { Authorization: `Bearer ${token}` },
    })
      .then((r) => r.json())
      .then(setSessions)
      .catch((e) => setError(String(e)));
  }, []);

  return (
    <main style={{ padding: 40, maxWidth: 900, margin: "0 auto" }}>
      <h1>Dashboard</h1>
      {error && <p style={{ color: "red" }}>{error}</p>}
      <h2>Sessions</h2>
      {sessions.length === 0 && <p>No sessions yet. Run: agentweir push --log audit.jsonl</p>}
      <ul>
        {sessions.map((s: any) => (
          <li key={s.id}>
            {s.name || s.id} — {s.event_count} events — chain{" "}
            {s.hash_chain_valid ? "valid" : "INVALID"}
          </li>
        ))}
      </ul>
      <p style={{ color: "#888", fontSize: 12 }}>
        Full dashboard UI coming — design in progress.
      </p>
    </main>
  );
}
