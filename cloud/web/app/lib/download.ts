const API = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

/**
 * Download a session export. A plain link cannot carry the Authorization
 * header, so the file is fetched with the stored token and saved as a blob.
 */
export async function downloadExport(sessionId: string, format: "json" | "csv") {
  const token = localStorage.getItem("agentweir_token");
  const res = await fetch(`${API}/api/v1/sessions/${sessionId}/export?format=${format}`, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  });
  if (!res.ok) throw new Error(`export failed: HTTP ${res.status}`);
  const url = URL.createObjectURL(await res.blob());
  const a = document.createElement("a");
  a.href = url;
  a.download = `${sessionId}.${format}`;
  // The anchor has to be in the document for the download to start in every
  // browser, and the object URL must outlive the click.
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 0);
}
