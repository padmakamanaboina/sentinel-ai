const BASE = import.meta.env.VITE_API_URL || "http://127.0.0.1:8000";

async function req(path, opts) {
  const r = await fetch(BASE + path, { headers: { "Content-Type": "application/json" }, ...opts });
  if (!r.ok) throw new Error(`${r.status} ${r.statusText}`);
  return r.json();
}

export const api = {
  stats: () => req("/stats"),
  incidents: (p) => req("/incidents?" + new URLSearchParams(p)),
  incident: (id) => req(`/incidents/${id}`),
  setStatus: (id, status) => req(`/incidents/${id}/status`, { method: "PATCH", body: JSON.stringify({ status }) }),
  simulate: () => req("/simulate", { method: "POST" }),
  analyze: (id) => req(`/incidents/${id}/analyze`, { method: "POST" }),
};
