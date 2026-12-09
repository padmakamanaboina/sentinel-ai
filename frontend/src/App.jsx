import { Fragment, useCallback, useEffect, useState } from "react";
import { api } from "./api.js";

const SEVERITIES = ["Critical", "High", "Medium", "Low"];
const STATUSES = { open: "Open", investigating: "Investigating", resolved: "Resolved", false_positive: "False positive" };

function ago(iso) {
  if (!iso) return "never";
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}

const Sev = ({ s }) => <span className={`sev sev-${s.toLowerCase()}`}>{s}</span>;

function SeverityBar({ stats, active, onPick }) {
  const total = stats?.total_incidents || 0;
  return (
    <section className="sevbar" aria-label="Incidents by severity">
      <div className="sevbar-track">
        {SEVERITIES.map((s) => {
          const n = stats?.by_severity[s] || 0;
          return n ? <div key={s} className={`seg seg-${s.toLowerCase()}`} style={{ flexGrow: n }} /> : null;
        })}
        {!total && <div className="seg seg-empty" style={{ flexGrow: 1 }} />}
      </div>
      <div className="sevbar-keys">
        {SEVERITIES.map((s) => (
          <button key={s} className={`key key-${s.toLowerCase()} ${active === s ? "on" : ""}`}
                  onClick={() => onPick(active === s ? "" : s)}>
            <b>{stats?.by_severity[s] ?? 0}</b> {s}
          </button>
        ))}
        <span className="total">{total} incidents · {stats?.total_events ?? 0} events</span>
      </div>
    </section>
  );
}

function Detail({ inc, onStatus, onAnalyze, analyzing, note }) {
  if (!inc) return <aside className="panel detail"><p className="muted">Select an incident to see the evidence and events behind it.</p></aside>;
  const evidence = Object.entries(inc.evidence || {}).filter(([k]) => k !== "agent" && !k.startsWith("rule_"));
  return (
    <aside className="panel detail">
      <div className="detail-head">
        <Sev s={inc.severity} />
        <h2>{inc.threat_type}</h2>
      </div>
      <dl className="facts">
        <dt>Confidence</dt><dd><span className="conf"><i style={{ width: `${Math.round(inc.confidence * 100)}%` }} /></span> {Math.round(inc.confidence * 100)}%</dd>
        <dt>MITRE ATT&amp;CK</dt><dd className="mono">{inc.mitre || "none"}</dd>
        <dt>Source</dt><dd className="mono">{inc.source || "unknown"}</dd>
        <dt>First seen</dt><dd>{new Date(inc.first_seen).toLocaleString()}</dd>
        <dt>Last seen</dt><dd>{new Date(inc.last_seen).toLocaleString()}</dd>
        <dt>Analysis by</dt><dd>{inc.analysis_source === "llm" ? `AI agent (${inc.evidence?.agent?.model})` : "Detection rules"}</dd>
      </dl>
      <h3>What happened</h3><p>{inc.explanation}</p>
      <h3>Recommended action</h3><p>{inc.recommended_action}</p>
      {evidence.length > 0 && (<><h3>Evidence</h3>
        <dl className="facts">{evidence.map(([k, v]) => (<Fragment key={k}><dt>{k.replaceAll("_", " ")}</dt>
          <dd className="mono">{Array.isArray(v) ? v.join(", ") : String(v)}</dd></Fragment>))}</dl></>)}
      <div className="analyze">
        <button className="primary" disabled={analyzing} onClick={() => onAnalyze(inc.id)}>
          {analyzing ? "Analyzing (up to a minute)..." : "Analyze with AI"}
        </button>
        {note && <p className="muted">{note}</p>}
      </div>
      <h3>Status</h3>
      <div className="statuses">
        {Object.entries(STATUSES).map(([k, label]) => (
          <button key={k} className={inc.status === k ? "on" : ""} onClick={() => onStatus(inc.id, k)}>{label}</button>
        ))}
      </div>
      <h3>Events ({inc.events?.length ?? 0})</h3>
      <div className="scroll"><table className="mini"><thead><tr><th>Time</th><th>ID</th><th>User</th><th>IP</th></tr></thead>
        <tbody>{(inc.events || []).map((e) => (<tr key={e.record_number}>
          <td>{new Date(e.time_created).toLocaleTimeString()}</td><td className="mono">{e.event_id}</td>
          <td>{e.user || "-"}</td><td className="mono">{e.source_ip || "-"}</td></tr>))}</tbody></table></div>
    </aside>
  );
}

export default function App() {
  const [stats, setStats] = useState(null);
  const [incidents, setIncidents] = useState([]);
  const [selectedId, setSelectedId] = useState(null);
  const [detail, setDetail] = useState(null);
  const [severity, setSeverity] = useState("");
  const [search, setSearch] = useState("");
  const [online, setOnline] = useState(true);
  const [tick, setTick] = useState(0);
  const [busy, setBusy] = useState(false);
  const [analyzing, setAnalyzing] = useState(false);
  const [note, setNote] = useState("");

  const load = useCallback(async () => {
    try {
      const params = {};
      if (severity) params.severity = severity;
      if (search) params.q = search;
      const [s, list] = await Promise.all([api.stats(), api.incidents(params)]);
      setStats(s); setIncidents(list); setOnline(true);
      setSelectedId((prev) => prev ?? list[0]?.id ?? null);
      setTick((t) => t + 1);
    } catch { setOnline(false); }
  }, [severity, search]);

  useEffect(() => { load(); const t = setInterval(load, 10000); return () => clearInterval(t); }, [load]);

  useEffect(() => {
    if (selectedId == null) { setDetail(null); return; }
    api.incident(selectedId).then(setDetail).catch(() => {});
  }, [selectedId, tick]);

  const changeStatus = async (id, status) => { setDetail(await api.setStatus(id, status)); load(); };
  const analyze = async (id) => {
    setAnalyzing(true); setNote("");
    try {
      const r = await api.analyze(id);
      if (r.incident) setDetail(r.incident);
      if (!r.ok) setNote(`AI analysis failed, rule-based text kept: ${r.error}`);
      await load();
    } catch (e) { setNote(`Could not reach the AI agent: ${e.message}`); }
    finally { setAnalyzing(false); }
  };
  const simulate = async () => { setBusy(true); try { await api.simulate(); await load(); } finally { setBusy(false); } };

  const stale = online && stats?.last_event_time && Date.now() - new Date(stats.last_event_time) > 3600e3;

  return (
    <div className="app">
      <header>
        <div><h1>Sentinel AI</h1><p className="muted">Windows security triage</p></div>
        <div className="head-actions">
          <span className={`pill ${!online ? "down" : stale ? "warn" : "up"}`}>
            {!online ? "Backend offline" : stale ? `No new events · last ${ago(stats?.last_event_time)}` : `Receiving events · last ${ago(stats?.last_event_time)}`}
          </span>
          <button className="primary" onClick={simulate} disabled={busy || !online}>{busy ? "Loading..." : "Simulate attack"}</button>
        </div>
      </header>

      {!online && <div className="banner">Cannot reach the API. Start it with <code>uvicorn backend.app.api:app --reload --port 8001</code> and check <code>VITE_API_URL</code> in <code>frontend/.env</code>.</div>}

      <SeverityBar stats={stats} active={severity} onPick={setSeverity} />

      <main>
        <section className="panel list">
          <div className="list-head">
            <h2>Incidents</h2>
            <input placeholder="Search threat, IP, user, MITRE id" value={search} onChange={(e) => setSearch(e.target.value)} />
          </div>
          {incidents.length === 0 ? (
            <p className="muted pad">{online ? "No incidents match. Run the collector, or choose Simulate attack to load demo data." : "No data."}</p>
          ) : (
            <div className="scroll"><table>
              <thead><tr><th>Severity</th><th>Threat</th><th>Source</th><th>Events</th><th>Last seen</th><th>Status</th></tr></thead>
              <tbody>{incidents.map((i) => (
                <tr key={i.id} className={`row row-${i.severity.toLowerCase()} ${i.id === selectedId ? "sel" : ""}`}
                    tabIndex={0} onClick={() => setSelectedId(i.id)}
                    onKeyDown={(e) => e.key === "Enter" && setSelectedId(i.id)}>
                  <td><Sev s={i.severity} /></td><td>{i.threat_type}</td><td className="mono">{i.source}</td>
                  <td>{i.event_count}</td><td>{ago(i.last_seen)}</td><td>{STATUSES[i.status] || i.status}</td>
                </tr>))}</tbody></table></div>
          )}
        </section>
        <Detail inc={detail} onStatus={changeStatus} onAnalyze={analyze} analyzing={analyzing} note={note} />
      </main>
    </div>
  );
}
