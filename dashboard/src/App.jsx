import {useCallback, useEffect, useRef, useState} from "react";
import {apiRequest, streamAlert} from "./api";
import "./dashboard.css";

const percent = value => value == null ? "—" : `${Math.round(value * 100)}%`;

function IncidentTable({incidents, onSelect}) {
  if (!incidents.length) return <p className="empty">No incidents yet.</p>;
  return <div className="table-scroll">
    <table>
      <thead><tr>
        <th>Incident</th><th>Decision</th><th>Severity</th><th>Confidence</th><th>Exposure</th><th>Status</th>
      </tr></thead>
      <tbody>{incidents.map(incident => <tr key={incident.alert_id}>
        <td>
          <button className="incident-link" onClick={() => onSelect(incident.alert_id)}>
            {incident.threat_category}
          </button>
          <small>{incident.alert_id}</small>
        </td>
        <td><span className={`badge ${incident.decision.toLowerCase()}`}>{incident.decision}</span></td>
        <td>{percent(incident.severity_score)}</td>
        <td>{percent(incident.confidence_score)}</td>
        <td>{percent(incident.exposure_score)}</td>
        <td>{incident.status}</td>
      </tr>)}</tbody>
    </table>
  </div>;
}

export default function ASOCDashboard() {
  const [session, setSession] = useState(null);
  const [tab, setTab] = useState("Incidents");
  const [incidents, setIncidents] = useState([]);
  const [lessons, setLessons] = useState([]);
  const [selected, setSelected] = useState(null);
  const [steps, setSteps] = useState([]);
  const [streaming, setStreaming] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const activeStream = useRef(null);
  const token = session?.access_token;
  const request = useCallback((path, options) => apiRequest(path, {token, ...options}), [token]);

  const loadIncidents = useCallback(async signal => {
    setIncidents(await request("/incidents?limit=100", {signal}));
  }, [request]);

  useEffect(() => {
    if (!token) return;
    const controller = new AbortController();
    const refresh = () => loadIncidents(controller.signal).catch(err => {
      if (!controller.signal.aborted) setError(err.message);
    });
    refresh();
    const interval = setInterval(refresh, 10000);
    return () => {
      clearInterval(interval);
      controller.abort();
      activeStream.current?.abort();
    };
  }, [token, loadIncidents]);

  useEffect(() => {
    if (!token || tab !== "Lessons") return;
    const controller = new AbortController();
    request("/lessons", {signal: controller.signal}).then(setLessons).catch(err => {
      if (!controller.signal.aborted) setError(err.message);
    });
    return () => controller.abort();
  }, [token, tab, request]);

  async function submit(event, action) {
    event.preventDefault();
    const form = event.currentTarget;
    const values = Object.fromEntries(new FormData(form));
    setBusy(true);
    setError("");
    setMessage("");
    try {
      await action(values);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function follow(alertId, initialIncident = null) {
    activeStream.current?.abort();
    const controller = new AbortController();
    activeStream.current = controller;
    setSelected(initialIncident || {alert_id: alertId});
    setSteps([]);
    setStreaming(true);
    setError("");
    setTab("Agent activity");
    try {
      await streamAlert(alertId, token, event => {
        setSteps(previous => [...previous, event]);
        setSelected(previous => ({
          ...previous,
          ...Object.fromEntries(Object.entries(event.state || {}).filter(([, value]) => value != null)),
        }));
      }, controller.signal);
    } catch (err) {
      if (!controller.signal.aborted) setError(err.message);
    } finally {
      if (!controller.signal.aborted) {
        setStreaming(false);
        request(`/incidents/${encodeURIComponent(alertId)}`, {signal: controller.signal})
          .then(setSelected).catch(() => {});
        loadIncidents(controller.signal).catch(() => {});
      }
    }
  }

  async function logout() {
    try {
      await request("/auth/logout", {method: "POST", body: {refresh_token: session.refresh_token}});
    } catch (err) {
      setError(err.message);
    } finally {
      setSession(null);
      setIncidents([]);
      setLessons([]);
      setSteps([]);
      setSelected(null);
      setStreaming(false);
      setTab("Incidents");
    }
  }

  return <div className="dashboard">
    <header>
      <div><strong>ASOC</strong><span>Security Operations</span></div>
      {session && <button onClick={logout}>Sign out</button>}
    </header>
    <main>
      {error && <p className="notification error" role="alert">{error}</p>}
      {message && <p className="notification" role="status">{message}</p>}
      {!session ? <section className="panel login">
        <h1>Sign in</h1>
        <form onSubmit={event => submit(event, async values => {
          const next = await apiRequest("/auth/login", {method: "POST", body: new URLSearchParams(values)});
          setSession(next);
        })}>
          <label>Username<input name="username" autoComplete="username" required /></label>
          <label>Password<input name="password" type="password" autoComplete="current-password" required /></label>
          <button className="primary" disabled={busy}>Sign in</button>
        </form>
      </section> : <>
        <nav aria-label="Dashboard">
          {["Incidents", "Agent activity", "Lessons"].map(name =>
            <button key={name} aria-current={tab === name ? "page" : undefined} onClick={() => {
              setError("");
              setMessage("");
              setTab(name);
            }}>{name}</button>
          )}
        </nav>

        {tab === "Incidents" && <div className="layout">
          <section className="panel">
            <div className="section-heading"><h1>Recent incidents</h1><span>{incidents.length} loaded</span></div>
            <IncidentTable incidents={incidents} onSelect={id => follow(id, incidents.find(row => row.alert_id === id))} />
          </section>
          {session.role !== "READONLY" && <section className="panel">
            <h2>Submit an alert</h2>
            <form onSubmit={event => submit(event, async values => {
              const body = Object.fromEntries(Object.entries(values).filter(([, value]) => value.trim()));
              const alert = await request("/alerts", {method: "POST", body});
              follow(alert.alert_id);
            })}>
              <label>Log<textarea name="raw_log" rows={6} maxLength={65536} required /></label>
              <label>Source IP<input name="src_ip" /></label>
              <label>Destination IP<input name="dst_ip" /></label>
              <label>Host<input name="host_id" /></label>
              <button className="primary" disabled={busy}>Submit alert</button>
            </form>
          </section>}
        </div>}

        {tab === "Agent activity" && <section className="panel">
          <div className="section-heading"><h1>Agent activity</h1>{streaming && <span role="status">Receiving updates</span>}</div>
          {!selected ? <p className="empty">Select an incident to see its activity.</p> : <>
            <p className="incident-id">{selected.alert_id}</p>
            <dl className="snapshot">
              <div><dt>Category</dt><dd>{selected.threat_category || "Pending"}</dd></div>
              <div><dt>Decision</dt><dd>{selected.decision || "Pending"}</dd></div>
              <div><dt>Confidence</dt><dd>{percent(selected.confidence_score)}</dd></div>
              <div><dt>Exposure</dt><dd>{percent(selected.exposure_score)}</dd></div>
            </dl>
            {selected.escalation_reason && <p>{selected.escalation_reason}</p>}
            {steps.length > 0 && <ol className="activity">{steps.map((step, index) => <li key={index}>
              <strong>{step.node.replaceAll("_", " ")}</strong>
              <time dateTime={step.timestamp}>{new Date(step.timestamp).toLocaleTimeString()}</time>
            </li>)}</ol>}
            {!streaming && selected.status && session.role !== "READONLY" && <form onSubmit={event => submit(event, async values => {
              await request(`/incidents/${encodeURIComponent(selected.alert_id)}/outcome`, {method: "POST", body: values});
              setMessage("Outcome recorded.");
              setSelected(await request(`/incidents/${encodeURIComponent(selected.alert_id)}`));
            })}>
              <label>Confirmed outcome<select name="confirmed_outcome" required defaultValue="">
                <option value="" disabled>Select an outcome</option>
                <option value="TRUE_POSITIVE">True positive</option>
                <option value="FALSE_POSITIVE">False positive</option>
                <option value="FALSE_NEGATIVE">False negative</option>
              </select></label>
              <label>Analyst notes<textarea name="annotation" rows={2} /></label>
              <button className="primary" disabled={busy}>Record outcome</button>
            </form>}
          </>}
        </section>}

        {tab === "Lessons" && <section className="panel">
          <div className="section-heading"><h1>Lessons</h1><span>{lessons.length} loaded</span></div>
          <form className="search" onSubmit={event => submit(event, async ({query}) => {
            setLessons(await request(query.trim() ? `/lessons/search?q=${encodeURIComponent(query)}` : "/lessons"));
          })}>
            <input name="query" aria-label="Search lessons" placeholder="Search lessons" />
            <button disabled={busy}>Search</button>
          </form>
          {!lessons.length && <p className="empty">No lessons found.</p>}
          <ul className="lessons">{lessons.map(lesson => <li key={lesson.id}>
            <strong>{lesson.category}</strong><small>{lesson.source}</small><p>{lesson.text}</p>
          </li>)}</ul>
        </section>}
      </>}
    </main>
  </div>;
}
