const API_BASE = process.env.REACT_APP_API_URL || "http://localhost:8080";

export async function apiRequest(path, {token, body, method, signal} = {}) {
  const headers = token ? {Authorization: `Bearer ${token}`} : {};
  if (body && !(body instanceof URLSearchParams)) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(body);
  }
  const response = await fetch(`${API_BASE}${path}`, {headers, body, method, signal});
  if (!response.ok) {
    const error = await response.json().catch(() => null);
    const message = typeof error?.detail === "string" ? error.detail : `Request failed (${response.status})`;
    throw new Error(message);
  }
  if (response.status === 204) return null;
  return response.json();
}

export async function streamAlert(alertId, token, onEvent, signal) {
  const response = await fetch(`${API_BASE}/stream/${encodeURIComponent(alertId)}`, {
    headers: {Authorization: `Bearer ${token}`},
    signal,
  });
  if (!response.ok || !response.body) throw new Error("Could not open the agent stream.");

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let pending = "";
  try {
    while (true) {
      const {value, done} = await reader.read();
      if (done) throw new Error("The agent stream ended before completion.");
      pending += decoder.decode(value, {stream: true});
      const blocks = pending.split(/\r?\n\r?\n/);
      pending = blocks.pop();
      for (const block of blocks) {
        const lines = block.split(/\r?\n/);
        const data = lines.filter(line => line.startsWith("data:")).map(line => line.slice(5).trimStart());
        if (!data.length) continue;
        const event = JSON.parse(data.join("\n"));
        const type = lines.find(line => line.startsWith("event:"))?.slice(6).trim();
        if (type === "done") return;
        if (type === "error" || type === "timeout") {
          throw new Error(event.message || "The agent stream timed out.");
        }
        if (type === "agent_step") onEvent(event);
      }
    }
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}
