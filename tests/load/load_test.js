import http from "k6/http";
import { check } from "k6";
import { Counter, Rate, Trend } from "k6/metrics";

const base = __ENV.BASE_URL || "http://localhost:8080";
const rps = Number(__ENV.TARGET_RPS || 10);
const duration = __ENV.DURATION || "30s";
const headers = { "Content-Type": "application/json" };
if (__ENV.ACCESS_TOKEN) headers.Authorization = `Bearer ${__ENV.ACCESS_TOKEN}`;

const alertsAccepted = new Counter("alerts_accepted");
const ingestErrors = new Rate("alert_error_rate");
const ingestDuration = new Trend("ingest_duration_ms", true);
const pipelineDuration = new Trend("pipeline_duration_ms", true);
const pipelineErrors = new Rate("pipeline_error_rate");

export const options = {
  scenarios: {
    requests: {
      executor: "constant-arrival-rate",
      rate: rps,
      timeUnit: "1s",
      duration,
      preAllocatedVUs: Number(__ENV.PREALLOCATED_VUS || 20),
      maxVUs: Number(__ENV.MAX_VUS || 100),
      gracefulStop: "15s",
    },
  },
  thresholds: {
    dropped_iterations: ["count==0"],
    alert_error_rate: ["rate<0.01"],
    pipeline_error_rate: ["rate<0.01"],
    ingest_duration_ms: ["p(95)<3000", "p(99)<5000"],
    pipeline_duration_ms: ["p(99)<5000"],
    http_req_failed: ["rate<0.01"],
  },
};

function observePipeline(alert, started) {
  const response = http.get(`${base}${alert.stream_url}`, {
    headers, timeout: "10s", tags: { name: "agent_stream" },
  });
  const complete = check(response, {
    "stream completed": value => value.status === 200 && value.body.includes("event: done"),
  });
  pipelineErrors.add(!complete);
  if (complete) pipelineDuration.add(Date.now() - started);
}

export default function () {
  const scenario = Math.random();
  if (scenario < 0.65) {
    const started = Date.now();
    const response = http.post(`${base}/alerts`, JSON.stringify({
      raw_log: "Synthetic heartbeat from ASOC load benchmark",
      source: "k6_load_test",
      src_ip: "192.0.2.18",
    }), { headers, tags: { name: "ingest" } });
    ingestDuration.add(Date.now() - started);
    const accepted = check(response, {
      "alert accepted": value => value.status === 202 && Boolean(value.json("alert_id")),
    });
    ingestErrors.add(!accepted);
    if (accepted) {
      alertsAccepted.add(1);
      if (scenario < 0.15) observePipeline(response.json(), started);
    }
  } else if (scenario < 0.90) {
    const response = http.get(`${base}/incidents?limit=20`, { headers, tags: { name: "incidents" } });
    check(response, { "incident page returned": value => value.status === 200 && Array.isArray(value.json()) });
  } else {
    const response = http.get(`${base}/health`, { tags: { name: "health" } });
    check(response, { "API alive": value => value.status === 200 });
  }
}
