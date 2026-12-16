"use strict";

const byId = (id) => document.getElementById(id);
const form = byId("run");
let busy = false;
let revision = 0;
const logScope = byId("log-scope");
const logFilter = byId("log-filter");
let livePaths = [];

function updateLogFilter() {
  const clauses = ['nids_source:"university-nids"'];
  if (logScope.value === "alerts") clauses.push('nids.action:"alert"');
  if (logScope.value === "run" && livePaths.length) {
    clauses.push(`nids.path.keyword: (${livePaths.map((path) => JSON.stringify(path)).join(" OR ")})`);
  }
  const query = clauses.join(" AND ");
  if (logFilter.value !== query) {
    logFilter.value = query;
    byId("copy-status").textContent = "";
  }
}

logScope.addEventListener("change", updateLogFilter);
byId("copy-filter").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(logFilter.value);
    byId("copy-status").textContent = "Copied";
  } catch {
    logFilter.focus();
    logFilter.select();
    byId("copy-status").textContent = "Filter selected. Use your keyboard to copy it.";
  }
});

async function api(path, data) {
  const options = data === undefined ? {} : {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify(data),
  };
  const response = await fetch(path, options);
  const result = await response.json();
  if (!response.ok) throw new Error(result.error);
  return result;
}

function render(run) {
  livePaths = run.rows.filter((row) => row.sent && row.path).map((row) => row.path);
  logScope.options[2].disabled = !livePaths.length;
  if (!livePaths.length && logScope.value === "run") logScope.value = "all";
  updateLogFilter();
  const running = run.status === "running";
  byId("start").disabled = running || busy;
  byId("stop").disabled = !running || busy;
  byId("setup").disabled = running || busy;
  byId("choices").disabled = running || busy;
  form.elements.count.disabled = running || busy;
  form.elements.duration.disabled = running || busy || !form.elements.namedItem("http").checked;
  const status = run.status[0].toUpperCase() + run.status.slice(1);
  byId("status").textContent = run.run_id ? `${status} · run ${run.run_id}` : status;
  const history = byId("rows");
  const openPreviews = new Set([...history.querySelectorAll("details[open]")].map((item) => item.dataset.path));
  const rows = document.createDocumentFragment();
  for (const item of run.rows) {
    const row = document.createElement("tr");
    rows.append(row);
    const request = row.insertCell();
    const response = row.insertCell();
    request.textContent = `${item.method} ${item.target}`;
    if (item.event_label) request.append(` · Synthetic SQL · ${item.event_label} · ${item.path}`);
    const res = item.response;
    if (!res) {
      response.textContent = "Sent · awaiting response";
      continue;
    }
    const status = res.status === null ? (item.sent ? "No HTTP response" : "Send failed") : `HTTP ${res.status}`;
    const size = res.truncated ? `≥ ${res.bytes_read} B` : `${res.bytes_read} B`;
    response.textContent = [status, `${res.latency_ms} ms`, size, res.content_type, res.error].filter(Boolean).join(" · ");
    if (res.preview) {
      const details = document.createElement("details");
      details.dataset.path = item.path;
      details.open = openPreviews.has(item.path);
      const summary = document.createElement("summary");
      summary.textContent = "Response preview";
      const preview = document.createElement("pre");
      preview.textContent = res.preview;
      details.append(summary, preview);
      response.append(details);
    }
  }
  history.replaceChildren(rows);
}

let lastSnapshot;
function update(run) {
  const snapshot = JSON.stringify(run);
  if (snapshot === lastSnapshot) return;
  lastSnapshot = snapshot;
  render(run);
}

async function refresh() {
  const current = revision;
  try {
    const run = await api("/api/live");
    if (!busy && current === revision) update(run);
  } catch (error) {
    if (!busy && current === revision) byId("error").textContent = error.message;
  } finally {
    setTimeout(refresh, 300);
  }
}

async function act(path, data) {
  busy = true;
  revision += 1;
  byId("start").disabled = true;
  byId("stop").disabled = true;
  byId("error").textContent = "";
  try {
    const run = await api(path, data);
    busy = false;
    lastSnapshot = undefined;
    update(run);
  } catch (error) {
    byId("error").textContent = error.message;
    busy = false;
    lastSnapshot = undefined;
  }
}

form.addEventListener("submit", (event) => {
  event.preventDefault();
  if (busy) return;
  const data = new FormData(form);
  const scenarios = [...byId("scenarios").querySelectorAll(":checked")].map((input) => input.name);
  act("/api/live", {
    target: data.get("target"),
    scenarios,
    sql_types: [...byId("sql-types").querySelectorAll(":checked")].map((input) => input.name),
    count: Number(data.get("count")),
    duration: data.get("duration") ? Number(data.get("duration")) : null,
  });
});
byId("stop").addEventListener("click", () => act("/api/live/stop", {}));

async function init() {
  const config = await api("/api/config");
  form.elements.target.value = config.target || "";
  for (const [name, title] of Object.entries(config.scenarios)) {
    const label = document.createElement("label");
    label.className = "toggle";
    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    checkbox.name = name;
    checkbox.checked = name === "http";
    label.append(checkbox, title);
    byId("scenarios").append(label);
  }
  const http = form.elements.namedItem("http");
  const sql = form.elements.namedItem("sql");
  const categoryControls = byId("sql-types");
  for (const [name, title] of Object.entries(config.sql_types)) {
    const label = document.createElement("label");
    label.className = "toggle";
    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    checkbox.name = name;
    checkbox.checked = name === "error-based";
    label.append(checkbox, title);
    categoryControls.append(label);
  }
  byId("intake-status").textContent = config.intake
    ? `Logstash intake · ${config.intake} · synthetic alerts only`
    : "Start the console with --intake-origin to enable sending.";
  function syncSqlOptions() {
    byId("sql-options").hidden = !sql.checked;
    const minimum = sql.checked ? Math.max(1, categoryControls.querySelectorAll(":checked").length) : 1;
    form.elements.count.min = minimum;
    if (form.elements.count.valueAsNumber < minimum) form.elements.count.value = minimum;
  }
  sql.addEventListener("change", syncSqlOptions);
  categoryControls.addEventListener("change", syncSqlOptions);
  http.addEventListener("change", () => {
    form.elements.duration.disabled = !http.checked;
    form.elements.target.required = http.checked;
  });
  form.elements.target.required = true;
  await refresh();
}

init().catch((error) => { byId("error").textContent = error.message; });
