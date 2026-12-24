"use strict";
const token = decodeURIComponent(location.hash.slice(1));
const byId = id => document.getElementById(id);
let candidates = [];
let selectedId = null;

function node(tag, text, className) {
  const item = document.createElement(tag);
  if (text !== undefined) item.textContent = text;
  if (className) item.className = className;
  return item;
}
function message(text) { byId("message").textContent = text || ""; }
async function api(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: {"Authorization": "Bearer " + token,
      ...(options.body ? {"Content-Type": "application/json"} : {})}
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || "Request failed");
  return data;
}
function setMetrics(report) {
  const coverage = Math.round(report.coverage_fraction * 100);
  byId("coverage").textContent = coverage + "%";
  byId("coverage-detail").textContent = `${report.tested_surfaces} / ${report.surfaces} surfaces tested`;
  byId("coverage-fill").style.width = coverage + "%";
  byId("requests").textContent = report.target_requests;
  byId("checks").textContent = `${report.checks} checks performed`;
  const labels = report.candidates || {};
  const total = Object.values(labels).reduce((sum, count) => sum + count, 0);
  byId("candidates-count").textContent = total;
  byId("reviewed").textContent = `${labels.confirmed || 0} confirmed · ${labels.unreviewed || 0} unreviewed`;
  byId("callbacks").textContent = report.callbacks.observed || 0;
  byId("callback-detail").textContent = `${report.callbacks.pending || 0} pending callbacks`;
  renderRows("untested", report.untested, row => [
    `${row.method} ${row.path}${row.parameter ? " · " + row.parameter : ""}`,
    row.role || "unknown"]);
}
function renderRows(containerId, values, mapping) {
  const parent = byId(containerId); parent.replaceChildren();
  if (!values.length) { parent.append(node("div", "Nothing to show yet.", "empty")); return; }
  for (const value of values) {
    const row = node("div", undefined, "row");
    for (const text of mapping(value)) row.append(node("span", String(text)));
    parent.append(row);
  }
}
function renderCandidates() {
  const parent = byId("candidate-list"); parent.replaceChildren();
  const filter = byId("review-filter").value;
  const visible = candidates.filter(item => filter === "all" || item.review === filter);
  if (!visible.length) { parent.append(node("div", "No candidates in this view.", "empty")); return; }
  for (const item of visible) {
    const button = node("button", undefined,
      "candidate" + (item.id === selectedId ? " selected" : ""));
    button.type = "button";
    const text = node("span");
    text.append(node("strong", `#${item.id} · ${item.class}`));
    text.append(node("small", `${item.method || "?"} ${item.path || "?"} · ${item.role || "unknown"}`));
    button.append(text, node("span", item.review, "badge " + item.review));
    button.addEventListener("click", () => selectCandidate(item.id));
    parent.append(button);
  }
}
async function selectCandidate(id) {
  selectedId = id; renderCandidates();
  const item = candidates.find(value => value.id === id);
  if (!item) return;
  byId("detail-title").textContent = `#${id} · ${item.class}`;
  byId("detail-meta").textContent =
    `${item.method || "?"} ${item.origin || ""}${item.path || ""} · ` +
    `Role: ${item.role || "unknown"} · Review: ${item.review}`;
  const actions = byId("review-actions"); actions.replaceChildren();
  for (const label of ["confirmed", "rejected", "inconclusive"]) {
    const button = node("button", label[0].toUpperCase() + label.slice(1));
    button.type = "button";
    button.addEventListener("click", async () => {
      try {
        await api(`/api/candidates/${id}/review`, {
          method: "POST", body: JSON.stringify({label})});
        message(`Candidate #${id} marked ${label}.`);
        await refresh(id);
      } catch (error) { message(error.message); }
    });
    actions.append(button);
  }
  const evidence = byId("evidence"); evidence.hidden = true; evidence.textContent = "";
  if (item.has_evidence) {
    try {
      const packageData = await api(`/api/candidates/${id}/evidence`);
      if (selectedId === id) {
        evidence.textContent = JSON.stringify(packageData, null, 2);
        evidence.hidden = false;
      }
    } catch (error) { message(error.message); }
  }
}
async function refresh(keepId = selectedId) {
  if (!token) { message("Open the dashboard URL printed by dashboard.py, including its token fragment."); return; }
  try {
    const [report, items, checks] = await Promise.all([
      api("/api/report"), api("/api/candidates"), api("/api/checks")]);
    setMetrics(report); candidates = items; selectedId = null; renderCandidates();
    renderRows("recent-checks", checks.slice(0, 30), row => [
      `${row.class} · ${row.method || "?"} ${row.path || "?"}`,
      row.outcome]);
    if (keepId && items.some(item => item.id === keepId)) await selectCandidate(keepId);
    else if (items.length) await selectCandidate(items[0].id);
    message("");
  } catch (error) { message(error.message); }
}
byId("refresh").addEventListener("click", () => refresh());
byId("review-filter").addEventListener("change", renderCandidates);
refresh();
