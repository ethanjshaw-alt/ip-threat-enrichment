// Dashboard for the IP Threat Enrichment API.
// Everything is rendered with textContent / DOM APIs (never innerHTML), so data from
// AbuseIPDB or analyst notes can't inject HTML or scripts into the page.
"use strict";

const TIER_ICONS = { Critical: "▲", High: "◆", Medium: "●", Low: "✓" };
const STATUSES = ["new", "investigating", "blocked", "cleared"];

const $ = (id) => document.getElementById(id);

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (key === "className") node.className = value;
    else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, value);
  }
  for (const child of children) {
    if (child === null || child === undefined) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

/** Call the API; throws Error(message) using the API's consistent error format. */
async function api(path, options = {}) {
  const response = await fetch(path, options);
  if (response.status === 204) return null;
  let body = null;
  try { body = await response.json(); } catch { /* non-JSON body */ }
  if (!response.ok) {
    const message = body && body.error ? body.error.message : `Request failed (HTTP ${response.status})`;
    throw new Error(message);
  }
  return body;
}

function showMessage(text, kind = "ok") {
  const box = $("message");
  box.className = kind;
  box.textContent = text;
}

function tierBadge(tier) {
  if (!tier) return el("span", { className: "badge tier-none", title: "Not yet scored" }, "– Unscored");
  return el("span", { className: `badge tier-${tier}` },
    el("span", { "aria-hidden": "true" }, TIER_ICONS[tier]), tier);
}

function formatDate(iso) {
  if (!iso) return "–";
  return new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

// --- Stats tiles -------------------------------------------------------------
async function loadStats() {
  const stats = await api("/stats?top=1");
  $("stat-total").textContent = stats.total_entries;
  for (const tier of ["Critical", "High", "Medium", "Low"]) $(`stat-${tier}`).textContent = stats.by_tier[tier];
  $("stat-blocked").textContent = stats.by_status.blocked;
}

// --- Table -------------------------------------------------------------------
function filterQuery() {
  const params = new URLSearchParams();
  const form = new FormData($("filters"));
  for (const [key, value] of form.entries()) if (value !== "") params.set(key, value);
  params.set("order", params.get("sort_by") === "ip_address" ? "asc" : "desc");
  params.set("limit", "500");
  return params.toString();
}

function detailsRow(entry) {
  const reasons = el("ul", {}, ...entry.risk_reasons.map((r) => el("li", {}, r)));
  return el("tr", { className: "details", hidden: "" },
    el("td", { colspan: "10" },
      el("strong", {}, "Why this score: "),
      entry.risk_reasons.length ? reasons : el("span", { className: "muted" }, " not scored yet - click Refresh."),
      el("div", {},
        el("strong", {}, "Notes: "), entry.notes || el("span", { className: "muted" }, "none"),
        el("span", { className: "muted" },
          ` · Source: ${entry.source} · Domain: ${entry.domain || "–"} · Usage: ${entry.usage_type || "–"}` +
          ` · Distinct reporters: ${entry.num_distinct_users ?? "–"} · Last reported: ${formatDate(entry.last_reported_at)}` +
          ` · Added: ${formatDate(entry.created_at)}`))));
}

function statusSelect(entry) {
  const select = el("select", { "aria-label": `Status of ${entry.ip_address}` },
    ...STATUSES.map((s) => {
      const option = el("option", { value: s }, s);
      if (s === entry.status) option.selected = true;
      return option;
    }));
  select.addEventListener("click", (e) => e.stopPropagation());
  select.addEventListener("change", async () => {
    try {
      await api(`/ips/${entry.id}`, {
        method: "PATCH", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: select.value }),
      });
      showMessage(`${entry.ip_address} marked as ${select.value}.`);
      refreshAll();
    } catch (err) { showMessage(err.message, "error"); }
  });
  return select;
}

function actionButtons(entry) {
  const refresh = el("button", { className: "small", type: "button", title: "Re-run enrichment (skips cache)" }, "Refresh");
  refresh.addEventListener("click", async (e) => {
    e.stopPropagation();
    refresh.disabled = true;
    try {
      const updated = await api(`/ips/${entry.id}/refresh`, { method: "POST" });
      showMessage(`${updated.ip_address} refreshed: ${updated.risk_tier} (${updated.risk_score}).`);
      refreshAll();
    } catch (err) { showMessage(err.message, "error"); refresh.disabled = false; }
  });
  const remove = el("button", { className: "small danger", type: "button" }, "Delete");
  remove.addEventListener("click", async (e) => {
    e.stopPropagation();
    if (!confirm(`Remove ${entry.ip_address} from the watchlist?`)) return;
    try {
      await api(`/ips/${entry.id}`, { method: "DELETE" });
      showMessage(`${entry.ip_address} removed.`);
      refreshAll();
    } catch (err) { showMessage(err.message, "error"); }
  });
  return el("span", { className: "row" }, refresh, remove);
}

async function loadTable() {
  const page = await api(`/ips?${filterQuery()}`);
  const tbody = $("rows");
  tbody.replaceChildren();
  $("empty").hidden = page.items.length > 0;
  for (const entry of page.items) {
    const details = detailsRow(entry);
    const row = el("tr", { className: `entry tier-${entry.risk_tier || "none"}`, tabindex: "0" },
      el("td", {}, entry.ip_address, entry.is_tor ? el("span", { className: "tag", title: "Tor exit node" }, "Tor") : null),
      el("td", {}, tierBadge(entry.risk_tier)),
      el("td", { className: "num" }, entry.risk_score ?? "–"),
      el("td", {}, statusSelect(entry)),
      el("td", {}, entry.country_code || "–"),
      el("td", { className: "isp", title: entry.isp || "" }, entry.isp || "–"),
      el("td", { className: "num" }, entry.total_reports ?? "–"),
      el("td", {}, ...entry.tags.map((t) => el("span", { className: "tag" }, t))),
      el("td", {}, formatDate(entry.last_checked_at)),
      el("td", {}, actionButtons(entry)));
    const toggle = () => { details.hidden = !details.hidden; };
    row.addEventListener("click", toggle);
    row.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggle(); } });
    tbody.append(row, details);
  }
}

async function refreshAll() {
  try { await Promise.all([loadStats(), loadTable()]); }
  catch (err) { showMessage(err.message, "error"); }
}

// --- Forms -------------------------------------------------------------------
async function onAdd(event) {
  event.preventDefault();
  const button = event.submitter;
  const ip = $("add-ip").value.trim();
  const tags = $("add-tags").value.split(",").map((t) => t.trim()).filter(Boolean);
  button.disabled = true;
  try {
    const entry = await api("/ips", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ip_address: ip, tags }),
    });
    showMessage(`Added ${entry.ip_address}: ${entry.risk_tier} risk (score ${entry.risk_score}).`);
    $("add-form").reset();
    refreshAll();
  } catch (err) {
    showMessage(err.message, "error");
  } finally {
    button.disabled = false;
  }
}

async function onUpload(event) {
  event.preventDefault();
  const button = event.submitter;
  const data = new FormData($("upload-form"));
  button.disabled = true;
  showMessage("Importing…");
  try {
    const result = await api("/import/log", { method: "POST", body: data });
    const s = result.summary;
    showMessage(
      `Imported ${result.filename || "file"}: ${result.unique_ips_found} IPs found, ${s.added} added, ` +
      `${s.already_exists} already listed, ${s.rejected} skipped (private/invalid)` +
      (s.enrichment_failed ? `, ${s.enrichment_failed} not yet scored` : "") + ".");
    $("upload-form").reset();
    refreshAll();
  } catch (err) {
    showMessage(err.message, "error");
  } finally {
    button.disabled = false;
  }
}

document.addEventListener("DOMContentLoaded", () => {
  $("add-form").addEventListener("submit", onAdd);
  $("upload-form").addEventListener("submit", onUpload);
  $("filters").addEventListener("change", loadTable);
  $("filters").addEventListener("submit", (e) => { e.preventDefault(); loadTable(); });
  $("reset-filters").addEventListener("click", () => { $("filters").reset(); loadTable(); });
  refreshAll();
});
