"use strict";
// CyberFusion console — vanilla JS single-page app over the REST API.
const root = document.getElementById("root");
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmt = (ts) => (ts ? esc(ts.replace("T", " ").slice(0, 16)) : "—");
const time = (ts) => (ts ? esc(ts.slice(11, 19)) : "—");
const pct = (x) => `${Math.round(x * 1000) / 10}%`;
const store = { get: (k) => { try { return sessionStorage.getItem(k); } catch { return null; } },
                set: (k, v) => { try { v == null ? sessionStorage.removeItem(k) : sessionStorage.setItem(k, v); } catch {} } };
let USER = JSON.parse(store.get("cf_user") || "null");

async function api(path, { method = "GET", body, form } = {}) {
  const headers = { Authorization: `Bearer ${store.get("cf_token")}` };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const r = await fetch(path, { method, headers, body: form || (body !== undefined ? JSON.stringify(body) : undefined) });
  if (r.status === 401 && path !== "/api/auth/login") { logout(); throw new Error("Your session ended. Sign in again."); }
  const data = r.headers.get("content-type")?.includes("json") ? await r.json() : null;
  if (!r.ok) {
    const d = data?.detail;
    throw new Error(Array.isArray(d) ? d.map((e) => `${e.loc.slice(1).join(".") || "body"}: ${e.msg}`).join("; ") : d || `Request failed (${r.status})`);
  }
  return data;
}

function logout() { store.set("cf_token", null); store.set("cf_user", null); USER = null; location.hash = "#/login"; }
const can = (...roles) => USER && roles.includes(USER.role);

// ---------- shared pieces ----------
const W = { rule: 0.35, anomaly: 0.25, correlation: 0.2, intel: 0.2 };
const fusion = (c = {}, w = 150) => `<span class="fb" style="width:${w}px" title="Rules ${c.rule ?? 0}, anomaly ${Math.round(c.anomaly ?? 0)}, correlation ${c.correlation ?? 0}, intel ${Math.round(c.intel ?? 0)}">${
  ["rule", "anomaly", "correlation", "intel"].map((k) => `<i style="width:${(W[k] * (c[k] || 0)).toFixed(2)}%"></i>`).join("")}</span>`;
const sev = (s) => `<span class="sev ${esc(s)}">${esc(s.charAt(0) + s.slice(1).toLowerCase())}</span>`;
const STATUS = { NEW: "New", INVESTIGATING: "Investigating", CONTAINED: "Contained", RESOLVED: "Resolved", FALSE_POSITIVE: "False positive" };
const status = (s) => `<span class="st ${esc(s)}">${STATUS[s] || esc(s)}</span>`;
const legend = `<div class="legend"><span><i style="background:#000"></i>Rules</span><span><i style="background:#55585C"></i>Anomaly</span><span><i style="background:#9EA1A5"></i>Correlation</span><span><i style="background:#D3D5D8"></i>Threat intel</span></div>`;
const empty = (title, text) => `<div class="empty"><b>${esc(title)}</b>${text}</div>`;

function incidentRows(list, full = true) {
  return list.map((i) => `<tr class="click" data-go="#/incidents/${i.id}"><td class="dim">#${i.id}</td><td class="b">${esc(i.title)}</td>
    <td><span class="score">${Math.round(i.risk_score)}</span>${fusion(i.components)}</td><td>${sev(i.severity)}</td><td>${status(i.status)}</td>
    ${full ? `<td class="dim">${esc(i.owner || "—")}</td><td class="dim">${fmt(i.updated_at)}</td>` : ""}</tr>`).join("");
}

const NAV = [["Overview", "#/"], ["Events", "#/events"], ["Incidents", "#/incidents"], ["Forensic graph", "#/graph"],
  ["Vulnerabilities", "#/vulns"], ["Identities", "#/identities"], ["Assets", "#/assets"]];
const RESEARCH = [["Ingest & simulate", "#/ingest", ["admin", "researcher"]], ["Evaluation", "#/evaluation", ["admin", "researcher"]],
  ["QuantForensics", "#/pqc", ["admin", "researcher"]]];

function layout(active, title, sub, right, body) {
  const link = ([n, h]) => `<a href="${h}" class="${n === active ? "on" : ""}">${n}</a>`;
  const research = RESEARCH.filter((r) => can(...r[2]));
  root.innerHTML = `<div class="app"><nav aria-label="Main"><div class="brand"><span class="mark" aria-hidden="true"></span>CyberFusion</div>
    ${NAV.map(link).join("")}
    ${research.length ? `<div class="grp">Research</div>${research.map(link).join("")}` : ""}
    ${can("admin") ? `<div class="grp">Administration</div>${link(["Detection rules", "#/rules"])}` : ""}
    <div class="me"><span><b>${esc(USER.username)}</b>${esc(USER.role.charAt(0).toUpperCase() + USER.role.slice(1))}</span><button id="logout">Sign out</button></div></nav>
    <main><div class="top"><div><h1>${esc(title)}</h1><div class="sub">${sub}</div></div><div class="filters" style="margin:0">${right}</div></div>${body}</main></div>`;
  document.getElementById("logout").onclick = logout;
  root.querySelectorAll("[data-go]").forEach((el) => (el.onclick = () => (location.hash = el.dataset.go)));
}

// ---------- pages ----------
function loginPage() {
  root.innerHTML = `<div class="login"><form class="card" id="f"><div class="brand"><span class="mark" aria-hidden="true"></span>CyberFusion</div>
    <h1 style="font-size:22px">Sign in</h1><p class="sub" style="margin:4px 0 26px">Security correlation and investigation console</p>
    <div id="err"></div>
    <div class="field"><label for="u">Username</label><input class="inp" id="u" autocomplete="username" required></div>
    <div class="field"><label for="p">Password</label><input class="inp" id="p" type="password" autocomplete="current-password" required></div>
    <button class="btn" style="width:100%;justify-content:center;height:40px;margin-top:8px">Sign in</button>
    <p class="note">Authorized use only. Every sign-in is recorded in the audit log.<br>Forgot your password? Ask an administrator to reset it.</p></form></div>`;
  const f = document.getElementById("f");
  document.getElementById("u").focus();
  f.onsubmit = async (e) => {
    e.preventDefault();
    f.classList.add("busy");
    try {
      const d = await api("/api/auth/login", { method: "POST", form: new URLSearchParams({ username: f.u.value, password: f.p.value }) });
      store.set("cf_token", d.access_token); store.set("cf_user", JSON.stringify(d.user)); USER = d.user;
      location.hash = "#/";
    } catch (err) {
      document.getElementById("err").innerHTML = `<div class="err-box">${esc(err.message)}</div>`;
      f.classList.remove("busy");
    }
  };
}

async function overview() {
  const d = await api("/api/dashboard");
  const sv = d.by_severity, total = d.open_incidents || 1, h = d.hourly, max = Math.max(1, ...h);
  const pts = h.map((v, i) => `${(i * 720) / 23},${70 - (v / max) * 62}`).join(" L");
  const order = [["CRITICAL", "#000"], ["HIGH", "#55585C"], ["MEDIUM", "#9EA1A5"], ["LOW", "#D3D5D8"]];
  const start = can("admin", "researcher") ? `<a class="btn" href="#/ingest">Run a simulation</a>` : "Ask a researcher or administrator to load events.";
  layout("Overview", "Overview", d.latest_event ? `Security posture for the 24 hours up to ${fmt(d.latest_event)} UTC` : "No telemetry yet", "",
    d.events_total === 0 ? `<div class="panel">${empty("No events yet", `<p style="margin-bottom:16px">Run a simulation or ingest events to see incidents here.</p>${start}`)}</div>` : `
    <div class="stats"><div><b>${d.events_24h.toLocaleString()}</b><span>Events in the last 24 hours</span></div><div><b>${d.open_incidents}</b><span>Open incidents</span></div>
      <div><b>${sv.CRITICAL || 0}</b><span>Critical incidents</span></div><div><b>${d.exposed_kev_assets}</b><span>Exposed assets with KEV entries</span></div></div>
    <div class="row" style="margin-bottom:20px"><div class="panel" style="flex:1.6 1 420px"><div class="ph"><h2>Event volume</h2><span>Per hour, ${d.events_total.toLocaleString()} events stored</span></div>
      <svg width="100%" height="150" viewBox="0 0 720 72" preserveAspectRatio="none" style="display:block;padding:14px 18px 10px" role="img" aria-label="Events per hour">
      <path d="M${pts} L720,72 L0,72Z" fill="#EDEEF0"/><path d="M${pts}" fill="none" stroke="#000" stroke-width="1.4" vector-effect="non-scaling-stroke"/></svg></div>
      <div class="panel"><div class="ph"><h2>Open incidents by severity</h2><span>${d.open_incidents} open</span></div><div class="pad">
      <div style="display:flex;height:14px;border-radius:3px;overflow:hidden;margin:6px 0 18px;background:var(--soft)">${order.map(([k, c]) => `<i style="width:${((sv[k] || 0) / total) * 100}%;background:${c}"></i>`).join("")}</div>
      <dl class="kv">${order.map(([k]) => `<dt>${k.charAt(0) + k.slice(1).toLowerCase()}</dt><dd>${sv[k] || 0}</dd>`).join("")}</dl></div></div></div>
    <div class="panel"><div class="ph"><h2>Highest-risk open incidents</h2><span>Fusion bar: rules, anomaly, correlation, threat intel</span></div>
      ${d.top.length ? `<div class="scroll"><table><tr><th>ID</th><th>Incident</th><th>Risk</th><th>Severity</th><th>Status</th></tr>${incidentRows(d.top, false)}</table></div>` : empty("No open incidents", "Nothing currently crosses the risk threshold.")}</div>`);
}

async function events() {
  const p = new URLSearchParams(location.hash.split("?")[1] || "");
  const d = await api(`/api/events?${p}&limit=200`);
  const sel = (name, opts) => `<select class="inp" name="${name}" aria-label="${name}"><option value="">${opts[0]}</option>${opts.slice(1).map((o) => `<option ${p.get(name) === o ? "selected" : ""}>${o}</option>`).join("")}</select>`;
  layout("Events", "Events", `Normalized telemetry from all sources. Showing ${d.items.length} of ${d.total.toLocaleString()}.`, "",
    `<form class="filters" id="ff"><input class="inp" name="q" placeholder="Search actor, device, IP or resource" value="${esc(p.get("q"))}" style="width:320px" aria-label="Search">
      ${sel("event_type", ["All types", "auth", "network", "endpoint", "application", "vulnerability"])}${sel("status", ["All statuses", "success", "failure"])}
      <select class="inp" name="min_risk" aria-label="Minimum risk"><option value="0">Any risk</option>${[20, 40, 60].map((v) => `<option value="${v}" ${p.get("min_risk") == v ? "selected" : ""}>Risk ${v} or more</option>`).join("")}</select>
      <button class="btn ghost">Apply</button></form>
    <div class="panel">${d.items.length ? `<div class="scroll"><table><tr><th>Time (UTC)</th><th>Type</th><th>Actor</th><th>Device</th><th>Source IP</th><th>Action</th><th>Status</th><th>Event risk</th><th>Rules</th><th>Incident</th></tr>
      ${d.items.map((e) => `<tr><td class="dim">${fmt(e.timestamp)}</td><td>${esc(e.event_type)}</td><td class="b">${esc(e.actor || "—")}</td><td>${esc(e.device_id || "—")}</td>
      <td>${esc(e.source_ip || "—")}</td><td>${esc(e.action)}</td><td>${e.status === "failure" ? "<b>failure</b>" : "success"}</td>
      <td><span class="score">${Math.round(e.risk_score)}</span><span class="bar" style="width:${e.risk_score}px"></span></td>
      <td class="dim">${esc(e.hits.map((h) => h[0]).join(" "))}</td><td>${e.incident_id ? `<a href="#/incidents/${e.incident_id}">#${e.incident_id}</a>` : ""}</td></tr>`).join("")}</table></div>`
      : empty("No matching events", "Change the filters, or load events from the Ingest page.")}</div>`);
  document.getElementById("ff").onsubmit = (ev) => {
    ev.preventDefault();
    const q = new URLSearchParams([...new FormData(ev.target)].filter(([, v]) => v && v !== "0"));
    location.hash = `#/events?${q}`;
  };
}

let incTab = "";
async function incidents() {
  const all = await api("/api/incidents");
  const count = (s) => all.filter((i) => !s || i.status === s).length;
  const shown = all.filter((i) => !incTab || i.status === incTab);
  layout("Incidents", "Incidents", "Correlated incidents, highest risk first", "",
    `<div class="tabs" role="tablist">${[["", "All"], ...Object.entries(STATUS)].map(([k, n]) => `<button role="tab" data-tab="${k}" class="${incTab === k ? "on" : ""}">${n}<em>${count(k)}</em></button>`).join("")}</div>
    <div class="panel">${shown.length ? `<div class="scroll"><table><tr><th>ID</th><th>Incident</th><th>Risk and its parts</th><th>Severity</th><th>Status</th><th>Owner</th><th>Updated (UTC)</th></tr>${incidentRows(shown)}</table></div>`
      : empty("No incidents here", "Incidents appear when correlated activity reaches the risk threshold of 60.")}</div>${legend}`);
  root.querySelectorAll("[data-tab]").forEach((b) => (b.onclick = () => { incTab = b.dataset.tab; incidents(); }));
}

const ACTION = { INVESTIGATING: "Start investigating", CONTAINED: "Mark contained", RESOLVED: "Mark resolved", FALSE_POSITIVE: "Mark false positive" };
async function incident(id) {
  const i = await api(`/api/incidents/${id}`);
  const x = i.explanation, c = i.components;
  const parts = [["Rules", "rule", "#000", x.reasons.join("; ") || "No rule fired"],
    ["Anomaly", "anomaly", "#55585C", `${x.anomaly.method === "heuristic" ? "Heuristic (model not trained yet)" : "Isolation Forest"}${x.anomaly.features.length ? ": " + x.anomaly.features.join(", ").replaceAll("_", " ") : ""}`],
    ["Correlation", "correlation", "#9EA1A5", `${x.correlation.signals.length} signal types across ${x.correlation.entities.length} entities: ${x.correlation.signals.join(", ").replaceAll("_", " ")}`],
    ["Threat intel", "intel", "#D3D5D8", x.intel.asset ? `${x.intel.asset}${x.intel.cves.length ? " with " + x.intel.cves.join(", ") : ", no open CVEs"}` : "No monitored asset involved"]];
  const back = (i.allowed.includes("INVESTIGATING") && i.status === "RESOLVED") ? { INVESTIGATING: "Reopen" } : {};
  const buttons = can("admin", "analyst") ? i.allowed.map((s) => `<button class="btn ${s === "FALSE_POSITIVE" ? "ghost" : ""}" data-status="${s}">${back[s] || ACTION[s]}</button>`).join("") : "";
  layout("Incidents", `#${i.id} ${i.title}`, `${status(i.status)}&nbsp; First seen ${fmt(i.first_seen)}, last seen ${fmt(i.last_seen)} UTC${i.owner ? `, owner ${esc(i.owner)}` : ""}`, buttons,
    `<div id="err"></div><div class="row"><div style="flex:1.45 1 480px;display:flex;flex-direction:column;gap:20px">
      <div class="panel pad"><div style="display:flex;align-items:baseline;gap:16px;flex-wrap:wrap"><span class="big">${Math.round(i.risk_score)}</span>${sev(i.severity)}<span class="dim">Risk out of 100. Incident threshold is 60.</span></div>
        <div style="display:flex;height:22px;border-radius:3px;overflow:hidden;margin:18px 0 6px;background:var(--soft)">${parts.map(([, k, col]) => `<i style="width:${W[k] * (c[k] || 0)}%;background:${col}"></i>`).join("")}</div>
        <table style="margin-top:8px">${parts.map(([n, k, col, why]) => `<tr><td style="padding:9px 0;width:26px"><i style="display:inline-block;width:12px;height:12px;background:${col};border:1px solid #000"></i></td>
          <td style="padding:9px 0;width:100px" class="b">${n}</td><td style="padding:9px 0;width:150px">${Math.round(c[k])} × ${W[k].toFixed(2)} = <b>${(W[k] * c[k]).toFixed(2)}</b></td>
          <td class="wrap" style="padding:9px 0">${esc(why)}</td></tr>`).join("")}</table></div>
      <div class="panel"><div class="ph"><h2>Recommended actions</h2><span>Review before acting; CyberFusion does not act on its own</span></div><div style="padding:8px 18px 14px">
        ${x.actions.map((a, k) => `<label class="chk"><input type="checkbox" id="a${k}">${esc(a)}</label>`).join("")}</div></div>
      ${can("admin", "analyst") ? `<div class="panel"><div class="ph"><h2>Notes</h2><span>Saved with the next status change</span></div><div class="pad">
        ${i.notes.map((n) => `<p style="margin-bottom:10px"><b>${esc(n.by)}</b> <span class="dim">${fmt(n.at)}</span><br>${esc(n.text)}</p>`).join("")}
        <textarea class="inp" id="note" rows="3" maxlength="500" placeholder="What did you find or do?" style="font-family:inherit"></textarea></div></div>` : ""}</div>
      <div class="panel" style="flex:1 1 340px"><div class="ph"><h2>Evidence timeline</h2><span>${i.timeline.length} events</span></div><div class="pad timeline">
        ${i.timeline.map((e) => `<div><span class="dim">${fmt(e.timestamp).slice(5)}</span><i></i><span><b>${esc(e.action)} ${esc(e.status)}</b> by ${esc(e.actor || e.source_ip || "—")} from ${esc(e.device_id || "—")} (${esc(e.source_ip || "—")})<br><span class="dim">${esc(e.reason)}</span></span></div>`).join("")}
        <a class="btn ghost" href="#/graph/${i.id}">Open forensic graph</a></div></div></div>`);
  root.querySelectorAll("[data-status]").forEach((b) => (b.onclick = async () => {
    try {
      await api(`/api/incidents/${id}/status`, { method: "PATCH", body: { status: b.dataset.status, note: document.getElementById("note")?.value.trim() || null } });
      incident(id);
    } catch (e) { document.getElementById("err").innerHTML = `<div class="err-box">${esc(e.message)}</div>`; }
  }));
}

const SHAPES = { incident: ["round-rectangle", "#000", "#000"], user: ["ellipse", "#000", "#000"], device: ["round-rectangle", "#fff", "#000"],
  asset: ["round-rectangle", "#F3F4F5", "#000"], ip: ["diamond", "#fff", "#000"], cve: ["hexagon", "#55585C", "#55585C"], resource: ["round-rectangle", "#fff", "#9EA1A5"] };
async function graph(id) {
  const list = await api("/api/incidents");
  id = id || list[0]?.id;
  layout("Forensic graph", "Forensic graph", id ? `Incident #${id}: entities linked by the evidence` : "No incidents to show",
    list.length ? `<select class="inp" id="pick" aria-label="Incident">${list.map((i) => `<option value="${i.id}" ${i.id == id ? "selected" : ""}>#${i.id} ${esc(i.title)}</option>`).join("")}</select><button class="btn ghost" id="fit">Fit to screen</button>` : "",
    !id ? `<div class="panel">${empty("Nothing to draw yet", "A graph is built for every incident.")}</div>` :
    `<div class="row"><div class="panel" style="flex:3 1 520px"><div id="cy" role="img" aria-label="Relationship graph"></div></div>
     <div style="flex:1 1 240px;display:flex;flex-direction:column;gap:20px"><div class="panel"><div class="ph"><h2 id="nt">Select a node</h2><span id="nk"></span></div><div class="pad" id="nd"><span class="dim">Click any node to see its relationships.</span></div></div>
     <div class="panel"><div class="ph"><h2>Legend</h2></div><div class="pad" style="display:grid;gap:9px">
     ${[["incident", "Incident"], ["user", "User"], ["device", "Device"], ["asset", "Asset"], ["ip", "IP address"], ["cve", "Vulnerability"], ["resource", "Resource"]].map(([k, n]) =>
       `<span><svg width="16" height="14" aria-hidden="true">${k === "ip" ? `<rect x="4" y="3" width="8" height="8" transform="rotate(45 8 7)" fill="#fff" stroke="#000"/>` : k === "user" ? `<circle cx="8" cy="7" r="6"/>` : k === "cve" ? `<polygon points="14,7 11,12 5,12 2,7 5,2 11,2" fill="#55585C"/>` : `<rect x="1" y="2" width="14" height="10" rx="2" fill="${SHAPES[k][1]}" stroke="${SHAPES[k][2]}"/>`}</svg> ${n}</span>`).join("")}</div></div></div></div>`);
  if (!id) return;
  document.getElementById("pick").onchange = (e) => (location.hash = `#/graph/${e.target.value}`);
  const { elements } = await api(`/api/graph/${id}`);
  const cy = cytoscape({ container: document.getElementById("cy"), elements, wheelSensitivity: 0.3,
    layout: { name: "cose", animate: false, nodeRepulsion: 40000, idealEdgeLength: 140, padding: 40, randomize: false },
    style: [
      { selector: "node", style: { label: "data(label)", "font-family": "Inter, sans-serif", "font-size": 11, "text-valign": "bottom", "text-margin-y": 6, width: 30, height: 30,
        shape: (n) => (SHAPES[n.data("kind")] || SHAPES.resource)[0], "background-color": (n) => (SHAPES[n.data("kind")] || SHAPES.resource)[1],
        "border-width": 1.6, "border-color": (n) => (SHAPES[n.data("kind")] || SHAPES.resource)[2] } },
      { selector: 'node[kind="incident"]', style: { width: 44, height: 44, "font-weight": 600 } },
      { selector: "edge", style: { width: 1.2, "line-color": "#3D3F42", label: "data(relation)", "font-size": 8, color: "#6F7277", "text-rotation": "autorotate", "curve-style": "bezier" } },
      { selector: 'edge[relation="INVOLVES"]', style: { "line-style": "dashed", "line-color": "#C8CACD", label: "" } },
      { selector: ":selected", style: { "border-width": 4, "border-color": "#000" } }] });
  document.getElementById("fit").onclick = () => cy.fit(undefined, 30);
  cy.on("tap", "node", (e) => {
    const n = e.target;
    document.getElementById("nt").textContent = n.data("label");
    document.getElementById("nk").textContent = n.data("kind");
    document.getElementById("nd").innerHTML = `<dl class="kv" style="grid-template-columns:1fr">${n.connectedEdges().map((ed) => {
      const other = ed.source().id() === n.id() ? ed.target() : ed.source();
      return `<dd><span class="dim">${esc(ed.data("relation").replaceAll("_", " ").toLowerCase())}</span> ${esc(other.data("label"))}</dd>`; }).join("")}</dl>`;
  });
}

async function vulns() {
  const d = await api("/api/vulns"), s = d.sync || {};
  const kev = d.items.filter((v) => v.kev && !v.patched);
  layout("Vulnerabilities", "Vulnerabilities", "CVEs on monitored assets, enriched from NVD and the CISA KEV catalog",
    `<span class="dim" style="align-self:center">${s.last_sync ? `Last sync ${fmt(s.last_sync)} UTC${s.stale ? " (partly cached)" : ""}` : "Not synced yet: showing bundled demo data"}</span>${can("admin") ? `<button class="btn" id="sync">Sync threat intel</button>` : ""}`,
    `<div id="msg"></div><div class="stats"><div><b>${d.items.filter((v) => !v.patched).length}</b><span>Open CVEs</span></div><div><b>${kev.length}</b><span>Open and listed in CISA KEV</span></div>
      <div><b>${kev.filter((v) => v.exposed).length}</b><span>KEV and internet-exposed</span></div><div><b>${d.items.filter((v) => v.patched).length}</b><span>Patched</span></div></div>
    <div class="panel"><div class="scroll"><table><tr><th>CVE</th><th>CVSS</th><th>In KEV</th><th>Asset</th><th>Exposure</th><th>Intel score</th><th>Status</th><th>Description</th></tr>
      ${d.items.map((v) => `<tr><td class="b">${esc(v.cve_id)}</td><td>${v.cvss.toFixed(1)}</td><td>${v.kev ? "<b>Yes</b>" : '<span class="dim">No</span>'}</td><td>${esc(v.asset)}</td>
      <td>${v.exposed ? "Exposed" : "Internal"}</td><td><span class="score">${v.intel_score}</span></td><td>${status(v.patched ? "RESOLVED" : "INVESTIGATING").replace(/Resolved|Investigating/, v.patched ? "Patched" : "Open")}</td>
      <td class="wrap dim" style="min-width:220px">${esc(v.description)}</td></tr>`).join("")}</table></div></div>
    <p class="dim" style="margin-top:12px">Intel score = CVSS × 10, plus 20 if listed in KEV, × 1.0 if exposed or × 0.6 if internal, capped at 100. Patched CVEs do not count towards risk.</p>`);
  const b = document.getElementById("sync");
  if (b) b.onclick = async () => {
    b.disabled = true; b.textContent = "Syncing… (NVD allows 5 requests per 30 s)";
    try { const r = await api("/api/vulns/sync", { method: "POST" }); await vulns();
      document.getElementById("msg").innerHTML = `<div class="err-box">KEV: ${esc(r.kev)}. NVD records updated: ${r.nvd_updated}, failed: ${r.nvd_failed}${r.stale ? ". Failed records keep their cached values." : "."}</div>`;
    } catch (e) { document.getElementById("msg").innerHTML = `<div class="err-box">${esc(e.message)}</div>`; b.disabled = false; b.textContent = "Sync threat intel"; }
  };
}

async function identities() {
  const d = await api("/api/identities");
  layout("Identities", "Identities", "Users ranked by their highest event risk in the last 7 days", "",
    `<div class="panel">${d.length ? `<div class="scroll"><table><tr><th>User</th><th>Highest risk</th><th>Devices seen</th><th>IP addresses seen</th><th>Failed logins (24 h)</th><th>Privileged activity</th></tr>
      ${d.map((u) => `<tr><td class="b">${esc(u.user)}</td><td><span class="score">${Math.round(u.risk)}</span><span class="bar" style="width:${u.risk * 1.4}px;background:${u.risk >= 60 ? "#000" : "#9EA1A5"}"></span></td>
      <td>${esc(u.devices.slice(0, 3).join(", "))}${u.devices.length > 3 ? ` +${u.devices.length - 3}` : ""}</td><td>${esc(u.ips.slice(0, 3).join(", "))}${u.ips.length > 3 ? ` +${u.ips.length - 3}` : ""}</td>
      <td>${u.failed_24h || '<span class="dim">0</span>'}</td><td>${esc(u.privileged.join(", ") || "—")}</td></tr>`).join("")}</table></div>` : empty("No identities yet", "Users appear once their events are ingested.")}</div>`);
}

async function assets() {
  const d = await api("/api/assets");
  const sq = (c) => Array.from({ length: 5 }, (_, k) => `<i style="display:inline-block;width:9px;height:9px;margin-right:3px;border:1px solid #000;background:${k < c ? "#000" : "#fff"}"></i>`).join("");
  layout("Assets", "Assets", "Hosts and services that events and CVEs are linked to", "",
    `<div class="row"><div class="panel" style="flex:2 1 520px"><div class="scroll"><table><tr><th>Hostname</th><th>IP address</th><th>Owner</th><th>Criticality</th><th>Internet-exposed</th><th>Open CVEs</th><th>Intel score</th></tr>
      ${d.map((a) => `<tr><td class="b">${esc(a.hostname)}</td><td>${esc(a.ip_address || "—")}</td><td>${esc(a.owner || "—")}</td><td aria-label="${a.criticality} of 5">${sq(a.criticality)}</td>
      <td>${a.internet_exposed ? "<b>Yes</b>" : "No"}</td><td>${a.open_cves}</td><td>${a.intel_score}</td></tr>`).join("")}</table></div></div>
    ${can("admin") ? `<form class="panel" id="af" style="flex:1 1 280px"><div class="ph"><h2>Add asset</h2></div><div class="pad"><div id="err"></div>
      <div class="field"><label for="h">Hostname</label><input class="inp" id="h" name="hostname" required pattern="[A-Za-z0-9._\\-]+"></div>
      <div class="field"><label for="ip">IP address</label><input class="inp" id="ip" name="ip_address"></div>
      <div class="field"><label for="o">Owner</label><input class="inp" id="o" name="owner"></div>
      <div class="field"><label for="c">Criticality (1–5)</label><input class="inp" id="c" name="criticality" type="number" min="1" max="5" value="3"></div>
      <div class="field"><label for="cv">Known CVEs (comma-separated)</label><input class="inp" id="cv" name="cves" placeholder="CVE-2024-3400"></div>
      <label class="chk" style="margin-bottom:14px"><input type="checkbox" name="internet_exposed">Reachable from the internet</label>
      <button class="btn">Save asset</button></div></form>` : ""}</div>`);
  const f = document.getElementById("af");
  if (f) f.onsubmit = async (e) => {
    e.preventDefault();
    const v = Object.fromEntries(new FormData(f));
    try {
      await api("/api/assets", { method: "POST", body: { hostname: v.hostname.trim(), ip_address: v.ip_address.trim() || null, owner: v.owner.trim() || null,
        criticality: +v.criticality, internet_exposed: !!v.internet_exposed, cves: v.cves.split(",").map((s) => s.trim().toUpperCase()).filter(Boolean) } });
      assets();
    } catch (err) { document.getElementById("err").innerHTML = `<div class="err-box">${esc(err.message)}</div>`; }
  };
}

const SAMPLE = JSON.stringify({ timestamp: new Date().toISOString().slice(0, 19) + "Z", event_type: "auth", actor: "r.kapoor", device_id: "LAPTOP-NEW-7",
  source_ip: "203.0.113.7", resource: "sso.portal", action: "login", status: "failure", severity: 3, metadata: { mfa: false } }, null, 2);
async function ingest() {
  const [sc, last, model] = await Promise.all([api("/api/research/scenarios"), api("/api/research/simulate/last"), api("/api/research/model")]);
  const lastHtml = (l) => l ? `<dl class="kv"><dt>Last run</dt><dd>Seed ${l.seed}, ${fmt(l.at)} UTC</dd><dt>Events created</dt><dd>${l.events.toLocaleString()} (${l.attack_events} labelled as attack)</dd>
    <dt>Incidents opened</dt><dd>${l.incidents_opened}${l.incidents_opened ? ' — <a href="#/incidents">view incidents</a>' : ""}</dd></dl>` : '<span class="dim">No simulation has been run yet.</span>';
  layout("Ingest & simulate", "Ingest and simulate", `Submit events by hand or generate a reproducible scenario. Behaviour model: ${model.trained ? "Isolation Forest (trained)" : "heuristic until 200 events are stored"}.`, "",
    `<div class="row">${can("admin") ? `<div class="panel"><div class="ph"><h2>Submit events</h2><span>JSON: one object or a list</span></div><div class="pad">
      <textarea class="inp" id="js" rows="16" spellcheck="false" aria-label="Events JSON">${esc(SAMPLE)}</textarea><div id="im"></div>
      <button class="btn" id="ing" style="margin-top:12px">Ingest events</button></div></div>` : ""}
    <form class="panel" id="sf"><div class="ph"><h2>Synthetic simulator</h2><span>Same seed gives the same events</span></div><div class="pad">
      <div class="row" style="gap:14px"><div class="field" style="flex:1 1 80px"><label for="seed">Seed</label><input class="inp" id="seed" name="seed" type="number" value="42"></div>
      <div class="field" style="flex:1 1 80px"><label for="users">Normal users</label><input class="inp" id="users" name="users" type="number" min="5" max="30" value="25"></div>
      <div class="field" style="flex:1 1 80px"><label for="hours">Hours</label><input class="inp" id="hours" name="hours" type="number" min="1" max="72" value="24"></div></div>
      <div class="field"><label>Attack scenarios</label>${Object.entries(sc).map(([k, n]) => `<label class="chk"><input type="checkbox" name="sc" value="${k}" checked>${esc(n)}</label>`).join("")}</div>
      <button class="btn">Run simulation</button><div id="sm"></div>
      <div style="margin-top:22px;padding-top:16px;border-top:1px solid var(--line)" id="last">${lastHtml(last)}</div></div></form></div>`);
  const ing = document.getElementById("ing");
  if (ing) ing.onclick = async () => {
    const out = document.getElementById("im");
    let body;
    try { body = JSON.parse(document.getElementById("js").value); } catch (e) { out.innerHTML = `<p class="msg err">This is not valid JSON: ${esc(e.message)}</p>`; return; }
    try { const r = await api("/api/events", { method: "POST", body });
      out.innerHTML = `<p class="msg">Ingested ${r.processed} event(s). Incidents opened: ${r.incidents_created.length}, updated: ${r.incidents_updated.length}.</p>`;
    } catch (e) { out.innerHTML = `<p class="msg err">Not ingested. ${esc(e.message)}</p>`; }
  };
  document.getElementById("sf").onsubmit = async (e) => {
    e.preventDefault();
    const f = e.target, fd = new FormData(f), out = document.getElementById("sm");
    f.classList.add("busy"); out.innerHTML = '<p class="msg">Generating and processing events…</p>';
    try {
      const r = await api("/api/research/simulate", { method: "POST", body: { seed: +fd.get("seed"), users: +fd.get("users"), hours: +fd.get("hours"), scenarios: fd.getAll("sc") } });
      out.innerHTML = `<p class="msg">Done.${r.model?.trained ? " The behaviour model was trained on the stored events." : ""}</p>`;
      document.getElementById("last").innerHTML = lastHtml(r);
    } catch (err) { out.innerHTML = `<p class="msg err">${esc(err.message)}</p>`; }
    f.classList.remove("busy");
  };
}

async function evaluation() {
  const sc = await api("/api/research/scenarios");
  layout("Evaluation", "Evaluation", "Compare a rule-only baseline with the full CyberFusion pipeline on seeded synthetic data", "",
    `<div class="row"><form class="panel" id="ef" style="flex:1 1 300px"><div class="ph"><h2>Experiment</h2></div><div class="pad">
      <div class="field"><label for="es">Seed</label><input class="inp" id="es" name="seed" type="number" value="42"></div>
      <div class="field"><label for="er">Repetitions (consecutive seeds)</label><input class="inp" id="er" name="repetitions" type="number" min="1" max="5" value="1"></div>
      <div class="field"><label>Scenarios</label>${Object.entries(sc).map(([k, n]) => `<label class="chk"><input type="checkbox" name="sc" value="${k}" checked>${esc(n)}</label>`).join("")}</div>
      <button class="btn">Run evaluation</button><p class="dim" style="margin-top:10px">Each repetition takes several seconds. Runs use a separate scratch database and never touch live data.</p></div></form>
    <div class="panel" style="flex:2 1 520px"><div class="ph"><h2>Results</h2><span>Ground truth from simulator labels</span></div><div id="res">
      ${empty("No results yet", "Run an evaluation to fill this table. Using the same seed again reproduces the same numbers.")}</div></div></div>`);
  document.getElementById("ef").onsubmit = async (e) => {
    e.preventDefault();
    const f = e.target, fd = new FormData(f), res = document.getElementById("res");
    f.classList.add("busy"); res.innerHTML = empty("Running…", "Generating data, training the model and scoring both pipelines.");
    try {
      const r = await api("/api/research/evaluate", { method: "POST", body: { seed: +fd.get("seed"), repetitions: +fd.get("repetitions"), scenarios: fd.getAll("sc") } });
      const s = r.summary, row = (n, m) => `<tr><td class="b">${n}</td><td>${m.detections}</td><td>${pct(m.precision)}</td><td>${pct(m.recall)}</td><td>${m.f1.toFixed(3)}</td></tr>`;
      res.innerHTML = `<div class="scroll"><table><tr><th>Pipeline</th><th>Detections (avg)</th><th>Precision</th><th>Recall</th><th>F1-score</th></tr>${row("Baseline: alert per rule hit", s.baseline)}${row("CyberFusion: correlated incidents", s.cyberfusion)}</table></div>
        <div class="pad"><p style="font-size:15px;margin-bottom:14px"><b>Alert reduction: ${pct(s.alert_reduction)}</b> fewer items for the analyst to review.</p>
        <table><tr><th style="padding-left:0">Seed</th><th>Events</th><th>Attack events</th><th>Model</th><th>Scenarios found by CyberFusion</th></tr>
        ${r.runs.map((x) => `<tr><td style="padding-left:0">${x.seed}</td><td>${x.events}</td><td>${x.attack_events}</td><td>${esc(x.anomaly_method.replace("_", " "))}</td>
        <td class="wrap">${esc(x.cyberfusion.scenarios_detected.join(", ") || "none")} <span class="dim">(of ${x.scenarios.length})</span></td></tr>`).join("")}</table></div>`;
    } catch (err) { res.innerHTML = `<div class="pad"><p class="msg err">${esc(err.message)}</p></div>`; }
    f.classList.remove("busy");
  };
}

async function pqc() {
  const s = await api("/api/research/pqc");
  const ALGS = [["ML-KEM-512", "KEM"], ["ML-KEM-768", "KEM"], ["ML-KEM-1024", "KEM"], ["ML-DSA-44", "Signature"], ["ML-DSA-65", "Signature"], ["ML-DSA-87", "Signature"]];
  layout("QuantForensics", "QuantForensics", "Benchmark NIST post-quantum algorithms (FIPS 203 ML-KEM, FIPS 204 ML-DSA) on this host",
    `<span style="align-self:center">${s.available ? status("INVESTIGATING").replace("Investigating", "liboqs runtime detected") : status("NEW").replace("New", "liboqs not installed")}</span>`,
    `<div class="row"><form class="panel" id="qf" style="flex:1 1 300px"><div class="ph"><h2>Benchmark</h2></div><div class="pad">
      <div class="field"><label>Algorithms</label>${ALGS.map(([n, k], i) => `<label class="chk"><input type="checkbox" name="alg" value="${n}" ${i % 3 === 0 || i === 1 ? "checked" : ""} ${s.available ? "" : "disabled"}>${n}<span class="dim" style="margin-left:auto">${k}</span></label>`).join("")}</div>
      <div class="field"><label for="it">Iterations per operation</label><input class="inp" id="it" name="iterations" type="number" min="1" max="5000" value="200" ${s.available ? "" : "disabled"}></div>
      <button class="btn" ${s.available ? "" : "disabled"}>Run benchmark</button></div></form>
    <div class="panel" style="flex:2 1 520px"><div class="ph"><h2>Results</h2><span>Mean time per operation on this host</span></div><div id="qr">
      ${s.available ? empty("Ready to run", "Results appear after the benchmark finishes.") : empty("QuantForensics is unavailable on this host", "Install liboqs-python (see README) and restart the server. No numbers are shown without a real run.")}</div></div></div>`);
  document.getElementById("qf").onsubmit = async (e) => {
    e.preventDefault();
    const f = e.target, fd = new FormData(f), out = document.getElementById("qr");
    f.classList.add("busy"); out.innerHTML = empty("Running…", "Timing each operation.");
    try {
      const r = await api("/api/research/pqc", { method: "POST", body: { algorithms: fd.getAll("alg"), iterations: +fd.get("iterations") } });
      out.innerHTML = r.available ? `<div class="scroll"><table><tr><th>Algorithm</th><th>Key generation</th><th>Encapsulate / sign</th><th>Decapsulate / verify</th><th>Public key</th><th>Ciphertext / signature</th></tr>
        ${r.results.map((x) => `<tr><td class="b">${esc(x.algorithm)}</td><td>${x.keygen_ms} ms</td><td>${x.op1_ms} ms</td><td>${x.op2_ms} ms</td><td>${x.public_key_bytes} B</td><td>${x.output_bytes} B</td></tr>`).join("")}</table></div>`
        : empty("Unavailable", esc(r.message));
    } catch (err) { out.innerHTML = `<div class="pad"><p class="msg err">${esc(err.message)}</p></div>`; }
    f.classList.remove("busy");
  };
}

async function rules() {
  const d = await api("/api/rules");
  layout("Detection rules", "Detection rules", "Switch rules on or off and adjust their weights. Changes apply to new events.", "",
    `<div id="err"></div><div class="panel"><div class="scroll"><table><tr><th>Code</th><th>Rule</th><th>Condition</th><th>Weight</th><th>Enabled</th></tr>
    ${d.map((r) => `<tr><td class="b">${esc(r.code)}</td><td>${esc(r.name)}</td><td class="wrap dim">${esc(r.description)}</td>
      <td><input class="inp" type="number" min="0" max="100" value="${r.weight}" data-w="${esc(r.code)}" style="width:80px" aria-label="Weight of ${esc(r.code)}"></td>
      <td><input type="checkbox" ${r.enabled ? "checked" : ""} data-e="${esc(r.code)}" style="width:16px;height:16px;accent-color:#000" aria-label="Enable ${esc(r.code)}"></td></tr>`).join("")}</table></div></div>`);
  const save = async (code, body) => {
    try { await api(`/api/rules/${code}`, { method: "PATCH", body }); } catch (e) { document.getElementById("err").innerHTML = `<div class="err-box">${esc(e.message)}</div>`; }
  };
  root.querySelectorAll("[data-w]").forEach((i) => (i.onchange = () => save(i.dataset.w, { weight: +i.value })));
  root.querySelectorAll("[data-e]").forEach((i) => (i.onchange = () => save(i.dataset.e, { enabled: i.checked })));
}

// ---------- router ----------
async function route() {
  const path = location.hash.slice(1).split("?")[0] || "/";
  if (!store.get("cf_token") || !USER) return loginPage();
  if (path === "/login") return (location.hash = "#/");
  const [, a, b] = path.split("/");
  const pages = { "": overview, events, incidents: () => (b ? incident(b) : incidents()), graph: () => graph(b), vulns, identities, assets,
                  ingest, evaluation, pqc, rules };
  try {
    await (pages[a] || overview)();
  } catch (e) {
    if (USER) layout("", "Something went wrong", "", "", `<div class="err-box">${esc(e.message)}</div><a class="btn ghost" href="#/">Back to overview</a>`);
  }
}
window.addEventListener("hashchange", route);
route();
