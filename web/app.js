/* LOKI_FORENSIC — frontend vanilla, sin dependencias externas */

"use strict";

window.__LOKI_BUILD = "2026-12-20-loki-forensic-1";

const VIEWS = ["overview", "accounts", "logins", "integrity", "hardening", "bestpractices", "web", "forensic", "timeline", "mapa", "findings", "history"];
const THEMES = ["default", "matrix", "nord"];
const RISK_CLASS = { "crítico": "crit", alto: "high", medio: "med", bajo: "ok" };
const SEV_CLASS = {
  "crítica": "crit", alta: "high", media: "med", baja: "low", info: "info",
};
const SEV_LABEL = {
  "crítica": "Crítica", alta: "Alta", media: "Media", baja: "Baja", info: "Info",
};
const CHART_COLORS = [
  "var(--primary)", "var(--blue)", "var(--purple)", "var(--green)",
  "var(--orange)", "var(--red)", "var(--cyan)", "var(--yellow)",
];
const SEVERITY_COLORS = {
  "Crítica": "var(--crit)", "Alta": "var(--high)", "Media": "var(--med)",
  "Baja": "var(--low)", "Info": "var(--info)",
};
const FILE_CATEGORY_LABELS = {
  ejecutable_temporal: "Ejecutable temporal",
  oculto_ejecutable: "Oculto ejecutable",
  mundo_escribible: "Escribible por todos",
  nombre_sospechoso: "Nombre sospechoso",
};
const ACCOUNT_FILTERS = [
  { id: "all", label: "Todas", test: () => true },
  { id: "human", label: "Humanas", test: (a) => a.account_type === "human" },
  { id: "system", label: "Sistema", test: (a) => ["system", "service"].includes(a.account_type) },
  { id: "root", label: "Root", test: (a) => a.uid === 0 },
  { id: "privileged", label: "Privilegiadas", test: (a) => a.uid === 0 || a.sudo },
  { id: "nopasswd", label: "Sudo NOPASSWD", test: (a) => a.sudo_nopasswd },
  { id: "empty", label: "Sin contraseña", test: (a) => a.password_state === "empty" },
  { id: "stale", label: "Obsoletas", test: (a) => a.stale },
  { id: "ssh", label: "Con claves SSH", test: (a) => (a.ssh_keys_count || 0) > 0 },
];

const state = {
  overview: null,
  audits: [],
  current: null,
  currentMeta: null,
  view: "overview",
  accountFilter: "all",
  accountSearch: "",
  findingFilter: "all",
  mapService: "all",
  mapCountry: "all",
  mapOnlyFail: false,
  forensicOnlyNew: false,
  timelineSource: "all",
  searchQuery: "",
  searchResults: null,
  bpFilter: "all",
  bpProfile: "all",
  bpSearch: "",
  world: null,
  flags: null,
  pollTimer: null,
  confirmCallback: null,
  theme: "default",
  sudoPassword: "",
  sudoRemember: true,
  auditMode: "local",
  sshDraft: { user: "", host: "", port: 22, sudo: true },
};

/* ---------------------------------------------------------------- utils */

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (char) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[char]));
}

function fmtDate(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return esc(value);
  return date.toLocaleString("es-ES", {
    day: "2-digit", month: "2-digit", year: "numeric",
    hour: "2-digit", minute: "2-digit",
  });
}

function fmtShort(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return esc(value);
  return date.toLocaleString("es-ES", {
    day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit",
  });
}

function fmtAgo(value) {
  if (!value) return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "";
  const seconds = Math.max(0, (Date.now() - date.getTime()) / 1000);
  if (seconds < 90) return "hace un momento";
  const minutes = Math.round(seconds / 60);
  if (minutes < 90) return `hace ${minutes} min`;
  const hours = Math.round(minutes / 60);
  if (hours < 36) return `hace ${hours} h`;
  const days = Math.round(hours / 24);
  return `hace ${days} d`;
}

function fmtBytes(value) {
  if (!value && value !== 0) return "—";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let size = Number(value);
  let index = 0;
  while (size >= 1024 && index < units.length - 1) {
    size /= 1024;
    index += 1;
  }
  return `${size.toFixed(size >= 10 || index === 0 ? 0 : 1)} ${units[index]}`;
}

function fmtUptime(seconds) {
  if (!seconds && seconds !== 0) return "—";
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  if (days) return `${days} d ${hours} h`;
  if (hours) return `${hours} h ${minutes} min`;
  return `${minutes} min`;
}

function pct(part, total) {
  if (!total) return 0;
  return Math.max(0, Math.min(100, Math.round((part / total) * 1000) / 10));
}

function riskClass(label) {
  return RISK_CLASS[label] || "info";
}

function sevClass(severity) {
  return SEV_CLASS[severity] || "info";
}

function sevBadge(severity) {
  return `<span class="badge ${sevClass(severity)}">${esc(SEV_LABEL[severity] || severity)}</span>`;
}

function colorFor(index) {
  return CHART_COLORS[index % CHART_COLORS.length];
}

function colorForItem(item, index) {
  return item.color || SEVERITY_COLORS[item.name] || colorFor(index);
}

function badge(text, cls = "") {
  return `<span class="badge ${cls}">${esc(text)}</span>`;
}

function toast(message, isError = false) {
  const element = $("#toast");
  element.textContent = message;
  element.classList.toggle("error", isError);
  element.classList.add("show");
  window.clearTimeout(toast.timer);
  toast.timer = window.setTimeout(() => element.classList.remove("show"), 3800);
}

async function api(path, options = {}) {
  const headers = { Accept: "application/json", ...(options.headers || {}) };
  const response = await fetch(path, { ...options, headers });
  if (!response.ok) {
    let message = response.statusText;
    try {
      const data = await response.json();
      message = data.error || message;
    } catch (error) { /* respuesta no JSON */ }
    throw new Error(message);
  }
  return response.json();
}

/* ---------------------------------------------------------------- charts */

function donut(items, total, label) {
  const visible = items.filter((item) => Number(item.value) > 0);
  let angle = 0;
  const stops = visible.map((item, index) => {
    const start = angle;
    angle += (Number(item.value) / total) * 360;
    return `${colorForItem(item, index)} ${start}deg ${angle}deg`;
  });
  const background = total > 0 && stops.length
    ? `conic-gradient(${stops.join(",")})`
    : "conic-gradient(var(--line) 0deg 360deg)";
  return `<div class="donut" style="background:${background}">
    <div class="donut-center"><div><div class="v">${total}</div><div class="l">${esc(label)}</div></div></div>
  </div>`;
}

function legend(items) {
  const visible = items.filter((item) => Number(item.value) > 0);
  if (!visible.length) return `<div class="muted small">Sin datos.</div>`;
  return `<div class="legend">${visible.map((item, index) => `
    <div class="legend-item">
      <span class="dot" style="background:${colorForItem(item, index)}"></span>
      <span class="name" title="${esc(item.name)}">${esc(item.name)}</span>
      <span class="val">${item.value}</span>
    </div>`).join("")}</div>`;
}

function bars(items, variant = "") {
  const visible = (items || []).filter((item) => Number(item.value) > 0);
  if (!visible.length) return `<div class="muted small">Sin datos en el periodo.</div>`;
  const max = Math.max(...visible.map((item) => Number(item.value)), 1);
  return `<div class="bar-list">${visible.map((item) => `
    <div class="bar-row">
      <span class="bar-label" title="${esc(item.name)}">${esc(item.name)}</span>
      <span class="bar-track"><span class="bar-fill ${variant}" style="width:${(item.value / max) * 100}%"></span></span>
      <span class="bar-val">${item.value}</span>
    </div>`).join("")}</div>`;
}

function gauge(score, label) {
  const cls = riskClass(label);
  const color = cls === "crit" ? "var(--crit)" : cls === "high" ? "var(--high)" :
    cls === "med" ? "var(--med)" : cls === "ok" ? "var(--ok)" : "var(--info)";
  return `<div class="gauge" style="--pct:${Number(score) || 0};--color:${color}">
    <div class="gauge-inner"><div><b>${Number(score) || 0}</b><span>${esc(label)}</span></div></div>
  </div>`;
}

function sparkline(timeline) {
  const points = timeline || [];
  if (!points.length) return `<div class="muted small">Sin datos.</div>`;
  const width = 600;
  const height = 100;
  const pad = 4;
  const max = Math.max(1, ...points.map((point) => Math.max(point.ok, point.fail)));
  const step = points.length > 1 ? (width - pad * 2) / (points.length - 1) : 0;
  const line = (key) => points.map((point, index) => {
    const x = pad + index * step;
    const y = height - pad - (Number(point[key]) / max) * (height - pad * 2);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  }).join(" ");
  return `<div class="spark-wrap">
    <svg class="spark" viewBox="0 0 ${width} ${height}" preserveAspectRatio="none" role="img" aria-label="Accesos por día">
      <polyline points="${line("ok")}" fill="none" stroke="var(--ok)" stroke-width="2" vector-effect="non-scaling-stroke"></polyline>
      <polyline points="${line("fail")}" fill="none" stroke="var(--crit)" stroke-width="2" vector-effect="non-scaling-stroke"></polyline>
    </svg>
    <div class="spark-legend"><span><i class="ok"></i>accesos correctos</span><span><i class="fail"></i>fallos</span></div>
  </div>`;
}

function riskEvolution(audits) {
  const items = [...(audits || [])].sort(
    (a, b) => new Date(a.started_at || 0) - new Date(b.started_at || 0)
  );
  if (items.length < 2) {
    return `<div class="muted small">Hacen falta al menos dos auditorías de este equipo para ver la evolución.</div>`;
  }
  const width = 600;
  const height = 110;
  const pad = 8;
  const step = (width - pad * 2) / (items.length - 1);
  const yFor = (score) => pad + (height - pad * 2) * (1 - (Number(score) || 0) / 100);
  const points = items.map((audit, index) =>
    `${(pad + index * step).toFixed(1)},${yFor(audit.risk_score).toFixed(1)}`).join(" ");
  const dots = items.map((audit, index) =>
    `<circle cx="${(pad + index * step).toFixed(1)}" cy="${yFor(audit.risk_score).toFixed(1)}" r="2.5" fill="var(--primary)"><title>${esc(fmtShort(audit.started_at))}: ${Number(audit.risk_score) || 0}/100</title></circle>`).join("");
  const last = items[items.length - 1];
  return `<div class="spark-wrap">
    <svg class="spark" viewBox="0 0 ${width} ${height}" preserveAspectRatio="none" role="img" aria-label="Evolución del riesgo">
      <line x1="${pad}" y1="${yFor(0)}" x2="${width - pad}" y2="${yFor(0)}" stroke="var(--line)" stroke-width="1" vector-effect="non-scaling-stroke"></line>
      <line x1="${pad}" y1="${yFor(50)}" x2="${width - pad}" y2="${yFor(50)}" stroke="var(--line)" stroke-width="1" stroke-dasharray="4 4" vector-effect="non-scaling-stroke"></line>
      <polyline points="${points}" fill="none" stroke="var(--primary)" stroke-width="2" vector-effect="non-scaling-stroke"></polyline>
      ${dots}
    </svg>
    <div class="spark-legend"><span><i style="background:var(--primary)"></i>riesgo</span><span>${items.length} auditorías · última ${esc(fmtShort(last.started_at))}: <b>${Number(last.risk_score) || 0}/100</b></span></div>
  </div>`;
}

function timelineBars(timeline) {
  const points = timeline || [];
  if (!points.length) return `<div class="muted small">Sin datos.</div>`;
  const max = Math.max(1, ...points.map((point) => point.ok + point.fail));
  return `<div class="timeline">${points.map((point) => {
    const total = Number(point.ok) + Number(point.fail);
    if (!total) {
      return `<div class="timeline-bar" title="${esc(point.date)} · sin accesos"><span class="zero"></span></div>`;
    }
    return `
    <div class="timeline-bar" title="${esc(point.date)} · ${point.ok} correctos · ${point.fail} fallos">
      ${Number(point.fail) ? `<span class="fail" style="height:${(point.fail / max) * 100}%"></span>` : ""}
      ${Number(point.ok) ? `<span class="ok" style="height:${(point.ok / max) * 100}%"></span>` : ""}
    </div>`;
  }).join("")}</div>
  <div class="timeline-labels"><span>${esc(points[0].date.slice(5))}</span><span>${esc(points[points.length - 1].date.slice(5))}</span></div>`;
}

function heatmap(matrix) {
  if (!matrix || !matrix.length) return `<div class="muted small">Sin datos.</div>`;
  const days = ["L", "M", "X", "J", "V", "S", "D"];
  const max = Math.max(1, ...matrix.flat());
  const hours = [0, 6, 12, 18, 23];
  const header = Array.from({ length: 24 }, (_, hour) =>
    `<div class="heatmap-hour">${hours.includes(hour) ? hour : ""}</div>`).join("");
  const rows = matrix.map((row, dayIndex) => `
    <div class="heatmap-day">${days[dayIndex]}</div>
    ${row.map((value, hour) => {
      const strength = value ? Math.max(8, Math.round((value / max) * 100)) : 0;
      const background = value
        ? `color-mix(in srgb, var(--primary) ${strength}%, var(--inset))`
        : "var(--inset)";
      return `<div class="heatmap-cell" style="background:${background}" title="${days[dayIndex]} ${hour}:00 · ${value} accesos"></div>`;
    }).join("")}`).join("");
  return `<div class="heatmap"><div></div>${header}${rows}</div>
    <div class="heatmap-legend"><span>menos</span><i style="background:var(--inset)"></i><i style="background:color-mix(in srgb,var(--primary) 35%,var(--inset))"></i><i style="background:color-mix(in srgb,var(--primary) 70%,var(--inset))"></i><i style="background:var(--primary)"></i><span>más</span></div>`;
}

function kpi(label, value, sub = "", cls = "") {
  return `<div class="kpi ${cls}">
    <div class="l">${esc(label)}</div>
    <div class="v">${esc(value)}</div>
    ${sub ? `<div class="s">${esc(sub)}</div>` : ""}
  </div>`;
}

/* ---------------------------------------------------------------- boot */

document.addEventListener("DOMContentLoaded", init);

async function init() {
  state.theme = localStorage.getItem("lokiforensic.theme") || "default";
  applyTheme(state.theme);
  bindEvents();
  try {
    await loadOverview();
    const hash = (location.hash || "#overview").slice(1);
    setView(VIEWS.includes(hash) ? hash : "overview");
  } catch (error) {
    $("#view").innerHTML = `<div class="empty"><div class="glyph">⚠</div><h2>Sin conexión</h2><p>${esc(error.message)}</p></div>`;
    toast(error.message, true);
  }
}

function bindEvents() {
  document.addEventListener("click", handleClick);
  document.addEventListener("submit", handleSubmit);
  document.addEventListener("input", handleInput);
  document.addEventListener("change", handleChange);
  window.addEventListener("hashchange", () => {
    const view = (location.hash || "#overview").slice(1);
    setView(VIEWS.includes(view) ? view : "overview");
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") closeModal();
    if (event.key === "Enter" && event.target.id === "global-search") {
      event.preventDefault();
      runSearch();
      return;
    }
    if (event.key === "/" && !["INPUT", "TEXTAREA"].includes(document.activeElement.tagName)) {
      const search = $("#account-search");
      if (search) {
        event.preventDefault();
        search.focus();
      }
    }
  });
  $("#modal").addEventListener("click", (event) => {
    if (event.target.id === "modal") closeModal();
  });
}

async function loadOverview(loadLast = true) {
  const data = await api("/api/overview");
  state.overview = data;
  state.audits = data.audits || [];
  renderSidebar();
  renderTopMeta();
  if (loadLast && !state.current && data.last) {
    await loadAudit(data.last.id, { silent: true });
  }
}

async function loadAudit(auditId, options = {}) {
  if (!options.silent) loadingView("Cargando auditoría…");
  try {
    const payload = await api(`/api/audits/${auditId}`);
    state.current = payload;
    state.currentMeta = state.audits.find((item) => item.id === auditId) || null;
    renderSidebar();
    renderTopMeta();
    renderView();
  } catch (error) {
    toast(error.message, true);
    if (!state.current) renderEmpty("No se pudo cargar la auditoría.");
  }
}

/* ---------------------------------------------------------------- routing */

function navigate(view) {
  const target = VIEWS.includes(view) ? view : "overview";
  if (location.hash === `#${target}`) {
    setView(target);
  } else {
    location.hash = target;
  }
}

function setView(view) {
  state.view = view;
  $$(".nav-btn").forEach((button) => {
    button.classList.toggle("active", button.dataset.view === view);
  });
  renderView();
}

function renderView() {
  if (!state.current) {
    renderEmpty("Todavía no hay ninguna auditoría. Ejecuta la primera para ver el estado del equipo.");
    return;
  }
  switch (state.view) {
    case "accounts": renderAccounts(); break;
    case "logins": renderLogins(); break;
    case "integrity": renderIntegrity(); break;
    case "hardening": renderHardening(); break;
    case "bestpractices": renderBestPractices(); break;
    case "web": renderWeb(); break;
    case "forensic": renderForensic(); break;
    case "timeline": renderTimeline(); break;
    case "mapa": renderMapa(); break;
    case "findings": renderFindings(); break;
    case "history": renderHistory(); break;
    default: renderOverview();
  }
}

function loadingView(message) {
  $("#view").innerHTML = `<div class="empty"><div class="glyph">▚</div><h2>${esc(message)}</h2><p>Un momento…</p></div>`;
}

function renderEmpty(message) {
  $("#view").innerHTML = `<div class="empty">
    <div class="glyph">▚</div>
    <h2>LOKI_FORENSIC</h2>
    <p>${esc(message)}</p>
    <div style="margin-top:14px"><button class="btn primary" data-action="open-audit">Ejecutar auditoría</button></div>
  </div>`;
}

/* ---------------------------------------------------------------- sidebar / top */

function currentHost() {
  return state.current?.host || state.overview?.last || {};
}

function auditHostKey(payload = state.current) {
  return payload?.remote?.host || payload?.host?.hostname || "local";
}

function currentRisk() {
  if (state.current?.risk) return state.current.risk;
  const meta = state.overview?.last;
  if (meta) return { score: meta.risk_score, label: meta.risk_label, total_findings: meta.findings_total };
  return { score: 0, label: "bajo", total_findings: 0 };
}

function renderSidebar() {
  const host = currentHost();
  const risk = currentRisk();
  const summary = state.current?.summary || state.overview?.last?.summary || {};
  const accounts = summary.accounts || {};
  const logins = summary.logins || {};
  const findings = summary.findings || {};
  const hostname = host.hostname || "equipo local";
  const os = host.os_name || state.overview?.last?.os || "—";
  const kernel = host.kernel || state.overview?.last?.kernel || "";
  const cls = riskClass(risk.label);
  const partial = state.current?.partial ?? state.overview?.last?.partial ?? false;
  const mode = state.current?.mode || state.overview?.last?.mode || "local";
  const remote = state.current?.remote || state.overview?.last?.remote || null;

  $("#side-host").innerHTML = `
    <div class="host-top">
      <div>
        <div class="host-name">${esc(hostname)}</div>
        <div class="host-os">${esc(os)}${kernel ? ` · ${esc(kernel)}` : ""}</div>
        ${remote ? `<div class="host-os mono">${esc(remote.user || "")}@${esc(remote.host || "")}:${esc(remote.port || 22)}</div>` : ""}
      </div>
      <div class="host-risk ${cls}">${Number(risk.score) || 0}<span>/100</span></div>
    </div>
    <div class="host-meta">
      <span class="meta-pill risk ${cls}">${esc(risk.label || "—")}</span>
      <span class="meta-pill">${partial ? "parcial" : "completa"}</span>
      <span class="meta-pill">${esc(mode)}</span>
    </div>
    <div class="host-stats">
      <div class="host-stat"><div class="n">${accounts.total ?? 0}</div><div class="l">cuentas</div></div>
      <div class="host-stat"><div class="n">${findings.total ?? 0}</div><div class="l">hallazgos</div></div>
      <div class="host-stat"><div class="n">${logins.failed_24h ?? 0}</div><div class="l">fallos 24h</div></div>
    </div>`;

  const hosts = state.overview?.hosts || [];
  $("#hosts-count").textContent = hosts.length;
  $("#host-list").innerHTML = hosts.length
    ? hosts.map((item) => {
      const itemRemote = item.remote || {};
      const itemCls = riskClass(item.risk_label);
      const label = item.hostname || item.host || "equipo";
      const where = itemRemote.host
        ? `ssh · ${itemRemote.user || ""}@${itemRemote.host}`
        : "local";
      return `<button class="history-item ${state.current?.id === item.last_audit_id ? "active" : ""}" data-action="open-audit-id" data-id="${esc(item.last_audit_id)}" type="button">
        <span class="dot ${itemCls}"></span>
        <span>
          <span class="history-date">${esc(label)}</span>
          <span class="history-sub">${esc(where)} · ${item.findings_total} hallazgos</span>
        </span>
        <span class="history-risk ${itemCls}">${item.risk_score}</span>
      </button>`;
    }).join("")
    : `<div class="muted small">Sin equipos auditados.</div>`;

  const history = state.audits || [];
  const latestByHost = new Set(hosts.map((item) => item.last_audit_id));
  const extra = history.filter((audit) => !latestByHost.has(audit.id));
  const server = state.overview?.server || {};
  $("#side-note").innerHTML = `
    <div>En la izquierda solo aparece la <b>última auditoría de cada equipo</b>. Las demás están en <b>Historial</b>.</div>
    <div style="margin-top:6px">Se conservan las últimas <b>${state.overview?.retention ?? 10}</b> auditorías por equipo${extra.length ? ` · ${extra.length} anteriores fuera de esta lista` : ""}.</div>
    <div style="margin-top:6px">Servidor local en <span class="mono">${esc(server.host || "127.0.0.1")}:${esc(server.port || 8790)}</span> · v${esc(server.version || "0.1.0")}</div>
    ${server.root ? `<div style="margin-top:6px">Ejecutando como root.</div>` : ""}
    ${server.sudo_nopasswd ? `<div style="margin-top:6px">Sudo sin contraseña disponible.</div>` : ""}`;
}

function renderTopMeta() {
  const host = currentHost();
  const risk = currentRisk();
  const cls = riskClass(risk.label);
  const last = state.current?.started_at || state.overview?.last?.started_at;
  $("#top-meta").innerHTML = `
    <span class="meta-pill">${esc(host.hostname || "equipo local")}</span>
    <span class="meta-pill risk ${cls}">riesgo <b>${Number(risk.score) || 0}</b> · ${esc(risk.label || "—")}</span>
    <span class="meta-pill">${last ? esc(fmtAgo(last)) : "sin auditorías"}</span>`;
  $("#foot-meta").textContent = state.current
    ? `${state.current.collector || "lokiforensic"} · ${fmtDate(state.current.finished_at)}`
    : "sin datos";
}

/* ---------------------------------------------------------------- overview */

function renderOverview() {
  const payload = state.current;
  const summary = payload.summary || {};
  const accounts = summary.accounts || {};
  const logins = summary.logins || {};
  const findings = summary.findings || {};
  const system = summary.system || {};
  const integ = summary.integrity || {};
  const hard = summary.hardening || {};
  const charts = summary.charts || {};
  const risk = payload.risk || { score: 0, label: "bajo", factors: [] };
  const factors = (risk.factors || []).slice(0, 5);
  const topFindings = (payload.findings || []).slice(0, 5);
  const remote = payload.remote || null;
  const hostName = payload.host?.hostname || "";
  const fqdn = payload.host?.fqdn || "";
  const hostLabel = remote
    ? `${esc(remote.user || "")}@${esc(remote.host || "")} · ${esc(hostName)}${fqdn && fqdn !== hostName ? ` (${esc(fqdn)})` : ""}`
    : esc(fqdn || hostName);

  const factorList = factors.length
    ? `<div class="legend">${factors.map((factor) => `
        <div class="legend-item">
          <span class="dot" style="background:var(--${riskClass(factor.severity) === "crit" ? "crit" : riskClass(factor.severity) === "high" ? "high" : riskClass(factor.severity) === "med" ? "med" : "low"})"></span>
          <span class="name" title="${esc(factor.title)}">${esc(factor.title)}</span>
          <span class="val">+${factor.points}</span>
        </div>`).join("")}</div>`
    : `<div class="muted small">Sin factores de riesgo relevantes.</div>`;

  $("#view").innerHTML = `
    <div class="page-head">
      <div>
        <h1 class="page-title">Resumen del equipo</h1>
        <div class="page-sub">${hostLabel} · auditoría ${esc(fmtDate(payload.started_at))} · ${esc(payload.collector || "")}</div>
      </div>
      <div class="head-actions">${exportButtons(payload)}</div>
    </div>

    ${payload.partial ? `<div class="banner warn">
      <span class="banner-icon">⚠</span>
      <div><b>Auditoría parcial.</b> Faltan permisos para leer shadow/btmp o parte de la evidencia.
      Las contraseñas y los accesos pueden estar incompletos.
      <button class="btn small" data-action="open-audit" style="margin-left:8px">Repetir con sudo</button></div>
    </div>` : ""}

    <div class="kpis">
      ${kpi("Riesgo", `${risk.score}/100`, risk.label || "", riskClass(risk.label))}
      ${kpi("Cuentas", accounts.total ?? 0, `${accounts.human ?? 0} humanas · ${accounts.system ?? 0} sistema`)}
      ${kpi("Privilegiadas", accounts.privileged ?? 0, `${accounts.sudo_nopasswd ?? 0} con NOPASSWD`, accounts.sudo_nopasswd ? "high" : "")}
      ${kpi("Sin contraseña", accounts.empty_password ?? 0, "cuentas con shell válido", accounts.empty_password ? "crit" : "")}
      ${kpi("Contraseñas antiguas", accounts.password_old ?? 0, "más de 365 días", accounts.password_old ? "med" : "")}
      ${kpi("Fallos 24 h", logins.failed_24h ?? 0, `${logins.failed_7d ?? 0} en 7 días`, logins.failed_24h ? "high" : "")}
      ${kpi("Sesiones activas", logins.active_sessions ?? 0, `${logins.unique_users_30d ?? 0} usuarios en 30 d`)}
      ${kpi("Hallazgos", findings.total ?? 0, `${findings.critical ?? 0} críticos · ${findings.high ?? 0} altos`, findings.critical ? "crit" : findings.high ? "high" : "")}
    </div>

    <div class="charts">
      <div class="chart-card">
        <div class="chart-title">Riesgo global <span>${esc(risk.total_findings ?? findings.total ?? 0)} hallazgos</span></div>
        <div class="donut-wrap">${gauge(risk.score, risk.label)}${factorList}</div>
      </div>
      <div class="chart-card">
        <div class="chart-title">Tipos de cuenta <span>${accounts.total ?? 0}</span></div>
        <div class="donut-wrap">${donut(charts.account_types || [], accounts.total || 0, "cuentas")}${legend(charts.account_types || [])}</div>
      </div>
      <div class="chart-card">
        <div class="chart-title">Severidad <span>${findings.total ?? 0} hallazgos</span></div>
        <div class="donut-wrap">${donut(charts.severity || [], findings.total || 0, "hallazgos")}${legend(charts.severity || [])}</div>
      </div>
      <div class="chart-card">
        <div class="chart-title">Usuarios con más accesos <span>30 días</span></div>
        ${bars(charts.top_users || [], "ok")}
      </div>
      <div class="chart-card">
        <div class="chart-title">IPs con más fallos <span>30 días</span></div>
        ${bars(charts.top_failed_ips || [], "crit")}
      </div>
      <div class="chart-card wide">
        <div class="chart-title">Accesos por día <span>últimos 30 días</span></div>
        ${sparkline(charts.timeline || [])}
      </div>
      <div class="chart-card wide">
        <div class="chart-title">Mapa de calor de accesos <span>éxitos · 30 días</span></div>
        ${heatmap(charts.heatmap?.ok || [])}
      </div>
      <div class="chart-card">
        <div class="chart-title">Estado del equipo</div>
        ${systemKv(system)}
      </div>
      ${payload.integrity ? `<div class="chart-card">
        <div class="chart-title">Integridad <span>${integ.suspicious_processes ?? 0} procesos sospechosos</span></div>
        ${bars(charts.integrity_files || [], "high")}
        <div class="kv"><span class="k">SUID / SGID</span><span class="v mono">${integ.suid ?? 0} / ${integ.sgid ?? 0}</span></div>
        <div class="kv"><span class="k">Capabilities sensibles</span><span class="v mono">${integ.dangerous_capabilities ?? 0}</span></div>
        <div class="kv"><span class="k">Ficheros sospechosos</span><span class="v mono">${integ.suspicious_files ?? 0}</span></div>
        <div style="margin-top:8px"><button class="btn ghost small" data-action="go-integrity" type="button">Ver integridad</button></div>
      </div>` : ""}
      ${payload.hardening ? `<div class="chart-card">
        <div class="chart-title">Hardening <span>${hard.package_altered ?? 0} ficheros alterados</span></div>
        ${bars(charts.hardening_checks || [], "ok")}
        <div class="kv"><span class="k">MAC</span><span class="v mono">${hard.apparmor_enabled ? "AppArmor" : hard.selinux_mode ? `SELinux ${esc(hard.selinux_mode)}` : "sin políticas"}</span></div>
        <div class="kv"><span class="k">Firewall</span><span class="v mono">${hard.firewall_active ? esc(hard.firewall_backend || "activo") : "inactivo"}</span></div>
        <div class="kv"><span class="k">Contenedores privilegiados</span><span class="v mono">${hard.privileged_containers ?? 0}</span></div>
        <div style="margin-top:8px"><button class="btn ghost small" data-action="go-hardening" type="button">Ver hardening</button></div>
      </div>` : ""}
      <div class="chart-card">
        <div class="chart-title">Errores de recolección <span>${(payload.errors || []).length}</span></div>
        ${errorsList(payload.errors || [])}
      </div>
    </div>

    <div class="section-title">Hallazgos prioritarios</div>
    <div class="finding-list">
      ${topFindings.length ? topFindings.map(findingCard).join("") : `<div class="muted small">Sin hallazgos.</div>`}
    </div>
    ${(payload.findings || []).length > topFindings.length ? `<div style="margin-top:10px"><button class="btn ghost small" data-action="go-findings">Ver los ${payload.findings.length} hallazgos</button></div>` : ""}
  `;
}

function systemKv(system) {
  const memory = system.memory || {};
  const disk = system.disk || {};
  const memoryUsed = memory.MemTotal
    ? pct(memory.MemTotal - (memory.MemAvailable || 0), memory.MemTotal)
    : null;
  const rows = [
    ["Actividad", fmtUptime(system.uptime_seconds)],
    ["Carga", Array.isArray(system.load) ? system.load.map((value) => value.toFixed(2)).join(" · ") : "—"],
    ["Memoria", memoryUsed !== null ? `${memoryUsed}% de ${fmtBytes(memory.MemTotal)}` : "—"],
    ["Disco /", disk.percent !== undefined ? `${disk.percent}% de ${fmtBytes(disk.total)}` : "—"],
    ["Paquetes", system.packages ?? "—"],
    ["Actualizaciones", system.updates ?? "—"],
    ["Servicios activos", system.services ?? "—"],
    ["Servicios fallidos", system.failed_services ?? "—"],
    ["Puertos a la escucha", system.listeners ?? "—"],
    ["Conexiones establecidas", system.established ?? "—"],
    ["Timers systemd", system.timers ?? "—"],
    ["Entradas cron", system.cron ?? "—"],
  ];
  return rows.map(([key, value]) => `<div class="kv"><span class="k">${esc(key)}</span><span class="v mono">${esc(value)}</span></div>`).join("");
}

function errorsList(errors) {
  if (!errors.length) return `<div class="muted small">Sin errores.</div>`;
  return `<ul class="list-clean">${errors.map((error) => `<li><b>${esc(error.section)}</b>: ${esc(error.message)}</li>`).join("")}</ul>`;
}

function exportButtons(payload) {
  const id = esc(payload.id);
  return `
    <a class="btn small" href="/api/audits/${id}/export.html">HTML</a>
    <a class="btn small" href="/api/audits/${id}/export.json">JSON</a>
    <a class="btn small" href="/api/audits/${id}/export.csv">CSV/ZIP</a>`;
}

/* ---------------------------------------------------------------- accounts */

function accountMatches(account) {
  const filter = ACCOUNT_FILTERS.find((item) => item.id === state.accountFilter) || ACCOUNT_FILTERS[0];
  if (!filter.test(account)) return false;
  const query = state.accountSearch.trim().toLowerCase();
  if (!query) return true;
  return [
    account.username, account.uid, account.gid, account.shell, account.home,
    account.account_type, account.primary_group, (account.groups || []).join(" "),
    account.last_login_ip, account.password_state,
  ].join(" ").toLowerCase().includes(query);
}

function accountsTableHtml() {
  const payload = state.current;
  const accounts = (payload.accounts || []).filter(accountMatches);
  const total = (payload.accounts || []).length;
  const rows = accounts.map((account) => {
    const password = {
      set: ["Establecida", "ok"],
      empty: ["Vacía", "crit"],
      locked: ["Bloqueada", "low"],
      disabled: ["Deshabilitada", "low"],
      unknown: ["Sin datos", "info"],
    }[account.password_state] || [account.password_state, "info"];
    const sudo = account.sudo_nopasswd
      ? badge("NOPASSWD", "crit")
      : account.sudo ? badge("sudo", "info") : `<span class="muted">—</span>`;
    const findings = account.findings_count
      ? badge(String(account.findings_count), "high")
      : `<span class="muted">0</span>`;
    return `<tr class="clickable account-row" data-action="open-account" data-user="${esc(account.username)}">
      <td class="mono">${esc(account.username)}</td>
      <td class="num">${account.uid}</td>
      <td>${esc(account.account_type)}</td>
      <td class="mono">${esc(account.shell || "—")}</td>
      <td>${badge(password[0], password[1])}</td>
      <td class="num">${account.password_age_days ?? "—"}</td>
      <td>${sudo}</td>
      <td class="num">${account.ssh_keys_count || 0}</td>
      <td>${account.last_login ? esc(fmtShort(account.last_login)) : `<span class="muted">—</span>`}</td>
      <td>${findings}</td>
    </tr>`;
  }).join("");

  return `<div class="table-wrap">
    <table>
      <thead><tr>
        <th>Usuario</th><th class="right">UID</th><th>Tipo</th><th>Shell</th>
        <th>Contraseña</th><th class="right">Edad</th><th>Sudo</th>
        <th class="right">SSH</th><th>Último acceso</th><th>Hallazgos</th>
      </tr></thead>
      <tbody>${rows || `<tr><td colspan="10" class="muted">Ninguna cuenta coincide con el filtro.</td></tr>`}</tbody>
    </table>
  </div>
  <div class="hint" style="margin-top:6px">Mostrando ${accounts.length} de ${total} cuentas.</div>`;
}

function renderAccounts() {
  const payload = state.current;
  const accounts = payload.accounts || [];
  const counts = Object.fromEntries(ACCOUNT_FILTERS.map((filter) => [
    filter.id, accounts.filter((account) => filter.test(account)).length,
  ]));
  const chips = ACCOUNT_FILTERS.map((filter) => `
    <button class="chip ${state.accountFilter === filter.id ? "active" : ""}" data-action="account-filter" data-filter="${filter.id}" type="button">
      ${esc(filter.label)}<span class="n">${counts[filter.id]}</span>
    </button>`).join("");

  $("#view").innerHTML = `
    <div class="page-head">
      <div>
        <h1 class="page-title">Cuentas</h1>
        <div class="page-sub">Inventario local, privilegios, contraseñas y claves SSH.</div>
      </div>
      <div class="head-actions">${exportButtons(payload)}</div>
    </div>
    <div class="toolbar">
      <input class="search" id="account-search" type="search" placeholder="Buscar usuario, UID, shell, grupo…  ( / )" value="${esc(state.accountSearch)}" autocomplete="off" spellcheck="false">
      <div class="chips">${chips}</div>
    </div>
    <div id="accounts-table">${accountsTableHtml()}</div>`;

  const search = $("#account-search");
  if (search) {
    search.focus();
    search.setSelectionRange(search.value.length, search.value.length);
  }
}

function updateAccountsTable() {
  const container = $("#accounts-table");
  if (container) container.innerHTML = accountsTableHtml();
}

function openAccount(username) {
  const payload = state.current;
  const account = (payload.accounts || []).find((item) => item.username === username);
  if (!account) return;
  const findings = (payload.findings || []).filter((finding) => finding.subject === username);
  const passwordState = {
    set: "Establecida", empty: "Vacía", locked: "Bloqueada",
    disabled: "Deshabilitada", unknown: "Sin datos",
  }[account.password_state] || account.password_state;

  const fields = [
    ["UID / GID", `${account.uid} / ${account.gid}`],
    ["Tipo", account.account_type],
    ["Grupo principal", account.primary_group],
    ["Shell", account.shell || "—"],
    ["Home", account.home || "—"],
    ["Permisos home", account.home_mode || "—"],
    ["Contraseña", passwordState],
    ["Algoritmo", account.password_algo || "—"],
    ["Último cambio", account.password_last_change || "—"],
    ["Edad", account.password_age_days !== null && account.password_age_days !== undefined ? `${account.password_age_days} días` : "—"],
    ["Máx. días", account.password_max_days ?? "—"],
    ["Caducada", account.password_expired ? "Sí" : "No"],
    ["Bloqueada", account.locked ? "Sí" : "No"],
    ["Sudo", account.sudo ? (account.sudo_nopasswd ? "Sí (NOPASSWD)" : "Sí") : "No"],
    ["Último acceso", account.last_login ? fmtDate(account.last_login) : "—"],
    ["Origen", account.last_login_ip || "—"],
    ["Nº accesos", account.login_count ?? 0],
    ["Claves SSH", account.ssh_keys_count ?? 0],
    ["Permisos ~/.ssh", account.ssh_dir_mode || "—"],
    ["Permisos authorized_keys", account.ssh_keys_mode || "—"],
  ];

  const keys = (account.ssh_keys || []).length
    ? `<div class="table-wrap" style="max-height:240px"><table>
        <thead><tr><th>Tipo</th><th>Huella</th><th>Comentario</th><th>Opciones</th></tr></thead>
        <tbody>${account.ssh_keys.map((key) => `<tr>
          <td class="mono">${esc(key.type)}</td>
          <td class="mono small">${esc(key.fingerprint || "—")}</td>
          <td>${esc(key.comment || "—")}</td>
          <td class="mono small">${esc(key.options || "—")}</td>
        </tr>`).join("")}</tbody>
      </table></div>`
    : `<div class="muted small">Sin claves SSH autorizadas.</div>`;

  const rules = (account.sudo_rules || []).length
    ? `<div class="code">${esc(account.sudo_rules.join("\n"))}</div>`
    : `<div class="muted small">Sin reglas sudo específicas detectadas.</div>`;

  const findingList = findings.length
    ? `<div class="finding-list">${findings.map(findingCard).join("")}</div>`
    : `<div class="muted small">Sin hallazgos asociados.</div>`;

  openModal(`Cuenta · ${username}`, `
    <div class="modal-grid">${fields.map(([label, value]) => `
      <div class="field"><div class="l">${esc(label)}</div><div class="v ${label === "Home" || label === "Shell" ? "mono" : ""}">${esc(value)}</div></div>`).join("")}</div>
    <div class="section-title">Grupos</div>
    <div class="pill-row">${(account.groups || []).map((group) => badge(group)).join("") || `<span class="muted small">—</span>`}</div>
    <div class="section-title">Hallazgos de la cuenta</div>
    ${findingList}
    <div class="section-title">Reglas sudo</div>
    ${rules}
    <div class="section-title">Claves SSH</div>
    ${keys}
  `);
}

/* ---------------------------------------------------------------- logins */

function renderLogins() {
  const payload = state.current;
  const summary = payload.summary || {};
  const logins = summary.logins || {};
  const charts = summary.charts || {};
  const success = (payload.logins?.success || []).slice(-200).reverse();
  const failed = (payload.logins?.failed || []).slice(-200).reverse();
  const sessions = payload.logins?.sessions || [];
  const journal = payload.auth?.journal || {};
  const events = (journal.events || []).slice(-200).reverse();
  const bans = payload.auth?.fail2ban?.bans || [];

  const successRows = success.map((entry) => `<tr>
    <td class="mono">${esc(entry.username)}</td>
    <td class="mono">${esc(entry.tty || "—")}</td>
    <td class="mono">${esc(entry.host || "—")}</td>
    <td>${esc(fmtDate(entry.login_at))}</td>
    <td>${esc(entry.duration || "—")}</td>
  </tr>`).join("");

  const failedRows = failed.map((entry) => `<tr>
    <td class="mono">${esc(entry.username)}</td>
    <td class="mono">${esc(entry.tty || "—")}</td>
    <td class="mono">${esc(entry.host || "—")}</td>
    <td>${esc(fmtDate(entry.login_at))}</td>
  </tr>`).join("");

  const sessionRows = sessions.map((entry) => `<tr>
    <td class="mono">${esc(entry.username)}</td>
    <td class="mono">${esc(entry.tty)}</td>
    <td>${esc(entry.since || "—")}</td>
  </tr>`).join("");

  const journalRows = events.map((entry) => `<tr>
    <td>${esc(fmtDate(entry.time))}</td>
    <td>${badge(entry.kind === "ok" ? "ok" : entry.kind === "fail" ? "fallo" : "inválido", entry.kind === "ok" ? "ok" : entry.kind === "fail" ? "crit" : "med")}</td>
    <td class="mono">${esc(entry.username || "—")}</td>
    <td class="mono">${esc(entry.ip || "—")}</td>
  </tr>`).join("");

  $("#view").innerHTML = `
    <div class="page-head">
      <div>
        <h1 class="page-title">Accesos y autenticación</h1>
        <div class="page-sub">Histórico de sesiones, intentos fallidos, journal y sesiones activas.</div>
      </div>
      <div class="head-actions">${exportButtons(payload)}</div>
    </div>

    <div class="kpis">
      ${kpi("Correctos 24 h", logins.success_24h ?? 0, `${logins.success_7d ?? 0} en 7 días`, "ok")}
      ${kpi("Fallos 24 h", logins.failed_24h ?? 0, `${logins.failed_7d ?? 0} en 7 días`, logins.failed_24h ? "crit" : "")}
      ${kpi("Correctos 30 d", logins.success_30d ?? 0, `${logins.total_success ?? 0} históricos`)}
      ${kpi("Fallos 30 d", logins.failed_30d ?? 0, `${logins.total_failed ?? 0} históricos`, logins.failed_30d ? "high" : "")}
      ${kpi("Usuarios 30 d", logins.unique_users_30d ?? 0, `${logins.unique_ips_30d ?? 0} IPs de origen`)}
      ${kpi("Sesiones activas", logins.active_sessions ?? 0, "ahora mismo")}
      ${kpi("Journal", logins.journal_ok ?? 0, `${logins.journal_fail ?? 0} fallos SSH`, logins.journal_available ? "" : "info")}
      ${kpi("Fail2ban", logins.fail2ban_bans ?? 0, "bans registrados", logins.fail2ban_bans ? "med" : "")}
    </div>

    <div class="charts">
      <div class="chart-card wide">
        <div class="chart-title">Accesos por día <span>últimos 30 días</span></div>
        ${timelineBars(charts.timeline || [])}
      </div>
      <div class="chart-card wide">
        <div class="chart-title">Mapa de calor <span>éxitos · 30 días</span></div>
        ${heatmap(charts.heatmap?.ok || [])}
      </div>
      <div class="chart-card">
        <div class="chart-title">Usuarios con más accesos <span>30 días</span></div>
        ${bars(charts.top_users || [], "ok")}
      </div>
      <div class="chart-card">
        <div class="chart-title">IPs con más fallos <span>30 días</span></div>
        ${bars(charts.top_failed_ips || [], "crit")}
      </div>
      <div class="chart-card">
        <div class="chart-title">Usuarios con más fallos <span>30 días</span></div>
        ${bars(charts.top_failed_users || [], "high")}
      </div>
      <div class="chart-card">
        <div class="chart-title">Fuentes de datos</div>
        ${Object.entries(payload.logins?.sources || {}).map(([key, value]) => `<div class="kv"><span class="k">${esc(key)}</span><span class="v mono">${esc(value)}</span></div>`).join("")}
      </div>
    </div>

    <div class="section-title">Sesiones activas</div>
    <div class="table-wrap" style="max-height:240px">
      <table><thead><tr><th>Usuario</th><th>TTY</th><th>Desde</th></tr></thead>
      <tbody>${sessionRows || `<tr><td colspan="3" class="muted">Sin sesiones activas.</td></tr>`}</tbody></table>
    </div>

    <div class="section-title">Accesos correctos <span class="muted small">(últimos 200)</span></div>
    <div class="table-wrap" style="max-height:360px">
      <table><thead><tr><th>Usuario</th><th>TTY</th><th>Origen</th><th>Entrada</th><th>Duración</th></tr></thead>
      <tbody>${successRows || `<tr><td colspan="5" class="muted">Sin registros.</td></tr>`}</tbody></table>
    </div>

    <div class="section-title">Intentos fallidos <span class="muted small">(últimos 200)</span></div>
    <div class="table-wrap" style="max-height:360px">
      <table><thead><tr><th>Usuario</th><th>TTY</th><th>Origen</th><th>Fecha</th></tr></thead>
      <tbody>${failedRows || `<tr><td colspan="4" class="muted">Sin registros de fallos.</td></tr>`}</tbody></table>
    </div>

    <div class="section-title">Journal SSH <span class="muted small">(últimos 200)</span></div>
    <div class="table-wrap" style="max-height:300px">
      <table><thead><tr><th>Fecha</th><th>Tipo</th><th>Usuario</th><th>IP</th></tr></thead>
      <tbody>${journalRows || `<tr><td colspan="4" class="muted">Journal no disponible o sin eventos SSH.</td></tr>`}</tbody></table>
    </div>

    ${bans.length ? `<div class="section-title">Bans de fail2ban</div><div class="table-wrap" style="max-height:220px"><table><thead><tr><th>IP</th><th class="right">Bans</th></tr></thead><tbody>${bans.map((ban) => `<tr><td class="mono">${esc(ban.ip)}</td><td class="num">${ban.count}</td></tr>`).join("")}</tbody></table></div>` : ""}
  `;
}

/* ---------------------------------------------------------------- integrity */

function integrityTable(headers, rows, emptyColspan) {
  return `<div class="table-wrap" style="max-height:420px">
    <table><thead><tr>${headers.map((header) => `<th>${esc(header)}</th>`).join("")}</tr></thead>
    <tbody>${rows || `<tr><td colspan="${emptyColspan}" class="muted">Sin datos.</td></tr>`}</tbody></table>
  </div>`;
}

function renderIntegrity() {
  const payload = state.current;
  const integrity = payload.integrity;
  const integ = payload.summary?.integrity || {};

  if (!integrity) {
    $("#view").innerHTML = `
      <div class="page-head">
        <div>
          <h1 class="page-title">Integridad</h1>
          <div class="page-sub">SUID/SGID, capabilities, ficheros, procesos y conexiones.</div>
        </div>
        <div class="head-actions">${exportButtons(payload)}</div>
      </div>
      <div class="banner warn">
        <span class="banner-icon">⚠</span>
        <div><b>Esta auditoría es anterior a la vista de integridad.</b>
        No contiene datos de SUID/SGID, capabilities, procesos ni conexiones.
        Ejecuta una auditoría nueva para verlos.
        <button class="btn small" data-action="open-audit" style="margin-left:8px">Auditar ahora</button></div>
      </div>`;
    return;
  }

  const suid = integrity.suid_sgid || [];
  const caps = integrity.capabilities || [];
  const files = integrity.suspicious_files || [];
  const processes = [...(integrity.processes || [])].sort((a, b) =>
    (Number(b.suspicious) - Number(a.suspicious)) || ((a.pid || 0) - (b.pid || 0)));
  const connections = integrity.connections || [];

  const suidRows = suid.map((item) => `<tr>
    <td class="mono">${esc(item.path)}</td>
    <td class="mono">${esc(item.mode || "—")}</td>
    <td>${esc(item.owner || "—")}</td>
    <td>${item.suid ? badge("SUID", "high") : ""} ${item.sgid ? badge("SGID", "med") : ""} ${item.world_writable ? badge("777", "crit") : ""}</td>
    <td>${item.package ? esc(item.package) : `<span class="muted">sin paquete</span>`}</td>
    <td>${esc(fmtShort(item.mtime))}</td>
  </tr>`).join("");

  const capRows = caps.map((item) => `<tr>
    <td class="mono">${esc(item.path)}</td>
    <td class="mono small">${esc((item.capabilities || []).join(", ") || "—")}</td>
    <td>${(item.dangerous || []).map((cap) => badge(cap, "high")).join(" ") || `<span class="muted">—</span>`}</td>
    <td>${item.package ? esc(item.package) : `<span class="muted">sin paquete</span>`}</td>
  </tr>`).join("");

  const fileRows = files.map((item) => `<tr>
    <td>${badge(FILE_CATEGORY_LABELS[item.category] || item.category || "—", item.world_writable ? "crit" : "med")}</td>
    <td class="mono">${esc(item.path)}</td>
    <td class="mono">${esc(item.mode || "—")}</td>
    <td>${esc(item.owner || "—")}</td>
    <td>${esc(fmtShort(item.mtime))}</td>
  </tr>`).join("");

  const processRows = processes.slice(0, 500).map((item) => `<tr class="${item.suspicious ? "suspicious-row" : ""}">
    <td class="num mono">${item.pid}</td>
    <td>${esc(item.user || "—")}</td>
    <td>${esc(item.name || "—")} ${item.suspicious ? badge("sospechoso", "high") : ""}</td>
    <td class="mono small">${esc(item.exe || "—")}${item.deleted_exe ? " (borrado)" : ""}</td>
    <td>${esc(fmtShort(item.started_at))}</td>
    <td class="mono small" title="${esc(item.cmdline || "")}">${esc((item.cmdline || "").slice(0, 140))}</td>
  </tr>`).join("");

  const connectionRows = connections.map((item) => `<tr>
    <td class="mono">${esc(item.proto || "—")}</td>
    <td class="mono">${esc(item.local || "—")}:${esc(item.local_port || "")}</td>
    <td class="mono">${esc(item.peer || "—")}:${esc(item.peer_port || "")}</td>
    <td>${esc(item.process || "—")}</td>
    <td class="num mono">${item.pid ?? "—"}</td>
    <td>${esc(item.user || "—")}</td>
  </tr>`).join("");

  $("#view").innerHTML = `
    <div class="page-head">
      <div>
        <h1 class="page-title">Integridad</h1>
        <div class="page-sub">SUID/SGID, capabilities, ficheros, procesos y conexiones. Solo metadatos: nunca se lee el contenido de los ficheros.</div>
      </div>
      <div class="head-actions">${exportButtons(payload)}</div>
    </div>

    ${integ.truncated ? `<div class="banner warn"><span class="banner-icon">⚠</span><div>Algunos listados se han truncado por volumen. Revisa las rutas manualmente si necesitas el detalle completo.</div></div>` : ""}
    ${integrity.capabilities_available === false ? `<div class="banner warn"><span class="banner-icon">⚠</span><div><span class="mono">getcap</span> no está instalado: no se pudieron leer las capabilities.</div></div>` : ""}

    <div class="kpis">
      ${kpi("SUID", integ.suid ?? 0, `${integ.suid_suspicious ?? 0} sospechosos`, integ.suid_suspicious ? "high" : "")}
      ${kpi("SGID", integ.sgid ?? 0, "bits de grupo")}
      ${kpi("Capabilities", integ.capabilities ?? 0, `${integ.dangerous_capabilities ?? 0} sensibles`, integ.dangerous_capabilities ? "med" : "")}
      ${kpi("Ficheros sospechosos", integ.suspicious_files ?? 0, "solo metadatos", integ.suspicious_files ? "med" : "")}
      ${kpi("Procesos", integ.processes ?? 0, `${integ.suspicious_processes ?? 0} sospechosos`, integ.suspicious_processes ? "high" : "")}
      ${kpi("Conexiones", integ.connections ?? 0, "establecidas")}
      ${kpi("Escaneo", integ.deep_scan ? "profundo" : "normal", integ.package_tool ? `paquetes: ${integ.package_tool}` : "sin gestor de paquetes")}
    </div>

    <div class="section-title">Binarios SUID/SGID <span class="muted small">${suid.length}</span></div>
    ${integrityTable(["Ruta", "Permisos", "Propietario", "Bits", "Paquete", "Fecha"], suidRows, 6)}

    <div class="section-title">Capabilities <span class="muted small">${caps.length}</span></div>
    ${integrityTable(["Ruta", "Capabilities", "Sensibles", "Paquete"], capRows, 4)}

    <div class="section-title">Ficheros sospechosos <span class="muted small">${files.length}</span></div>
    ${integrityTable(["Categoría", "Ruta", "Permisos", "Propietario", "Fecha"], fileRows, 5)}

    <div class="section-title">Procesos <span class="muted small">${processes.length} · sospechosos primero</span></div>
    ${integrityTable(["PID", "Usuario", "Nombre", "Ejecutable", "Inicio", "Comando"], processRows, 6)}

    <div class="section-title">Conexiones establecidas <span class="muted small">${connections.length}</span></div>
    ${integrityTable(["Proto", "Local", "Remoto", "Proceso", "PID", "Usuario"], connectionRows, 6)}
  `;
}

/* ---------------------------------------------------------------- hardening */

function renderHardening() {
  const payload = state.current;
  const hardening = payload.hardening;
  const hard = payload.summary?.hardening || {};

  if (!hardening) {
    $("#view").innerHTML = `
      <div class="page-head">
        <div>
          <h1 class="page-title">Hardening</h1>
          <div class="page-sub">Kernel, módulos MAC, firewall, paquetes y contenedores.</div>
        </div>
        <div class="head-actions">${exportButtons(payload)}</div>
      </div>
      <div class="banner warn">
        <span class="banner-icon">⚠</span>
        <div><b>Esta auditoría es anterior a la vista de hardening.</b>
        No contiene datos de kernel, firewall, paquetes ni contenedores.
        Ejecuta una auditoría nueva para verlos.
        <button class="btn small" data-action="open-audit" style="margin-left:8px">Auditar ahora</button></div>
      </div>`;
    return;
  }

  const kernel = hardening.kernel || {};
  const security = hardening.security || {};
  const firewall = hardening.firewall || {};
  const packages = hardening.packages || {};
  const containers = hardening.containers || {};
  const usb = hardening.usb || {};
  const apparmor = security.apparmor || {};
  const selinux = security.selinux || {};

  const modules = kernel.modules || [];
  const anomalies = packages.anomalies || [];
  const readableAnomalies = anomalies.filter((item) => !item.unreadable);
  const unreadableAnomalies = anomalies.filter((item) => item.unreadable);
  const usbDevices = usb.devices || [];

  const docker = containers.docker || {};
  const podman = containers.podman || {};
  const runningContainers = (docker.running || 0) + (podman.running || 0);
  const totalContainers = (docker.total || 0) + (podman.total || 0);

  const privilegedByTool = {};
  for (const tool of ["docker", "podman"]) {
    const info = containers[tool] || {};
    privilegedByTool[tool] = new Set((info.privileged || []).map((item) => item.name));
  }

  const macLabel = apparmor.enabled
    ? "AppArmor"
    : selinux.enabled
      ? `SELinux ${selinux.mode || ""}`.trim()
      : (apparmor.available || selinux.available ? "deshabilitado" : "ausente");

  const kernelRows = [
    ["ASLR", kernel.aslr, kernel.aslr === 2 ? "ok" : "med"],
    ["kptr_restrict", kernel.kptr_restrict, (kernel.kptr_restrict ?? 0) >= 1 ? "ok" : "med"],
    ["dmesg_restrict", kernel.dmesg_restrict, kernel.dmesg_restrict === 1 ? "ok" : "med"],
    ["BPF sin privilegios", kernel.unprivileged_bpf_disabled, (kernel.unprivileged_bpf_disabled ?? 0) >= 1 ? "ok" : "med"],
    ["Yama ptrace", kernel.yama_ptrace_scope, (kernel.yama_ptrace_scope ?? 0) >= 1 ? "ok" : "med"],
    ["Kernel tainted", kernel.tainted, kernel.tainted ? "low" : "ok"],
  ].map(([label, value, cls]) => `<div class="kv">
      <span class="k">${esc(label)}</span>
      <span class="v mono ${cls}">${esc(value ?? "—")}</span>
    </div>`).join("");

  const moduleRows = modules.map((item) => `<tr>
    <td class="mono">${esc(item.name)}</td>
    <td class="num mono">${esc(item.size ?? "—")}</td>
    <td class="num mono">${esc(item.refcount ?? "—")}</td>
    <td class="mono small">${esc((item.dependencies || []).join(", ") || "—")}</td>
    <td>${esc(item.state || "—")}</td>
  </tr>`).join("");

  const anomalyRows = anomalies.map((item) => `<tr>
    <td class="mono">${esc(item.package || "—")}</td>
    <td class="mono small">${esc(item.path || "—")}</td>
    <td class="small">${esc((item.reasons || []).join(", ") || "—")}</td>
    <td>
      ${item.missing ? badge("ausente", "crit") : ""}
      ${item.unreadable ? badge("ilegible", "low") : ""}
      ${!item.missing && !item.unreadable ? badge("alterado", "med") : ""}
    </td>
  </tr>`).join("");

  const containerRows = [];
  for (const tool of ["docker", "podman"]) {
    const info = containers[tool] || {};
    for (const item of info.containers || []) {
      const privileged = privilegedByTool[tool].has(item.name);
      containerRows.push(`<tr>
        <td>${esc(tool)}</td>
        <td class="mono">${esc(item.name || "—")}</td>
        <td class="mono small">${esc(item.image || "—")}</td>
        <td>${esc(item.status || "—")} ${privileged ? badge("privilegiado", "high") : ""}</td>
        <td class="mono small">${esc(item.ports || "—")}</td>
      </tr>`);
    }
  }

  const usbRows = usbDevices.map((item) => `<tr>
    <td class="num mono">${esc(item.bus || "—")}</td>
    <td class="num mono">${esc(item.device || "—")}</td>
    <td class="mono">${esc(item.id || "—")}</td>
    <td>${esc(item.description || "—")}</td>
  </tr>`).join("");

  const packageBanners = [
    packages.error ? `<div class="banner warn"><span class="banner-icon">⚠</span><div>No se pudo verificar la integridad de paquetes: ${esc(packages.error)}</div></div>` : "",
    packages.limited ? `<div class="banner"><span class="banner-icon">ℹ</span><div>Verificación de paquetes limitada: ${unreadableAnomalies.length} fichero(s) no se pudieron comprobar por permisos. Ejecuta con sudo para completar el chequeo.</div></div>` : "",
  ].join("");

  $("#view").innerHTML = `
    <div class="page-head">
      <div>
        <h1 class="page-title">Hardening</h1>
        <div class="page-sub">Kernel, módulos de seguridad, firewall, integridad de paquetes, contenedores y USB. Solo metadatos.</div>
      </div>
      <div class="head-actions">${exportButtons(payload)}</div>
    </div>

    ${packageBanners}

    <div class="kpis">
      ${kpi("ASLR", kernel.aslr ?? "—", kernel.aslr === 2 ? "completo" : "revisar", kernel.aslr === 2 ? "" : "med")}
      ${kpi("MAC", macLabel, (apparmor.enabled || selinux.enabled) ? "aplicando políticas" : "sin políticas activas", (apparmor.enabled || selinux.enabled) ? "" : "med")}
      ${kpi("Firewall", firewall.active ? "activo" : "inactivo", firewall.active ? (firewall.backend || "detectado") : "sin filtrado", firewall.active ? "" : "med")}
      ${kpi("Paquetes", packages.checked ? readableAnomalies.length : "sin verificar", packages.checked ? `${packages.mode || "?"} · ${packages.packages ?? 0} revisados` : (packages.mode === "off" ? "desactivado" : "sin datos"), readableAnomalies.length ? (packages.missing ? "high" : "med") : "")}
      ${kpi("Contenedores", `${runningContainers}/${totalContainers}`, "en ejecución", runningContainers ? "info" : "")}
      ${kpi("Privilegiados", hard.privileged_containers ?? 0, "privileged o docker.sock", hard.privileged_containers ? "high" : "")}
      ${kpi("Red del host", hard.host_network_containers ?? 0, "network=host", hard.host_network_containers ? "med" : "")}
      ${kpi("USB", usbDevices.length, usb.available ? "detectados" : "sin lsusb")}
      ${kpi("Módulos", kernel.modules_count ?? modules.length, "cargados")}
    </div>

    <div class="charts">
      <div class="chart-card">
        <div class="chart-title">Parámetros del kernel</div>
        ${kernelRows}
      </div>
      <div class="chart-card">
        <div class="chart-title">Control de acceso</div>
        <div class="kv"><span class="k">LSM</span><span class="v mono small">${esc((security.lsm || []).join(", ") || "—")}</span></div>
        <div class="kv"><span class="k">AppArmor</span><span class="v mono">${apparmor.enabled ? "activo" : apparmor.available ? "disponible" : "ausente"}</span></div>
        <div class="kv"><span class="k">Perfiles</span><span class="v mono">${apparmor.profiles ?? 0} · ${apparmor.complain ?? 0} complain</span></div>
        <div class="kv"><span class="k">SELinux</span><span class="v mono">${esc(selinux.mode || (selinux.available ? "disponible" : "ausente"))}</span></div>
        <div class="kv"><span class="k">Backends firewall</span><span class="v mono small">${esc((firewall.active_backends || []).join(", ") || "—")}</span></div>
      </div>
      <div class="chart-card">
        <div class="chart-title">Integridad de paquetes</div>
        <div class="kv"><span class="k">Gestor</span><span class="v mono">${esc(packages.tool || "—")}</span></div>
        <div class="kv"><span class="k">Modo</span><span class="v mono">${esc(packages.mode || "—")}</span></div>
        <div class="kv"><span class="k">Paquetes revisados</span><span class="v mono">${packages.packages ?? 0}</span></div>
        <div class="kv"><span class="k">Ficheros alterados</span><span class="v mono ${readableAnomalies.length ? "med" : "ok"}">${readableAnomalies.length}</span></div>
        <div class="kv"><span class="k">Ausentes</span><span class="v mono ${packages.missing ? "high" : "ok"}">${packages.missing ?? 0}</span></div>
        <div class="kv"><span class="k">Ilegibles</span><span class="v mono">${unreadableAnomalies.length}</span></div>
      </div>
      <div class="chart-card">
        <div class="chart-title">Contenedores</div>
        <div class="kv"><span class="k">Docker</span><span class="v mono">${docker.running ?? 0} / ${docker.total ?? 0}</span></div>
        <div class="kv"><span class="k">Podman</span><span class="v mono">${podman.running ?? 0} / ${podman.total ?? 0}</span></div>
        <div class="kv"><span class="k">Imágenes</span><span class="v mono">${(docker.images || 0) + (podman.images || 0)}</span></div>
        <div class="kv"><span class="k">Volúmenes</span><span class="v mono">${(docker.volumes || 0) + (podman.volumes || 0)}</span></div>
        <div class="kv"><span class="k">Privilegiados</span><span class="v mono ${hard.privileged_containers ? "high" : "ok"}">${hard.privileged_containers ?? 0}</span></div>
        <div class="kv"><span class="k">Red del host</span><span class="v mono ${hard.host_network_containers ? "med" : "ok"}">${hard.host_network_containers ?? 0}</span></div>
      </div>
    </div>

    <div class="section-title">Módulos del kernel <span class="muted small">${modules.length}</span></div>
    ${integrityTable(["Módulo", "Tamaño", "Refs", "Dependencias", "Estado"], moduleRows, 5)}

    <div class="section-title">Anomalías de paquetes <span class="muted small">${readableAnomalies.length} legibles · ${unreadableAnomalies.length} ilegibles</span></div>
    ${integrityTable(["Paquete", "Ruta", "Motivos", "Estado"], anomalyRows, 4)}

    <div class="section-title">Contenedores <span class="muted small">${containerRows.length}</span></div>
    ${integrityTable(["Motor", "Nombre", "Imagen", "Estado", "Puertos"], containerRows.join(""), 5)}

    <div class="section-title">Dispositivos USB <span class="muted small">${usbDevices.length}</span></div>
    ${integrityTable(["Bus", "Dispositivo", "ID", "Descripción"], usbRows, 4)}
  `;
}

/* ---------------------------------------------------------------- web / certs / db */

function listenerText(items) {
  const list = items || [];
  if (!list.length) return "—";
  return list.map((item) => `${item.proto || "?"} ${item.local || "?"}:${item.port || "?"}`).join(", ");
}

function renderBestPractices() {
  const payload = state.current;
  const bp = payload.best_practices;
  const summary = payload.summary?.best_practices || {};

  if (!bp) {
    $("#view").innerHTML = `
      <div class="page-head">
        <div>
          <h1 class="page-title">Buenas prácticas</h1>
          <div class="page-sub">Configuración del sistema y recomendaciones de seguridad.</div>
        </div>
        <div class="head-actions">${exportButtons(payload)}</div>
      </div>
      <div class="banner warn">
        <span class="banner-icon">⚠</span>
        <div><b>Esta auditoría es anterior a la vista de buenas prácticas.</b>
        No contiene comprobaciones de configuración. Ejecuta una auditoría nueva
        para revisar SSH, sudo, contraseñas, servicios y permisos.
        <button class="btn small" data-action="open-audit" style="margin-left:8px">Auditar ahora</button></div>
      </div>`;
    return;
  }

  const checks = bp.checks || [];
  const counts = {
    all: checks.length,
    fallo: checks.filter((item) => item.state === "fallo").length,
    aviso: checks.filter((item) => item.state === "aviso").length,
    ok: checks.filter((item) => item.state === "ok").length,
    no_evaluable: checks.filter((item) => item.state === "no_evaluable").length,
    no_aplica: checks.filter((item) => item.state === "no_aplica").length,
  };
  const filters = [
    ["all", "Todas"], ["fallo", "Fallos"], ["aviso", "Avisos"],
    ["ok", "Correctas"], ["no_evaluable", "No evaluables"],
  ];
  const chips = filters.map(([id, label]) => `
    <button class="chip ${state.bpFilter === id ? "active" : ""}" data-action="bp-filter" data-filter="${id}" type="button">
      ${esc(label)}<span class="n">${counts[id] ?? 0}</span>
    </button>`).join("");

  const evaluable = counts.fallo + counts.aviso + counts.ok;
  const compliance = evaluable ? Math.round((counts.ok / evaluable) * 100) : 0;
  const cis = summary.cis || {};
  const cisL1 = cis.L1 || {};
  const cisL2 = cis.L2 || {};
  const cisAvailable = summary.cis_available ?? Boolean(Object.keys(cis).length);
  const cisClass = (score) => (score >= 80 ? "" : score >= 60 ? "med" : "high");
  const profileOptions = [
    ["all", "Todos los perfiles"],
    ["L1", "CIS Level 1"],
    ["L2", "CIS Level 2"],
  ].map(([value, label]) => `<option value="${value}" ${state.bpProfile === value ? "selected" : ""}>${esc(label)}</option>`).join("");

  $("#view").innerHTML = `
    <div class="page-head">
      <div>
        <h1 class="page-title">Buenas prácticas</h1>
        <div class="page-sub">Configuración revisada y recomendaciones. Solo metadatos y líneas relevantes; nada se aplica automáticamente.</div>
      </div>
      <div class="head-actions">${exportButtons(payload)}</div>
    </div>

    ${bp.truncated ? `<div class="banner"><span class="banner-icon">ℹ</span><div>Se alcanzó el límite de ficheros revisados. Ejecuta con sudo o revisa la configuración por servicio para completar la cobertura.</div></div>` : ""}
    ${summary.no_evaluable ? `<div class="banner"><span class="banner-icon">ℹ</span><div>${summary.no_evaluable} comprobación(es) no se pudieron evaluar por permisos o porque el fichero no existe. Ejecuta con sudo para ampliar la cobertura.</div></div>` : ""}
    ${!cisAvailable ? `<div class="banner"><span class="banner-icon">ℹ</span><div>Esta auditoría es anterior al mapeo CIS. Ejecuta una auditoría nueva para obtener la puntuación por perfiles L1/L2.</div></div>` : ""}

    <div class="kpis">
      ${kpi("Fallos", counts.fallo, `${summary.categories ? Object.keys(summary.categories).length : 0} categorías`, counts.fallo ? "high" : "")}
      ${kpi("Avisos", counts.aviso, "revisión recomendada", counts.aviso ? "med" : "")}
      ${kpi("Correctas", counts.ok, "comprobaciones superadas")}
      ${kpi("No evaluables", counts.no_evaluable, "permisos o ausencia")}
      ${kpi("Cumplimiento", `${compliance}%`, `${evaluable} evaluables`, compliance >= 80 ? "" : "med")}
      ${kpi("Ficheros", `${summary.readable_files ?? 0}/${summary.files ?? (bp.files || []).length}`, "leídos", "")}
      ${kpi("Config cambiada", summary.files_changed ?? 0, `${summary.files_new ?? 0} nuevos`, (summary.files_changed ?? 0) ? "med" : "")}
      ${kpi("Plan", summary.plan ?? (bp.plan || []).length, `${summary.plan_immediate ?? 0} inmediatas`, (summary.plan_immediate ?? 0) ? "high" : "")}
      ${cisAvailable ? kpi("CIS L1", `${cisL1.score ?? 0}%`, `${cisL1.ok ?? 0}/${cisL1.evaluable ?? 0}`, cisClass(cisL1.score ?? 0)) : ""}
      ${cisAvailable ? kpi("CIS L2", `${cisL2.score ?? 0}%`, `${cisL2.ok ?? 0}/${cisL2.evaluable ?? 0}`, cisClass(cisL2.score ?? 0)) : ""}
    </div>
    ${cisAvailable ? `<p class="note">Perfiles CIS orientativos: L2 incluye L1. La numeración exacta
      depende de la distribución y la versión del benchmark; no es una
      certificación oficial.</p>` : ""}

    <div class="section-title">Plan de corrección priorizado <span class="muted small">sugerencias · nada se aplica automáticamente</span></div>
    ${bpPlanHtml()}

    <div class="toolbar">
      <input class="search" id="bp-search" type="search" placeholder="Buscar directiva, fichero, categoría, CIS o recomendación…" value="${esc(state.bpSearch)}" autocomplete="off" spellcheck="false">
      ${cisAvailable ? `<select class="search" id="bp-profile" aria-label="Perfil CIS">${profileOptions}</select>` : ""}
      <div class="chips">${chips}</div>
    </div>
    <div id="bp-table">${bpTableHtml()}</div>
    <div class="section-title">Ficheros revisados <span class="muted small">${(bp.files || []).length} · metadatos y SHA-256</span></div>
    ${bpFilesTableHtml()}
    <p class="note">Las recomendaciones son sugerencias de solo lectura. No se guarda el contenido completo de los ficheros ni se ejecutan cambios. Revisa siempre los includes y la configuración efectiva del servicio antes de aplicar un cambio.</p>`;
}

function bpPlanHtml() {
  const plan = state.current?.best_practices?.plan || [];
  if (!plan.length) {
    return `<p class="note muted">No hay acciones pendientes: todas las comprobaciones evaluables son correctas.</p>`;
  }
  const priorityClass = {
    inmediata: "high", alta: "med", media: "low", baja: "info",
  };
  const rows = plan.map((item) => `<tr>
    <td class="mono">${esc(item.order ?? "—")}</td>
    <td>${badge(item.priority || "—", priorityClass[item.priority] || "info")}</td>
    <td>${sevBadge(item.severity || "info")}</td>
    <td>${esc(item.category || "—")}</td>
    <td class="mono small">${esc(item.path || "—")}${item.line ? `:${esc(item.line)}` : ""}</td>
    <td class="mono small">${esc(item.current || "—")}</td>
    <td class="mono small">${esc(item.recommended || "—")}</td>
    <td class="small">${esc(item.action || item.fix || "—")}</td>
  </tr>`).join("");
  return integrityTable(
    ["#", "Prioridad", "Severidad", "Categoría", "Fichero", "Actual", "Recomendado", "Acción"],
    rows,
    8,
  );
}

function bpTableHtml() {
  const checks = state.current?.best_practices?.checks || [];
  const term = state.bpSearch.trim().toLowerCase();
  const visible = checks.filter((item) => {
    if (state.bpFilter !== "all" && item.state !== state.bpFilter) return false;
    if (state.bpProfile !== "all") {
      const profile = item.profile;
      if (
        profile !== state.bpProfile
        && !(state.bpProfile === "L2" && profile === "L1")
      ) return false;
    }
    if (!term) return true;
    return [
      item.category, item.path, item.current, item.recommended,
      item.why, item.fix, item.id, item.standard, item.control, item.profile,
    ].some((value) => String(value ?? "").toLowerCase().includes(term));
  });
  const stateBadge = (item) => {
    const map = {
      fallo: ["Fallo", "high"], aviso: ["Aviso", "med"], ok: ["Correcta", "ok"],
      no_evaluable: ["No evaluable", "low"], no_aplica: ["No aplica", "info"],
    };
    const [label, cls] = map[item.state] || [item.state, "info"];
    return badge(label, cls);
  };
  const rows = visible.map((item) => `<tr>
    <td>${stateBadge(item)}</td>
    <td>${sevBadge(item.severity || "info")}</td>
    <td>${esc(item.category || "—")}</td>
    <td class="small">${item.profile ? badge(item.profile, item.profile === "L1" ? "info" : "med") : "—"}<span class="muted small"> ${esc(item.control || "")}</span></td>
    <td class="mono small">${esc(item.path || "—")}${item.line ? `:${esc(item.line)}` : ""}</td>
    <td class="mono small">${esc(item.current || "—")}</td>
    <td class="mono small">${esc(item.recommended || "—")}</td>
    <td class="small">${esc(item.why || "—")}</td>
    <td class="small">${esc(item.fix || "—")}</td>
  </tr>`).join("");
  return integrityTable(
    ["Estado", "Severidad", "Categoría", "CIS", "Fichero", "Actual", "Recomendado", "Por qué", "Cómo corregir"],
    rows,
    9,
  );
}

function bpFilesTableHtml() {
  const files = state.current?.best_practices?.files || [];
  const rows = files.map((item) => `<tr>
    <td class="mono small">${esc(item.path || "—")}</td>
    <td class="mono">${esc(item.mode || "—")}</td>
    <td class="mono small">${esc(item.owner || "—")}:${esc(item.group || "—")}</td>
    <td>${item.readable ? badge("leído", "ok") : badge("ilegible", "low")}</td>
    <td>${item.changed ? badge("cambiado", "med") : item.new_file ? badge("nuevo", "info") : item.previous_sha256 ? badge("sin cambios", "ok") : badge("sin base", "low")}</td>
    <td class="mono small">${item.sha256 ? esc(item.sha256.slice(0, 16)) + "…" : "—"}</td>
  </tr>`).join("");
  return integrityTable(
    ["Fichero", "Permisos", "Propietario", "Estado", "Cambio", "SHA-256"],
    rows,
    6,
  );
}

function updateBpTable() {
  const container = $("#bp-table");
  if (container) container.innerHTML = bpTableHtml();
}

function renderWeb() {
  const payload = state.current;
  const web = payload.web;
  const certificates = payload.certificates;
  const databases = payload.databases;
  const summary = payload.summary || {};
  const webSummary = summary.web || {};
  const certSummary = summary.certificates || {};
  const dbSummary = summary.databases || {};

  if (!web && !certificates && !databases) {
    $("#view").innerHTML = `
      <div class="page-head">
        <div>
          <h1 class="page-title">Servicios</h1>
          <div class="page-sub">Servidores web, certificados y bases de datos. Solo metadatos.</div>
        </div>
        <div class="head-actions">${exportButtons(payload)}</div>
      </div>
      <div class="banner warn">
        <span class="banner-icon">⚠</span>
        <div><b>Esta auditoría es anterior a la vista de servicios.</b>
        No contiene datos de web, certificados ni bases de datos.
        Ejecuta una auditoría nueva para verlos.
        <button class="btn small" data-action="open-audit" style="margin-left:8px">Auditar ahora</button></div>
      </div>`;
    return;
  }

  const servers = web?.servers || [];
  const configs = web?.configs || [];
  const roots = web?.roots || [];
  const sensitive = web?.sensitive || [];
  const webFiles = web?.files || [];
  const certItems = certificates?.certificates || [];
  const keyItems = certificates?.keys || [];
  const dbServers = databases?.servers || [];
  const dbConfigs = databases?.configs || [];
  const dbDirs = databases?.data_dirs || [];
  const sqliteFiles = databases?.sqlite || [];
  const forensicWebItems = payload.forensic?.web?.items || [];
  const forensicWebSummary = payload.summary?.forensic || {};

  const serverRows = servers.map((item) => `<tr>
    <td class="mono">${esc(item.name)}</td>
    <td class="mono small">${esc(item.version || "—")}</td>
    <td>${item.active ? badge("activo", "ok") : badge("parado", "low")}</td>
    <td class="mono small">${esc(listenerText(item.listeners))}</td>
  </tr>`).join("");

  const configRows = configs.map((item) => `<tr>
    <td class="mono small">${esc(item.path)}</td>
    <td class="mono">${esc(item.mode)}</td>
    <td>${esc(item.owner || "—")}</td>
    <td>${esc(item.group || "—")}</td>
    <td>${item.world_writable ? badge("world-writable", "crit") : `<span class="muted">—</span>`}</td>
  </tr>`).join("");

  const rootRows = roots.map((item) => `<tr>
    <td class="mono small">${esc(item.path)}</td>
    <td class="mono">${esc(item.mode)}</td>
    <td>${item.has_htaccess ? "sí" : "no"}</td>
    <td>${item.has_robots ? "sí" : "no"}</td>
    <td>${item.world_writable ? badge("world-writable", "crit") : `<span class="muted">—</span>`}</td>
  </tr>`).join("");

  const sensitiveRows = sensitive.map((item) => `<tr>
    <td>${badge(item.kind || "otro", "high")}</td>
    <td class="mono small">${esc(item.path)}</td>
    <td class="mono">${esc(item.mode)}</td>
    <td class="num mono">${fmtBytes(item.size)}</td>
    <td>${esc(fmtShort(item.mtime))}</td>
    <td>
      ${item.world_writable ? badge("escritura global", "crit") : ""}
      ${item.world_readable ? badge("lectura global", "high") : ""}
    </td>
  </tr>`).join("");

  const webFileRows = webFiles.map((item) => `<tr>
    <td class="mono">${esc(item.kind || "—")}</td>
    <td class="mono small">${esc(item.path)}</td>
    <td class="mono">${esc(item.mode)}</td>
    <td>${item.world_writable ? badge("world-writable", "crit") : `<span class="muted">—</span>`}</td>
  </tr>`).join("");

  const certRows = certItems.map((item) => {
    const days = item.days_left;
    const cls = item.expired ? "crit" : (days != null && days <= 30 ? "high" : "");
    return `<tr>
      <td class="mono small">${esc(item.path)}</td>
      <td class="small">${esc(item.subject || "—")}</td>
      <td class="small">${esc(item.issuer || "—")}</td>
      <td>${esc(item.not_after ? fmtDate(item.not_after) : "—")}</td>
      <td>${days == null ? `<span class="muted">—</span>` : `<span class="mono ${cls}">${days} d</span>`}</td>
      <td>${item.self_signed ? badge("autofirmado", "info") : `<span class="muted">—</span>`}</td>
    </tr>`;
  }).join("");

  const keyRows = keyItems.map((item) => `<tr>
    <td>${esc(item.kind || "—")}</td>
    <td class="mono small">${esc(item.path)}</td>
    <td class="mono">${esc(item.mode)}</td>
    <td>${esc(item.owner || "—")}</td>
    <td>${item.world_readable ? badge("lectura global", "crit") : ""} ${item.group_readable ? badge("grupo", "med") : ""}</td>
    <td>${item.encrypted === true ? "sí" : item.encrypted === false ? "no" : "—"}</td>
  </tr>`).join("");

  const dbRows = dbServers.map((item) => `<tr>
    <td class="mono">${esc(item.name)}</td>
    <td class="mono small">${esc(item.version || "—")}</td>
    <td>${item.active ? badge("activo", "ok") : badge("parado", "low")}</td>
    <td>${item.exposed ? badge("expuesto", "crit") : badge("local", "ok")}</td>
    <td class="mono small">${esc(listenerText(item.listeners))}</td>
  </tr>`).join("");

  const dbConfigRows = dbConfigs.map((item) => `<tr>
    <td class="mono small">${esc(item.path)}</td>
    <td class="mono">${esc(item.mode)}</td>
    <td>${esc(item.owner || "—")}</td>
    <td>${item.world_writable ? badge("world-writable", "crit") : `<span class="muted">—</span>`}</td>
  </tr>`).join("");

  const dbDirRows = dbDirs.map((item) => `<tr>
    <td class="mono small">${esc(item.path)}</td>
    <td class="mono">${esc(item.mode)}</td>
    <td>${esc(item.owner || "—")}</td>
    <td>${item.world_writable ? badge("world-writable", "crit") : `<span class="muted">—</span>`}</td>
  </tr>`).join("");

  const sqliteRows = sqliteFiles.map((item) => `<tr>
    <td class="mono small">${esc(item.path)}</td>
    <td class="num mono">${fmtBytes(item.size)}</td>
    <td class="mono">${esc(item.mode)}</td>
    <td>${esc(item.owner || "—")}</td>
    <td>${esc(fmtShort(item.mtime))}</td>
    <td>
      ${item.world_writable ? badge("escritura global", "crit") : ""}
      ${item.world_readable ? badge("lectura global", "high") : ""}
    </td>
  </tr>`).join("");

  const forensicWebRows = forensicWebItems.map((item) => `<tr>
    <td class="mono small">${esc(item.path || "—")}</td>
    <td>${badge(SEV_LABEL[item.severity] || item.severity || "info", SEV_CLASS[item.severity] || "info")}</td>
    <td class="small">${esc(fmtDate(item.mtime))}</td>
    <td class="num mono">${fmtBytes(item.size)}</td>
    <td class="small">${esc((item.reasons || []).join(", ") || "—")}</td>
  </tr>`).join("");

  const notes = [
    web?.truncated ? "El listado web se truncó por volumen." : "",
    certificates?.truncated ? "El listado de certificados se truncó por volumen." : "",
    databases?.truncated ? "El listado de bases de datos se truncó por volumen." : "",
    certificates && !certificates.openssl ? "OpenSSL no está disponible: no se pudieron leer fechas de certificados." : "",
  ].filter(Boolean);

  $("#view").innerHTML = `
    <div class="page-head">
      <div>
        <h1 class="page-title">Servicios</h1>
        <div class="page-sub">Servidores web, certificados, claves privadas y bases de datos. Solo metadatos: nunca se exportan secretos, contenidos ni filas.</div>
      </div>
      <div class="head-actions">${exportButtons(payload)}</div>
    </div>

    <div class="kpis">
      ${kpi("Web activos", webSummary.active ?? 0, `${webSummary.servers ?? 0} detectados`, webSummary.active ? "info" : "")}
      ${kpi("Configs web", webSummary.world_writable_configs ?? 0, "escribibles por todos", webSummary.world_writable_configs ? "crit" : "")}
      ${kpi("Ficheros expuestos", webSummary.sensitive_exposed ?? 0, "en raíces web", webSummary.sensitive_exposed ? "high" : "")}
      ${kpi("Certificados", certSummary.total ?? 0, `${certSummary.expired ?? 0} caducados`, certSummary.expired ? "crit" : "")}
      ${kpi("Por caducar", certSummary.expiring ?? 0, "próximos 30 días", certSummary.expiring ? "high" : "")}
      ${kpi("Claves expuestas", certSummary.exposed_keys ?? 0, "legibles por otros", certSummary.exposed_keys ? "crit" : "")}
      ${kpi("BD activas", dbSummary.active ?? 0, `${dbSummary.servers ?? 0} detectadas`, dbSummary.active ? "info" : "")}
      ${kpi("BD expuestas", dbSummary.external ?? 0, "fuera de loopback", dbSummary.external ? "crit" : "")}
      ${kpi("SQLite", dbSummary.sqlite ?? 0, `${dbSummary.sqlite_world_writable ?? 0} escribibles`, dbSummary.sqlite_world_writable ? "high" : "")}
    </div>

    ${notes.length ? `<div class="banner"><span class="banner-icon">ℹ</span><div>${notes.map(esc).join(" · ")}</div></div>` : ""}

    <div class="section-title">Servidores web <span class="muted small">${servers.length}</span></div>
    ${integrityTable(["Servicio", "Versión", "Estado", "Escuchas"], serverRows, 4)}

    <div class="section-title">Configuración web <span class="muted small">${configs.length}</span></div>
    ${integrityTable(["Fichero", "Permisos", "Propietario", "Grupo", "Riesgo"], configRows, 5)}

    <div class="section-title">Raíces web <span class="muted small">${roots.length}</span></div>
    ${integrityTable(["Directorio", "Permisos", ".htaccess", "robots.txt", "Riesgo"], rootRows, 5)}

    <div class="section-title">Ficheros sensibles bajo la web <span class="muted small">${sensitive.length}</span></div>
    ${integrityTable(["Tipo", "Fichero", "Permisos", "Tamaño", "Fecha", "Riesgo"], sensitiveRows, 6)}

    <div class="section-title">.htaccess y robots.txt <span class="muted small">${webFiles.length}</span></div>
    ${integrityTable(["Tipo", "Fichero", "Permisos", "Riesgo"], webFileRows, 4)}

    <div class="section-title">Certificados <span class="muted small">${certItems.length}</span></div>
    ${integrityTable(["Fichero", "Sujeto", "Emisor", "Caduca", "Restante", "Autofirmado"], certRows, 6)}

    <div class="section-title">Claves privadas y contenedores PKCS#12 <span class="muted small">${keyItems.length}</span></div>
    ${integrityTable(["Tipo", "Fichero", "Permisos", "Propietario", "Riesgo", "Cifrada"], keyRows, 6)}

    <div class="section-title">Servidores de bases de datos <span class="muted small">${dbServers.length}</span></div>
    ${integrityTable(["Motor", "Versión", "Estado", "Exposición", "Escuchas"], dbRows, 5)}

    <div class="section-title">Configuración de bases de datos <span class="muted small">${dbConfigs.length}</span></div>
    ${integrityTable(["Fichero", "Permisos", "Propietario", "Riesgo"], dbConfigRows, 4)}

    <div class="section-title">Directorios de datos <span class="muted small">${dbDirs.length}</span></div>
    ${integrityTable(["Directorio", "Permisos", "Propietario", "Riesgo"], dbDirRows, 4)}

    <div class="section-title">Ficheros SQLite <span class="muted small">${sqliteFiles.length}${dbSummary.sqlite_version ? ` · ${esc(dbSummary.sqlite_version)}` : ""}</span></div>
    ${integrityTable(["Fichero", "Tamaño", "Permisos", "Propietario", "Fecha", "Riesgo"], sqliteRows, 6)}

    <div class="section-title">Forense web <span class="muted small">${forensicWebItems.length} · ${forensicWebSummary.web_suspicious ?? 0} sospechosos</span></div>
    ${integrityTable(["Fichero", "Severidad", "Modificado", "Tamaño", "Motivos"], forensicWebRows, 5)}
  `;
}

/* ---------------------------------------------------------------- map */

const MAP_SERVICE_LABEL = { ssh: "SSH", ftp: "FTP", http: "HTTP" };
const MAP_SERVICE_CLASS = { ssh: "info", ftp: "med", http: "ok" };

function hasFlag(code) {
  return Boolean(code) && state.flags instanceof Set && state.flags.has(String(code).toUpperCase());
}

function flagHtml(code, emoji = "", cls = "flag") {
  if (hasFlag(code)) {
    return `<img class="${cls}" src="flags/${esc(String(code).toUpperCase())}.png" alt="" loading="lazy">`;
  }
  return esc(emoji || "");
}

function mapProject(lon, lat) {
  return {
    x: ((Number(lon) + 180) / 360) * 1000,
    y: ((90 - Number(lat)) / 180) * 500,
  };
}

async function ensureWorld() {
  if (state.world) return state.world;
  const [world, flags] = await Promise.all([
    fetch("world.json")
      .then((response) => (response.ok ? response.json() : null))
      .catch(() => null),
    fetch("flags/index.json")
      .then((response) => (response.ok ? response.json() : null))
      .catch(() => null),
  ]);
  state.world = world || { viewBox: "0 0 1000 500", countries: [] };
  state.flags = new Set(Array.isArray(flags) ? flags : []);
  return state.world;
}

function mapCountryServices(country) {
  return Object.entries(country.services || {})
    .filter(([, data]) => Number(data.total) > 0)
    .map(([name, data]) => `${MAP_SERVICE_LABEL[name] || name} ${data.total}`)
    .join(" · ");
}

/* ---------------------------------------------------------------- forense */

function renderForensic() {
  const payload = state.current;
  const shell = payload.shell;
  const files = payload.files;
  const scanners = payload.scanners;
  const summary = payload.summary || {};
  const shellSummary = summary.shell || {};
  const filesSummary = summary.files || {};
  const scannersSummary = summary.scanners || {};
  const forensicData = payload.forensic || {};
  const forensicSummary = summary.forensic || {};
  const forensicBaseline = forensicData.baseline || {};
  const forensicSessions = forensicData.sessions || {};
  const forensicPersistence = forensicData.persistence || {};
  const forensicAntitamper = forensicData.antitamper || {};
  const forensicWeb = forensicData.web || {};
  const forensicPackages = forensicData.packages || {};

  if (!shell && !files && !scanners) {
    $("#view").innerHTML = `
      <div class="page-head">
        <div>
          <h1 class="page-title">Forense</h1>
          <div class="page-sub">Historiales, entorno, autorun, ficheros, EXIF y escáneres. Solo metadatos.</div>
        </div>
        <div class="head-actions">${exportButtons(payload)}</div>
      </div>
      <div class="banner warn">
        <span class="banner-icon">⚠</span>
        <div><b>Esta auditoría es anterior a la vista forense.</b>
        No contiene historiales, entorno ni análisis de ficheros.
        Ejecuta una auditoría nueva para verlos.
        <button class="btn small" data-action="open-audit" style="margin-left:8px">Auditar ahora</button></div>
      </div>`;
    return;
  }

  const env = shell?.environment || {};
  const histories = shell?.histories || [];
  const commands = shell?.commands || [];
  const variables = env.variables || [];
  const autorun = shell?.autorun || [];
  const recent = files?.recent || [];
  const executables = files?.executables || [];
  const permissions = files?.permissions || [];
  const rare = files?.rare || [];
  const large = files?.large || [];
  const exif = files?.exif || [];
  const tools = scanners?.tools || [];

  const REASON_LABEL = {
    descarga_ejecucion: "Descarga y ejecución",
    reverse_shell: "Reverse shell",
    shell_oculta: "Ejecución ofuscada",
    ejecucion_temporal: "Ejecución temporal",
    borrado_historial: "Borrado de historial",
    persistencia: "Persistencia",
    claves_ssh: "Claves SSH",
    mineria: "Minería",
    exfiltracion: "Exfiltración",
    powershell: "PowerShell",
    ld_preload: "LD_PRELOAD",
    ld_library_path: "LD_LIBRARY_PATH",
    interprete_secundario: "Intérprete secundario",
    ifs_modificado: "IFS modificado",
    historial_desactivado: "Historial desactivado",
    historial_redirigido: "Historial redirigido",
    path_escribible: "PATH escribible",
    proxy: "Proxy",
    secreto_en_entorno: "Secreto en entorno",
    ruta_temporal: "Ruta temporal",
    fichero_escribible: "Fichero escribible",
    oculto: "Oculto",
  };
  const reasonLabel = (value) => REASON_LABEL[value] || value;

  const historyRows = histories.map((item) => `<tr>
    <td class="mono">${esc(item.user || "—")}</td>
    <td>${esc(item.shell || "—")}</td>
    <td class="mono small">${esc(item.path || "—")}</td>
    <td class="num">${item.lines ?? 0}</td>
    <td class="num">${item.suspicious_count ?? 0}</td>
    <td class="small">${fmtDate(item.mtime)}</td>
  </tr>`).join("");

  const visibleCommands = state.forensicOnlyNew
    ? commands.filter((item) => item.is_new !== false)
    : commands;
  const commandRows = visibleCommands.map((item) => {
    const hash = item.command_sha256 || "";
    const reviewCell = !hash
      ? badge("sin hash", "low")
      : item.reviewed
        ? `<div class="row-actions">${badge("revisado", "ok")}<button class="btn small" type="button" data-action="unreview-command" data-hash="${esc(hash)}">Quitar</button></div>`
        : `<button class="btn small" type="button" data-action="review-command" data-hash="${esc(hash)}" data-reason="${esc(item.reason || "")}">Marcar revisado</button>`;
    return `<tr>
    <td class="mono">${esc(item.user || "—")}</td>
    <td class="small">${fmtDate(item.timestamp)}</td>
    <td>${badge((item.baseline_hits || 0) > 0 ? `visto ${item.baseline_hits}` : "nuevo", (item.baseline_hits || 0) > 0 ? "info" : "med")}</td>
    <td>${reviewCell}</td>
    <td>${badge(reasonLabel(item.reason), item.reason === "reverse_shell" || item.reason === "mineria" || item.reason === "descarga_ejecucion" ? "high" : "med")}</td>
    <td class="mono small">${esc(item.command || "")}</td>
    <td class="mono small">${esc((item.related_files || []).map((entry) => entry.path).join(", ") || "—")}</td>
  </tr>`;
  }).join("");

  const envRows = variables.map((item) => `<tr>
    <td class="mono">${esc(item.name || "—")}</td>
    <td class="mono small">${esc(item.value || "—")}</td>
    <td>${esc(reasonLabel(item.reason))}</td>
    <td class="mono small">${esc(item.path || "—")}</td>
  </tr>`).join("");

  const autorunRows = autorun.map((item) => `<tr>
    <td>${esc(item.kind || "—")}</td>
    <td class="mono small">${esc(item.path || "—")}</td>
    <td class="mono small">${esc(item.exec || item.name || "—")}</td>
    <td>${item.enabled === false ? badge("no", "low") : badge("sí", "ok")}</td>
    <td class="small">${esc((item.reasons || []).map(reasonLabel).join(", ") || "—")}</td>
  </tr>`).join("");

  const fileRows = (items) => items.map((item) => `<tr>
    <td class="mono small">${esc(item.path || "—")}</td>
    <td class="mono">${esc(item.mode || "—")}</td>
    <td>${esc(item.owner || "—")}</td>
    <td class="num">${esc(item.size_human || "—")}</td>
    <td class="small">${fmtDate(item.mtime)}</td>
    <td>${esc(item.category || "—")}</td>
  </tr>`).join("");

  const rareRows = rare.map((item) => `<tr>
    <td class="mono small">${esc(item.path || "—")}</td>
    <td class="num">${esc(item.size_human || "—")}</td>
    <td class="small">${esc((item.reasons || []).map((reason) => RARE_REASON_LABEL[reason] || reason).join(", "))}</td>
  </tr>`).join("");

  const exifRows = exif.map((item) => `<tr>
    <td class="mono small">${esc(item.path || "—")}</td>
    <td>${esc([item.make, item.model].filter(Boolean).join(" ") || "—")}</td>
    <td class="small">${esc(item.datetime || "—")}</td>
    <td class="mono small">${item.gps ? `${item.gps.lat}, ${item.gps.lon}` : "—"}</td>
  </tr>`).join("");

  const scannerRows = tools.map((item) => `<tr>
    <td class="mono">${esc(item.name || "—")}</td>
    <td>${esc(item.kind || "—")}</td>
    <td>${item.available ? badge("instalada", "ok") : badge("no instalada", "low")}</td>
    <td class="small">${esc(item.status || "—")}</td>
    <td class="num">${item.hits ?? 0}</td>
    <td class="mono small">${esc(item.version || "—")}</td>
  </tr>`).join("");

  const envFiles = env.files || [];
  const envFileRows = envFiles.map((item) => `<tr>
    <td class="mono small">${esc(item.path || "—")}</td>
    <td>${esc(item.scope || "—")}</td>
    <td class="mono">${esc(item.mode || "—")}</td>
    <td>${esc(item.owner || "—")}</td>
    <td class="num">${(item.variables || []).length}</td>
  </tr>`).join("");

  const baselineCounts = forensicBaseline.counts || {};
  const baselineHighlights = [
    ["uid0_added", "UID 0 nuevas"],
    ["sudo_added", "Nuevos sudo"],
    ["ssh_keys_added", "Claves SSH nuevas"],
    ["suid_added", "SUID/SGID nuevos"],
    ["suid_changed", "SUID/SGID cambiados"],
    ["capabilities_added", "Capabilities nuevas"],
    ["capabilities_changed", "Capabilities cambiadas"],
    ["modules_added", "Módulos nuevos"],
    ["cron_added", "Cron nuevo"],
    ["persistence_added", "Persistencia nueva"],
    ["web_added", "Web nueva"],
    ["web_changed", "Web cambiada"],
    ["listeners_added", "Listeners nuevos"],
    ["services_added", "Servicios nuevos"],
  ].filter(([key]) => Number(baselineCounts[key] || 0) > 0);
  const baselineRows = [
    forensicBaseline.available
      ? `<tr><td colspan="3" class="muted small">Comparado con ${esc(forensicBaseline.compared_to?.id || "—")} · ${esc(fmtDate(forensicBaseline.compared_to?.started_at))}</td></tr>`
      : "",
    ...baselineHighlights.map(([key, label]) => {
      const items = forensicBaseline[key] || [];
      const detail = items.slice(0, 8).map((item) => {
        if (typeof item === "string") return item;
        if (item.username) return item.username;
        if (item.path) return item.path;
        return JSON.stringify(item);
      }).join(", ");
      return `<tr>
        <td>${esc(label)}</td>
        <td class="num">${esc(baselineCounts[key])}</td>
        <td class="mono small">${esc(detail || "—")}</td>
      </tr>`;
    }),
  ].join("");

  const forensicSessionRows = (forensicSessions.items || []).slice(0, 200).map((item) => `<tr>
    <td class="mono small">${esc(item.ip || "—")}</td>
    <td>${item.new ? badge("nueva", "high") : badge("conocida", "info")}</td>
    <td class="num">${esc(item.ok ?? 0)}</td>
    <td class="num">${esc(item.fail ?? 0)}</td>
    <td class="num">${esc(item.total ?? 0)}</td>
    <td class="small">${esc(fmtDate(item.first_seen))}</td>
    <td class="small">${esc(fmtDate(item.last_seen))}</td>
    <td class="small">${esc((item.servicios || []).join(", ") || "—")}</td>
    <td class="small">${esc((item.usuarios || []).map((user) => `${user.name} (${user.count})`).join(", ") || "—")}</td>
    <td class="num">${(item.commands || []).length}</td>
    <td class="num">${(item.connections || []).length}</td>
  </tr>`).join("");

  const persistenceRows = (forensicPersistence.items || []).slice(0, 300).map((item) => `<tr>
    <td>${esc(item.kind || "—")}</td>
    <td class="mono small">${esc(item.path || "—")}${item.line ? `:${esc(item.line)}` : ""}</td>
    <td class="small">${esc(item.detail || "—")}</td>
    <td>${badge(SEV_LABEL[item.severity] || item.severity || "info", SEV_CLASS[item.severity] || "info")}</td>
  </tr>`).join("");

  const antitamperRows = (forensicAntitamper.checks || []).map((item) => `<tr>
    <td class="mono">${esc(item.id || "—")}</td>
    <td>${item.state === "ok" ? badge("ok", "ok") : item.state === "aviso" ? badge("aviso", "high") : badge(item.state || "—", "low")}</td>
    <td>${badge(SEV_LABEL[item.severity] || item.severity || "info", SEV_CLASS[item.severity] || "info")}</td>
    <td class="small">${esc(item.detail || "—")}</td>
  </tr>`).join("");

  const forensicWebRows = (forensicWeb.items || []).slice(0, 200).map((item) => `<tr>
    <td class="mono small">${esc(item.path || "—")}</td>
    <td>${badge(SEV_LABEL[item.severity] || item.severity || "info", SEV_CLASS[item.severity] || "info")}</td>
    <td class="small">${esc(fmtDate(item.mtime))}</td>
    <td class="num">${esc(fmtBytes(item.size))}</td>
    <td class="small">${esc((item.reasons || []).join(", ") || "—")}</td>
  </tr>`).join("");

  const forensicPackageRows = (forensicPackages.events || []).slice(0, 200).map((item) => `<tr>
    <td class="small">${esc(fmtDate(item.time))}</td>
    <td class="mono">${esc(item.action || "—")}</td>
    <td class="mono small">${esc(item.package || "—")}</td>
  </tr>`).join("");

  $("#view").innerHTML = `
    <div class="page-head">
      <div>
        <h1 class="page-title">Forense</h1>
        <div class="page-sub">Historiales, entorno, autorun, ficheros, EXIF y escáneres. Solo metadatos y comandos redactados.</div>
      </div>
      <div class="head-actions">
        <label class="muted small" style="display:inline-flex;align-items:center;gap:6px">
          <input type="checkbox" id="forensic-only-new" ${state.forensicOnlyNew ? "checked" : ""}>
          Solo comandos nuevos
        </label>
        ${exportButtons(payload)}
      </div>
    </div>

    ${shell?.truncated || files?.truncated ? `<div class="banner"><span class="banner-icon">ℹ</span><div>Algunos listados se truncaron por volumen. Ajusta los límites o ejecuta con sudo para completar la cobertura.</div></div>` : ""}

    <div class="kpis">
      ${kpi("Historiales", shellSummary.histories ?? histories.length, `${shellSummary.commands ?? commands.length} comandos sospechosos`)}
      ${kpi("Correlación", shellSummary.correlated_commands ?? 0, `${shellSummary.correlated_files ?? 0} ficheros`, (shellSummary.correlated_commands ?? 0) ? "med" : "")}
      ${kpi("Nuevos", shellSummary.new_commands ?? 0, `${shellSummary.recurrent_commands ?? 0} recurrentes`, (shellSummary.new_commands ?? 0) ? "med" : "")}
      ${kpi("Revisados", shellSummary.reviewed_commands ?? 0, `${shellSummary.unreviewed_commands ?? commands.length} pendientes`)}
      ${kpi("Variables", shellSummary.env_variables ?? variables.length, "entorno sensible", (shellSummary.env_variables ?? 0) ? "med" : "")}
      ${kpi("Autorun", shellSummary.autorun ?? autorun.length, `${shellSummary.autorun_flagged ?? 0} marcadas`, (shellSummary.autorun_flagged ?? 0) ? "med" : "")}
      ${kpi("Recientes", filesSummary.recent ?? recent.length, "últimos 14 días")}
      ${kpi("Ejecutables", filesSummary.executables ?? executables.length, "en home/temporales")}
      ${kpi("Rarezas", filesSummary.rare ?? rare.length, "nombres y fechas", (filesSummary.rare ?? 0) ? "med" : "")}
      ${kpi("EXIF GPS", filesSummary.exif_gps ?? 0, "imágenes recientes", (filesSummary.exif_gps ?? 0) ? "info" : "")}
      ${kpi("Escáneres", `${scannersSummary.installed ?? 0}/${scannersSummary.tools ?? tools.length}`, `${scannersSummary.hits ?? 0} avisos`, (scannersSummary.hits ?? 0) ? "high" : "")}
    </div>

    <div class="section-title">Historiales de shell <span class="muted small">${histories.length}</span></div>
    ${integrityTable(["Usuario", "Shell", "Ruta", "Líneas", "Sospechosos", "Modificado"], historyRows, 6)}

    <div class="section-title">Comandos sospechosos <span class="muted small">${visibleCommands.length}/${commands.length} · redactados · «nuevo» = no visto en auditorías anteriores del equipo</span></div>
    ${integrityTable(["Usuario", "Fecha", "Visto antes", "Revisión", "Motivo", "Comando", "Ficheros relacionados"], commandRows, 7)}

    <div class="section-title">Variables de entorno sensibles <span class="muted small">${variables.length}</span></div>
    ${integrityTable(["Variable", "Valor", "Motivo", "Fichero"], envRows, 4)}

    <div class="section-title">Ficheros de entorno <span class="muted small">${envFiles.length}</span></div>
    ${integrityTable(["Fichero", "Ámbito", "Permisos", "Propietario", "Variables"], envFileRows, 5)}

    <div class="section-title">Autorun de usuario <span class="muted small">${autorun.length}</span></div>
    ${integrityTable(["Tipo", "Fichero", "Ejecución", "Activo", "Motivos"], autorunRows, 5)}

    <div class="section-title">Ficheros recientes <span class="muted small">${recent.length}</span></div>
    ${integrityTable(["Ruta", "Permisos", "Propietario", "Tamaño", "Fecha", "Categoría"], fileRows(recent.slice(0, 200)), 6)}

    <div class="section-title">Ejecutables <span class="muted small">${executables.length}</span></div>
    ${integrityTable(["Ruta", "Permisos", "Propietario", "Tamaño", "Fecha", "Categoría"], fileRows(executables.slice(0, 200)), 6)}

    <div class="section-title">Permisos anómalos <span class="muted small">${permissions.length}</span></div>
    ${integrityTable(["Ruta", "Permisos", "Propietario", "Tamaño", "Fecha", "Categoría"], fileRows(permissions.slice(0, 200)), 6)}

    <div class="section-title">Nombres y propiedades raras <span class="muted small">${rare.length}</span></div>
    ${integrityTable(["Ruta", "Tamaño", "Motivos"], rareRows.slice(0, 200), 3)}

    <div class="section-title">Ficheros grandes <span class="muted small">${large.length}</span></div>
    ${integrityTable(["Ruta", "Permisos", "Propietario", "Tamaño", "Fecha", "Categoría"], fileRows(large.slice(0, 200)), 6)}

    <div class="section-title">Metadatos EXIF <span class="muted small">${exif.length}</span></div>
    ${integrityTable(["Fichero", "Cámara", "Fecha", "GPS"], exifRows, 4)}

    <div class="section-title">Escáneres de seguridad <span class="muted small">modo ${esc(scannersSummary.mode || "—")}</span></div>
    ${integrityTable(["Herramienta", "Tipo", "Instalada", "Estado", "Avisos", "Versión"], scannerRows, 6)}

    <div class="section-title">Deriva forense <span class="muted small">${forensicBaseline.available ? `comparado con ${esc(forensicBaseline.compared_to?.started_at || "—")}` : "sin auditoría anterior"}</span></div>
    <div class="kpis">
      ${kpi("Cambios", forensicSummary.baseline_changes ?? 0, "vs. auditoría anterior", forensicSummary.baseline_changes ? "med" : "")}
      ${kpi("Persistencia", forensicSummary.persistence ?? 0, `${forensicSummary.persistence_risk ?? 0} de riesgo`, (forensicSummary.persistence_risk ?? 0) ? "high" : "")}
      ${kpi("Anti-tamper", (forensicSummary.antitamper || {}).aviso ?? 0, "avisos", (forensicSummary.antitamper || {}).aviso ? "med" : "")}
      ${kpi("Web sospechosa", forensicSummary.web_suspicious ?? 0, `${forensicSummary.web ?? 0} analizados`, (forensicSummary.web_suspicious ?? 0) ? "high" : "")}
    </div>
    ${integrityTable(["Cambio", "Cantidad", "Detalle"], baselineRows, 3)}

    <div class="section-title">Sesiones correlacionadas <span class="muted small">${forensicSessions.count ?? 0} · ${forensicSessions.new ?? 0} nuevas</span></div>
    ${integrityTable(["IP", "Origen", "OK", "Fallos", "Total", "Primera", "Última", "Servicios", "Usuarios", "Comandos", "Conexiones"], forensicSessionRows, 11)}

    <div class="section-title">Puntos de persistencia <span class="muted small">${(forensicPersistence.items || []).length}</span></div>
    ${integrityTable(["Tipo", "Ruta", "Detalle", "Severidad"], persistenceRows, 4)}

    <div class="section-title">Controles anti-tamper <span class="muted small">${(forensicAntitamper.checks || []).length}</span></div>
    ${integrityTable(["Control", "Estado", "Severidad", "Detalle"], antitamperRows, 4)}

    <div class="section-title">Forense web <span class="muted small">${forensicWeb.count ?? (forensicWeb.items || []).length} · últimos 14 días</span></div>
    ${integrityTable(["Fichero", "Severidad", "Modificado", "Tamaño", "Motivos"], forensicWebRows, 5)}

    <div class="section-title">Actividad reciente de paquetes <span class="muted small">${(forensicPackages.events || []).length}</span></div>
    ${integrityTable(["Hora", "Acción", "Paquete"], forensicPackageRows, 3)}
  `;
}

const RARE_REASON_LABEL = {
  guion_inicial: "Empieza por guion",
  espacios: "Con espacios",
  unicode_oculto: "Unicode oculto",
  doble_extension: "Doble extensión",
  nombre_largo: "Nombre muy largo",
  fecha_futura: "Fecha futura",
  fecha_antigua: "Fecha antigua",
  enlace_duro: "Enlace duro en temporal",
  oculto_ejecutable: "Oculto ejecutable",
  vacio_ejecutable: "Vacío ejecutable",
  sin_propietario: "Sin propietario",
  sin_grupo: "Sin grupo",
};

const TIMELINE_SOURCE_LABEL = {
  wtmp: "Accesos correctos",
  btmp: "Intentos fallidos",
  journal: "Journal",
  shell: "Historial de shell",
  proceso: "Procesos",
  web: "Ficheros web",
  persistencia: "Persistencia",
  paquetes: "Paquetes",
  config: "Configuración",
};

function renderTimeline() {
  const payload = state.current;
  const forensic = payload.forensic || {};
  const timeline = forensic.timeline;
  const summary = payload.summary?.forensic || {};

  if (!timeline) {
    $("#view").innerHTML = `
      <div class="page-head">
        <div>
          <h1 class="page-title">Cronología</h1>
          <div class="page-sub">Línea de tiempo unificada de accesos, comandos, procesos, persistencia, paquetes y configuración.</div>
        </div>
        <div class="head-actions">${exportButtons(payload)}</div>
      </div>
      <div class="banner warn">
        <span class="banner-icon">⚠</span>
        <div><b>Esta auditoría es anterior a la cronología forense.</b>
        Ejecuta una auditoría nueva para generarla.
        <button class="btn small" data-action="open-audit" style="margin-left:8px">Auditar ahora</button></div>
      </div>`;
    return;
  }

  const items = [...(timeline.items || [])].reverse();
  const sources = Object.entries(timeline.sources || {});
  const filtered = state.timelineSource === "all"
    ? items
    : items.filter((item) => item.source === state.timelineSource);
  const sourceChips = [
    `<button class="chip ${state.timelineSource === "all" ? "active" : ""}" data-action="timeline-source" data-source="all" type="button">Todas<span class="n">${items.length}</span></button>`,
    ...sources.map(([source, count]) => `<button class="chip ${state.timelineSource === source ? "active" : ""}" data-action="timeline-source" data-source="${esc(source)}" type="button">${esc(TIMELINE_SOURCE_LABEL[source] || source)}<span class="n">${count}</span></button>`),
  ].join("");

  const rows = filtered.slice(0, 800).map((item) => `<tr>
    <td class="mono small nowrap">${esc(fmtDate(item.time))}</td>
    <td>${badge(TIMELINE_SOURCE_LABEL[item.source] || item.source, item.severity === "crítica" ? "crit" : item.severity === "alta" ? "high" : item.severity === "media" ? "med" : "info")}</td>
    <td class="mono small">${esc(item.kind || "—")}</td>
    <td class="mono small">${esc(item.user || "—")}</td>
    <td class="mono small">${esc(item.ip || "—")}</td>
    <td class="small">${esc(item.detail || "—")}</td>
  </tr>`).join("");

  $("#view").innerHTML = `
    <div class="page-head">
      <div>
        <h1 class="page-title">Cronología</h1>
        <div class="page-sub">Línea de tiempo unificada del equipo. Se muestran los últimos 800 eventos; el CSV del informe contiene la serie completa.</div>
      </div>
      <div class="head-actions">${exportButtons(payload)}</div>
    </div>

    <div class="kpis">
      ${kpi("Eventos", timeline.total ?? items.length, "fuentes unificadas")}
      ${kpi("Sesiones", summary.sessions ?? 0, `${summary.sessions_new ?? 0} nuevas`, (summary.sessions_new ?? 0) ? "med" : "")}
      ${kpi("Correlacionadas", summary.sessions_with_commands ?? 0, "con comandos")}
      ${kpi("Paquetes", summary.packages_events ?? 0, "cambios recientes")}
    </div>

    ${timeline.truncated ? `<div class="banner"><span class="banner-icon">ℹ</span><div>La cronología se truncó por volumen; se conservan los eventos más recientes.</div></div>` : ""}

    <div class="toolbar chips" style="margin-bottom:12px">${sourceChips}</div>

    <div class="table-wrap" style="max-height:none">
      <table><thead><tr>
        <th>Hora</th><th>Fuente</th><th>Tipo</th><th>Usuario</th><th>IP</th><th>Detalle</th>
      </tr></thead>
      <tbody>${rows || `<tr><td colspan="6" class="muted">Sin eventos para este filtro.</td></tr>`}</tbody></table>
    </div>`;
}

function renderMapa() {

  if (!logs) {
    $("#view").innerHTML = `
      <div class="page-head">
        <div>
          <h1 class="page-title">Mapa</h1>
          <div class="page-sub">Origen geográfico de los accesos SSH, FTP y HTTP.</div>
        </div>
        <div class="head-actions">${exportButtons(payload)}</div>
      </div>
      <div class="banner warn">
        <span class="banner-icon">⚠</span>
        <div><b>Esta auditoría es anterior a la vista de mapa.</b>
        No contiene logs de servicio ni datos geográficos.
        Ejecuta una auditoría nueva para verlos.
        <button class="btn small" data-action="open-audit" style="margin-left:8px">Auditar ahora</button></div>
      </div>`;
    return;
  }

  const services = logs.services || {};
  const allCountries = logs.countries || [];
  const allClients = logs.clients || [];
  const localIps = logs.local_ips || [];
  const geo = logs.geo || {};
  const summary = payload.summary?.service_logs || {};

  const countries = allCountries.filter((country) => {
    if (state.mapCountry !== "all" && country.country_code !== state.mapCountry) return false;
    if (state.mapOnlyFail && !(Number(country.fail) > 0)) return false;
    if (state.mapService !== "all") {
      const bucket = (country.services || {})[state.mapService];
      if (!bucket || !Number(bucket.total)) return false;
    }
    return true;
  });
  const clients = allClients.filter((client) => {
    if (state.mapService !== "all" && client.service !== state.mapService) return false;
    if (state.mapCountry !== "all" && client.country_code !== state.mapCountry) return false;
    if (state.mapOnlyFail && !(Number(client.fail) > 0)) return false;
    return true;
  });

  const countryOptions = [
    `<option value="all">Todos los países (${allCountries.length})</option>`,
    ...allCountries.map((country) => {
      const selected = state.mapCountry === country.country_code ? " selected" : "";
      return `<option value="${esc(country.country_code)}"${selected}>${esc(country.country_flag || "")} ${esc(country.country_name || country.country_code)} · ${country.total}</option>`;
    }),
  ].join("");

  const serviceChips = ["all", "ssh", "ftp", "http"].map((service) => {
    const label = service === "all" ? "Todos" : MAP_SERVICE_LABEL[service];
    const total = service === "all"
      ? allClients.length
      : allClients.filter((client) => client.service === service).length;
    return `<button class="chip ${state.mapService === service ? "active" : ""}" data-action="map-service" data-service="${service}" type="button">${esc(label)}<span class="n">${total}</span></button>`;
  }).join("");

  const world = state.world;
  let mapHtml;
  if (!world) {
    mapHtml = `<div class="map-loading muted">Cargando mapa mundial…</div>`;
  } else {
    const active = new Set(countries.map((country) => country.country_code));
    const paths = (world.countries || []).map((country) => {
      const cls = active.has(country.code) ? "map-country active" : "map-country";
      const action = active.has(country.code) ? ` data-action="map-country-pick" data-code="${esc(country.code)}"` : "";
      return `<path class="${cls}" d="${country.d}"${action}><title>${esc(country.name || country.code)}</title></path>`;
    }).join("");
    const markers = countries.map((country) => {
      if (country.lat == null || country.lon == null) return "";
      const entries = Object.entries(country.services || {})
        .filter(([name, data]) => Number(data.total) > 0
          && (state.mapService === "all" || name === state.mapService));
      if (!entries.length) return "";
      const origin = mapProject(country.lon, country.lat);
      const sizes = entries.map(([, data]) => Math.max(
        4, Math.min(17, 4 + Math.sqrt(Number(data.total) || 1) * 1.7),
      ));
      const maxRadius = Math.max(...sizes);
      const flagY = origin.y - maxRadius - 14;
      const flag = hasFlag(country.country_code)
        ? `<image class="map-flag" href="flags/${esc(String(country.country_code).toUpperCase())}.png" x="${(origin.x - 8).toFixed(1)}" y="${flagY.toFixed(1)}" width="16" height="10" preserveAspectRatio="xMidYMid slice" pointer-events="none" />`
        : country.country_flag
          ? `<text class="map-flag-emoji" x="${origin.x.toFixed(1)}" y="${(flagY + 10).toFixed(1)}" text-anchor="middle" pointer-events="none">${esc(country.country_flag)}</text>`
          : "";
      const circles = entries.map(([name, data], index) => {
        const angle = (index / entries.length) * Math.PI * 2;
        const offset = entries.length > 1 ? 7 : 0;
        const x = origin.x + Math.cos(angle) * offset;
        const y = origin.y + Math.sin(angle) * offset;
        const radius = sizes[index];
        const ipList = (country.ip_list || []).slice(0, 6).join(", ");
        const tip = `${MAP_SERVICE_LABEL[name] || name} · ${country.country_name || country.country_code} · ${data.total} accesos (${data.fail || 0} fallos, ${data.ips || 0} IPs)${ipList ? ` · ${ipList}` : ""}`;
        return `<circle class="map-marker ${name}" cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="${radius.toFixed(1)}" data-action="map-country-pick" data-code="${esc(country.country_code)}"><title>${esc(tip)}</title></circle>`;
      }).join("");
      return `${flag}${circles}`;
    }).join("");
    mapHtml = `<svg class="world-map" viewBox="${esc(world.viewBox || "0 0 1000 500")}" role="img" aria-label="Mapa mundial de accesos por país">
      <g class="map-countries">${paths}</g>
      <g class="map-markers">${markers}</g>
    </svg>`;
  }

  const countryRows = countries.map((country) => {
    const listed = (country.ip_list || []).slice(0, 5);
    const extra = Math.max(0, (country.ip_list || []).length - listed.length);
    const addresses = listed.length
      ? `${listed.join(", ")}${extra ? ` +${extra}` : ""}`
      : "—";
    return `<tr class="clickable" data-action="map-country-pick" data-code="${esc(country.country_code)}">
      <td>${flagHtml(country.country_code, country.country_flag)} ${esc(country.country_name || country.country_code)}</td>
      <td class="small"><span class="mono">${esc(addresses)}</span><div class="muted">${country.ips ?? 0} IPs</div></td>
      <td class="small">${esc(mapCountryServices(country) || "—")}</td>
      <td class="num">${country.ok ?? 0}</td>
      <td class="num">${country.fail ?? 0}</td>
      <td class="num">${country.total ?? 0}</td>
    </tr>`;
  }).join("");

  const clientRows = clients.slice(0, 300).map((client) => {
    const status = Object.entries(client.status || {})
      .filter(([, value]) => Number(value) > 0)
      .map(([key, value]) => `${key} ${value}`)
      .join(" · ");
    const where = client.scope === "public"
      ? `${flagHtml(client.country_code, client.country_flag)} ${esc(client.country_name || client.country_code || "—")}`
      : "Red local";
    return `<tr>
      <td>${badge(MAP_SERVICE_LABEL[client.service] || client.service, MAP_SERVICE_CLASS[client.service] || "info")}</td>
      <td class="mono small">${esc(client.ip)}</td>
      <td class="small">${where}</td>
      <td class="num">${client.ok ?? 0}</td>
      <td class="num">${client.fail ?? 0}</td>
      <td class="num">${client.total ?? 0}</td>
      <td class="small">${esc(client.first_seen ? fmtShort(client.first_seen) : "—")}</td>
      <td class="small">${esc(client.last_seen ? fmtShort(client.last_seen) : "—")}</td>
      <td class="mono small">${esc(status || "—")}</td>
    </tr>`;
  }).join("");

  const notes = [];
  if (!geo.available) notes.push("La base GeoIP no está instalada. Ejecuta ./run.sh geoip para geolocalizar las IPs.");
  if (logs.truncated) notes.push("Los recuentos pueden ser parciales: se truncaron los logs por volumen.");
  if (!logs.available) notes.push("No se encontraron accesos en los logs de SSH, FTP o HTTP revisados.");
  if (localIps.length) notes.push(`${localIps.length} IP(s) privadas o no enrutables se muestran como red local y no se dibujan en el mapa.`);

  $("#view").innerHTML = `
    <div class="page-head">
      <div>
        <h1 class="page-title">Mapa</h1>
        <div class="page-sub">Origen geográfico de los accesos SSH, FTP y HTTP. Geolocalización offline: las IPs nunca salen de este equipo.</div>
      </div>
      <div class="head-actions">${exportButtons(payload)}</div>
    </div>

    <div class="kpis">
      ${kpi("SSH correctos", summary.ssh_ok ?? services.ssh?.ok ?? 0, `${summary.ssh_fail ?? services.ssh?.fail ?? 0} fallos`, "info")}
      ${kpi("FTP correctos", summary.ftp_ok ?? services.ftp?.ok ?? 0, `${summary.ftp_fail ?? services.ftp?.fail ?? 0} fallos`, "med")}
      ${kpi("Peticiones HTTP", summary.http_total ?? services.http?.total ?? 0, `${summary.http_fail ?? services.http?.fail ?? 0} con error`, "ok")}
      ${kpi("IPs públicas", summary.public_clients ?? allClients.filter((client) => client.scope === "public").length, `${allClients.length} IPs analizadas`)}
      ${kpi("Países", allCountries.length, "con accesos registrados")}
      ${kpi("Red local", localIps.length, "IPs privadas")}
    </div>

    ${notes.length ? `<div class="banner"><span class="banner-icon">ℹ</span><div>${notes.map(esc).join(" · ")}</div></div>` : ""}

    <div class="map-toolbar">
      <div class="chips">${serviceChips}</div>
      <select class="search" id="map-country">${countryOptions}</select>
      <label class="check-row inline">
        <input type="checkbox" id="map-only-fail" ${state.mapOnlyFail ? "checked" : ""}>
        <span>Solo con fallos</span>
      </label>
    </div>

    <div class="world-card">
      ${mapHtml}
      <div class="map-legend">
        <span><i class="ssh"></i>SSH</span>
        <span><i class="ftp"></i>FTP</span>
        <span><i class="http"></i>HTTP</span>
        <span class="muted">Tamaño del punto = volumen de accesos</span>
      </div>
    </div>
    <p class="note">Base geográfica: ${esc(geo.source || "DB-IP Lite")}${geo.updated ? ` · actualizada ${esc(fmtDate(geo.updated))}` : ""}.
      Mapa: Natural Earth. Solo se guardan recuentos por IP y país; nunca las líneas completas de los logs ni las rutas HTTP solicitadas.</p>

    <div class="section-title">Países de origen <span class="muted small">${countries.length} de ${allCountries.length}</span></div>
    ${integrityTable(["País", "IPs / direcciones", "Servicios", "Correctos", "Fallidos", "Total"], countryRows, 6)}

    <div class="section-title">Clientes por IP <span class="muted small">${Math.min(clients.length, 300)} de ${clients.length}</span></div>
    ${integrityTable(["Servicio", "IP", "País", "Correctos", "Fallidos", "Total", "Primera vez", "Última vez", "Estados"], clientRows, 9)}
  `;

  if (!world) {
    ensureWorld().then(() => {
      if (state.view === "mapa") renderMapa();
    });
  }
}

/* ---------------------------------------------------------------- findings */

function renderFindings() {
  const payload = state.current;
  const findings = payload.findings || [];
  const counts = {
    all: findings.length,
    "crítica": findings.filter((finding) => finding.severity === "crítica").length,
    alta: findings.filter((finding) => finding.severity === "alta").length,
    media: findings.filter((finding) => finding.severity === "media").length,
    baja: findings.filter((finding) => finding.severity === "baja").length,
    info: findings.filter((finding) => finding.severity === "info").length,
  };
  const filters = [
    ["all", "Todas"], ["crítica", "Críticas"], ["alta", "Altas"],
    ["media", "Medias"], ["baja", "Bajas"], ["info", "Info"],
  ];
  const chips = filters.map(([id, label]) => `
    <button class="chip ${state.findingFilter === id ? "active" : ""}" data-action="finding-filter" data-filter="${id}" type="button">
      ${esc(label)}<span class="n">${counts[id]}</span>
    </button>`).join("");
  const visible = findings.filter((finding) => state.findingFilter === "all" || finding.severity === state.findingFilter);

  $("#view").innerHTML = `
    <div class="page-head">
      <div>
        <h1 class="page-title">Hallazgos</h1>
        <div class="page-sub">${findings.length} hallazgos · ${counts["crítica"]} críticos · ${counts.alta} altos.</div>
      </div>
      <div class="head-actions">${exportButtons(payload)}</div>
    </div>
    <div class="toolbar"><div class="chips">${chips}</div></div>
    <div id="findings-list" class="finding-list">
      ${visible.length ? visible.map(findingCard).join("") : `<div class="muted small">Sin hallazgos para este filtro.</div>`}
    </div>`;
}

function updateFindingsList() {
  const container = $("#findings-list");
  if (!container) return;
  const findings = (state.current?.findings || []).filter((finding) =>
    state.findingFilter === "all" || finding.severity === state.findingFilter);
  container.innerHTML = findings.length
    ? findings.map(findingCard).join("")
    : `<div class="muted small">Sin hallazgos para este filtro.</div>`;
}

function findingCard(finding) {
  return `<div class="finding-card ${sevClass(finding.severity)}">
    <div class="finding-head">
      ${sevBadge(finding.severity)}
      <span class="finding-title">${esc(finding.title)}</span>
      ${finding.subject ? `<span class="finding-subject">${esc(finding.subject)}</span>` : ""}
      <span class="badge" style="margin-left:auto">${esc(finding.code)}</span>
    </div>
    <div class="finding-detail">${esc(finding.detail)}</div>
    <div class="finding-rec"><b>Recomendación</b> ${esc(finding.recommendation)}</div>
  </div>`;
}

/* ---------------------------------------------------------------- history */

function renderHistory() {
  const payload = state.current;
  const audits = state.audits || [];
  const rows = audits.map((audit) => {
    const cls = riskClass(audit.risk_label);
    const remote = audit.remote || {};
    const equipo = remote.host
      ? `${audit.hostname || "remoto"} · ${remote.user || ""}@${remote.host}`
      : (audit.hostname || "local");
    const caseInfo = audit.case || {};
    const hold = audit.legal_hold;
    return `<tr>
      <td>${esc(fmtDate(audit.started_at))}</td>
      <td>${esc(equipo)}${caseInfo.title ? `<div class="muted small">${esc(caseInfo.title)}</div>` : ""}${hold ? `<div>${badge("custodia", "high")}</div>` : ""}</td>
      <td>${esc(audit.mode || "local")}${audit.partial ? ` · ${badge("parcial", "high")}` : ""}</td>
      <td><span class="badge ${cls}">${esc(audit.risk_label || "—")} · ${audit.risk_score}</span></td>
      <td class="num">${audit.accounts_total}</td>
      <td class="num">${audit.findings_total}</td>
      <td class="nowrap">
        <button class="btn small" data-action="open-audit-id" data-id="${esc(audit.id)}">Ver</button>
        <button class="btn small" data-action="edit-case" data-id="${esc(audit.id)}">Caso</button>
        <a class="btn small" href="/api/audits/${esc(audit.id)}/export.html">HTML</a>
        <a class="btn small" href="/api/audits/${esc(audit.id)}/export.json">JSON</a>
        <a class="btn small" href="/api/audits/${esc(audit.id)}/export.csv">ZIP</a>
        <button class="btn small danger" data-action="delete-audit" data-id="${esc(audit.id)}" data-hold="${hold ? "1" : ""}" data-force="${hold ? "1" : ""}">${hold ? "Borrar (forzado)" : "Borrar"}</button>
      </td>
    </tr>`;
  }).join("");

  const ordered = [...audits].reverse();
  const options = ordered.map((audit) => `<option value="${esc(audit.id)}">${esc(fmtShort(audit.started_at))} · ${esc(audit.risk_label)} ${audit.risk_score}</option>`).join("");
  const defaultFrom = ordered.length > 1 ? ordered[ordered.length - 2].id : ordered[0]?.id || "";
  const defaultTo = ordered[ordered.length - 1]?.id || "";

  const hosts = state.overview?.hosts || [];
  const hostOptions = hosts.map((item) => {
    const where = item.remote?.host
      ? `ssh · ${item.remote.user || ""}@${item.remote.host}`
      : "local";
    return `<option value="${esc(item.host)}">${esc(item.hostname || item.host)} · ${esc(where)}</option>`;
  }).join("");
  const evolutionHost = state.currentMeta?.host
    || state.current?.remote?.host
    || state.current?.host?.hostname
    || hosts[0]?.host
    || "";
  const evolutionAudits = audits.filter((audit) => audit.host === evolutionHost);
  const evolutionName = hosts.find((item) => item.host === evolutionHost)?.hostname
    || evolutionHost
    || "equipo";
  const defaultHostFrom = hosts.length > 1 ? hosts[1].host : hosts[0]?.host || "";
  const defaultHostTo = hosts[0]?.host || "";

  $("#view").innerHTML = `
    <div class="page-head">
      <div>
        <h1 class="page-title">Historial</h1>
        <div class="page-sub">Se conservan las últimas ${state.overview?.retention ?? 10} auditorías. Puedes comparar snapshots o equipos y limpiar el historial.</div>
      </div>
      <div class="head-actions">
        <button class="btn danger small" data-action="clear-history">Limpiar historial</button>
        ${exportButtons(payload)}
      </div>
    </div>

    <div class="chart-card wide" style="margin-bottom:16px">
      <div class="chart-title">Evolución del riesgo · ${esc(evolutionName)} <span>${evolutionAudits.length} auditorías</span></div>
      ${riskEvolution(evolutionAudits)}
    </div>

    <div class="section-title">Búsqueda global <span class="muted small">hallazgos, cuentas, accesos, persistencia, web, configuración, sesiones y conexiones</span></div>
    <div class="toolbar">
      <input class="search" id="global-search" type="search" placeholder="Busca un usuario, IP, ruta, comando, proceso…" value="${esc(state.searchQuery)}">
      <button class="btn" data-action="run-search" type="button">Buscar</button>
    </div>
    <div id="search-result">${renderSearchResults()}</div>

    <div class="table-wrap" style="max-height:none">
      <table><thead><tr>
        <th>Fecha</th><th>Equipo</th><th>Modo</th><th>Riesgo</th><th class="right">Cuentas</th><th class="right">Hallazgos</th><th>Acciones</th>
      </tr></thead>
      <tbody>${rows || `<tr><td colspan="7" class="muted">Sin auditorías.</td></tr>`}</tbody></table>
    </div>

    <div class="section-title">Comparar equipos</div>
    <div class="toolbar">
      <select class="search" id="host-diff-from">${hostOptions}</select>
      <span class="muted small">→</span>
      <select class="search" id="host-diff-to">${hostOptions}</select>
      <button class="btn" data-action="run-host-diff" type="button">Comparar equipos</button>
    </div>
    <div id="host-diff-result"></div>

    <div class="section-title">Comparar auditorías</div>
    <div class="toolbar">
      <select class="search" id="diff-from">${options}</select>
      <span class="muted small">→</span>
      <select class="search" id="diff-to">${options}</select>
      <button class="btn" data-action="run-diff" type="button">Comparar</button>
    </div>
    <div id="diff-result"></div>`;

  const from = $("#diff-from");
  const to = $("#diff-to");
  if (from && defaultFrom) from.value = defaultFrom;
  if (to && defaultTo) to.value = defaultTo;
  const hostFrom = $("#host-diff-from");
  const hostTo = $("#host-diff-to");
  if (hostFrom && defaultHostFrom) hostFrom.value = defaultHostFrom;
  if (hostTo && defaultHostTo) hostTo.value = defaultHostTo;
}

function renderSearchResults() {
  const result = state.searchResults;
  if (!result) return `<div class="muted small">Escribe un término y pulsa Buscar.</div>`;
  if (!result.results?.length) {
    return `<div class="muted small">Sin coincidencias para «${esc(result.query)}».</div>`;
  }
  const rows = result.results.map((item) => `<tr class="clickable" data-action="open-audit-id" data-id="${esc(item.audit_id)}">
    <td>${badge(SEV_LABEL[item.severity] || item.severity || "info", SEV_CLASS[item.severity] || "info")}</td>
    <td>${esc(item.category)}</td>
    <td class="mono small">${esc(item.label || "—")}</td>
    <td class="small">${esc(item.snippet || "—")}</td>
    <td class="small">${esc(item.hostname || "—")}</td>
    <td class="small">${esc(fmtDate(item.started_at))}</td>
  </tr>`).join("");
  return `<div class="muted small" style="margin-bottom:8px">${result.total} coincidencia(s)${result.truncated ? " · resultados truncados" : ""}.</div>
    <div class="table-wrap" style="max-height:420px">
      <table><thead><tr><th>Severidad</th><th>Categoría</th><th>Etiqueta</th><th>Fragmento</th><th>Equipo</th><th>Auditoría</th></tr></thead>
      <tbody>${rows}</tbody></table>
    </div>`;
}

async function runSearch() {
  const input = $("#global-search");
  const term = (input?.value || "").trim();
  state.searchQuery = term;
  if (!term) {
    state.searchResults = null;
    const box = $("#search-result");
    if (box) box.innerHTML = renderSearchResults();
    return;
  }
  try {
    state.searchResults = await api(`/api/search?q=${encodeURIComponent(term)}`);
    const box = $("#search-result");
    if (box) box.innerHTML = renderSearchResults();
  } catch (error) {
    toast(error.message || "No se pudo buscar", true);
  }
}

function openCaseDialog(auditId) {
  const meta = (state.audits || []).find((audit) => audit.id === auditId) || {};
  const payload = state.current?.id === auditId ? state.current : null;
  const info = payload?.case || meta.case || {};
  const hold = Boolean(payload?.legal_hold ?? meta.legal_hold);
  openModal("Caso y cadena de custodia", `
    <form id="case-form" data-id="${esc(auditId)}">
      <div class="banner small"><span class="banner-icon">ℹ</span><div>Los datos del caso se guardan junto a la auditoría y se incluyen en los informes. La retención protegida impide el borrado automático y exige confirmación forzada para eliminarla.</div></div>
      <div class="modal-grid">
        <div class="form-row"><label>Identificador del caso</label><input name="case_id" maxlength="64" value="${esc(info.case_id || "")}" placeholder="INC-2026-001"></div>
        <div class="form-row"><label>Título</label><input name="title" maxlength="160" value="${esc(info.title || "")}" placeholder="Acceso no autorizado"></div>
        <div class="form-row"><label>Analista</label><input name="analyst" maxlength="120" value="${esc(info.analyst || "")}"></div>
        <div class="form-row"><label>Organización</label><input name="organization" maxlength="120" value="${esc(info.organization || "")}"></div>
        <div class="form-row"><label>Fecha del incidente</label><input name="incident_at" maxlength="40" value="${esc(info.incident_at || "")}" placeholder="2026-12-13T10:30"></div>
      </div>
      <div class="form-row"><label>Descripción</label><textarea name="description" rows="3" maxlength="2000">${esc(info.description || "")}</textarea></div>
      <div class="form-row"><label>Evidencia / cadena de custodia</label><textarea name="evidence" rows="3" maxlength="2000" placeholder="Soportes, hashes, ubicación, precintos…">${esc(info.evidence || "")}</textarea></div>
      <label class="check-row"><input type="checkbox" name="legal_hold" ${hold ? "checked" : ""}> Retención protegida (legal hold)</label>
      <div class="form-actions">
        <button class="btn ghost" type="button" data-action="close-modal">Cancelar</button>
        <button class="btn primary" type="submit">Guardar caso</button>
      </div>
    </form>`);
}

async function saveCase(form) {
  const auditId = form.dataset.id;
  const data = new FormData(form);
  const body = {
    case_id: data.get("case_id") || "",
    title: data.get("title") || "",
    analyst: data.get("analyst") || "",
    organization: data.get("organization") || "",
    incident_at: data.get("incident_at") || "",
    description: data.get("description") || "",
    evidence: data.get("evidence") || "",
    legal_hold: Boolean(data.get("legal_hold")),
  };
  try {
    await api(`/api/audits/${encodeURIComponent(auditId)}/case`, {
      method: "POST",
      headers: { "X-LokiForensic": "1", "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    closeModal();
    toast("Caso y custodia guardados.");
    await loadOverview(false);
    if (state.current?.id === auditId) await loadAudit(auditId);
    else if (state.view === "history") renderView();
  } catch (error) {
    toast(error.message || "No se pudo guardar el caso", true);
  }
}

async function runHostDiff() {
  const from = $("#host-diff-from")?.value;
  const to = $("#host-diff-to")?.value;
  const box = $("#host-diff-result");
  if (!box) return;
  if (!from || !to) {
    box.innerHTML = `<div class="banner">Selecciona dos equipos.</div>`;
    return;
  }
  if (from === to) {
    box.innerHTML = `<div class="banner">Selecciona dos equipos distintos.</div>`;
    return;
  }
  try {
    const diff = await api(`/api/hosts/compare?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`);
    const list = (items, empty) => items.length
      ? `<ul class="list-clean">${items.map((item) => `<li>${esc(typeof item === "string" ? item : item.code + (item.subject ? ` · ${item.subject}` : ""))}</li>`).join("")}</ul>`
      : `<div class="muted small">${esc(empty)}</div>`;
    const card = (side, label) => {
      const risk = side.risk || {};
      const cls = riskClass(risk.label);
      const where = side.remote?.host
        ? `${side.remote.user || ""}@${side.remote.host}`
        : "local";
      return `<div class="chart-card">
        <div class="chart-title">${esc(label)} <span>${esc(side.hostname || side.host)}</span></div>
        <div class="kv"><span class="k">Equipo</span><span class="v mono">${esc(where)}</span></div>
        <div class="kv"><span class="k">Sistema</span><span class="v">${esc(side.os || "—")}${side.kernel ? ` · ${esc(side.kernel)}` : ""}</span></div>
        <div class="kv"><span class="k">Auditoría</span><span class="v">${esc(fmtDate(side.started_at))}</span></div>
        <div class="kv"><span class="k">Modo</span><span class="v">${esc(side.mode)}${side.partial ? " · parcial" : ""}</span></div>
        <div class="kpis" style="margin-top:8px">
          ${kpi("Riesgo", `${risk.score ?? 0}/100`, risk.label || "", cls)}
          ${kpi("Cuentas", side.accounts_total ?? 0, "")}
          ${kpi("Hallazgos", side.findings_total ?? 0, "")}
        </div>
      </div>`;
    };
    const delta = diff.risk_delta;
    const deltaClass = delta > 0 ? "crit" : delta < 0 ? "ok" : "";
    box.innerHTML = `
      <div class="charts">
        ${card(diff.from, "Desde")}
        ${card(diff.to, "Hasta")}
        <div class="chart-card">
          <div class="chart-title">Diferencia de riesgo</div>
          <div class="kpis" style="margin:0">
            ${kpi("Variación", `${delta > 0 ? "+" : ""}${delta}`, delta > 0 ? "empeora" : delta < 0 ? "mejora" : "igual", deltaClass)}
          </div>
          <div class="kv"><span class="k">Hallazgos nuevos</span><span class="v mono">${diff.findings_added.length}</span></div>
          <div class="kv"><span class="k">Hallazgos cerrados</span><span class="v mono">${diff.findings_removed.length}</span></div>
        </div>
      </div>
      <div class="charts">
        <div class="chart-card"><div class="chart-title">Cuentas nuevas</div>${list(diff.accounts_added, "Ninguna.")}</div>
        <div class="chart-card"><div class="chart-title">Cuentas eliminadas</div>${list(diff.accounts_removed, "Ninguna.")}</div>
        <div class="chart-card"><div class="chart-title">Privilegiadas nuevas</div>${list(diff.privileged_added, "Ninguna.")}</div>
        <div class="chart-card"><div class="chart-title">Privilegiadas eliminadas</div>${list(diff.privileged_removed, "Ninguna.")}</div>
        <div class="chart-card"><div class="chart-title">Puertos nuevos</div>${list(diff.listeners_added, "Ninguno.")}</div>
        <div class="chart-card"><div class="chart-title">Puertos cerrados</div>${list(diff.listeners_removed, "Ninguno.")}</div>
        <div class="chart-card"><div class="chart-title">Hallazgos nuevos</div>${list(diff.findings_added, "Ninguno.")}</div>
        <div class="chart-card"><div class="chart-title">Hallazgos cerrados</div>${list(diff.findings_removed, "Ninguno.")}</div>
      </div>`;
  } catch (error) {
    box.innerHTML = `<div class="banner">${esc(error.message)}</div>`;
  }
}

async function runDiff() {
  const from = $("#diff-from")?.value;
  const to = $("#diff-to")?.value;
  if (!from || !to) return;
  if (from === to) {
    $("#diff-result").innerHTML = `<div class="banner">Selecciona dos auditorías distintas.</div>`;
    return;
  }
  try {
    const diff = await api(`/api/diff?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`);
    const before = diff.from.risk?.score ?? 0;
    const after = diff.to.risk?.score ?? 0;
    const delta = after - before;
    const deltaClass = delta > 0 ? "crit" : delta < 0 ? "ok" : "";
    const list = (items, empty) => items.length
      ? `<ul class="list-clean">${items.map((item) => `<li>${esc(typeof item === "string" ? item : item.code + (item.subject ? ` · ${item.subject}` : ""))}</li>`).join("")}</ul>`
      : `<div class="muted small">${esc(empty)}</div>`;
    $("#diff-result").innerHTML = `
      <div class="charts">
        <div class="chart-card">
          <div class="chart-title">Riesgo</div>
          <div class="kpis" style="margin:0">
            ${kpi("Antes", `${before}/100`, diff.from.risk?.label || "")}
            ${kpi("Después", `${after}/100`, diff.to.risk?.label || "", deltaClass)}
            ${kpi("Variación", `${delta > 0 ? "+" : ""}${delta}`, delta > 0 ? "empeora" : delta < 0 ? "mejora" : "igual", deltaClass)}
          </div>
        </div>
        <div class="chart-card">
          <div class="chart-title">Cuentas</div>
          <div class="section-title" style="margin-top:0">Nuevas</div>${list(diff.accounts_added, "Ninguna.")}
          <div class="section-title">Eliminadas</div>${list(diff.accounts_removed, "Ninguna.")}
        </div>
        <div class="chart-card">
          <div class="chart-title">Hallazgos nuevos</div>${list(diff.findings_added, "Ninguno.")}
        </div>
        <div class="chart-card">
          <div class="chart-title">Hallazgos cerrados</div>${list(diff.findings_removed, "Ninguno.")}
        </div>
        <div class="chart-card">
          <div class="chart-title">IPs de fallo nuevas</div>${list(diff.failed_ips_added, "Ninguna.")}
        </div>
        <div class="chart-card">
          <div class="chart-title">IPs de fallo desaparecidas</div>${list(diff.failed_ips_removed, "Ninguna.")}
        </div>
      </div>`;
  } catch (error) {
    toast(error.message, true);
  }
}

/* ---------------------------------------------------------------- modal / audit */

function openModal(title, body) {
  $("#modal-title").textContent = title;
  $("#modal-body").innerHTML = body;
  $("#modal").hidden = false;
}

function closeModal() {
  $("#modal").hidden = true;
  $("#modal-body").innerHTML = "";
  state.confirmCallback = null;
}

function openAuditDialog() {
  const isRoot = state.overview?.server?.root;
  const mode = state.auditMode === "ssh" ? "ssh" : "local";
  const hasCached = Boolean(state.sudoPassword);
  const chips = `<div class="chips" style="margin-bottom:14px">
    <button class="chip ${mode === "local" ? "active" : ""}" type="button" data-action="audit-mode" data-mode="local">Local</button>
    <button class="chip ${mode === "ssh" ? "active" : ""}" type="button" data-action="audit-mode" data-mode="ssh">SSH remoto</button>
  </div>`;

  let body;
  if (mode === "ssh") {
    const draft = state.sshDraft || {};
    body = `
      <div class="hint" style="margin-bottom:12px">
        La auditoría se ejecuta en el equipo remoto por SSH y se incorpora al panel con su IP y nombre de host.
        Las contraseñas se usan <b>solo en memoria</b> y nunca se guardan en disco, historial ni exportaciones.
      </div>
      <form id="audit-form" data-mode="ssh">
        <div class="form-row">
          <label for="ssh-user">Usuario SSH</label>
          <input id="ssh-user" type="text" autocomplete="username" spellcheck="false"
            placeholder="root o usuario" value="${esc(draft.user || "")}">
        </div>
        <div class="form-row">
          <label for="ssh-host">IP o nombre del equipo remoto</label>
          <input id="ssh-host" type="text" autocomplete="off" spellcheck="false"
            placeholder="192.168.1.50 o servidor.local" value="${esc(draft.host || "")}">
        </div>
        <div class="form-row">
          <label for="ssh-port">Puerto SSH</label>
          <input id="ssh-port" type="number" min="1" max="65535" step="1"
            value="${esc(draft.port ?? 22)}">
        </div>
        <div class="form-row">
          <label for="ssh-password">Contraseña SSH</label>
          <input id="ssh-password" type="password" autocomplete="new-password" spellcheck="false"
            placeholder="Déjala vacía para usar tu clave SSH">
        </div>
        <label class="check-row">
          <input type="checkbox" id="ssh-sudo" ${draft.sudo === false ? "" : "checked"}>
          <span>Ejecutar con sudo remoto (necesario para leer shadow, btmp y journal)</span>
        </label>
        <div class="form-row" id="ssh-sudo-row">
          <label for="ssh-sudo-password">Contraseña sudo remota (opcional)</label>
          <input id="ssh-sudo-password" type="password" autocomplete="new-password" spellcheck="false"
            placeholder="Si la dejas vacía se usa la contraseña SSH">
        </div>
        <div class="hint warn" id="audit-error" hidden></div>
        <div class="form-actions">
          <button class="btn primary" type="submit">Auditar por SSH</button>
          <button class="btn ghost" type="button" data-action="close-modal">Cancelar</button>
        </div>
      </form>`;
  } else {
    const intro = isRoot
      ? "El servidor ya se ejecuta como root: no hace falta contraseña."
      : hasCached
        ? "Hay una contraseña guardada <b>solo en la memoria de esta pestaña</b>. Déjala vacía para reutilizarla o escribe otra para cambiarla."
        : "Una sola contraseña se usa para <b>toda</b> la auditoría: shadow, btmp, sudoers, journal, red y servicios. No se guarda en disco.";
    body = `
      <div class="hint" style="margin-bottom:12px">${intro}</div>
      <form id="audit-form" data-mode="local">
        ${isRoot ? "" : `<div class="form-row">
          <label for="sudo-password">Contraseña sudo${hasCached ? " (guardada en memoria)" : ""}</label>
          <input id="sudo-password" type="password" autocomplete="off" spellcheck="false"
            placeholder="${hasCached ? "Deja vacío para usar la guardada" : "Escríbela aquí una sola vez"}">
        </div>
        <label class="check-row">
          <input type="checkbox" id="sudo-remember" ${state.sudoRemember ? "checked" : ""}>
          <span>Recordar en esta pestaña (solo memoria, nunca en disco)</span>
        </label>
        ${hasCached ? `<div class="form-actions" style="margin-top:10px">
          <button class="btn ghost small" type="button" data-action="forget-sudo">Olvidar contraseña guardada</button>
        </div>` : ""}
        <div class="hint warn" id="audit-error" hidden></div>`}
        <div class="form-actions">
          <button class="btn primary" type="submit" data-action="audit-with-sudo">Auditar con sudo</button>
          <button class="btn" type="button" data-action="audit-partial">Auditar sin sudo</button>
          <button class="btn ghost" type="button" data-action="close-modal">Cancelar</button>
        </div>
      </form>`;
  }

  openModal(mode === "ssh" ? "Nueva auditoría remota" : "Nueva auditoría local", chips + body);
  const input = mode === "ssh" ? $("#ssh-user") : $("#sudo-password");
  if (input) input.focus();
  const sudoToggle = $("#ssh-sudo");
  const sudoRow = $("#ssh-sudo-row");
  if (sudoToggle && sudoRow) {
    const sync = () => {
      sudoRow.style.display = sudoToggle.checked ? "" : "none";
    };
    sudoToggle.addEventListener("change", sync);
    sync();
  }
}

function switchAuditMode(mode) {
  if (!["local", "ssh"].includes(mode)) return;
  if (state.auditMode === "ssh") {
    state.sshDraft = {
      user: $("#ssh-user")?.value.trim() || state.sshDraft.user,
      host: $("#ssh-host")?.value.trim() || state.sshDraft.host,
      port: $("#ssh-port")?.value || state.sshDraft.port,
      sudo: $("#ssh-sudo")?.checked ?? state.sshDraft.sudo,
    };
  }
  state.auditMode = mode;
  openAuditDialog();
}

async function startAudit(password, options = {}) {
  const mode = options.mode || "local";
  const hint = mode === "ssh"
    ? "Conectando por SSH, enviando el colector y ejecutando la auditoría remota."
    : "Recolectando cuentas, accesos, persistencia, red y estado del sistema.";
  openModal(mode === "ssh" ? "Auditoría remota en curso" : "Auditoría en curso", `
    <div class="progress-text"><b id="job-message">Iniciando…</b><span id="job-percent">0%</span></div>
    <div class="progress"><div class="progress-bar" id="job-bar"></div></div>
    <div class="hint" id="job-hint">${hint}</div>
  `);
  try {
    const body = mode === "ssh"
      ? { mode: "ssh", ssh: options.ssh || {} }
      : (password ? { sudo_password: password } : {});
    const response = await api("/api/audits", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-LokiForensic": "1" },
      body: JSON.stringify(body),
    });
    pollJob(response.job_id);
  } catch (error) {
    showJobError(error.message);
  }
}

function pollJob(jobId) {
  window.clearInterval(state.pollTimer);
  state.pollTimer = window.setInterval(async () => {
    try {
      const job = await api(`/api/jobs/${jobId}`);
      const bar = $("#job-bar");
      const percent = $("#job-percent");
      const message = $("#job-message");
      if (bar) bar.style.width = `${job.progress || 0}%`;
      if (percent) percent.textContent = `${job.progress || 0}%`;
      if (message) message.textContent = job.message || "Procesando…";
      if (job.status === "done") {
        window.clearInterval(state.pollTimer);
        state.pollTimer = null;
        closeModal();
        toast("Auditoría completada.");
        await loadOverview(false);
        if (job.audit_id) await loadAudit(job.audit_id);
      } else if (job.status === "error") {
        window.clearInterval(state.pollTimer);
        state.pollTimer = null;
        showJobError(job.error || "Error desconocido.");
      }
    } catch (error) {
      window.clearInterval(state.pollTimer);
      state.pollTimer = null;
      showJobError(error.message);
    }
  }, 700);
}

function showJobError(message) {
  // Si el fallo es de autenticación local, la contraseña guardada ya no sirve.
  if (state.auditMode !== "ssh" && /contrase|sudo|autentic|password/i.test(message)) {
    state.sudoPassword = "";
  }
  openModal("Error en la auditoría", `
    <div class="banner crit" style="margin:0 0 12px"><span class="banner-icon">⚠</span><div>${esc(message)}</div></div>
    <div class="hint" style="margin-bottom:12px">
      Comprueba que SSH o sudo estén disponibles y que las credenciales sean correctas.
      En una auditoría local también puedes ejecutar <span class="mono">sudo ./run.sh audit</span> en una terminal.
    </div>
    <div class="form-actions">
      <button class="btn primary" data-action="open-audit" type="button">Reintentar</button>
      <button class="btn ghost" data-action="close-modal" type="button">Cerrar</button>
    </div>
  `);
}

function confirmDialog(title, message, callback) {
  state.confirmCallback = callback;
  openModal(title, `
    <div class="banner crit" style="margin:0 0 14px"><span class="banner-icon">⚠</span><div>${esc(message)}</div></div>
    <div class="form-actions">
      <button class="btn danger" data-action="confirm" type="button">Confirmar</button>
      <button class="btn ghost" data-action="close-modal" type="button">Cancelar</button>
    </div>
  `);
}

/* ---------------------------------------------------------------- actions */

async function setCommandReview(hash, add, reason = "") {
  if (!hash) return;
  const host = auditHostKey();
  try {
    if (add) {
      await api("/api/allowlist", {
        method: "POST",
        headers: { "X-LokiForensic": "1", "Content-Type": "application/json" },
        body: JSON.stringify({ host, command_sha256: hash, reason }),
      });
    } else {
      await api(
        `/api/allowlist?host=${encodeURIComponent(host)}&hash=${encodeURIComponent(hash)}`,
        { method: "DELETE", headers: { "X-LokiForensic": "1" } },
      );
    }
    toast(add ? "Comando marcado como revisado" : "Revisión retirada");
    if (state.current?.id) await loadAudit(state.current.id);
  } catch (error) {
    toast(error.message || "No se pudo actualizar la revisión", true);
  }
}

function handleClick(event) {
  const target = event.target.closest("[data-action], .nav-btn, .brand");
  if (!target) return;

  if (target.classList.contains("brand")) {
    navigate("overview");
    return;
  }
  if (target.classList.contains("nav-btn")) {
    navigate(target.dataset.view);
    return;
  }

  const action = target.dataset.action;
  if (!action) return;

  switch (action) {
    case "open-audit":
      openAuditDialog();
      break;
    case "audit-mode":
      switchAuditMode(target.dataset.mode);
      break;
    case "open-audit-id":
      loadAudit(target.dataset.id);
      break;
    case "open-account":
      openAccount(target.dataset.user);
      break;
    case "account-filter":
      state.accountFilter = target.dataset.filter;
      $$(".chip[data-action='account-filter']").forEach((chip) => {
        chip.classList.toggle("active", chip.dataset.filter === state.accountFilter);
      });
      updateAccountsTable();
      break;
    case "finding-filter":
      state.findingFilter = target.dataset.filter;
      $$(".chip[data-action='finding-filter']").forEach((chip) => {
        chip.classList.toggle("active", chip.dataset.filter === state.findingFilter);
      });
      updateFindingsList();
      break;
    case "bp-filter":
      state.bpFilter = target.dataset.filter || "all";
      $$(".chip[data-action='bp-filter']").forEach((chip) => {
        chip.classList.toggle("active", chip.dataset.filter === state.bpFilter);
      });
      updateBpTable();
      break;
    case "review-command":
      setCommandReview(target.dataset.hash, true, target.dataset.reason);
      break;
    case "unreview-command":
      setCommandReview(target.dataset.hash, false);
      break;
    case "timeline-source":
      state.timelineSource = target.dataset.source || "all";
      if (state.view === "timeline") renderTimeline();
      break;
    case "run-search":
      runSearch();
      break;
    case "edit-case":
      openCaseDialog(target.dataset.id);
      break;
    case "map-service":
      state.mapService = target.dataset.service || "all";
      renderMapa();
      break;
    case "map-country-pick": {
      const code = target.dataset.code || "all";
      state.mapCountry = state.mapCountry === code ? "all" : code;
      renderMapa();
      break;
    }
    case "go-findings":
      navigate("findings");
      break;
    case "go-integrity":
      navigate("integrity");
      break;
    case "go-hardening":
      navigate("hardening");
      break;
    case "run-host-diff":
      runHostDiff();
      break;
    case "run-diff":
      runDiff();
      break;
    case "delete-audit":
      deleteAudit(target.dataset.id, target.dataset.force === "1");
      break;
    case "clear-history":
      confirmDialog("Limpiar historial", "Se borrarán las auditorías guardadas salvo las que estén en custodia. Esta acción no se puede deshacer.", clearHistory);
      break;
    case "confirm":
      if (typeof state.confirmCallback === "function") {
        const callback = state.confirmCallback;
        state.confirmCallback = null;
        callback();
      }
      break;
    case "close-modal":
      closeModal();
      break;
    case "audit-partial":
      startAudit(null);
      break;
    case "forget-sudo":
      state.sudoPassword = "";
      openAuditDialog();
      toast("Contraseña sudo olvidada.");
      break;
    case "audit-with-sudo":
      break;
    default:
      break;
  }
}

function handleSubmit(event) {
  if (event.target.id === "case-form") {
    event.preventDefault();
    saveCase(event.target);
    return;
  }
  if (event.target.id !== "audit-form") return;
  event.preventDefault();

  if (event.target.dataset.mode === "ssh") {
    submitSshAudit();
    return;
  }

  if (state.overview?.server?.root) {
    startAudit(null);
    return;
  }

  const input = $("#sudo-password");
  const remember = $("#sudo-remember")?.checked ?? state.sudoRemember;
  let password = input ? input.value : "";
  if (input) input.value = "";

  // Si no se escribe nada, reutiliza la contraseña guardada en memoria.
  if (!password && state.sudoPassword) password = state.sudoPassword;

  if (!password) {
    const box = $("#audit-error");
    if (box) {
      box.hidden = false;
      box.textContent = "Escribe la contraseña sudo o pulsa «Auditar sin sudo». Si no, la auditoría sería parcial.";
    } else {
      toast("Escribe la contraseña sudo o pulsa «Auditar sin sudo».", true);
    }
    return;
  }

  state.sudoRemember = Boolean(remember);
  state.sudoPassword = remember ? password : "";
  startAudit(password);
}

function submitSshAudit() {
  const user = ($("#ssh-user")?.value || "").trim();
  const host = ($("#ssh-host")?.value || "").trim();
  const port = Number($("#ssh-port")?.value || 22);
  const password = $("#ssh-password")?.value || "";
  const sudo = $("#ssh-sudo")?.checked ?? true;
  const sudoPassword = $("#ssh-sudo-password")?.value || "";
  const errorBox = $("#audit-error");

  const fail = (message) => {
    if (errorBox) {
      errorBox.hidden = false;
      errorBox.textContent = message;
    } else {
      toast(message, true);
    }
  };

  if (!user) return fail("Indica el usuario SSH.");
  if (!host) return fail("Indica la IP o el nombre del equipo remoto.");
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return fail("El puerto SSH no es válido.");
  }
  if (sudo && !password && !sudoPassword) {
    return fail("Indica la contraseña SSH o la de sudo remoto, o desmarca sudo.");
  }

  state.sshDraft = { user, host, port, sudo };
  state.auditMode = "ssh";
  // No dejar las contraseñas en el DOM.
  const sshInput = $("#ssh-password");
  const sudoInput = $("#ssh-sudo-password");
  if (sshInput) sshInput.value = "";
  if (sudoInput) sudoInput.value = "";

  startAudit(null, {
    mode: "ssh",
    ssh: {
      user,
      host,
      port,
      password,
      sudo_password: sudoPassword || password,
      sudo,
    },
  });
}

function handleInput(event) {
  if (event.target.id === "account-search") {
    state.accountSearch = event.target.value;
    updateAccountsTable();
  }
  if (event.target.id === "bp-search") {
    state.bpSearch = event.target.value;
    updateBpTable();
  }
}

function handleChange(event) {
  if (event.target.id === "diff-from" || event.target.id === "diff-to") {
    // La comparación se lanza con el botón para evitar peticiones innecesarias.
  }
  if (event.target.id === "map-country") {
    state.mapCountry = event.target.value || "all";
    renderMapa();
  }
  if (event.target.id === "map-only-fail") {
    state.mapOnlyFail = Boolean(event.target.checked);
    renderMapa();
  }
  if (event.target.id === "forensic-only-new") {
    state.forensicOnlyNew = Boolean(event.target.checked);
    if (state.view === "forensic") renderView();
  }
  if (event.target.id === "bp-profile") {
    state.bpProfile = event.target.value || "all";
    updateBpTable();
  }
}

async function deleteAudit(auditId, force = false) {
  const extra = force
    ? " Está protegida por cadena de custodia: el borrado forzado elimina también su retención."
    : "";
  confirmDialog("Borrar auditoría", `Se eliminará esta auditoría del historial. Esta acción no se puede deshacer.${extra}`, async () => {
    try {
      const query = `id=${encodeURIComponent(auditId)}${force ? "&force=1" : ""}`;
      await api(`/api/audits?${query}`, {
        method: "DELETE",
        headers: { "X-LokiForensic": "1" },
      });
      closeModal();
      toast("Auditoría eliminada.");
      if (state.current?.id === auditId) state.current = null;
      await loadOverview(false);
      if (state.current) {
        renderView();
      } else if (state.audits.length) {
        await loadAudit(state.audits[0].id);
      } else {
        renderEmpty("No quedan auditorías. Ejecuta una nueva para empezar.");
      }
    } catch (error) {
      toast(error.message, true);
    }
  });
}

async function clearHistory() {
  try {
    await api("/api/audits", {
      method: "DELETE",
      headers: { "X-LokiForensic": "1" },
    });
    closeModal();
    state.current = null;
    state.currentMeta = null;
    await loadOverview(false);
    renderSidebar();
    renderTopMeta();
    renderEmpty("Historial limpio. Ejecuta una nueva auditoría para empezar.");
    toast("Historial eliminado. Las auditorías en custodia se conservan.");
  } catch (error) {
    toast(error.message, true);
  }
}

/* ---------------------------------------------------------------- theme */

function applyTheme(theme) {
  const selected = THEMES.includes(theme) ? theme : "default";
  document.documentElement.setAttribute("data-theme", selected);
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) {
    meta.setAttribute("content", selected === "nord" ? "#2e3440" : selected === "matrix" ? "#000000" : "#0a0a0a");
  }
  state.theme = selected;
  try { localStorage.setItem("lokiforensic.theme", selected); } catch (error) { /* sin localStorage */ }
}

function cycleTheme() {
  const index = THEMES.indexOf(state.theme);
  applyTheme(THEMES[(index + 1) % THEMES.length]);
}

document.addEventListener("click", (event) => {
  if (event.target.closest("#theme-btn")) cycleTheme();
});
