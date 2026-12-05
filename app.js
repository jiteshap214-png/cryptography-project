/**
 * NMAP-RISK SOC Frontend Application
 * Handles Nmap XML uploads, lab scenarios, authorized local audits, SVG visualizations,
 * command builder, vulnerability catalog, and SQLite assessment history.
 */

const state = {
  currentReport: null,
  scenarios: [],
  catalog: [],
  activeView: "analyzer",
};

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function riskColor(level) {
  switch ((level || "").toUpperCase()) {
    case "CRITICAL": return "#ef4444";
    case "HIGH": return "#f97316";
    case "MODERATE":
    case "MEDIUM": return "#eab308";
    case "LOW": return "#10b981";
    default: return "#38bdf8";
  }
}

document.addEventListener("DOMContentLoaded", () => {
  initNavigation();
  initModeTabs();
  initXmlUpload();
  initCommandBuilder();
  initFilters();
  loadSystemInfo();
  loadStats();
  loadScenarios();
  loadCatalog();
  loadHistory();
});

function initNavigation() {
  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetView = btn.dataset.view;
      document.querySelectorAll(".nav-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      document.querySelectorAll(".view-section").forEach((sec) => sec.classList.remove("active"));
      document.getElementById(`view-${targetView}`).classList.add("active");
      state.activeView = targetView;

      if (targetView === "history") loadHistory();
      if (targetView === "catalog") loadCatalog();
    });
  });
}

function initModeTabs() {
  document.querySelectorAll(".mode-tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      const mode = tab.dataset.mode;
      document.querySelectorAll(".mode-tab").forEach((t) => t.classList.remove("active"));
      tab.classList.add("active");
      document.querySelectorAll(".mode-panel").forEach((p) => p.classList.remove("active"));
      document.getElementById(`mode-${mode}`).classList.add("active");
      hideError();
    });
  });
}

function initXmlUpload() {
  const dropzone = document.getElementById("xml-dropzone");
  const fileInput = document.getElementById("xml-file-input");
  const textarea = document.getElementById("xml-textarea");

  dropzone.addEventListener("click", () => fileInput.click());
  dropzone.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropzone.classList.add("dragover");
  });
  dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
  dropzone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropzone.classList.remove("dragover");
    if (e.dataTransfer.files.length > 0) {
      readXmlFile(e.dataTransfer.files[0]);
    }
  });

  fileInput.addEventListener("change", () => {
    if (fileInput.files.length > 0) {
      readXmlFile(fileInput.files[0]);
    }
  });

  function readXmlFile(file) {
    const reader = new FileReader();
    reader.onload = () => {
      textarea.value = reader.result || "";
      const labelInput = document.getElementById("xml-source-label");
      if (!labelInput.value) labelInput.value = `File: ${file.name}`;
    };
    reader.readAsText(file);
  }

  document.getElementById("btn-load-sample-xml").addEventListener("click", () => {
    textarea.value = `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sV -sC -O -oX sample_host.xml 192.168.1.50" version="7.95">
  <host>
    <status state="up" reason="syn-ack"/>
    <address addr="192.168.1.50" addrtype="ipv4"/>
    <hostnames><hostname name="app-staging-01.lab.local" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="21"><state state="open"/><service name="ftp" product="vsftpd" version="3.0.3"/><script id="ftp-anon" output="Anonymous FTP login allowed (FTP code 230)"/></port>
      <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.9p1"/></port>
      <port protocol="tcp" portid="80"><state state="open"/><service name="http" product="Apache httpd" version="2.4.49"/></port>
      <port protocol="tcp" portid="3306"><state state="open"/><service name="mysql" product="MySQL" version="8.0.32"/></port>
    </ports>
    <os><osmatch name="Linux 5.15 (Ubuntu 22.04)" accuracy="96"/></os>
  </host>
</nmaprun>`;
    document.getElementById("xml-source-label").value = "Sample Staging Host XML";
  });

  document.getElementById("btn-analyze-xml").addEventListener("click", analyzeXmlInput);
  document.getElementById("btn-run-lab-scan").addEventListener("click", runLabScan);
  document.querySelectorAll(".target-preset-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.getElementById("lab-target-input").value = btn.dataset.target;
      runLabScan();
    });
  });
}

async function loadSystemInfo() {
  try {
    const res = await fetch("/api/system-info");
    const json = await res.json();
    const pill = document.getElementById("engine-status-pill");
    if (json.nmap_installed) {
      pill.textContent = "Nmap CLI + XML Ready";
    } else {
      pill.textContent = "XML Parser + Built-in Lab Audit";
    }
  } catch (_) {}
}

async function loadStats() {
  try {
    const res = await fetch("/api/stats");
    const json = await res.json();
    if (json.success && json.data) {
      document.getElementById("hdr-total-scans").textContent = json.data.total_scans;
      document.getElementById("hdr-avg-risk").textContent = `${json.data.avg_risk_score}/100`;
    }
  } catch (_) {}
}

async function loadScenarios() {
  const grid = document.getElementById("scenarios-grid");
  try {
    const res = await fetch("/api/scenarios");
    const json = await res.json();
    state.scenarios = json.data || [];
    grid.innerHTML = state.scenarios.map((s) => `
      <button type="button" class="scenario-card" data-scenario-id="${escapeHtml(s.id)}">
        <h4>${escapeHtml(s.name)}</h4>
        <p>${escapeHtml(s.subtitle)}</p>
      </button>
    `).join("");

    grid.querySelectorAll(".scenario-card").forEach((card) => {
      card.addEventListener("click", () => runScenario(card.dataset.scenarioId));
    });
  } catch (err) {
    grid.innerHTML = `<p style="color:#fca5a5;">Failed to load scenarios.</p>`;
  }
}

function showError(msg) {
  const el = document.getElementById("analyzer-error");
  el.textContent = msg;
  el.style.display = "block";
}

function hideError() {
  document.getElementById("analyzer-error").style.display = "none";
}

function showTelemetry(lines) {
  const box = document.getElementById("analyzer-terminal");
  box.style.display = "block";
  box.innerHTML = lines.map((l) => `<div class="terminal-line">&gt; ${escapeHtml(l)}</div>`).join("");
}

async function analyzeXmlInput() {
  hideError();
  const xml = document.getElementById("xml-textarea").value.trim();
  const label = document.getElementById("xml-source-label").value.trim() || "Nmap XML Upload";
  if (!xml) {
    showError("Please upload an Nmap .xml file or paste Nmap XML content first.");
    return;
  }

  showTelemetry([
    "Validating <nmaprun> XML schema...",
    "Extracting host profiles, open ports, and -sV service banners...",
    "Correlating CVSS v3.1 scores, CWEs, and NIST CSF controls...",
  ]);

  try {
    const res = await fetch("/api/analyze-xml", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ xml, source_label: label }),
    });
    const json = await res.json();
    if (!res.ok) {
      showError(json.error || "Failed to parse Nmap XML.");
      return;
    }
    renderReport(json.report);
    loadStats();
  } catch (err) {
    showError(`Network error: ${err.message}`);
  }
}

async function runScenario(scenarioId) {
  hideError();
  showTelemetry([
    `Loading Nmap XML lab scenario '${scenarioId}'...`,
    "Parsing ports, NSE script results, and OS fingerprints...",
    "Calculating multi-vector cybersecurity risk score...",
  ]);

  try {
    const res = await fetch("/api/analyze-scenario", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scenario_id: scenarioId }),
    });
    const json = await res.json();
    if (!res.ok) {
      showError(json.error || "Scenario failed.");
      return;
    }
    renderReport(json.report);
    loadStats();
  } catch (err) {
    showError(`Request failed: ${err.message}`);
  }
}

async function runLabScan() {
  hideError();
  const target = document.getElementById("lab-target-input").value.trim();
  const profile = document.getElementById("lab-profile-select").value;
  if (!target) {
    showError("Please enter a loopback or private RFC1918 lab target.");
    return;
  }

  showTelemetry([
    `Validating authorized private-lab scope for '${target}'...`,
    `Executing port & banner audit (${profile} profile)...`,
    "Generating Nmap-compatible XML & evaluating risk posture...",
  ]);

  try {
    const res = await fetch("/api/lab-scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target, profile }),
    });
    const json = await res.json();
    if (!res.ok) {
      showError(json.error || "Lab audit failed.");
      return;
    }
    renderReport(json.report);
    loadStats();
  } catch (err) {
    showError(`Lab audit error: ${err.message}`);
  }
}

function renderReport(report) {
  state.currentReport = report;
  const sec = document.getElementById("results-section");
  sec.style.display = "block";

  document.getElementById("res-target").textContent = report.target || "Target";
  document.getElementById("res-source").textContent = report.source || "Nmap XML";
  const args = report.scan_meta && report.scan_meta.args ? report.scan_meta.args : "Standard XML Assessment";
  document.getElementById("res-meta-args").textContent = args;

  // Gauge animation
  const risk = Number(report.risk_score || 0);
  const circumference = 402.12;
  const offset = circumference - (circumference * risk) / 100;
  const arc = document.getElementById("gauge-arc");
  const color = riskColor(report.risk_level);
  arc.style.stroke = color;
  arc.style.strokeDashoffset = String(offset);
  document.getElementById("gauge-score-text").textContent = String(risk);

  const badge = document.getElementById("res-risk-badge");
  badge.textContent = `${report.risk_level} RISK`;
  badge.className = `badge sev-${report.risk_level}`;
  document.getElementById("res-grade-text").textContent = `Posture Grade ${report.grade} (${report.posture_score}/100)`;

  // Dimensions
  const dimWrap = document.getElementById("dimensions-container");
  dimWrap.innerHTML = (report.dimensions || []).map((d) => {
    const val = Number(d.risk || 0);
    const barColor = val >= 70 ? "#ef4444" : (val >= 45 ? "#f97316" : (val >= 20 ? "#eab308" : "#10b981"));
    return `
      <div class="dim-row">
        <div class="dim-header"><span>${escapeHtml(d.axis)}</span><strong>${val}/100 Exposure</strong></div>
        <div class="dim-track"><div class="dim-fill" style="width:${val}%;background:${barColor};"></div></div>
      </div>
    `;
  }).join("");

  document.getElementById("res-exec-summary").textContent = report.executive_summary || "";

  // KPIs
  const sev = report.severity_counts || {};
  document.getElementById("kpi-hosts").textContent = String(report.host_count || 1);
  document.getElementById("kpi-ports").textContent = String(report.total_open_ports || 0);
  document.getElementById("kpi-cvss").textContent = Number(report.max_cvss || 0).toFixed(1);
  document.getElementById("kpi-crit-high").textContent = `${sev.CRITICAL || 0} / ${sev.HIGH || 0}`;

  // Hosts
  const hostsWrap = document.getElementById("hosts-container");
  hostsWrap.innerHTML = (report.hosts || []).map((h) => `
    <div class="host-card">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
        <strong style="color:#fff;">${escapeHtml(h.display_name)}</strong>
        <span class="badge sev-${escapeHtml(h.risk_level)}">${escapeHtml(h.risk_level)} (${h.risk_score})</span>
      </div>
      <div style="font-size:12px;color:var(--text-muted);">
        <div>IP: <code style="color:var(--cyan-glow);">${escapeHtml(h.ip)}</code> &bull; Open Ports: <strong>${h.open_port_count}</strong></div>
        <div>OS: ${escapeHtml(h.top_os || "Unidentified")}</div>
        ${h.mac_address ? `<div>MAC: ${escapeHtml(h.mac_address)} (${escapeHtml(h.mac_vendor || "Unknown")})</div>` : ""}
      </div>
    </div>
  `).join("");

  renderPortsTable();
  renderFindings();

  document.getElementById("btn-export-html").onclick = () => {
    if (report.id) window.open(`/api/report/${report.id}`, "_blank");
  };
  document.getElementById("btn-export-json").onclick = () => {
    if (report.id) window.open(`/api/report/${report.id}/json`, "_blank");
  };

  renderRiskRadarChart(report.dimensions || []);
  renderCvssBarChart(report.findings || []);
  loadHistory();

  sec.scrollIntoView({ behavior: "smooth", block: "start" });
}

function renderRiskRadarChart(dimensions) {
  const wrap = document.getElementById("risk-radar-chart");
  if (!wrap) return;
  const dims = dimensions.length ? dimensions : [
    { axis: "Attack Surface", risk: 0 },
    { axis: "CVE & Version", risk: 0 },
    { axis: "Cleartext & Crypto", risk: 0 },
    { axis: "Segmentation", risk: 0 },
  ];

  const cx = 170;
  const cy = 125;
  const maxR = 82;
  const n = dims.length;
  const angleStep = (Math.PI * 2) / n;

  const rings = [25, 50, 75, 100].map((pct) => {
    const r = (maxR * pct) / 100;
    const pts = dims.map((_, i) => {
      const a = -Math.PI / 2 + i * angleStep;
      return `${(cx + r * Math.cos(a)).toFixed(1)},${(cy + r * Math.sin(a)).toFixed(1)}`;
    }).join(" ");
    return `<polygon points="${pts}" fill="none" stroke="rgba(148,163,184,0.2)" stroke-width="1"/>`;
  }).join("");

  const axes = dims.map((d, i) => {
    const a = -Math.PI / 2 + i * angleStep;
    const x2 = cx + maxR * Math.cos(a);
    const y2 = cy + maxR * Math.sin(a);
    const lx = cx + (maxR + 22) * Math.cos(a);
    const ly = cy + (maxR + 18) * Math.sin(a);
    const anchor = Math.abs(Math.cos(a)) < 0.2 ? "middle" : (Math.cos(a) > 0 ? "start" : "end");
    const shortName = d.axis.replace(" Exposure", "").replace(" & Admin", "");
    return `
      <line x1="${cx}" y1="${cy}" x2="${x2.toFixed(1)}" y2="${y2.toFixed(1)}" stroke="rgba(148,163,184,0.28)" stroke-width="1"/>
      <text x="${lx.toFixed(1)}" y="${ly.toFixed(1)}" text-anchor="${anchor}" fill="#cbd5e1" font-size="11" font-weight="600">${escapeHtml(shortName)}</text>
      <text x="${lx.toFixed(1)}" y="${(ly + 13).toFixed(1)}" text-anchor="${anchor}" fill="#38bdf8" font-size="10" font-weight="700">${Number(d.risk || 0)}/100</text>
    `;
  }).join("");

  const dataPts = dims.map((d, i) => {
    const a = -Math.PI / 2 + i * angleStep;
    const val = Math.max(4, Math.min(100, Number(d.risk || 0)));
    const r = (maxR * val) / 100;
    return {
      x: cx + r * Math.cos(a),
      y: cy + r * Math.sin(a),
      val: Number(d.risk || 0),
      label: d.axis,
    };
  });

  const polyStr = dataPts.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" ");
  const dots = dataPts.map((p) => `
    <circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="4.5" fill="#38bdf8" stroke="#070b14" stroke-width="1.5">
      <title>${escapeHtml(p.label)}: ${p.val}/100</title>
    </circle>
  `).join("");

  wrap.innerHTML = `
    <svg width="340" height="255" viewBox="0 0 340 255" style="max-width:100%;">
      ${rings}
      ${axes}
      <polygon points="${polyStr}" fill="rgba(56,189,248,0.24)" stroke="#38bdf8" stroke-width="2.2"/>
      ${dots}
    </svg>
  `;
}

function renderCvssBarChart(findings) {
  const wrap = document.getElementById("cvss-bar-chart");
  if (!wrap) return;
  const items = (findings || []).slice(0, 10);
  if (!items.length) {
    wrap.innerHTML = `<p style="color:var(--text-muted);font-size:13px;padding:30px 0;">No port/service findings to plot.</p>`;
    return;
  }

  const w = 640;
  const h = 250;
  const padL = 44;
  const padR = 16;
  const padT = 20;
  const padB = 56;
  const chartW = w - padL - padR;
  const chartH = h - padT - padB;

  const gridLines = [0, 2.5, 5.0, 7.5, 10.0].map((val) => {
    const y = padT + chartH - (val / 10.0) * chartH;
    return `
      <line x1="${padL}" y1="${y.toFixed(1)}" x2="${w - padR}" y2="${y.toFixed(1)}" stroke="rgba(148,163,184,0.16)" stroke-dasharray="3 3"/>
      <text x="${padL - 8}" y="${(y + 4).toFixed(1)}" text-anchor="end" fill="#94a3b8" font-size="10">${val.toFixed(1)}</text>
    `;
  }).join("");

  const slotW = chartW / items.length;
  const barW = Math.min(40, slotW * 0.62);

  const bars = items.map((f, idx) => {
    const cvss = Math.max(0, Math.min(10, Number(f.cvss_score || 0)));
    const bh = (cvss / 10.0) * chartH;
    const x = padL + idx * slotW + (slotW - barW) / 2;
    const y = padT + chartH - bh;
    const color = riskColor(f.severity);
    const shortLabel = `:${f.port}`;
    const subLabel = (f.cve && !f.cve.startsWith("N/A")) ? f.cve.slice(0, 9) : (f.category || "").split(" ")[0];
    return `
      <g>
        <rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${barW.toFixed(1)}" height="${Math.max(2, bh).toFixed(1)}" rx="4" fill="${color}" opacity="0.88">
          <title>${escapeHtml(f.title)} (${escapeHtml(f.severity)} | CVSS ${cvss.toFixed(1)})</title>
        </rect>
        <text x="${(x + barW / 2).toFixed(1)}" y="${(y - 5).toFixed(1)}" text-anchor="middle" fill="#f8fafc" font-size="10" font-weight="700">${cvss.toFixed(1)}</text>
        <text x="${(x + barW / 2).toFixed(1)}" y="${(h - padB + 15).toFixed(1)}" text-anchor="middle" fill="#38bdf8" font-size="11" font-weight="700">${escapeHtml(shortLabel)}</text>
        <text x="${(x + barW / 2).toFixed(1)}" y="${(h - padB + 29).toFixed(1)}" text-anchor="middle" fill="#94a3b8" font-size="9">${escapeHtml(subLabel)}</text>
      </g>
    `;
  }).join("");

  wrap.innerHTML = `
    <svg width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" style="max-width:100%;">
      ${gridLines}
      <line x1="${padL}" y1="${padT + chartH}" x2="${w - padR}" y2="${padT + chartH}" stroke="rgba(148,163,184,0.35)"/>
      ${bars}
    </svg>
  `;
}

function renderScoreTrendChart(containerId, items) {
  const wrap = document.getElementById(containerId);
  if (!wrap) return;
  if (!items || !items.length) {
    wrap.innerHTML = `<p style="color:var(--text-muted);font-size:13px;padding:20px 0;">Run or upload assessments to view score trends.</p>`;
    return;
  }

  // Show up to latest 10 assessments chronologically left-to-right
  const series = [...items].slice(0, 10).reverse();
  const w = 960;
  const h = 230;
  const padL = 44;
  const padR = 24;
  const padT = 20;
  const padB = 46;
  const chartW = w - padL - padR;
  const chartH = h - padT - padB;

  const gridLines = [0, 25, 50, 75, 100].map((val) => {
    const y = padT + chartH - (val / 100) * chartH;
    return `
      <line x1="${padL}" y1="${y.toFixed(1)}" x2="${w - padR}" y2="${y.toFixed(1)}" stroke="rgba(148,163,184,0.16)" stroke-dasharray="3 3"/>
      <text x="${padL - 8}" y="${(y + 4).toFixed(1)}" text-anchor="end" fill="#94a3b8" font-size="10">${val}</text>
    `;
  }).join("");

  const stepX = series.length > 1 ? chartW / (series.length - 1) : 0;
  const riskCoords = [];
  const postureCoords = [];

  series.forEach((item, idx) => {
    const x = series.length === 1 ? padL + chartW / 2 : padL + idx * stepX;
    const rScore = Math.max(0, Math.min(100, Number(item.risk_score || 0)));
    const pScore = Math.max(0, Math.min(100, Number(item.posture_score || 0)));
    const ry = padT + chartH - (rScore / 100) * chartH;
    const py = padT + chartH - (pScore / 100) * chartH;
    riskCoords.push({ x, y: ry, val: rScore, item });
    postureCoords.push({ x, y: py, val: pScore, item });
  });

  const riskPath = riskCoords.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" ");
  const posturePath = postureCoords.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" ");

  const xLabels = riskCoords.map((p) => {
    const shortTarget = String(p.item.target || `#${p.item.id}`).slice(0, 14);
    return `
      <text x="${p.x.toFixed(1)}" y="${(h - padB + 16).toFixed(1)}" text-anchor="middle" fill="#cbd5e1" font-size="10" font-weight="600">#${p.item.id}</text>
      <text x="${p.x.toFixed(1)}" y="${(h - padB + 30).toFixed(1)}" text-anchor="middle" fill="#94a3b8" font-size="9">${escapeHtml(shortTarget)}</text>
    `;
  }).join("");

  const riskDots = riskCoords.map((p) => `
    <circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="4.5" fill="#ef4444" stroke="#070b14" stroke-width="1.5">
      <title>#${p.item.id} ${escapeHtml(p.item.target)} — Risk Score: ${p.val}/100 (${escapeHtml(p.item.risk_level)})</title>
    </circle>
  `).join("");

  const postureDots = postureCoords.map((p) => `
    <circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="4.5" fill="#10b981" stroke="#070b14" stroke-width="1.5">
      <title>#${p.item.id} ${escapeHtml(p.item.target)} — Posture Score: ${p.val}/100 (Grade ${escapeHtml(p.item.grade)})</title>
    </circle>
  `).join("");

  wrap.innerHTML = `
    <svg width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" style="max-width:100%;">
      ${gridLines}
      <line x1="${padL}" y1="${padT + chartH}" x2="${w - padR}" y2="${padT + chartH}" stroke="rgba(148,163,184,0.35)"/>
      ${series.length > 1 ? `<polyline points="${riskPath}" fill="none" stroke="#ef4444" stroke-width="2.5"/>` : ""}
      ${series.length > 1 ? `<polyline points="${posturePath}" fill="none" stroke="#10b981" stroke-width="2.5"/>` : ""}
      ${riskDots}
      ${postureDots}
      ${xLabels}
    </svg>
  `;
}

function renderPortsTable() {
  const report = state.currentReport;
  if (!report) return;
  const query = document.getElementById("port-filter-input").value.trim().toLowerCase();
  const tbody = document.getElementById("ports-table-body");

  const rows = [];
  (report.hosts || []).forEach((h) => {
    (h.open_ports || []).forEach((p) => {
      const banner = [p.product, p.version, p.extrainfo].filter(Boolean).join(" ") || "-";
      const scripts = (p.scripts || []).map((s) => `${s.id}: ${s.output}`).join(" | ") || "-";
      const searchBlob = `${h.display_name} ${h.ip} ${p.port} ${p.protocol} ${p.service} ${banner} ${scripts}`.toLowerCase();
      if (!query || searchBlob.includes(query)) {
        rows.push(`
          <tr>
            <td><strong>${escapeHtml(h.display_name)}</strong><br><small style="color:var(--text-muted);">${escapeHtml(h.ip)}</small></td>
            <td><code style="color:var(--cyan-glow);font-weight:700;">${p.port}/${escapeHtml(p.protocol)}</code></td>
            <td><span class="badge sev-INFORMATIONAL">${escapeHtml(p.state)}</span></td>
            <td>${escapeHtml(p.service)}</td>
            <td>${escapeHtml(banner)}</td>
            <td style="max-width:260px;font-size:12px;color:var(--text-muted);">${escapeHtml(scripts.slice(0, 160))}</td>
          </tr>
        `);
      }
    });
  });

  tbody.innerHTML = rows.length
    ? rows.join("")
    : `<tr><td colspan="6" style="text-align:center;color:var(--text-muted);">No open ports match the current filter.</td></tr>`;
}

function renderFindings() {
  const report = state.currentReport;
  if (!report) return;
  const sevFilter = document.getElementById("finding-sev-filter").value;
  const container = document.getElementById("findings-container");
  const findings = (report.findings || []).filter((f) => !sevFilter || f.severity === sevFilter);

  if (!findings.length) {
    container.innerHTML = `<div class="glass-card" style="color:var(--text-muted);">No findings match the selected severity filter.</div>`;
    return;
  }

  container.innerHTML = findings.map((f, idx) => {
    const snippets = f.remediation_snippets || {};
    const keys = Object.keys(snippets);
    const tabsHtml = keys.map((k, ki) => `
      <button type="button" class="snippet-tab ${ki === 0 ? "active" : ""}" data-finding="${idx}" data-plat="${escapeHtml(k)}">${escapeHtml(k)}</button>
    `).join("");
    const firstCode = keys.length ? snippets[keys[0]] : "";

    return `
      <div class="finding-card">
        <div class="finding-top">
          <h3 style="font-size:15px;color:#fff;">#${idx + 1}. ${escapeHtml(f.title)}</h3>
          <div>
            <span class="badge sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity)} &bull; CVSS ${Number(f.cvss_score || 0).toFixed(1)}</span>
          </div>
        </div>
        <div class="finding-meta">
          <strong>Host:</strong> ${escapeHtml(f.host)} &bull;
          <strong>Port:</strong> ${f.port}/${escapeHtml(f.protocol)} &bull;
          <strong>CWE:</strong> ${escapeHtml(f.cwe_id)} &bull;
          <strong>CVE:</strong> ${escapeHtml(f.cve)} &bull;
          <strong>NIST:</strong> ${escapeHtml(f.nist_control)}
        </div>
        <p style="font-size:13px;color:var(--text-secondary);margin-bottom:10px;">${escapeHtml(f.description)}</p>
        <div class="remed-box">
          <strong>Actionable Mitigation:</strong> ${escapeHtml(f.remediation_summary)}
        </div>
        ${keys.length ? `
          <div class="snippet-tabs">${tabsHtml}</div>
          <div class="code-block">
            <button type="button" class="copy-btn" data-copy-idx="${idx}">Copy</button>
            <code id="snippet-code-${idx}">${escapeHtml(firstCode)}</code>
          </div>
        ` : ""}
      </div>
    `;
  }).join("");

  container.querySelectorAll(".snippet-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      const fIdx = Number(btn.dataset.finding);
      const plat = btn.dataset.plat;
      const parent = btn.closest(".finding-card");
      parent.querySelectorAll(".snippet-tab").forEach((t) => t.classList.remove("active"));
      btn.classList.add("active");
      document.getElementById(`snippet-code-${fIdx}`).textContent = findings[fIdx].remediation_snippets[plat] || "";
    });
  });

  container.querySelectorAll(".copy-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const fIdx = btn.dataset.copyIdx;
      const code = document.getElementById(`snippet-code-${fIdx}`).textContent;
      navigator.clipboard?.writeText(code);
      btn.textContent = "Copied!";
      setTimeout(() => { btn.textContent = "Copy"; }, 1400);
    });
  });
}

function initFilters() {
  document.getElementById("port-filter-input").addEventListener("input", renderPortsTable);
  document.getElementById("finding-sev-filter").addEventListener("change", renderFindings);
  document.getElementById("cat-search").addEventListener("input", loadCatalog);
  document.getElementById("cat-severity").addEventListener("change", loadCatalog);
}

function initCommandBuilder() {
  const ids = ["cb-target", "cb-ports", "cb-timing", "cb-sv", "cb-sc", "cb-os", "cb-pn", "cb-top1000", "cb-vulners"];
  const updateCmd = () => {
    let target = document.getElementById("cb-target").value.trim() || "192.168.1.0/24";
    if (target.includes("://")) {
      try {
        target = new URL(target).hostname || target;
      } catch (_) {}
    } else if (target.includes("/") && !/\/\d{1,2}$/.test(target)) {
      target = target.split("/")[0];
    }
    const ports = document.getElementById("cb-ports").value.trim();
    const timing = document.getElementById("cb-timing").value;
    const parts = ["nmap"];
    if (document.getElementById("cb-sv").checked) parts.push("-sV");
    if (document.getElementById("cb-sc").checked) parts.push("-sC");
    if (document.getElementById("cb-os").checked) parts.push("-O");
    if (document.getElementById("cb-pn").checked) parts.push("-Pn");
    if (document.getElementById("cb-vulners").checked) parts.push("--script vulners");
    if (ports) {
      parts.push(`-p ${ports}`);
    } else if (document.getElementById("cb-top1000").checked) {
      parts.push("--top-ports 1000");
    }
    parts.push(timing);
    parts.push("-oX nmap_audit_report.xml");
    parts.push(target);
    document.getElementById("cb-output").textContent = parts.join(" ");
  };

  ids.forEach((id) => {
    const el = document.getElementById(id);
    el.addEventListener("input", updateCmd);
    el.addEventListener("change", updateCmd);
  });

  document.getElementById("btn-copy-cmd").addEventListener("click", () => {
    const cmd = document.getElementById("cb-output").textContent;
    navigator.clipboard?.writeText(cmd);
    const btn = document.getElementById("btn-copy-cmd");
    btn.textContent = "Copied!";
    setTimeout(() => { btn.textContent = "Copy Command"; }, 1400);
  });
}

async function loadCatalog() {
  const search = encodeURIComponent(document.getElementById("cat-search").value.trim());
  const sev = encodeURIComponent(document.getElementById("cat-severity").value);
  const list = document.getElementById("catalog-list");

  try {
    const res = await fetch(`/api/catalog?search=${search}&severity=${sev}`);
    const json = await res.json();
    const items = json.data || [];
    list.innerHTML = items.map((c) => `
      <div class="finding-card">
        <div class="finding-top">
          <h4 style="color:#fff;">Port ${c.port} &mdash; ${escapeHtml(c.title)}</h4>
          <span class="badge sev-${escapeHtml(c.severity)}">${escapeHtml(c.severity)} | CVSS ${Number(c.cvss_score).toFixed(1)}</span>
        </div>
        <div class="finding-meta">
          <strong>Service:</strong> ${escapeHtml(c.service)} &bull;
          <strong>CWE:</strong> ${escapeHtml(c.cwe_id)} &bull;
          <strong>NIST:</strong> ${escapeHtml(c.nist_control)} &bull;
          <strong>CIS:</strong> ${escapeHtml(c.cis_control)}
        </div>
        <p style="font-size:13px;color:var(--text-secondary);margin-bottom:8px;">${escapeHtml(c.description)}</p>
        <div class="remed-box" style="margin-bottom:0;">
          <strong>Mitigation:</strong> ${escapeHtml(c.remediation_summary)}
        </div>
      </div>
    `).join("") || `<p style="color:var(--text-muted);">No matching catalog entries.</p>`;
  } catch (_) {}
}

async function loadHistory() {
  const tbody = document.getElementById("history-table-body");
  try {
    const res = await fetch("/api/assessments");
    const json = await res.json();
    const items = json.data || [];
    renderScoreTrendChart("history-trend-chart", items);
    renderScoreTrendChart("analyzer-trend-chart", items);
    tbody.innerHTML = items.map((item) => `
      <tr>
        <td>#${item.id}</td>
        <td><strong>${escapeHtml(item.target)}</strong></td>
        <td style="font-size:12px;color:var(--text-muted);">${escapeHtml(item.source)}</td>
        <td>${item.host_count} Host(s) / ${item.total_open_ports} Port(s)</td>
        <td><span class="badge sev-${escapeHtml(item.risk_level)}">${item.risk_score}/100 (${escapeHtml(item.risk_level)})</span></td>
        <td><strong>${escapeHtml(item.grade)}</strong> (${item.posture_score})</td>
        <td>${item.critical_count} / ${item.high_count}</td>
        <td style="display:flex;gap:6px;flex-wrap:wrap;">
          <button type="button" class="sec-btn" data-open-id="${item.id}">Open</button>
          <button type="button" class="sec-btn" data-report-id="${item.id}">Report</button>
          <button type="button" class="danger-btn" data-del-id="${item.id}">Delete</button>
        </td>
      </tr>
    `).join("") || `<tr><td colspan="8" style="text-align:center;color:var(--text-muted);">No saved assessments yet.</td></tr>`;

    tbody.querySelectorAll("[data-open-id]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const res2 = await fetch(`/api/assessments/${btn.dataset.openId}`);
        const json2 = await res2.json();
        if (json2.success) {
          document.querySelector('[data-view="analyzer"]').click();
          renderReport(json2.data);
        }
      });
    });

    tbody.querySelectorAll("[data-report-id]").forEach((btn) => {
      btn.addEventListener("click", () => {
        window.open(`/api/report/${btn.dataset.reportId}`, "_blank");
      });
    });

    tbody.querySelectorAll("[data-del-id]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        await fetch(`/api/assessments/${btn.dataset.delId}`, { method: "DELETE" });
        loadHistory();
        loadStats();
      });
    });
  } catch (_) {}
}
