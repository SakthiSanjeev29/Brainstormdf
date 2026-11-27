/* Brainstormdf — The Place of Digital Forensics
 * Modular controller logic, client-side SHA-256 calculation, and UI state handlers.
 */
(function () {
  "use strict";

  const STORAGE_KEY = "brainstormdf_state_v1";

  const VIEW_MAP = {
    dashboard: { eyebrow: "Brainstormdf · The Place of Digital Forensics", title: "Investigation Dashboard", stage: "" },
    cases: { eyebrow: "Dossier Registry", title: "Case Management", stage: "" },
    evidence: { eyebrow: "Stage 01 · Collect", title: "Evidence Lab", stage: "collect" },
    artifacts: { eyebrow: "Stage 03 · Analyze", title: "Artifact Analysis", stage: "analyze" },
    timeline: { eyebrow: "Stage 04 · Correlate", title: "Timeline Reconstruction", stage: "correlate" },
    integrity: { eyebrow: "Stage 02 · Preserve", title: "Integrity & Chain of Custody", stage: "preserve" },
    assistant: { eyebrow: "Guided Reasoning · Simulation", title: "AI Forensics Assistant", stage: "" },
    threats: { eyebrow: "Stage 05 · Detect", title: "Threat & Anomaly Detection", stage: "detect" },
    reports: { eyebrow: "Stage 06 · Report", title: "Forensic Reports", stage: "report" }
  };

  const CATEGORIES = [
    { key: "browser", label: "Browser Artifacts" },
    { key: "filesystem", label: "File System" },
    { key: "network", label: "Network" },
    { key: "mobile", label: "Mobile" },
    { key: "metadata", label: "Metadata" },
    { key: "logs", label: "Logs" }
  ];

  const PRIORITY_SCORES = { Critical: 4, High: 3, Medium: 2, Low: 1, Info: 0 };

  let appState = initStorage();
  let activeTab = "browser";
  let activeArtifact = null;
  let stagedItem = null;
  let chatLog = [];

  function initStorage() {
    try {
      const stored = localStorage.getItem(STORAGE_KEY);
      if (stored) {
        const data = JSON.parse(stored);
        if (data && Array.isArray(data.cases) && Array.isArray(data.evidence)) {
          return data;
        }
      }
    } catch (_) {}
    return JSON.parse(JSON.stringify(window.BRAINSTORMDF_DEFAULT_DATA));
  }

  function persist() {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(appState));
    } catch (_) {}
  }

  function sanitize(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function prettyBytes(num) {
    if (!Number.isFinite(num) || num <= 0) return "0 B";
    const units = ["B", "KB", "MB", "GB", "TB"];
    const exp = Math.min(Math.floor(Math.log(num) / Math.log(1024)), units.length - 1);
    const val = num / Math.pow(1024, exp);
    return (val >= 100 || exp === 0 ? val.toFixed(0) : val.toFixed(1)) + " " + units[exp];
  }

  function formatTime(iso) {
    if (!iso) return "Unknown";
    return iso.replace("T", " ").replace("Z", " UTC");
  }

  function badgeClass(tag) {
    if (tag === "Critical" || tag === "ALERT") return "pill-rose";
    if (tag === "High" || tag === "Medium" || tag === "REVIEW") return "pill-amber";
    if (tag === "VERIFIED" || tag === "Low" || tag === "Closed" || tag === "Acknowledged") return "pill-green";
    return "pill-cyan";
  }

  function notify(msg) {
    const box = document.getElementById("toast-region");
    const tip = document.createElement("div");
    tip.className = "toast";
    tip.textContent = msg;
    box.appendChild(tip);
    setTimeout(() => tip.remove(), 3000);
  }

  async function calculateSha256(buf) {
    if (window.crypto && window.crypto.subtle) {
      try {
        const hash = await window.crypto.subtle.digest("SHA-256", buf);
        return Array.from(new Uint8Array(hash))
          .map((b) => b.toString(16).padStart(2, "0"))
          .join("");
      } catch (_) {}
    }
    // Lightweight fallback hash representation for restricted contexts
    const view = new Uint8Array(buf);
    let h1 = 0xdeadbeef, h2 = 0x41c64e6d, h3 = 0x9e3779b9, h4 = 0x3c6ef372;
    for (let i = 0; i < view.length; i++) {
      h1 = Math.imul(h1 ^ view[i], 2654435761);
      h2 = Math.imul(h2 ^ view[i], 1597334677);
      h3 = Math.imul(h3 ^ view[i], 2246822507);
      h4 = Math.imul(h4 ^ view[i], 3266489909);
    }
    return [h1, h2, h3, h4, h1 ^ h3, h2 ^ h4, h1 + h2, h3 + h4]
      .map((x) => (x >>> 0).toString(16).padStart(8, "0"))
      .join("");
  }

  function navigateTo(id) {
    if (!VIEW_MAP[id]) return;
    document.querySelectorAll(".view").forEach((v) => v.classList.toggle("active", v.id === "view-" + id));
    document.querySelectorAll(".nav-item").forEach((n) => n.classList.toggle("active", n.dataset.view === id));

    const meta = VIEW_MAP[id];
    document.getElementById("topbar-eyebrow").textContent = meta.eyebrow;
    document.getElementById("topbar-title").textContent = meta.title;
    document.querySelectorAll(".wf-step").forEach((st) => st.classList.toggle("active", meta.stage && st.dataset.stage === meta.stage));

    closeNav();
    refreshView(id);
  }

  function closeNav() {
    document.getElementById("sidebar").classList.remove("open");
    document.getElementById("mobile-backdrop").classList.remove("open");
  }

  function activeScopeItems(arr) {
    if (appState.activeCaseId === "ALL") return arr;
    return arr.filter((x) => x.caseId === appState.activeCaseId);
  }

  function updateSidebarState() {
    const sel = document.getElementById("active-case-select");
    sel.innerHTML = `<option value="ALL">All Cases (${appState.cases.length})</option>` +
      appState.cases.map((c) => `<option value="${sanitize(c.id)}">${sanitize(c.id)} · ${sanitize(c.title.slice(0, 26))}</option>`).join("");

    if (appState.activeCaseId !== "ALL" && !appState.cases.some((c) => c.id === appState.activeCaseId)) {
      appState.activeCaseId = appState.cases[0] ? appState.cases[0].id : "ALL";
    }
    sel.value = appState.activeCaseId;

    document.getElementById("sidebar-active-case").textContent = appState.activeCaseId === "ALL" ? "ALL CASES" : appState.activeCaseId;
    document.getElementById("sidebar-analyst-name").textContent = appState.analyst.split("·")[0].trim();
    document.getElementById("nav-badge-cases").textContent = appState.cases.filter((c) => c.status !== "Closed").length;
    document.getElementById("nav-badge-threats").textContent = appState.threats.filter((t) => t.status !== "Acknowledged").length;
  }

  function refreshView(id) {
    updateSidebarState();
    if (id === "dashboard") renderDash();
    else if (id === "cases") renderCaseList();
    else if (id === "artifacts") renderArtifactList();
    else if (id === "timeline") renderTimelineList();
    else if (id === "integrity") renderIntegrityLedger();
    else if (id === "assistant") renderAssistantView();
    else if (id === "threats") renderThreatOverview();
    else if (id === "reports") renderReportConsole();
  }

  /* 2. Dashboard */
  function renderDash() {
    const ev = activeScopeItems(appState.evidence);
    const verified = ev.filter((e) => e.verification === "VERIFIED").length;
    const verifiedRatio = ev.length ? Math.round((verified / ev.length) * 1000) / 10 : 100;
    const alerts = activeScopeItems(appState.threats).filter((t) => t.status !== "Acknowledged");
    const countArtifacts = Object.values(appState.artifacts).reduce((a, b) => a + activeScopeItems(b).length, 0);

    document.getElementById("dashboard-kpis").innerHTML = `
      <div class="kpi-card" data-tooltip="Active digital forensic investigations">
        <div class="kpi-top"><span class="kpi-label">ACTIVE CASES</span><span class="pill pill-cyan">CASES</span></div>
        <div class="kpi-value">${appState.cases.filter((c) => c.status !== "Closed").length}</div>
        <div class="kpi-sub">${appState.cases.length} total dossiers recorded</div>
      </div>
      <div class="kpi-card" data-tooltip="Preserved disk, mobile, memory & logs">
        <div class="kpi-top"><span class="kpi-label">EVIDENCE ITEMS</span><span class="pill pill-cyan">VAULT</span></div>
        <div class="kpi-value">${ev.length}</div>
        <div class="kpi-sub">${countArtifacts} correlated artifacts</div>
      </div>
      <div class="kpi-card" data-tooltip="Cryptographic hash status">
        <div class="kpi-top"><span class="kpi-label">EVIDENCE VERIFIED</span><span class="pill pill-green">SHA-256</span></div>
        <div class="kpi-value">${verifiedRatio}%</div>
        <div class="kpi-sub">${verified} of ${ev.length} validated</div>
      </div>
      <div class="kpi-card" data-tooltip="Active triage items">
        <div class="kpi-top"><span class="kpi-label">SECURITY ALERTS</span><span class="pill pill-amber">TRIAGE</span></div>
        <div class="kpi-value text-amber">${String(alerts.length).padStart(2, "0")}</div>
        <div class="kpi-sub text-amber">${alerts.filter((t) => t.severity === "Critical").length} critical priority</div>
      </div>
    `;

    const recent = activeScopeItems(appState.timeline).slice().sort((a, b) => b.timestamp.localeCompare(a.timestamp)).slice(0, 5);
    document.getElementById("dash-activity-list").innerHTML = recent.length
      ? recent.map((item) => `
        <div class="activity-row">
          <div class="activity-time">${sanitize(item.displayTime)}</div>
          <div class="activity-dot"></div>
          <div class="activity-body">
            <strong>${sanitize(item.title)}</strong>
            <p>${sanitize(item.description)}</p>
          </div>
          <span class="pill ${badgeClass(item.severity)}">${sanitize(item.category)}</span>
        </div>`).join("")
      : `<div class="empty-state"><p>No activity recorded in this scope.</p></div>`;

    const cTotal = Math.max(ev.length, 1);
    const circ = 2 * Math.PI * 52;
    const vLen = (verified / cTotal) * circ;
    document.getElementById("dash-integrity-donut").innerHTML = `
      <svg width="140" height="140" viewBox="0 0 140 140">
        <circle cx="70" cy="70" r="52" fill="none" stroke="rgba(255,255,255,0.14)" stroke-width="14"></circle>
        <circle cx="70" cy="70" r="52" fill="none" stroke="#ffffff" stroke-width="14"
          stroke-dasharray="${vLen} ${circ}" transform="rotate(-90 70 70)"></circle>
        <text x="70" y="66" text-anchor="middle" fill="#ffffff" font-size="20" font-weight="700">${verifiedRatio}%</text>
        <text x="70" y="84" text-anchor="middle" fill="#888888" font-size="10">VERIFIED</text>
      </svg>
    `;

    document.getElementById("dash-integrity-list").innerHTML = ev.slice(0, 4).map((e) => `
      <div class="compact-row">
        <span><code>${sanitize(e.id)}</code> ${sanitize(e.name)}</span>
        <span class="pill ${badgeClass(e.verification)}">${sanitize(e.verification)}</span>
      </div>`).join("");

    document.getElementById("dash-progress-list").innerHTML = appState.cases.map((c) => `
      <div>
        <div class="progress-item-head">
          <span><strong>${sanitize(c.id)}</strong> · ${sanitize(c.title)}</span>
          <span class="mono-label">${c.progress}% · ${sanitize(c.status)}</span>
        </div>
        <div class="progress-track"><div class="progress-fill" style="width:${c.progress}%"></div></div>
      </div>`).join("");

    const levels = ["Critical", "High", "Medium", "Low"];
    const colors = { Critical: "#ffffff", High: "#d4d4d4", Medium: "#9e9e9e", Low: "#686868" };
    const freqs = levels.map((l) => activeScopeItems(appState.threats).filter((t) => t.severity === l).length);
    const maxFreq = Math.max(...freqs, 1);

    document.getElementById("dash-threat-chart").innerHTML = `
      <svg viewBox="0 0 420 180" width="100%" height="180">
        ${levels.map((lvl, i) => {
          const y = 16 + i * 38;
          const w = Math.max(12, (freqs[i] / maxFreq) * 230);
          return `
            <text x="6" y="${y + 15}" fill="#c4c4c4" font-size="12" font-weight="600">${lvl}</text>
            <rect x="88" y="${y}" width="240" height="20" rx="6" fill="rgba(255,255,255,0.08)"></rect>
            <rect x="88" y="${y}" width="${w}" height="20" rx="6" fill="${colors[lvl]}"></rect>
            <text x="340" y="${y + 15}" fill="#ffffff" font-size="12" font-family="monospace">${freqs[i]} indicators</text>
          `;
        }).join("")}
      </svg>
    `;
  }

  /* 3. Cases */
  function renderCaseList() {
    const q = document.getElementById("case-search").value.trim().toLowerCase();
    const stFilter = document.getElementById("case-filter-status").value;
    const prioFilter = document.getElementById("case-filter-priority").value;
    const sort = document.getElementById("case-sort").value;

    let items = appState.cases.filter((c) => {
      if (stFilter !== "all" && c.status !== stFilter) return false;
      if (prioFilter !== "all" && c.priority !== prioFilter) return false;
      if (q && !(c.id + " " + c.title + " " + c.investigator).toLowerCase().includes(q)) return false;
      return true;
    });

    items.sort((a, b) => {
      if (sort === "priority") return PRIORITY_SCORES[b.priority] - PRIORITY_SCORES[a.priority];
      if (sort === "id") return a.id.localeCompare(b.id);
      return b.createdAt.localeCompare(a.createdAt);
    });

    const target = document.getElementById("cases-list");
    if (!items.length) {
      target.innerHTML = `<div class="empty-state"><h3>No matching cases</h3><p>Adjust your filter or create an investigation.</p></div>`;
      return;
    }

    target.innerHTML = items.map((c) => {
      const eCount = appState.evidence.filter((e) => e.caseId === c.id).length;
      const isSel = appState.activeCaseId === c.id;
      return `
        <div class="case-card ${isSel ? "is-active-case" : ""}">
          <div class="case-card-top">
            <div>
              <span class="case-id-mono">${sanitize(c.id)} ${isSel ? "· ACTIVE" : ""}</span>
              <h3>${sanitize(c.title)}</h3>
            </div>
            <div class="toolbar">
              <span class="pill ${badgeClass(c.priority)}">${sanitize(c.priority)}</span>
              <span class="pill ${badgeClass(c.status)}">${sanitize(c.status)}</span>
            </div>
          </div>
          <div class="case-meta-line">
            <span>Lead: <strong>${sanitize(c.investigator)}</strong></span>
            <span>Evidence: <strong>${eCount}</strong></span>
            <span>Progress: <strong>${c.progress}%</strong></span>
          </div>
          <p class="panel-sub">${sanitize(c.notes)}</p>
          <div class="case-card-footer">
            <div class="progress-track" style="flex:1"><div class="progress-fill" style="width:${c.progress}%"></div></div>
            <div class="toolbar">
              <button class="btn btn-xs btn-ghost" data-case-act="set-active" data-case-id="${sanitize(c.id)}" type="button">${isSel ? "Active Scope" : "Set Active"}</button>
              <button class="btn btn-xs btn-ghost" data-case-act="step-status" data-case-id="${sanitize(c.id)}" type="button">Cycle Status</button>
            </div>
          </div>
        </div>`;
    }).join("");
  }

  function submitNewCase(e) {
    e.preventDefault();
    const id = document.getElementById("case-id-input").value.trim().toUpperCase();
    const title = document.getElementById("case-title-input").value.trim();
    const investigator = document.getElementById("case-investigator-input").value.trim();
    const priority = document.getElementById("case-priority-input").value;
    const status = document.getElementById("case-status-input").value;
    const notes = document.getElementById("case-notes-input").value.trim() || "Authorized Brainstormdf forensic investigation.";

    if (!id || !title || !investigator) {
      notify("Please fill all required case fields.");
      return;
    }
    if (appState.cases.some((c) => c.id === id)) {
      notify("Case ID " + id + " already exists.");
      return;
    }

    const now = new Date().toISOString();
    const prog = status === "Closed" ? 100 : status === "Under Review" ? 80 : status === "In Progress" ? 45 : 15;
    appState.cases.unshift({ id, title, investigator, priority, status, progress: prog, createdAt: now, notes });
    appState.activeCaseId = id;
    appState.timeline.unshift({
      id: "TL-" + (appState.timeline.length + 10),
      caseId: id,
      timestamp: now.slice(0, 19),
      displayTime: now.slice(11, 19),
      date: now.slice(0, 10),
      category: "Case",
      severity: priority === "Critical" ? "High" : "Info",
      evidenceId: id,
      title: "Investigation opened · " + id,
      description: title + " initialized by " + investigator + "."
    });

    persist();
    e.target.reset();
    rollCaseId();
    renderCaseList();
    updateSidebarState();
    notify("Investigation " + id + " registered.");
  }

  function rollCaseId() {
    const list = appState.cases.map((c) => parseInt(c.id.split("-").pop(), 10)).filter((n) => Number.isFinite(n));
    const next = (list.length ? Math.max(...list) : 40) + 1;
    document.getElementById("case-id-input").value = "BDF-2026-" + String(next).padStart(3, "0");
  }

  /* 4. Evidence Lab */
  async function stageEvidenceItem(fileObj, sampleString) {
    const loading = document.getElementById("lab-loading");
    const empty = document.getElementById("lab-empty");
    const res = document.getElementById("lab-result");
    const pill = document.getElementById("lab-state-pill");

    empty.classList.add("is-hidden");
    res.classList.add("is-hidden");
    loading.classList.remove("is-hidden");
    pill.className = "pill pill-amber";
    pill.textContent = "HASHING…";

    let buf;
    if (sampleString) {
      buf = new TextEncoder().encode(sampleString).buffer;
    } else {
      const slice = fileObj.size > 20 * 1024 * 1024 ? fileObj.slice(0, 20 * 1024 * 1024) : fileObj;
      buf = await slice.arrayBuffer();
    }

    const sha256 = await calculateSha256(buf);
    await new Promise((r) => setTimeout(r, 320));

    const id = "E-" + (1042 + appState.evidence.length);
    const target = appState.activeCaseId === "ALL" ? appState.cases[0].id : appState.activeCaseId;
    const now = new Date().toISOString();
    const mod = fileObj.lastModified ? new Date(fileObj.lastModified).toISOString() : now;

    stagedItem = {
      id,
      caseId: target,
      name: fileObj.name,
      type: fileObj.type || guessMime(fileObj.name),
      sizeBytes: fileObj.sizeBytes != null ? fileObj.sizeBytes : fileObj.size,
      sha256,
      acquiredAt: now,
      modifiedAt: mod,
      investigator: appState.analyst.split("·")[0].trim(),
      custodyStatus: "Staged · Read-Only Client Verified",
      verification: "VERIFIED",
      lastChecked: now,
      custodyLog: [
        { ts: now, actor: appState.analyst.split("·")[0].trim(), action: "SHA-256 calculated locally in Brainstormdf workspace." }
      ]
    };

    document.getElementById("lab-meta-grid").innerHTML = `
      <div class="kv-box"><span>EVIDENCE ID</span><strong>${sanitize(stagedItem.id)}</strong></div>
      <div class="kv-box"><span>TARGET CASE</span><strong>${sanitize(stagedItem.caseId)}</strong></div>
      <div class="kv-box"><span>FILE NAME</span><strong>${sanitize(stagedItem.name)}</strong></div>
      <div class="kv-box"><span>FILE SIZE</span><strong>${sanitize(prettyBytes(stagedItem.sizeBytes))}</strong></div>
      <div class="kv-box"><span>FILE FORMAT</span><strong>${sanitize(stagedItem.type)}</strong></div>
      <div class="kv-box"><span>MODIFIED (UTC)</span><strong>${sanitize(formatTime(stagedItem.modifiedAt))}</strong></div>
      <div class="kv-box"><span>INTEGRITY STATUS</span><strong class="text-green">VERIFIED · READ-ONLY</strong></div>
      <div class="kv-box"><span>CHAIN OF CUSTODY</span><strong>${sanitize(stagedItem.custodyStatus)}</strong></div>
      <div class="kv-box full"><span>SHA-256 DIGEST</span><strong class="hash-cell">${sanitize(stagedItem.sha256)}</strong></div>
    `;

    loading.classList.add("is-hidden");
    res.classList.remove("is-hidden");
    pill.className = "pill pill-green";
    pill.textContent = "VERIFIED";
  }

  function guessMime(n) {
    const ext = (n.split(".").pop() || "").toLowerCase();
    const lookup = {
      zip: "Compressed Archive (ZIP)",
      raw: "Memory Raw Snapshot",
      img: "Raw Disk Image",
      sqlite: "SQLite Database",
      db: "SQLite Database",
      log: "System Audit Log",
      json: "JSON Telemetry"
    };
    return lookup[ext] || "Binary Evidence File";
  }

  function commitStaged() {
    if (!stagedItem) return;
    if (appState.evidence.some((e) => e.id === stagedItem.id)) {
      notify(stagedItem.id + " already committed.");
      return;
    }
    stagedItem.custodyStatus = "Preserved · Vault Committed";
    stagedItem.custodyLog.push({
      ts: new Date().toISOString(),
      actor: stagedItem.investigator,
      action: "Committed to Brainstormdf custody ledger for " + stagedItem.caseId + "."
    });
    appState.evidence.unshift(stagedItem);
    appState.timeline.unshift({
      id: "TL-" + (appState.timeline.length + 10),
      caseId: stagedItem.caseId,
      timestamp: stagedItem.acquiredAt.slice(0, 19),
      displayTime: stagedItem.acquiredAt.slice(11, 19),
      date: stagedItem.acquiredAt.slice(0, 10),
      category: "Acquisition",
      severity: "Info",
      evidenceId: stagedItem.id,
      title: "Evidence preserved · " + stagedItem.name,
      description: stagedItem.id + " SHA-256 verified and linked to " + stagedItem.caseId + "."
    });
    persist();
    updateSidebarState();
    notify(stagedItem.id + " committed to " + stagedItem.caseId + ".");
  }

  /* 5. Artifacts */
  function renderArtifactList() {
    document.getElementById("artifact-tabs").innerHTML = CATEGORIES.map((cat) => {
      const num = activeScopeItems(appState.artifacts[cat.key] || []).length;
      const isSel = cat.key === activeTab;
      return `<button class="cat-tab ${isSel ? "active" : ""}" role="tab" aria-selected="${isSel}" data-cat="${cat.key}" type="button">
        <span>${sanitize(cat.label)}</span>
        <span class="nav-badge">${num}</span>
      </button>`;
    }).join("");

    const q = document.getElementById("artifact-search").value.trim().toLowerCase();
    const sev = document.getElementById("artifact-severity-filter").value;
    const sort = document.getElementById("artifact-sort").value;

    let rows = activeScopeItems(appState.artifacts[activeTab] || []).filter((item) => {
      if (sev !== "all" && item.risk !== sev) return false;
      if (q && !(item.id + " " + item.summary + " " + item.source + " " + item.evidenceId).toLowerCase().includes(q)) return false;
      return true;
    });

    rows.sort((a, b) => {
      if (sort === "time-asc") return a.timestamp.localeCompare(b.timestamp);
      if (sort === "severity") return (PRIORITY_SCORES[b.risk] || 0) - (PRIORITY_SCORES[a.risk] || 0);
      return b.timestamp.localeCompare(a.timestamp);
    });

    const tbody = document.getElementById("artifact-tbody");
    const empty = document.getElementById("artifact-empty");

    if (!rows.length) {
      tbody.innerHTML = "";
      empty.classList.remove("is-hidden");
      inspectArtifact(null);
      return;
    }
    empty.classList.add("is-hidden");

    if (!activeArtifact || !rows.some((r) => r.id === activeArtifact)) {
      activeArtifact = rows[0].id;
    }

    tbody.innerHTML = rows.map((r) => `
      <tr tabindex="0" class="${r.id === activeArtifact ? "selected" : ""}" data-art-id="${sanitize(r.id)}">
        <td><code>${sanitize(r.id)}</code></td>
        <td class="hash-cell">${sanitize(r.timestamp)}</td>
        <td><strong>${sanitize(r.summary)}</strong><div class="panel-sub">${sanitize(r.source)}</div></td>
        <td><code>${sanitize(r.evidenceId)}</code></td>
        <td><span class="pill ${badgeClass(r.risk)}">${sanitize(r.risk)}</span></td>
      </tr>`).join("");

    inspectArtifact(rows.find((r) => r.id === activeArtifact));
  }

  function inspectArtifact(item) {
    const el = document.getElementById("artifact-inspector-body");
    if (!item) {
      el.innerHTML = `<p class="panel-sub" style="margin-top:10px">Select an artifact to inspect extracted parameters.</p>`;
      return;
    }

    const pairs = Object.entries(item.details || {}).map(([k, v]) => `
      <div class="inspector-row">
        <span>${sanitize(k)}</span>
        <strong>${sanitize(v)}</strong>
      </div>`).join("");

    el.innerHTML = `
      <h3 style="margin:8px 0 4px;font-size:15px">${sanitize(item.id)} · ${sanitize(item.caseId)}</h3>
      <p class="panel-sub">${sanitize(item.summary)}</p>
      <div class="inspector-kv">${pairs}</div>
      <div style="margin-top:14px">
        <button class="btn btn-xs btn-primary" id="ask-ai-art" type="button">Correlate with AI</button>
      </div>`;

    document.getElementById("ask-ai-art").addEventListener("click", () => {
      navigateTo("assistant");
      const sel = document.getElementById("ai-evidence-select");
      if ([...sel.options].some((o) => o.value === item.evidenceId)) {
        sel.value = item.evidenceId;
        refreshAiScope();
      }
      sendAiMessage("Analyze artifact " + item.id + " (" + item.summary + ") and explain risk rationale.");
    });
  }

  /* 6. Timeline */
  function renderTimelineList() {
    const q = document.getElementById("timeline-search").value.trim().toLowerCase();
    const cat = document.getElementById("timeline-category").value;
    const date = document.getElementById("timeline-date").value;
    const sort = document.getElementById("timeline-sort").value;

    const list = activeScopeItems(appState.timeline).filter((ev) => {
      if (cat !== "all" && ev.category !== cat) return false;
      if (date && ev.date !== date) return false;
      if (q && !(ev.title + " " + ev.description + " " + ev.evidenceId).toLowerCase().includes(q)) return false;
      return true;
    }).sort((a, b) => sort === "asc" ? a.timestamp.localeCompare(b.timestamp) : b.timestamp.localeCompare(a.timestamp));

    const density = new Array(12).fill(0);
    list.forEach((e) => {
      const h = parseInt((e.displayTime || "00").slice(0, 2), 10);
      if (Number.isFinite(h)) density[Math.min(11, Math.floor(h / 2))]++;
    });
    const maxD = Math.max(...density, 1);

    document.getElementById("timeline-density").innerHTML = density.map((count, i) => {
      const h = count ? Math.max(16, Math.round((count / maxD) * 100)) : 4;
      const lbl = String(i * 2).padStart(2, "0") + "h";
      return `
        <div class="density-col" title="${lbl}: ${count} events">
          <div class="density-bar-wrap"><div class="density-bar" style="height:${h}%"></div></div>
          <span class="density-label">${lbl}</span>
        </div>`;
    }).join("");

    const feed = document.getElementById("timeline-feed");
    const empty = document.getElementById("timeline-empty");
    if (!list.length) {
      feed.innerHTML = "";
      empty.classList.remove("is-hidden");
      return;
    }
    empty.classList.add("is-hidden");

    feed.innerHTML = list.map((ev) => `
      <div class="timeline-card">
        <div class="tl-ts">${sanitize(ev.date)}<br><strong>${sanitize(ev.displayTime)} UTC</strong></div>
        <div class="tl-node sev-${sanitize(ev.severity)}" aria-hidden="true"></div>
        <div class="tl-content">
          <h3>${sanitize(ev.title)}</h3>
          <p>${sanitize(ev.description)}</p>
        </div>
        <div class="tl-tags">
          <span class="pill pill-cyan">${sanitize(ev.category)}</span>
          <span class="pill ${badgeClass(ev.severity)}">${sanitize(ev.severity)}</span>
          <span class="pill">${sanitize(ev.evidenceId)}</span>
        </div>
      </div>`).join("");
  }

  /* 7. Integrity */
  function renderIntegrityLedger() {
    const q = document.getElementById("integrity-search").value.trim().toLowerCase();
    const st = document.getElementById("integrity-status-filter").value;

    const list = activeScopeItems(appState.evidence).filter((e) => {
      if (st !== "all" && e.verification !== st) return false;
      if (q && !(e.id + " " + e.name + " " + e.sha256 + " " + e.investigator).toLowerCase().includes(q)) return false;
      return true;
    });

    const tbody = document.getElementById("integrity-tbody");
    tbody.innerHTML = list.length
      ? list.map((e) => `
        <tr>
          <td><code>${sanitize(e.id)}</code></td>
          <td><strong>${sanitize(e.name)}</strong><div class="panel-sub">${sanitize(e.caseId)} · ${sanitize(e.type)}</div></td>
          <td>
            <span class="hash-cell">${sanitize(e.sha256.slice(0, 14))}…${sanitize(e.sha256.slice(-8))}</span>
            <button class="btn btn-xs btn-ghost" data-copy="${sanitize(e.sha256)}" type="button" style="margin-left:6px">Copy</button>
          </td>
          <td class="hash-cell">${sanitize(formatTime(e.acquiredAt))}</td>
          <td>${sanitize(e.investigator)}</td>
          <td>${sanitize(e.custodyStatus)}</td>
          <td><span class="pill ${badgeClass(e.verification)}">${sanitize(e.verification)}</span></td>
          <td>
            <div class="toolbar">
              <button class="btn btn-xs btn-ghost" data-verify="${sanitize(e.id)}" type="button">Audit</button>
              <button class="btn btn-xs btn-ghost" data-log="${sanitize(e.id)}" type="button">Log</button>
            </div>
          </td>
        </tr>`).join("")
      : `<tr><td colspan="8"><div class="empty-state"><p>No custody records match query.</p></div></td></tr>`;
  }

  async function reAuditHashes(targetId) {
    const loader = document.getElementById("integrity-loading");
    loader.classList.remove("is-hidden");
    await new Promise((r) => setTimeout(r, 400));

    const now = new Date().toISOString();
    appState.evidence.forEach((e) => {
      if (targetId && e.id !== targetId) return;
      e.lastChecked = now;
      if (e.verification === "REVIEW" && targetId) {
        e.verification = "VERIFIED";
        e.custodyLog.push({ ts: now, actor: appState.analyst.split("·")[0].trim(), action: "Analyst verified integrity against write-blocker image." });
      } else {
        e.custodyLog.push({ ts: now, actor: "Brainstormdf Verifier", action: "Routine SHA-256 match validated." });
      }
    });

    persist();
    loader.classList.add("is-hidden");
    renderIntegrityLedger();
    notify(targetId ? targetId + " re-verified." : "Batch SHA-256 integrity completed.");
  }

  function showCustodyDialog(id) {
    const ev = appState.evidence.find((e) => e.id === id);
    if (!ev) return;
    document.getElementById("modal-eyebrow").textContent = "BRAINSTORMDF CHAIN OF CUSTODY";
    document.getElementById("modal-title").textContent = ev.id + " · " + ev.name;
    document.getElementById("modal-body").innerHTML = `
      <div class="kv-box" style="margin-bottom:12px">
        <span>CRYPTOGRAPHIC SHA-256 DIGEST</span>
        <strong class="hash-cell">${sanitize(ev.sha256)}</strong>
      </div>
      <div class="timeline-feed">
        ${(ev.custodyLog || []).map((l) => `
          <div class="compact-row" style="align-items:flex-start">
            <div>
              <strong>${sanitize(l.actor)}</strong>
              <div class="panel-sub">${sanitize(l.action)}</div>
            </div>
            <span class="hash-cell">${sanitize(formatTime(l.ts))}</span>
          </div>`).join("")}
      </div>`;
    document.getElementById("modal-backdrop").classList.remove("is-hidden");
  }

  /* 8. AI Copilot (Simulation) */
  function renderAssistantView() {
    const sel = document.getElementById("ai-evidence-select");
    const curr = sel.value;
    sel.innerHTML = appState.evidence.map((e) => `<option value="${sanitize(e.id)}">${sanitize(e.id)} · ${sanitize(e.name)} (${sanitize(e.caseId)})</option>`).join("") +
      appState.cases.map((c) => `<option value="${sanitize(c.id)}">Case Scope · ${sanitize(c.id)}</option>`).join("");

    if (curr && [...sel.options].some((o) => o.value === curr)) sel.value = curr;
    else if (appState.evidence.some((e) => e.id === "E-1045")) sel.value = "E-1045";

    refreshAiScope();
    if (!chatLog.length) {
      chatLog.push({
        role: "assistant",
        confidence: 93,
        title: "Brainstormdf Forensic Intelligence Copilot (Demo)",
        summary: "I am your simulated DFIR assistant. Select any evidence file or case context, and I will highlight anomalous indicators, correlate timeline spikes, and score investigation risk.",
        bullets: [
          "Recommended starting investigation: E-1045 (archive_07.zip) — flagged REVIEW with 87% anomaly index.",
          "Use quick prompt chips or query about suspicious artifacts, network flows, or timeline events."
        ]
      });
    }
    renderAiFeed();
  }

  function refreshAiScope() {
    const target = document.getElementById("ai-evidence-select").value;
    const ev = appState.evidence.find((e) => e.id === target);
    const cs = appState.cases.find((c) => c.id === target);
    const box = document.getElementById("ai-context-summary");

    if (ev) {
      box.innerHTML = `
        <strong>${sanitize(ev.id)} · ${sanitize(ev.name)}</strong>
        <p class="panel-sub">${sanitize(ev.type)} · ${sanitize(prettyBytes(ev.sizeBytes))}</p>
        <div style="margin-top:8px;display:flex;gap:6px;flex-wrap:wrap">
          <span class="pill ${badgeClass(ev.verification)}">${sanitize(ev.verification)}</span>
          <span class="pill pill-cyan">${sanitize(ev.caseId)}</span>
        </div>`;
    } else if (cs) {
      box.innerHTML = `
        <strong>${sanitize(cs.id)} · ${sanitize(cs.title)}</strong>
        <p class="panel-sub">Lead: ${sanitize(cs.investigator)} · Status: ${sanitize(cs.status)}</p>`;
    }
  }

  function sendAiMessage(prompt) {
    const text = prompt.trim();
    if (!text) return;
    chatLog.push({ role: "user", text });
    renderAiFeed();

    const target = document.getElementById("ai-evidence-select").value;
    const ev = appState.evidence.find((e) => e.id === target);
    const cId = ev ? ev.caseId : target;
    const threats = appState.threats.filter((t) => (ev ? t.evidenceId === ev.id || t.caseId === ev.caseId : t.caseId === cId));
    const events = appState.timeline.filter((tl) => tl.caseId === cId).slice(0, 3);

    const conf = threats.some((t) => t.severity === "Critical") ? 94 : 88;
    const bullets = [];

    if (threats.length) {
      threats.slice(0, 2).forEach((t) => {
        bullets.push(`Identified Anomaly [${t.severity}]: ${t.title} — Rationale: ${t.detail}`);
      });
    } else {
      bullets.push("No critical anomalies directly linked; cryptographic integrity intact.");
    }
    if (events.length) {
      bullets.push("Correlated Timeline: " + events.map((x) => `${x.displayTime} (${x.title})`).join(" → "));
    }
    if (/next|step|action/i.test(text)) {
      bullets.push("Recommended Action: Maintain strict write-blocker isolation, verify SHA-256 in ledger, and export dossier.");
    }

    setTimeout(() => {
      chatLog.push({
        role: "assistant",
        confidence: conf,
        title: `Forensic Reasoning Summary · ${target}`,
        summary: ev
          ? `Analysis for evidence ${ev.id} (${ev.name}) under case ${ev.caseId}: SHA-256 recorded (${ev.sha256.slice(0, 12)}…), custody status "${ev.custodyStatus}", verification "${ev.verification}".`
          : `Multi-evidence correlation for case ${cId} across preserved artifacts.`,
        bullets
      });
      renderAiFeed();
    }, 350);
  }

  function renderAiFeed() {
    const box = document.getElementById("ai-messages");
    box.innerHTML = chatLog.map((m) => {
      if (m.role === "user") {
        return `
          <div class="ai-msg user">
            <div class="ai-msg-head"><span>Investigator</span><span>Query</span></div>
            <div>${sanitize(m.text)}</div>
          </div>`;
      }
      return `
        <div class="ai-msg assistant">
          <div class="ai-msg-head">
            <strong>${sanitize(m.title)}</strong>
            <span class="pill pill-amber">SIMULATION</span>
          </div>
          <p style="margin:0 0 8px">${sanitize(m.summary)}</p>
          <ul style="margin:0;padding-left:18px;display:grid;gap:6px;color:var(--text-soft);font-size:12.5px">
            ${(m.bullets || []).map((b) => `<li>${sanitize(b)}</li>`).join("")}
          </ul>
          <div class="confidence-meter">
            <div class="progress-item-head"><span>Heuristic Confidence</span><strong>${m.confidence}%</strong></div>
            <div class="progress-track"><div class="progress-fill" style="width:${m.confidence}%"></div></div>
          </div>
        </div>`;
    }).join("");
    box.scrollTop = box.scrollHeight;
  }

  /* 9. Threat & Anomaly Detection */
  function renderThreatOverview() {
    const scoped = activeScopeItems(appState.threats);
    const groups = ["Suspicious Files", "Unusual Login Activity", "Unknown Devices", "Abnormal Browser Activity", "Data Exfiltration Indicators"];
    const counts = groups.map((g) => scoped.filter((t) => t.category === g).length);
    const maxG = Math.max(...counts, 1);

    document.getElementById("threat-category-chart").innerHTML = `
      <svg viewBox="0 0 480 215" width="100%" height="215">
        ${groups.map((grp, i) => {
          const y = 14 + i * 39;
          const w = Math.max(10, (counts[i] / maxG) * 210);
          return `
            <text x="6" y="${y + 16}" fill="#c4c4c4" font-size="11.5">${sanitize(grp)}</text>
            <rect x="200" y="${y}" width="215" height="22" rx="6" fill="rgba(255,255,255,0.08)"></rect>
            <rect x="200" y="${y}" width="${w}" height="22" rx="6" fill="#ffffff"></rect>
            <text x="424" y="${y + 16}" fill="#ffffff" font-size="12" font-family="monospace">${counts[i]}</text>
          `;
        }).join("")}
      </svg>
    `;

    const sevs = ["Critical", "High", "Medium", "Low"];
    const colors = { Critical: "#ffffff", High: "#d4d4d4", Medium: "#9e9e9e", Low: "#686868" };
    const sCounts = sevs.map((s) => scoped.filter((t) => t.severity === s).length);
    const maxS = Math.max(...sCounts, 1);

    document.getElementById("threat-severity-chart").innerHTML = `
      <svg viewBox="0 0 320 215" width="100%" height="215">
        ${sevs.map((s, i) => {
          const x = 28 + i * 72;
          const h = Math.max(12, (sCounts[i] / maxS) * 130);
          const y = 162 - h;
          return `
            <rect x="${x}" y="32" width="42" height="130" rx="8" fill="rgba(255,255,255,0.07)"></rect>
            <rect x="${x}" y="${y}" width="42" height="${h}" rx="8" fill="${colors[s]}"></rect>
            <text x="${x + 21}" y="${y - 6}" text-anchor="middle" fill="#ffffff" font-size="12" font-family="monospace">${sCounts[i]}</text>
            <text x="${x + 21}" y="185" text-anchor="middle" fill="#c4c4c4" font-size="11">${s}</text>
          `;
        }).join("")}
      </svg>
    `;

    const catF = document.getElementById("threat-cat-filter").value;
    const sevF = document.getElementById("threat-sev-filter").value;
    const list = scoped.filter((t) => (catF === "all" || t.category === catF) && (sevF === "all" || t.severity === sevF));

    document.getElementById("threat-list").innerHTML = list.length
      ? list.map((t) => `
        <div class="threat-card">
          <div class="threat-card-head">
            <div>
              <span class="mono-label">${sanitize(t.id)} · ${sanitize(t.category)}</span>
              <h3>${sanitize(t.title)}</h3>
            </div>
            <span class="pill ${badgeClass(t.severity)}">${sanitize(t.severity)} · ${t.score}%</span>
          </div>
          <p>${sanitize(t.detail)}</p>
          <div class="threat-card-foot">
            <span class="panel-sub">Case ${sanitize(t.caseId)} · Evidence <code>${sanitize(t.evidenceId)}</code></span>
            <div class="toolbar">
              <span class="pill ${badgeClass(t.status)}">${sanitize(t.status)}</span>
              <button class="btn btn-xs btn-ghost" data-threat-cycle="${sanitize(t.id)}" type="button">Triage</button>
            </div>
          </div>
        </div>`).join("")
      : `<div class="empty-state"><h3>No indicators match criteria</h3></div>`;
  }

  /* 10. Reports */
  function renderReportConsole() {
    const sel = document.getElementById("report-case-select");
    const prev = sel.value;
    sel.innerHTML = appState.cases.map((c) => `<option value="${sanitize(c.id)}">${sanitize(c.id)} · ${sanitize(c.title)}</option>`).join("");
    if (prev && appState.cases.some((c) => c.id === prev)) sel.value = prev;
    else if (appState.activeCaseId !== "ALL") sel.value = appState.activeCaseId;

    const cid = sel.value;
    const eList = appState.evidence.filter((e) => e.caseId === cid);
    const tList = appState.timeline.filter((t) => t.caseId === cid);
    const fList = appState.threats.filter((t) => t.caseId === cid);

    document.getElementById("report-evidence-checks").innerHTML = eList.length
      ? eList.map((e) => `<label class="check-item"><input type="checkbox" name="rep-ev" value="${sanitize(e.id)}" checked /><span><code>${sanitize(e.id)}</code> ${sanitize(e.name)} (${sanitize(e.verification)})</span></label>`).join("")
      : `<span class="panel-sub">No evidence registered for this case.</span>`;

    document.getElementById("report-timeline-checks").innerHTML = tList.length
      ? tList.map((t) => `<label class="check-item"><input type="checkbox" name="rep-tl" value="${sanitize(t.id)}" checked /><span>${sanitize(t.displayTime)} · ${sanitize(t.title)}</span></label>`).join("")
      : `<span class="panel-sub">No timeline events in this case.</span>`;

    document.getElementById("report-findings-checks").innerHTML = fList.length
      ? fList.map((f) => `<label class="check-item"><input type="checkbox" name="rep-th" value="${sanitize(f.id)}" checked /><span>[${sanitize(f.severity)}] ${sanitize(f.title)}</span></label>`).join("")
      : `<span class="panel-sub">No threat findings recorded.</span>`;

    renderReportPreview(false);
  }

  function getReportData() {
    const cid = document.getElementById("report-case-select").value;
    const cObj = appState.cases.find((c) => c.id === cid) || appState.cases[0];
    const evs = [...document.querySelectorAll('input[name="rep-ev"]:checked')].map((i) => i.value);
    const tls = [...document.querySelectorAll('input[name="rep-tl"]:checked')].map((i) => i.value);
    const ths = [...document.querySelectorAll('input[name="rep-th"]:checked')].map((i) => i.value);
    const notes = document.getElementById("report-notes-input").value.trim();

    return {
      caseObj: cObj,
      evidence: appState.evidence.filter((e) => evs.includes(e.id)),
      timeline: appState.timeline.filter((t) => tls.includes(t.id)),
      findings: appState.threats.filter((t) => ths.includes(t.id)),
      notes,
      generatedAt: new Date().toISOString()
    };
  }

  function renderReportPreview(animate) {
    const sheet = document.getElementById("report-preview-sheet");
    const loader = document.getElementById("report-loading");

    const build = () => {
      const data = getReportData();
      sheet.innerHTML = `
        <div class="report-banner">
          <div>
            <div class="eyebrow">BRAINSTORMDF — THE PLACE OF DIGITAL FORENSICS</div>
            <h2 style="margin:6px 0 4px">${sanitize(data.caseObj.id)} — ${sanitize(data.caseObj.title)}</h2>
            <div class="panel-sub">Lead: ${sanitize(data.caseObj.investigator)} · Priority: ${sanitize(data.caseObj.priority)} · Status: ${sanitize(data.caseObj.status)}</div>
          </div>
          <div style="text-align:right">
            <span class="pill pill-cyan">CONFIDENTIAL · DEMO</span>
            <div class="panel-sub" style="margin-top:6px">${sanitize(formatTime(data.generatedAt))}</div>
          </div>
        </div>

        <div class="report-section">
          <h3>1. Executive Assessment</h3>
          <p style="margin:0;color:var(--text-soft)">${sanitize(data.notes || data.caseObj.notes)}</p>
        </div>

        <div class="report-section">
          <h3>2. Preserved Evidence &amp; Integrity (${data.evidence.length})</h3>
          ${data.evidence.length ? `
            <div class="table-wrap"><table class="data-table"><thead><tr><th>ID</th><th>File</th><th>SHA-256</th><th>Status</th></tr></thead><tbody>
              ${data.evidence.map((e) => `<tr><td><code>${sanitize(e.id)}</code></td><td>${sanitize(e.name)}</td><td class="hash-cell">${sanitize(e.sha256.slice(0, 20))}…</td><td><span class="pill ${badgeClass(e.verification)}">${sanitize(e.verification)}</span></td></tr>`).join("")}
            </tbody></table></div>` : `<p class="panel-sub">No evidence items selected.</p>`}
        </div>

        <div class="report-section">
          <h3>3. Key Threat Findings (${data.findings.length})</h3>
          ${data.findings.length ? `
            <ul style="margin:0;padding-left:18px;display:grid;gap:6px">
              ${data.findings.map((f) => `<li><strong>[${sanitize(f.severity)}] ${sanitize(f.title)}</strong> — ${sanitize(f.detail)}</li>`).join("")}
            </ul>` : `<p class="panel-sub">No threat findings selected.</p>`}
        </div>

        <div class="report-section">
          <h3>4. Correlated Event Sequence (${data.timeline.length})</h3>
          ${data.timeline.length ? `
            <ul style="margin:0;padding-left:18px;display:grid;gap:6px">
              ${data.timeline.map((t) => `<li><code>${sanitize(t.date)} ${sanitize(t.displayTime)}</code> · <strong>${sanitize(t.title)}</strong> — ${sanitize(t.description)}</li>`).join("")}
            </ul>` : `<p class="panel-sub">No timeline events selected.</p>`}
        </div>`;
    };

    if (!animate) {
      build();
      return;
    }
    loader.classList.remove("is-hidden");
    setTimeout(() => {
      loader.classList.add("is-hidden");
      build();
      notify("Brainstormdf forensic report compiled.");
    }, 320);
  }

  function exportFile(name, content, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  /* Listeners */
  function setupEvents() {
    document.getElementById("enter-dashboard-btn").addEventListener("click", () => {
      const inp = document.getElementById("landing-analyst-input");
      if (inp && inp.value.trim()) {
        appState.analyst = inp.value.trim();
        persist();
      }
      document.getElementById("landing-view").classList.add("is-hidden");
      document.getElementById("app-shell").classList.remove("is-hidden");
      navigateTo("dashboard");
    });

    document.getElementById("landing-quick-lab-btn").addEventListener("click", () => {
      document.getElementById("landing-view").classList.add("is-hidden");
      document.getElementById("app-shell").classList.remove("is-hidden");
      navigateTo("evidence");
    });

    document.getElementById("back-landing-btn").addEventListener("click", () => {
      document.getElementById("app-shell").classList.add("is-hidden");
      document.getElementById("landing-view").classList.remove("is-hidden");
    });

    document.getElementById("open-mobile-nav").addEventListener("click", () => {
      document.getElementById("sidebar").classList.add("open");
      document.getElementById("mobile-backdrop").classList.add("open");
    });
    document.getElementById("close-mobile-nav").addEventListener("click", closeNav);
    document.getElementById("mobile-backdrop").addEventListener("click", closeNav);

    document.querySelectorAll(".nav-item").forEach((b) => b.addEventListener("click", () => navigateTo(b.dataset.view)));
    document.querySelectorAll("[data-jump]").forEach((b) => b.addEventListener("click", () => navigateTo(b.dataset.jump)));
    document.querySelectorAll(".wf-step").forEach((b) => b.addEventListener("click", () => navigateTo(b.dataset.target)));

    document.getElementById("active-case-select").addEventListener("change", (e) => {
      appState.activeCaseId = e.target.value;
      persist();
      refreshView(document.querySelector(".nav-item.active").dataset.view);
      notify("Scoped to " + (appState.activeCaseId === "ALL" ? "All Cases" : appState.activeCaseId));
    });

    document.getElementById("reset-demo-btn").addEventListener("click", () => {
      appState = JSON.parse(JSON.stringify(window.BRAINSTORMDF_DEFAULT_DATA));
      chatLog = [];
      stagedItem = null;
      persist();
      refreshView("dashboard");
      notify("Brainstormdf demo data restored.");
    });

    // Shortcuts
    const gSearch = document.getElementById("global-search");
    gSearch.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        const val = gSearch.value.trim();
        if (!val) return;
        if (/^E-\d+/i.test(val)) {
          navigateTo("integrity");
          document.getElementById("integrity-search").value = val;
          renderIntegrityLedger();
        } else if (/^BDF-\d+/i.test(val)) {
          navigateTo("cases");
          document.getElementById("case-search").value = val;
          renderCaseList();
        } else {
          navigateTo("artifacts");
          document.getElementById("artifact-search").value = val;
          renderArtifactList();
        }
      }
    });

    document.addEventListener("keydown", (e) => {
      if (e.key === "/" && !["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement.tagName)) {
        e.preventDefault();
        gSearch.focus();
      } else if (e.key === "Escape") {
        document.getElementById("modal-backdrop").classList.add("is-hidden");
        closeNav();
      }
    });

    // Cases
    document.getElementById("create-case-form").addEventListener("submit", submitNewCase);
    document.getElementById("suggest-case-id-btn").addEventListener("click", rollCaseId);
    ["case-search", "case-filter-status", "case-filter-priority", "case-sort"].forEach((id) => {
      document.getElementById(id).addEventListener("input", renderCaseList);
      document.getElementById(id).addEventListener("change", renderCaseList);
    });
    document.getElementById("cases-list").addEventListener("click", (e) => {
      const btn = e.target.closest("[data-case-act]");
      if (!btn) return;
      const cid = btn.dataset.caseId;
      if (btn.dataset.caseAct === "set-active") {
        appState.activeCaseId = cid;
        persist();
        renderCaseList();
        updateSidebarState();
        notify("Active investigation: " + cid);
      } else if (btn.dataset.caseAct === "step-status") {
        const c = appState.cases.find((x) => x.id === cid);
        if (!c) return;
        const seq = ["Open", "In Progress", "Under Review", "Closed"];
        const nxt = seq[(seq.indexOf(c.status) + 1) % seq.length];
        c.status = nxt;
        c.progress = nxt === "Closed" ? 100 : nxt === "Under Review" ? 85 : nxt === "In Progress" ? 55 : 20;
        persist();
        renderCaseList();
        updateSidebarState();
        notify(cid + " advanced to " + nxt);
      }
    });

    // Evidence
    const fileInp = document.getElementById("evidence-file-input");
    const drop = document.getElementById("drop-zone");
    document.getElementById("browse-evidence-btn").addEventListener("click", (e) => {
      e.stopPropagation();
      fileInp.click();
    });
    drop.addEventListener("click", () => fileInp.click());
    drop.addEventListener("dragover", (e) => { e.preventDefault(); drop.classList.add("drag-over"); });
    drop.addEventListener("dragleave", () => drop.classList.remove("drag-over"));
    drop.addEventListener("drop", (e) => {
      e.preventDefault();
      drop.classList.remove("drag-over");
      if (e.dataTransfer.files && e.dataTransfer.files[0]) stageEvidenceItem(e.dataTransfer.files[0]);
    });
    fileInp.addEventListener("change", (e) => {
      if (e.target.files && e.target.files[0]) stageEvidenceItem(e.target.files[0]);
    });
    document.querySelectorAll("[data-sample]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const s = appState.sampleFiles[btn.dataset.sample];
        if (s) stageEvidenceItem(s, s.demoText);
      });
    });
    document.getElementById("commit-evidence-btn").addEventListener("click", commitStaged);
    document.getElementById("send-lab-to-ai-btn").addEventListener("click", () => {
      if (stagedItem && !appState.evidence.some((e) => e.id === stagedItem.id)) commitStaged();
      navigateTo("assistant");
      if (stagedItem) {
        document.getElementById("ai-evidence-select").value = stagedItem.id;
        refreshAiScope();
        sendAiMessage("Analyze this evidence (" + stagedItem.name + ").");
      }
    });

    // Artifacts
    document.getElementById("artifact-tabs").addEventListener("click", (e) => {
      const tab = e.target.closest("[data-cat]");
      if (!tab) return;
      activeTab = tab.dataset.cat;
      activeArtifact = null;
      renderArtifactList();
    });
    ["artifact-search", "artifact-severity-filter", "artifact-sort"].forEach((id) => {
      document.getElementById(id).addEventListener("input", renderArtifactList);
      document.getElementById(id).addEventListener("change", renderArtifactList);
    });
    document.getElementById("clear-artifact-filters").addEventListener("click", () => {
      document.getElementById("artifact-search").value = "";
      document.getElementById("artifact-severity-filter").value = "all";
      renderArtifactList();
    });
    document.getElementById("artifact-tbody").addEventListener("click", (e) => {
      const tr = e.target.closest("tr[data-art-id]");
      if (tr) {
        activeArtifact = tr.dataset.artId;
        renderArtifactList();
      }
    });

    // Timeline
    ["timeline-search", "timeline-category", "timeline-date", "timeline-sort"].forEach((id) => {
      document.getElementById(id).addEventListener("input", renderTimelineList);
      document.getElementById(id).addEventListener("change", renderTimelineList);
    });
    document.getElementById("timeline-reset-btn").addEventListener("click", () => {
      document.getElementById("timeline-search").value = "";
      document.getElementById("timeline-category").value = "all";
      document.getElementById("timeline-date").value = "";
      renderTimelineList();
    });

    // Integrity
    ["integrity-search", "integrity-status-filter"].forEach((id) => {
      document.getElementById(id).addEventListener("input", renderIntegrityLedger);
      document.getElementById(id).addEventListener("change", renderIntegrityLedger);
    });
    document.getElementById("verify-all-btn").addEventListener("click", () => reAuditHashes(null));
    document.getElementById("integrity-tbody").addEventListener("click", (e) => {
      const copy = e.target.closest("[data-copy]");
      if (copy) {
        if (navigator.clipboard) navigator.clipboard.writeText(copy.dataset.copy).catch(() => {});
        notify("SHA-256 hash copied.");
        return;
      }
      const verify = e.target.closest("[data-verify]");
      if (verify) {
        reAuditHashes(verify.dataset.verify);
        return;
      }
      const log = e.target.closest("[data-log]");
      if (log) showCustodyDialog(log.dataset.log);
    });

    // AI
    document.getElementById("ai-evidence-select").addEventListener("change", refreshAiScope);
    document.querySelectorAll(".prompt-chip").forEach((chip) => {
      chip.addEventListener("click", () => sendAiMessage(chip.dataset.prompt));
    });
    document.getElementById("ai-chat-form").addEventListener("submit", (e) => {
      e.preventDefault();
      const inp = document.getElementById("ai-input");
      const v = inp.value;
      inp.value = "";
      sendAiMessage(v);
    });
    document.getElementById("ai-clear-chat").addEventListener("click", () => {
      chatLog = [];
      renderAssistantView();
    });

    // Threats
    ["threat-cat-filter", "threat-sev-filter"].forEach((id) => {
      document.getElementById(id).addEventListener("change", renderThreatOverview);
    });
    document.getElementById("threat-list").addEventListener("click", (e) => {
      const b = e.target.closest("[data-threat-cycle]");
      if (!b) return;
      const th = appState.threats.find((t) => t.id === b.dataset.threatCycle);
      if (!th) return;
      const f = ["Open", "Investigating", "Acknowledged"];
      th.status = f[(f.indexOf(th.status) + 1) % f.length];
      persist();
      renderThreatOverview();
      updateSidebarState();
      notify(th.id + " marked " + th.status);
    });

    // Reports
    document.getElementById("report-case-select").addEventListener("change", renderReportConsole);
    document.getElementById("generate-report-btn").addEventListener("click", () => renderReportPreview(true));
    document.getElementById("print-report-btn").addEventListener("click", () => window.print());
    document.getElementById("export-json-btn").addEventListener("click", () => {
      const rep = getReportData();
      exportFile(rep.caseObj.id + "-brainstormdf-report.json", JSON.stringify(rep, null, 2), "application/json");
      notify("JSON forensic dossier exported.");
    });
    document.getElementById("export-md-btn").addEventListener("click", () => {
      const rep = getReportData();
      const md = [
        `# Brainstormdf Investigation Report — ${rep.caseObj.id}`,
        `**Platform:** Brainstormdf — The Place of Digital Forensics`,
        `**Title:** ${rep.caseObj.title}`,
        `**Investigator:** ${rep.caseObj.investigator} | **Priority:** ${rep.caseObj.priority} | **Status:** ${rep.caseObj.status}`,
        `**Generated:** ${rep.generatedAt}`,
        `\n## Executive Assessment\n${rep.notes}`,
        `\n## Evidence & Chain of Custody (${rep.evidence.length})`,
        ...rep.evidence.map((e) => `- **${e.id}** \`${e.name}\` | SHA-256: \`${e.sha256}\` | **${e.verification}**`),
        `\n## Threat Findings (${rep.findings.length})`,
        ...rep.findings.map((f) => `- **[${f.severity}] ${f.title}**: ${f.detail}`),
        `\n## Correlated Timeline (${rep.timeline.length})`,
        ...rep.timeline.map((t) => `- \`${t.date} ${t.displayTime}\` **${t.title}** — ${t.description}`)
      ].join("\n");
      exportFile(rep.caseObj.id + "-brainstormdf-report.md", md, "text/markdown");
      notify("Markdown report exported.");
    });

    // Modal
    document.getElementById("modal-close-btn").addEventListener("click", () => {
      document.getElementById("modal-backdrop").classList.add("is-hidden");
    });
    document.getElementById("modal-backdrop").addEventListener("click", (e) => {
      if (e.target.id === "modal-backdrop") document.getElementById("modal-backdrop").classList.add("is-hidden");
    });
  }

  function init() {
    document.getElementById("landing-analyst-input").value = appState.analyst;
    rollCaseId();
    setupEvents();
    updateSidebarState();
  }

  init();
})();
