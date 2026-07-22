/* ============================================================
   MEMIQ — Desktop frontend logic
   Talks to the local bridge server (127.0.0.1:8756). Nothing leaves
   the machine. Handles all views: investigate, timeline, evidence,
   report, settings — plus theme and model status.
   ============================================================ */

const API = "http://127.0.0.1:8756";

const state = {
  dumpPath: null,
  dumpName: null,
  analyst: localStorage.getItem("memiq_analyst") || "",
  theme: "light",
};

// ---- helpers ----------------------------------------------------------
const $ = (id) => document.getElementById(id);
const show = (screenId) => {
  document.querySelectorAll(".screen").forEach((s) => s.classList.remove("active"));
  $(screenId).classList.add("active");
};

async function api(path, opts = {}) {
  const res = await fetch(API + path, {
    headers: { "Content-Type": "application/json" },
    ...opts,
  });
  return res.json();
}

// ---- boot -------------------------------------------------------------
async function waitForServer(maxTries = 40) {
  for (let i = 0; i < maxTries; i++) {
    try {
      const r = await api("/health");
      if (r.status === "ok") return true;
    } catch (_) {}
    $("splashBar").style.width = `${Math.min(90, (i + 1) * 8)}%`;
    await new Promise((r) => setTimeout(r, 400));
  }
  return false;
}

async function boot() {
  const t0 = Date.now();
  // Bar creeps forward while the engine comes up, so the wait feels alive.
  const bar = $("splashBar");
  bar.style.transition = "width 2.8s cubic-bezier(0.25, 0.6, 0.35, 1)";
  requestAnimationFrame(() => { bar.style.width = "82%"; });

  const up = await waitForServer();
  if (up) loadRecents();
  setLoaderDate();
  showWelcome();
  $("splashStatus").textContent = up ? "Ready" : "Engine not reachable";

  // Let the splash cinema play out — logo draw + ridges + title need ~2s,
  // so hold the screen a moment even when the engine is instantly up.
  const MIN_SPLASH = 3600;
  const remaining = Math.max(0, MIN_SPLASH - (Date.now() - t0));
  setTimeout(() => {
    bar.style.transition = "width 0.45s ease";
    bar.style.width = "100%";
    setTimeout(() => show("loader"), 550);
  }, remaining + (up ? 0 : 1200));
}

// ---- theme ------------------------------------------------------------
function setTheme(theme) {
  state.theme = theme;
  document.documentElement.setAttribute("data-theme", theme === "dark" ? "dark" : "light");
  // sync the toggle icon
  const icon = $("themeToggle")?.querySelector("i");
  if (icon) icon.className = theme === "dark" ? "ti ti-sun" : "ti ti-moon";
  // sync the settings segmented control
  document.querySelectorAll("#themeSeg button").forEach((b) =>
    b.classList.toggle("active", b.dataset.themeVal === theme));
}

// ---- file picking -----------------------------------------------------
async function pickFile() {
  const t = window.__TAURI__;
  if (t && t.dialog && typeof t.dialog.open === "function") {
    try {
      const selected = await t.dialog.open({
        multiple: false, directory: false,
        filters: [{ name: "Memory image", extensions: ["raw", "mem", "dmp", "lime", "vmem", "bin"] }],
      });
      if (selected) {
        const path = typeof selected === "string" ? selected : selected.path;
        setDump(path, path.split(/[\\/]/).pop());
      }
    } catch (e) {
      $("loaderError").textContent = "Could not open the file dialog.";
    }
    return;
  }
  $("fileInput").click();
}

function setDump(path, name) {
  state.dumpPath = path;
  state.dumpName = name;
  $("dzTitle").textContent = name;
  $("dzSub").textContent = "Ready to load";
  $("beginBtn").disabled = false;
}

// ---- open case --------------------------------------------------------
async function beginInvestigation() {
  if (!state.dumpPath) return;
  $("loaderError").textContent = "";
  $("beginBtn").disabled = true;
  $("beginBtn").innerHTML = '<span class="spinner"></span> Loading & hashing…';

  const body = {
    dump_path: state.dumpPath,
    case_number: $("caseNumber").value.trim() || autoCaseNumber(),
    analyst: $("analyst").value || state.analyst,
    classification: $("classification").value || "Confidential — Internal",
    use_model: true,
    model: "llama3.1:8b",
  };

  const r = await api("/case/open", { method: "POST", body: JSON.stringify(body) });
  setAnalystChip(body.analyst);
  if ((body.analyst || "").trim()) { state.analyst = body.analyst.trim(); localStorage.setItem("memiq_analyst", state.analyst); }

  if (!r.ok) {
    $("loaderError").textContent = r.error || "Could not open the image.";
    $("beginBtn").disabled = false;
    $("beginBtn").innerHTML = '<i class="ti ti-microscope"></i> Begin investigation';
    return;
  }

  $("tbCase").textContent = `Case ${body.case_number}`;
  $("navFile").textContent = r.profile.file_name;
  $("navFileMeta").textContent = `${r.profile.detected_os || "Unknown OS"} · ${r.profile.size_human}`;
  $("dumpHash").textContent = shortHash(r.profile.sha256);
  $("setAnalyst").value = body.analyst;

  await refreshModelBadge();
  buildSuggestions();
  show("workspace");

  $("beginBtn").disabled = false;
  $("beginBtn").innerHTML = '<i class="ti ti-microscope"></i> Begin investigation';
}

async function refreshModelBadge() {
  const m = await api("/model");
  const available = m.available;
  $("modelFoot").textContent = available ? `Local model · ${m.model}` : "Rule-based · no model";
  $("setModel").textContent = m.model;
  $("setModelStatus").textContent = available ? "Available" : "Not running — using rules";
  const badge = $("modelBadge");
  if (badge) {
    badge.innerHTML = available
      ? '<span class="dot-green"></span> On-device'
      : '<span class="dot-green" style="background:#b0771a"></span> Rules only';
  }
}

// ---- auto-investigate -------------------------------------------------
let autoRunning = false;

async function autoInvestigate() {
  if (autoRunning) return;
  autoRunning = true;

  $("chatEmpty")?.remove();
  const btn = $("autoBtn");
  btn.disabled = true;
  btn.innerHTML = '<span class="st-spin"></span> Investigating…';

  const scroll = $("chatScroll");

  // Fetch the question list
  const ql = await api("/auto/questions");
  const questions = ql.questions || [];

  // Progress panel
  const prog = document.createElement("div");
  prog.className = "finding";
  prog.innerHTML = `<div class="auto-progress" id="autoProg"></div>`;
  scroll.appendChild(prog);
  const progEl = $("autoProg");
  const shortLabels = ["Injection", "Process tree", "Command lines", "Network", "Persistence", "Hidden processes"];
  progEl.innerHTML = questions.map((q, i) =>
    `<div class="auto-step" data-step="${i}"><span class="st-icon"><i class="ti ti-circle"></i></span> ${escapeHtml(shortLabels[i] || q)}</div>`).join("");

  // Run each step
  for (let i = 0; i < questions.length; i++) {
    const stepEl = progEl.querySelector(`[data-step="${i}"]`);
    stepEl.classList.add("active");
    stepEl.querySelector(".st-icon").innerHTML = '<span class="st-spin"></span>';

    const r = await api("/auto/step", { method: "POST", body: JSON.stringify({ index: i }) });

    stepEl.classList.remove("active");
    stepEl.classList.add("done");
    stepEl.querySelector(".st-icon").innerHTML = '<i class="ti ti-circle-check-filled"></i>';

    // Render the finding under the progress panel
    if (r.ok && r.finding) {
      const q = document.createElement("div");
      q.className = "q-bubble";
      q.textContent = r.question;
      scroll.appendChild(q);
      scroll.appendChild(renderFinding(r.finding));
    }
    scroll.scrollTop = scroll.scrollHeight;
  }

  // Fetch and show the verdict at the top of the chat
  const v = await api("/case/verdict");
  if (v.ok) {
    const card = renderVerdict(v.verdict);
    scroll.insertBefore(card, prog.nextSibling);
    card.scrollIntoView({ behavior: "smooth", block: "center" });
  }

  await refreshStatus();
  btn.disabled = false;
  btn.innerHTML = '<i class="ti ti-refresh"></i> Re-run';
  autoRunning = false;
}

function renderVerdict(v) {
  const el = document.createElement("div");
  const cls = v.label.toLowerCase();
  const icon = { compromised: "ti-alert-triangle", suspicious: "ti-alert-circle", clean: "ti-circle-check" }[cls] || "ti-info-circle";

  // Circumference for r=52 → 2πr ≈ 326.7. Offset maps score→arc.
  const CIRC = 326.7;
  const offset = CIRC * (1 - v.score / 100);

  el.className = `verdict-hero ${cls}`;
  el.innerHTML = `
    <div class="gauge-wrap">
      <svg class="gauge-svg" width="128" height="128" viewBox="0 0 128 128">
        <circle class="gauge-track" cx="64" cy="64" r="52"></circle>
        <circle class="gauge-fill" cx="64" cy="64" r="52"
                stroke-dasharray="${CIRC}" stroke-dashoffset="${CIRC}"></circle>
      </svg>
      <div class="gauge-center">
        <div class="gauge-num" data-target="${v.score}">0</div>
        <div class="gauge-label">Threat</div>
      </div>
    </div>
    <div class="verdict-body">
      <div class="verdict-pill">
        <span class="verdict-pill-dot"></span>
        <span class="verdict-pill-text">${escapeHtml(v.label)}</span>
      </div>
      <div class="verdict-hero-headline">${escapeHtml(v.headline)}</div>
      <div class="verdict-hero-narrative">${highlightProcesses(escapeHtml(v.narrative))}</div>
    </div>`;

  // Animate the gauge fill and count-up once inserted.
  setTimeout(() => {
    const fill = el.querySelector(".gauge-fill");
    if (fill) fill.style.strokeDashoffset = offset;
    animateCount(el.querySelector(".gauge-num"), v.score, 1400);
  }, 120);

  return el;
}

function animateCount(node, target, duration) {
  if (!node) return;
  const start = performance.now();
  function tick(now) {
    const t = Math.min(1, (now - start) / duration);
    // easeOutCubic
    const eased = 1 - Math.pow(1 - t, 3);
    node.textContent = Math.round(eased * target);
    if (t < 1) requestAnimationFrame(tick);
    else node.textContent = target;
  }
  requestAnimationFrame(tick);
}

// When the analyst leaves the case number blank, generate a tidy dated one
// like MEMIQ-20260721-1543 so the workspace title never reads "Case ___".
function autoCaseNumber() {
  const d = new Date();
  const p = (n) => String(n).padStart(2, "0");
  return `MEMIQ-${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}`;
}

// ---- titlebar chips ---------------------------------------------------
function setLoaderDate() {
  const el = $("loaderDate");
  if (el) el.textContent = new Date().toLocaleDateString([], { weekday: "short", day: "numeric", month: "short" });
}

function showWelcome() {
  const name = (state.analyst || "").trim();
  if (!name) return;
  const box = $("loaderHello");
  if (!box) return;
  const initials = name.split(/\s+/).map((w) => w[0]).join("").slice(0, 2).toUpperCase();
  $("helloAvatar").textContent = initials;
  $("helloName").textContent = name;
  box.style.display = "flex";
}

function setAnalystChip(name) {
  const clean = (name || "").trim() || "Analyst";
  const initials = clean.split(/\s+/).map((w) => w[0]).join("").slice(0, 2).toUpperCase();
  $("analystName") && ($("analystName").textContent = clean);
  $("analystAvatar") && ($("analystAvatar").textContent = initials);
}

// ---- recent cases -----------------------------------------------------
async function loadRecents() {
  try {
    const r = await api("/recents");
    if (!r.ok || !r.recents.length) return;
    const wrap = $("recents");
    const list = $("recentsList");
    list.innerHTML = r.recents.map((c, i) => `
      <div class="recent-item" data-idx="${i}">
        <div class="recent-icon"><i class="ti ti-file-stack"></i></div>
        <div class="recent-info">
          <div class="recent-name">${escapeHtml(c.file_name || "Unknown")}</div>
          <div class="recent-meta">${escapeHtml(c.case_number || "")} · ${escapeHtml(c.detected_os || "")} · ${escapeHtml(c.size_human || "")}</div>
        </div>
        <i class="ti ti-arrow-right"></i>
      </div>`).join("");
    wrap.style.display = "block";
    list.querySelectorAll(".recent-item").forEach((item) => {
      item.onclick = () => {
        const c = r.recents[parseInt(item.dataset.idx, 10)];
        setDump(c.dump_path, c.file_name);
        if (c.case_number) $("caseNumber").value = c.case_number;
      };
    });
  } catch (_) {}
}

// ---- search / filter --------------------------------------------------
function filterList(query, containerSel, itemSel, textSel) {
  const q = (query || "").toLowerCase().trim();
  document.querySelectorAll(`${containerSel} ${itemSel}`).forEach((item) => {
    const text = (item.textContent || "").toLowerCase();
    item.classList.toggle("filtered-out", q && !text.includes(q));
  });
}

// ---- suggestions ------------------------------------------------------
const SUGGESTIONS = [
  "Any hidden or injected malicious process?",
  "What network connections were active?",
  "Were there suspicious command lines?",
];
function buildSuggestions() {
  const wrap = $("suggestions");
  wrap.innerHTML = "";
  SUGGESTIONS.forEach((q) => {
    const el = document.createElement("button");
    el.className = "suggestion";
    el.textContent = q;
    el.onclick = () => ask(q);
    wrap.appendChild(el);
  });
}

// ---- ask --------------------------------------------------------------
async function ask(question) {
  question = (question || $("questionInput").value || "").trim();
  if (!question) return;
  $("questionInput").value = "";
  $("chatEmpty")?.remove();

  const scroll = $("chatScroll");
  const q = document.createElement("div");
  q.className = "q-bubble";
  q.textContent = question;
  scroll.appendChild(q);

  const thinking = document.createElement("div");
  thinking.className = "finding";
  thinking.innerHTML = `<div class="finding-thinking"><span class="spinner"></span> Analysing the evidence…</div>`;
  scroll.appendChild(thinking);
  scroll.scrollTop = scroll.scrollHeight;

  const r = await api("/ask", { method: "POST", body: JSON.stringify({ question }) });
  thinking.remove();

  if (!r.ok) {
    const err = document.createElement("div");
    err.className = "finding";
    err.innerHTML = `<div class="finding-card"><div class="finding-answer">${escapeHtml(r.error || "Something went wrong.")}</div></div>`;
    scroll.appendChild(err);
    return;
  }

  scroll.appendChild(renderFinding(r.finding));
  scroll.scrollTop = scroll.scrollHeight;
  await refreshStatus();
}

function tagsFor(f) {
  const tags = [];
  if (f.mitre_label) tags.push(`<span class="tag tag-danger">${escapeHtml(f.mitre_label)}</span>`);
  if (f.confidence) tags.push(`<span class="tag tag-warn">${escapeHtml(f.confidence)} confidence</span>`);
  (f.plugins_used || []).slice(0, 1).forEach((p) => {
    tags.push(`<span class="tag tag-neutral">${escapeHtml(p.split(".").slice(-2)[0])}</span>`);
  });
  return tags.join("");
}

function renderFinding(f) {
  const el = document.createElement("div");
  el.className = "finding";
  el.innerHTML = `
    <div class="finding-head">
      <span class="finding-eyebrow">FINDING</span>
      <span class="finding-rule"></span>
    </div>
    <div class="finding-card">
      <div class="finding-answer">${highlightProcesses(escapeHtml(f.answer))}</div>
      <div class="tags">${tagsFor(f)}</div>
    </div>`;
  return el;
}

// ---- status -----------------------------------------------------------
async function refreshStatus() {
  const s = await api("/case/status");
  if (!s.ok) return;
  $("mFindings").textContent = s.findings_count;
  $("mPlugins").textContent = s.plugins_cached;
  $("mCustody").textContent = s.custody_events;
  $("mMitre").textContent = document.querySelectorAll("#chatScroll .tag-danger").length;
}

// ---- views: timeline / evidence / report ------------------------------
async function loadTimeline() {
  const el = $("timelineList");
  const r = await api("/case/timeline");
  if (!r.ok || !r.events.length) {
    el.innerHTML = `<div class="view-empty">No timeline events yet. Ask a question that runs process or network analysis (e.g. injection or network) to populate the dump's timeline.</div>`;
    return;
  }

  const iconFor = (kind) => ({
    process_start: "ti-player-play",
    process_exit: "ti-player-stop",
    connection: "ti-world",
  }[kind] || "ti-point");

  const classFor = (kind) => ({
    connection: "tl-conn",
    process_exit: "tl-exit",
  }[kind] || "tl-start");

  el.innerHTML = r.events.map((e) => `
    <div class="tl-item ${classFor(e.kind)}">
      <div class="tl-time"><i class="ti ${iconFor(e.kind)}"></i> ${fmtDateTime(e.timestamp)}</div>
      <div class="tl-desc">${highlightProcesses(escapeHtml(e.description))}${e.pid ? ` <span class="tl-pid">PID ${escapeHtml(e.pid)}</span>` : ""}</div>
    </div>`).join("");
}

async function loadEvidence() {
  const el = $("custodyList");
  const r = await api("/case/custody");
  if (!r.ok || !r.events.length) {
    el.innerHTML = `<div class="view-empty">No custody events yet.</div>`;
    return;
  }
  el.innerHTML = r.events.map((e) => `
    <div class="cust-row">
      <div class="cust-time">${fmtTime(e.timestamp)}</div>
      <div class="cust-action">${escapeHtml(e.action)}</div>
      <div class="cust-detail">${escapeHtml(e.detail)}</div>
    </div>`).join("");
}

async function loadReport() {
  const el = $("reportBody");
  const r = await api("/case/report");
  if (!r.ok || !r.report.findings.length) {
    el.innerHTML = `<div class="report-empty">No findings to report yet. Ask questions in the Investigate tab.</div>`;
    return;
  }
  const rep = r.report;
  const h = rep.header;
  const genDate = new Date(rep.generated_at).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });

  // Verdict hero for the report (same gauge as investigate)
  const v = rep.verdict;
  const vCls = v ? v.label.toLowerCase() : "clean";
  const CIRC = 326.7;
  const vOffset = v ? CIRC * (1 - v.score / 100) : CIRC;
  const verdictHtml = v ? `
    <div class="verdict-hero ${vCls}" style="margin-bottom:28px">
      <div class="gauge-wrap">
        <svg class="gauge-svg" width="128" height="128" viewBox="0 0 128 128">
          <circle class="gauge-track" cx="64" cy="64" r="52"></circle>
          <circle class="gauge-fill" cx="64" cy="64" r="52" stroke-dasharray="${CIRC}" stroke-dashoffset="${vOffset}"></circle>
        </svg>
        <div class="gauge-center">
          <div class="gauge-num">${v.score}</div>
          <div class="gauge-label">Threat</div>
        </div>
      </div>
      <div class="verdict-body">
        <div class="verdict-pill"><span class="verdict-pill-dot"></span><span class="verdict-pill-text">${escapeHtml(v.label)}</span></div>
        <div class="verdict-hero-headline">${escapeHtml(v.headline)}</div>
        <div class="verdict-hero-narrative">${highlightProcesses(escapeHtml(v.narrative))}</div>
      </div>
    </div>` : "";

  const metaItems = [
    ["Case number", h.case_number],
    ["Analyst", h.analyst],
    ["Classification", h.classification],
    ["Evidence file", h.dump_name || "—"],
    ["Detected OS", h.detected_os || "—"],
    ["Report generated", genDate],
  ].map(([k, v]) => `<div class="rep-meta-item"><span class="rep-meta-key">${escapeHtml(k)}</span><span class="rep-meta-val">${escapeHtml(v || "—")}</span></div>`).join("");

  const hashItem = h.dump_sha256
    ? `<div class="rep-meta-item" style="grid-column:1/-1"><span class="rep-meta-key">Evidence digest (SHA-256)</span><span class="rep-meta-val mono">${escapeHtml(h.dump_sha256)}</span></div>`
    : "";

  const stats = rep.statistics;
  const statsHtml = [
    [stats.findings, "Findings"],
    [stats.high_confidence, "High confidence"],
    [stats.techniques, "Techniques"],
    [stats.plugins_run, "Plugins run"],
  ].map(([n, l]) => `<div class="rep-stat"><div class="rep-stat-num">${n}</div><div class="rep-stat-label">${l}</div></div>`).join("");

  const techHtml = rep.techniques.length
    ? rep.techniques.map((t) => `
        <div class="rep-tech-item">
          <span class="rep-tech-id">${escapeHtml(t.id)}</span>
          <span class="rep-tech-name">${escapeHtml(t.name)}</span>
          <span class="rep-tech-count">${t.count} finding${t.count === 1 ? "" : "s"}</span>
        </div>`).join("")
    : `<div class="rep-prose" style="color:var(--text-muted)">No MITRE techniques were observed.</div>`;

  // MITRE ATT&CK heatmap
  const hm = rep.heatmap || { tactics: [] };
  const heatmapHtml = hm.tactics.length ? `
    <div class="heatmap">
      ${hm.tactics.map((col) => `
        <div class="hm-col">
          <div class="hm-tactic">${escapeHtml(col.tactic)}</div>
          ${col.techniques.map((c) => `
            <div class="hm-cell ${c.observed ? "observed" : ""}">
              <div class="hm-cell-id">${escapeHtml(c.id)}</div>
              <div class="hm-cell-name">${escapeHtml(c.name)}</div>
              ${c.observed ? `<span class="hm-cell-badge">${c.count}</span>` : ""}
            </div>`).join("")}
        </div>`).join("")}
    </div>
    <div class="hm-legend">
      <div class="hm-legend-item"><span class="hm-swatch on"></span> Observed in this dump</div>
      <div class="hm-legend-item"><span class="hm-swatch off"></span> Not observed</div>
      <div class="hm-legend-item">${hm.observed_count} of ${hm.total_count} techniques detected</div>
    </div>` : "";

  // IOC section
  const iocs = rep.iocs || { total: 0 };
  const iocGroup = (kind, icon, label) => {
    const list = iocs[kind] || [];
    if (!list.length) return "";
    const items = list.map((i) => `<span class="rep-ioc ${kind}">${escapeHtml(i.value)}</span>`).join("");
    return `<div class="rep-ioc-group">
      <div class="rep-ioc-type"><i class="ti ${icon}"></i> ${label} (${list.length})</div>
      <div class="rep-ioc-list">${items}</div>
    </div>`;
  };
  const iocHtml = iocs.total
    ? iocGroup("ip", "ti-world", "IP addresses") +
      iocGroup("process", "ti-app-window", "Processes") +
      iocGroup("path", "ti-folder", "File paths") +
      iocGroup("hash", "ti-hash", "Hashes")
    : `<div class="rep-prose" style="color:var(--text-muted)">No indicators were extracted.</div>`;

  const findingsHtml = rep.findings.map((f) => `
    <div class="rep-detail">
      <div class="rep-detail-head">
        <span class="rep-detail-num">${String(f.index).padStart(2, "0")}</span>
        <span class="rep-detail-q">${escapeHtml(f.question)}</span>
      </div>
      <div class="rep-detail-a">${highlightProcesses(escapeHtml(f.answer))}</div>
      <div class="rep-detail-foot">
        ${tagsFor(f)}
        <span class="rep-detail-hash">Evidence: ${escapeHtml(shortHash(f.evidence_hash))}</span>
      </div>
    </div>`).join("");

  el.innerHTML = `
    <div class="report-doc">
      <div class="rep-doc-head">
        <div class="rep-doc-title">Memory Forensic Report</div>
        <div class="rep-doc-sub">${escapeHtml(h.classification || "Confidential")}</div>
        <div class="rep-meta-grid">${metaItems}${hashItem}</div>
      </div>

      ${verdictHtml}

      <div class="rep-section">
        <div class="rep-section-label">Executive Summary</div>
        <div class="rep-prose">${escapeHtml(rep.summary)}</div>
      </div>

      <div class="rep-section">
        <div class="rep-section-label">At a Glance</div>
        <div class="rep-stats">${statsHtml}</div>
      </div>

      <div class="rep-section">
        <div class="rep-section-label">MITRE ATT&CK Techniques Observed</div>
        <div class="rep-tech">${techHtml}</div>
      </div>

      ${heatmapHtml ? `<div class="rep-section">
        <div class="rep-section-label">ATT&CK Coverage Matrix</div>
        ${heatmapHtml}
      </div>` : ""}

      <div class="rep-section">
        <div class="rep-section-label">Indicators of Compromise</div>
        ${iocHtml}
      </div>

      <div class="rep-section">
        <div class="rep-section-label">Detailed Findings</div>
        ${findingsHtml}
      </div>

      <div class="rep-section">
        <div class="rep-section-label">Conclusion</div>
        <div class="rep-prose">${escapeHtml(rep.conclusion)}</div>
      </div>

      <div class="rep-doc-footer">
        <div class="rep-footer-line"></div>
        <div class="rep-footer-text">
          This report was generated by MEMIQ. All analysis was performed on-device;
          the evidence never left this machine. Each finding is anchored to a
          cryptographic hash of its underlying evidence and recorded in the chain of custody.
        </div>
        <div class="rep-footer-sig">
          <div><span class="rep-footer-key">Analyst</span> ${escapeHtml(h.analyst)}</div>
          <div><span class="rep-footer-key">Generated</span> ${genDate}</div>
        </div>
      </div>
    </div>`;
}

function switchView(view) {
  document.querySelectorAll(".nav-item").forEach((n) => n.classList.toggle("active", n.dataset.view === view));
  document.querySelectorAll(".view").forEach((v) => v.classList.toggle("active", v.dataset.view === view));
  if (view === "timeline") loadTimeline();
  if (view === "evidence") loadEvidence();
  if (view === "report") loadReport();
  if (view === "settings") refreshModelBadge();
}

// ---- export report (simple: copy as text) -----------------------------
async function exportReport() {
  // Ensure the report view is loaded and visible, then trigger the print
  // dialog. The print stylesheet strips everything except the report, so the
  // user can "Save as PDF" and get a clean forensic document.
  const r = await api("/case/report");
  if (!r.ok || !r.report.findings.length) return;

  // Make sure we're on the report view so print captures it.
  switchView("report");
  // Give the DOM a moment to render, then print.
  setTimeout(() => {
    window.print();
  }, 300);
}

// ---- utilities --------------------------------------------------------
function shortHash(h) { return !h || h.length < 16 ? (h || "—") : `${h.slice(0, 8)}…${h.slice(-8)}`; }
function escapeHtml(s) { const d = document.createElement("div"); d.textContent = s || ""; return d.innerHTML; }
function highlightProcesses(s) { return s.replace(/([A-Za-z0-9_\-]+\.exe)/gi, '<span class="proc">$1</span>'); }
function firstSentence(s) { const m = (s || "").split(/(?<=[.!?])\s/); return m[0] || s; }
function fmtTime(iso) {
  try { return new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }); }
  catch (_) { return iso; }
}
function fmtDateTime(iso) {
  try { return new Date(iso).toLocaleString([], { dateStyle: "medium", timeStyle: "medium" }); }
  catch (_) { return iso; }
}

// ---- wire up ----------------------------------------------------------
window.addEventListener("DOMContentLoaded", () => {
  setTheme("light");
  $("analyst").value = state.analyst;
  $("setAnalyst") && ($("setAnalyst").value = state.analyst);

  $("browseBtn").onclick = pickFile;
  $("dropzone").onclick = (e) => { if (e.target.id !== "browseBtn") pickFile(); };
  $("beginBtn").onclick = beginInvestigation;
  $("sendBtn").onclick = () => ask();
  $("autoBtn") && ($("autoBtn").onclick = autoInvestigate);
  $("questionInput").addEventListener("keydown", (e) => { if (e.key === "Enter") ask(); });

  $("fileInput").addEventListener("change", (e) => {
    const file = e.target.files[0];
    if (file) setDump(file.path || file.name, file.name);
  });

  // Nav
  document.querySelectorAll(".nav-item").forEach((item) =>
    (item.onclick = () => switchView(item.dataset.view)));

  // Theme toggle (title bar)
  $("themeToggle").onclick = () => setTheme(state.theme === "dark" ? "light" : "dark");
  // Theme segmented (settings)
  document.querySelectorAll("#themeSeg button").forEach((b) =>
    (b.onclick = () => setTheme(b.dataset.themeVal)));

  // Analyst name in settings
  $("setAnalyst") && $("setAnalyst").addEventListener("input", (e) => { state.analyst = e.target.value; setAnalystChip(e.target.value); localStorage.setItem("memiq_analyst", e.target.value.trim()); });

  // Export
  $("exportBtn") && ($("exportBtn").onclick = exportReport);

  // Search / filter
  $("reportSearch") && $("reportSearch").addEventListener("input", (e) =>
    filterList(e.target.value, "#reportBody", ".rep-detail", null));
  $("timelineSearch") && $("timelineSearch").addEventListener("input", (e) =>
    filterList(e.target.value, "#timelineList", ".tl-item", null));

  // Drag & drop
  const dz = $("dropzone");
  ["dragenter", "dragover"].forEach((ev) =>
    dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.add("hover"); }));
  ["dragleave", "drop"].forEach((ev) =>
    dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.remove("hover"); }));

  boot();
});
