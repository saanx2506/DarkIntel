/* DarkIntel — interaction layer.
   Purely additive: hooks into DOM produced by app.js, never replaces its logic. */
(() => {
  "use strict";
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
  const reduceMotion = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  /* ── Chart.js theme defaults ───────────────────────────── */
  if (window.Chart) {
    Chart.defaults.font.family = "'IBM Plex Mono', ui-monospace, monospace";
    Chart.defaults.color = "#6e6787";
    Chart.defaults.borderColor = "rgba(157,107,255,0.08)";
  }

  /* ── Toast ─────────────────────────────────────────────── */
  let toastTimer;
  function toast(msg) {
    let t = $(".fx-toast");
    if (!t) { t = document.createElement("div"); t.className = "fx-toast"; document.body.appendChild(t); }
    t.textContent = msg;
    t.style.display = "block";
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => (t.style.display = "none"), 1800);
  }
  document.addEventListener("click", (e) => {
    if (e.target.closest(".copy-btn")) toast("✓ Observable copied to clipboard");
  });

  /* ── Cursor spotlight on cards ─────────────────────────── */
  const SPOT_SEL = ".intel-panel, .cyber-hero-centerpiece, .cyber-trio-card, .cyber-feed-card, .integration-card, .adversary-card, .stat-card";
  document.addEventListener("pointermove", (e) => {
    const el = e.target.closest && e.target.closest(SPOT_SEL);
    if (!el) return;
    const r = el.getBoundingClientRect();
    el.style.setProperty("--mx", `${e.clientX - r.left}px`);
    el.style.setProperty("--my", `${e.clientY - r.top}px`);
  }, { passive: true });

  /* ── Count-up for headline numbers ─────────────────────── */
  function countUp(el) {
    if (el.dataset.counted) return;
    el.dataset.counted = "1";
    const node = Array.from(el.childNodes).find((n) => n.nodeType === 3 && /\d/.test(n.textContent));
    if (!node || reduceMotion) return;
    const m = node.textContent.match(/^(\s*)([\d,]+)(.*)$/s);
    if (!m) return;
    const target = parseInt(m[2].replace(/,/g, ""), 10);
    if (!isFinite(target) || target < 10) return;
    const dur = 1100, t0 = performance.now();
    const step = (now) => {
      const p = Math.min(1, (now - t0) / dur);
      const eased = 1 - Math.pow(2, -10 * p);
      node.textContent = m[1] + Math.round(target * (p === 1 ? 1 : eased)).toLocaleString() + m[3];
      if (p < 1) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  }

  /* ── Page crumb (from the active nav group) ────────────── */
  function updateCrumb() {
    const header = $("#page-header-container");
    const active = $(".nav-item.active");
    if (!header || !active) return;
    let g = active.previousElementSibling;
    while (g && !g.classList.contains("nav-group")) g = g.previousElementSibling;
    const idx = $$(".nav-item").indexOf(active) + 1;
    header.dataset.crumb = `${(g ? g.textContent : "OPS").toUpperCase()} / ${String(idx).padStart(2, "0")}`;
  }

  const main = $("#main-content");
  if (main) {
    let raf;
    new MutationObserver(() => {
      cancelAnimationFrame(raf);
      raf = requestAnimationFrame(() => {
        $$(".hero-stat-huge, .trio-stat-val, .stat-value", main).forEach(countUp);
        updateCrumb();
      });
    }).observe(main, { childList: true, subtree: true });
  }

  /* ── Avatar initial follows the signed-in user ─────────── */
  const userName = $("#user-name");
  if (userName) {
    const sync = () => { const a = $(".user-avatar"); if (a) a.textContent = (userName.textContent.trim()[0] || "A").toUpperCase(); };
    new MutationObserver(sync).observe(userName, { childList: true, characterData: true, subtree: true });
    sync();
  }

  /* ── Sidebar collapse ──────────────────────────────────── */
  const sidebar = $(".sidebar");
  const SB_KEY = "darkintel.sidebar";
  function setCollapsed(on) {
    if (!sidebar) return;
    sidebar.classList.toggle("collapsed", on);
    localStorage.setItem(SB_KEY, on ? "1" : "0");
    // charts need a resize nudge after the layout animates
    setTimeout(() => window.dispatchEvent(new Event("resize")), 280);
  }
  if (localStorage.getItem(SB_KEY) === "1") sidebar?.classList.add("collapsed");
  $("#sidebar-collapse")?.addEventListener("click", () => setCollapsed(!sidebar.classList.contains("collapsed")));

  /* ── Topbar instruments: UTC clock + THREATCON ─────────── */
  const topbarActions = $(".topbar-actions");
  let instruments;
  if (topbarActions) {
    instruments = document.createElement("div");
    instruments.className = "topbar-instruments";
    instruments.innerHTML = `
      <div class="threatcon" id="threatcon">
        <span>THREATCON</span>
        <span class="tc-bars"><i></i><i></i><i></i><i></i><i></i></span>
        <span class="tc-label">—</span>
        <div class="tc-pop">Computing from live telemetry…</div>
      </div>
      <div class="tb-clock" id="tb-clock"></div>`;
    topbarActions.prepend(instruments);
  }

  function utcParts() {
    const d = new Date();
    return { date: d.toISOString().slice(0, 10), time: d.toISOString().slice(11, 19) };
  }
  function tickClocks() {
    const { date, time } = utcParts();
    const c = $("#tb-clock"); if (c) c.innerHTML = `${date} <b>${time}</b> UTC`;
    const l = $("#login-clock"); if (l) l.textContent = `${time} UTC`;
  }
  tickClocks();
  setInterval(tickClocks, 1000);

  const TC_LEVELS = [
    { label: "LOW", color: "#2ee6b6" },
    { label: "GUARDED", color: "#2ee6b6" },
    { label: "ELEVATED", color: "#ffb020" },
    { label: "HIGH", color: "#ff8a3d" },
    { label: "SEVERE", color: "#ff4d6d" },
  ];
  function renderThreatcon(k) {
    const el = $("#threatcon");
    if (!el || !k) return;
    const total = k.total_iocs || 0;
    const critRatio = total ? (k.critical_iocs || 0) / total : 0;
    const velocity = Math.min((k.iocs_24h || 0) / 1000, 1);
    const score = critRatio * 0.7 + velocity * 0.3;
    const lvl = Math.min(5, Math.max(1, Math.ceil(score * 5)));
    const meta = TC_LEVELS[lvl - 1];
    el.style.setProperty("--tc", meta.color);
    $$(".tc-bars i", el).forEach((b, i) => b.classList.toggle("on", i < lvl));
    $(".tc-label", el).textContent = meta.label;
    $(".tc-pop", el).innerHTML = `
      <b>Level ${lvl}/5 · ${meta.label}</b><br>
      Critical share: <b>${(critRatio * 100).toFixed(1)}%</b> of ${total.toLocaleString()} IOCs<br>
      24h ingest velocity: <b>${(k.iocs_24h || 0).toLocaleString()}</b><br>
      <span style="color:var(--fg-mute)">score = 0.7·critical share + 0.3·velocity</span>`;
  }

  async function refreshTelemetry() {
    const token = localStorage.getItem("darkintel.token");
    if (!token || $("#view-app")?.classList.contains("hidden")) return;
    try {
      const res = await fetch("/api/stats/dashboard", { headers: { Authorization: `Bearer ${token}` } });
      if (!res.ok) return;
      const data = await res.json();
      renderThreatcon(data.kpis);
    } catch (_) { /* topbar instruments are best-effort */ }
  }
  const appView = $("#view-app");
  if (appView) {
    new MutationObserver(() => { if (!appView.classList.contains("hidden")) refreshTelemetry(); })
      .observe(appView, { attributes: true, attributeFilter: ["class"] });
  }
  setInterval(refreshTelemetry, 60000);

  /* ── Command search (⌘K) ───────────────────────────────── */
  const PAGES = [
    { label: "Dashboard", hash: "#/dashboard", key: "G D" },
    { label: "Custom Dashboards", hash: "#/custom-dashboards", key: "G C" },
    { label: "Indicators", hash: "#/indicators", key: "G I" },
    { label: "Adversaries", hash: "#/adversaries", key: "G A" },
    { label: "Search", hash: "#/search", key: "G S" },
    { label: "Integrations & Feeds", hash: "#/integrations", key: "G N", admin: true },
    { label: "Users", hash: "#/users", key: "G U", admin: true },
  ];
  function detectType(q) {
    if (/^(\d{1,3}\.){3}\d{1,3}(:\d+)?$/.test(q)) return "IPv4";
    if (/^CVE-\d{4}-\d{4,}$/i.test(q)) return "CVE";
    if (/^[a-f0-9]{64}$/i.test(q)) return "SHA256";
    if (/^[a-f0-9]{40}$/i.test(q)) return "SHA1";
    if (/^[a-f0-9]{32}$/i.test(q)) return "MD5";
    if (/^(https?|hxxps?):\/\//i.test(q)) return "URL";
    if (/^([a-z0-9-]+\.)+[a-z]{2,}$/i.test(q)) return "DOMAIN";
    return "KEYWORD";
  }

  function waitFor(sel, timeout = 3000) {
    return new Promise((resolve) => {
      const t0 = performance.now();
      const check = () => {
        const el = $(sel);
        if (el) return resolve(el);
        if (performance.now() - t0 > timeout) return resolve(null);
        requestAnimationFrame(check);
      };
      check();
    });
  }
  async function runSearch(term, providers) {
    if (location.hash !== "#/search") location.hash = "#/search";
    const input = await waitFor("#search-term");
    if (!input) return;
    if (providers) $('.search-tab[data-tab="providers"]')?.click();
    input.value = term;
    $("#search-btn")?.click();
  }

  const cmdInput = $("#platform-search-input");
  const cmdWrap = $(".darkintel-command-search");
  let cmdBox, cmdItems = [], cmdSel = 0;
  function closeCmd() { cmdBox?.remove(); cmdBox = null; cmdItems = []; }
  function renderCmd() {
    const q = cmdInput.value.trim();
    if (!q) { closeCmd(); return; }
    const kind = detectType(q);
    cmdItems = [
      { kind, text: q, hint: "local intel ↵", act: () => runSearch(q, false) },
      { kind: "ENRICH", text: `Query external providers for ${q}`, hint: "VT · AbuseIPDB", act: () => runSearch(q, true) },
      ...PAGES.filter((p) => (!p.admin || !$(".nav-item[data-page=users]").classList.contains("hidden")) && p.label.toLowerCase().includes(q.toLowerCase()))
        .map((p) => ({ kind: "GO TO", text: p.label, hint: p.key, act: () => (location.hash = p.hash) })),
    ];
    cmdSel = Math.min(cmdSel, cmdItems.length - 1);
    if (!cmdBox) { cmdBox = document.createElement("div"); cmdBox.className = "cmd-results"; cmdWrap.appendChild(cmdBox); }
    cmdBox.innerHTML = `<div class="cmd-section">DETECTED · ${esc(kind)}</div>` + cmdItems.map((it, i) => `
      <div class="cmd-item ${i === cmdSel ? "sel" : ""}" data-i="${i}">
        <span class="cmd-kind">${esc(it.kind)}</span>
        <span class="cmd-text">${esc(it.text)}</span>
        <span class="cmd-hint">${esc(it.hint)}</span>
      </div>`).join("");
  }
  function execCmd(i) {
    const it = cmdItems[i];
    if (!it) return;
    closeCmd();
    cmdInput.value = "";
    cmdInput.blur();
    it.act();
  }
  if (cmdInput && cmdWrap) {
    cmdInput.addEventListener("input", () => { cmdSel = 0; renderCmd(); });
    cmdInput.addEventListener("focus", renderCmd);
    cmdInput.addEventListener("keydown", (e) => {
      if (!cmdItems.length) return;
      if (e.key === "ArrowDown") { e.preventDefault(); cmdSel = (cmdSel + 1) % cmdItems.length; renderCmd(); }
      else if (e.key === "ArrowUp") { e.preventDefault(); cmdSel = (cmdSel - 1 + cmdItems.length) % cmdItems.length; renderCmd(); }
      else if (e.key === "Enter") { e.preventDefault(); execCmd(cmdSel); }
      else if (e.key === "Escape") { closeCmd(); cmdInput.blur(); }
    });
    cmdWrap.addEventListener("mousedown", (e) => {
      const it = e.target.closest(".cmd-item");
      if (it) { e.preventDefault(); execCmd(+it.dataset.i); }
    });
    cmdInput.addEventListener("blur", () => setTimeout(closeCmd, 120));
    const pill = $(".search-kbd-pill");
    if (pill && !/Mac/i.test(navigator.platform)) pill.textContent = "Ctrl K";
  }

  /* ── Global keyboard: Ctrl/⌘K, "/", g-chords, "[" ──────── */
  const CHORDS = { d: "#/dashboard", c: "#/custom-dashboards", i: "#/indicators", a: "#/adversaries", s: "#/search", n: "#/integrations", u: "#/users" };
  let gPending = 0;
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      if (cmdInput && !$("#view-app").classList.contains("hidden")) { e.preventDefault(); cmdInput.focus(); cmdInput.select(); }
      return;
    }
    const tag = (e.target.tagName || "").toLowerCase();
    if (tag === "input" || tag === "textarea" || tag === "select" || e.target.isContentEditable) return;
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    if ($("#view-app")?.classList.contains("hidden")) return;
    if (e.key === "Escape") { window.closeModal?.(); window.closeAdversaryDrawer?.(); return; }
    if (e.key === "/") { e.preventDefault(); cmdInput?.focus(); return; }
    if (e.key === "[") { setCollapsed(!sidebar.classList.contains("collapsed")); return; }
    if (e.key === "g") { gPending = Date.now(); return; }
    if (gPending && Date.now() - gPending < 900 && CHORDS[e.key]) { location.hash = CHORDS[e.key]; }
    gPending = 0;
  });

  /* ── Login console: typed boot log + row scan ──────────── */
  const bootLog = $("#boot-log");
  if (bootLog) {
    const lines = [
      ["ok", "mount observable store ............ ready"],
      ["ok", "elastic index darkintel-iocs ...... online"],
      ["acc", "sync MISP galaxy clusters ......... 4,222"],
      ["warn", "perimeter watch armed · awaiting analyst"],
    ];
    const tagFor = (c) => (c === "warn" ? "[ !! ]" : c === "acc" ? "[ ~~ ]" : "[ ok ]");
    if (reduceMotion) {
      bootLog.innerHTML = lines.map(([c, t]) => `<span class="${c}">${tagFor(c)}</span> ${t}`).join("\n");
    } else {
      let li = 0, ci = 0, done = "";
      const type = () => {
        if (li >= lines.length) { bootLog.innerHTML = done + '<span class="caret"></span>'; return; }
        const [c, t] = lines[li];
        ci++;
        const cur = `<span class="${c}">${tagFor(c)}</span> ${t.slice(0, ci)}`;
        bootLog.innerHTML = done + cur + '<span class="caret"></span>';
        if (ci >= t.length) { done += cur + "\n"; li++; ci = 0; setTimeout(type, 260); }
        else setTimeout(type, 14 + Math.random() * 18);
      };
      setTimeout(type, 400);
    }

    const rows = $$(".login-visual .data-row");
    let ri = 0;
    if (rows.length && !reduceMotion) {
      setInterval(() => {
        if ($("#view-login")?.classList.contains("hidden")) return;
        const row = rows[ri++ % rows.length];
        row.classList.remove("scan");
        void row.offsetWidth;
        row.classList.add("scan");
      }, 1600);
    }
  }
})();
