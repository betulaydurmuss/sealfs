// Panel controller: data loading, live stream, hash routing and pages.
"use strict";

(() => {
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const SEV = Viz.SEV;
  const SEV_ORDER = ["critical", "high", "medium", "low", "info"];

  const token = (() => {
    const q = new URLSearchParams(location.search).get("token");
    try {
      if (q) sessionStorage.setItem("sealfs.token", q);
      return q || sessionStorage.getItem("sealfs.token") || "";
    } catch {
      return q || "";
    }
  })();

  const state = { meta: null, summary: null, verify: null, events: [], rules: null };

  // ---------- helpers ----------
  async function api(path) {
    const u = new URL(path, location.origin);
    if (token) u.searchParams.set("token", token);
    const r = await fetch(u, { headers: { Accept: "application/json" } });
    if (!r.ok) throw new Error(`${path}: ${r.status}`);
    return r.json();
  }

  const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  const n = v => Number(v || 0).toLocaleString("en-US");
  const when = t => new Date(t).toLocaleString("en-GB", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit" });
  const ago = t => {
    const s = Math.max(0, (Date.now() - new Date(t)) / 1000);
    if (s < 60) return `${Math.round(s)}s ago`;
    if (s < 3600) return `${Math.round(s / 60)}m ago`;
    if (s < 86400) return `${Math.round(s / 3600)}h ago`;
    return `${Math.round(s / 86400)}d ago`;
  };
  const bytes = v => {
    v = Number(v || 0);
    if (v < 1024) return `${v} B`;
    if (v < 1048576) return `${(v / 1024).toFixed(1)} KB`;
    if (v < 1073741824) return `${(v / 1048576).toFixed(1)} MB`;
    return `${(v / 1073741824).toFixed(2)} GB`;
  };
  // Go's fs.FileMode as JSON is a number; render it like ls.
  const modeStr = m => {
    if (m == null) return "-";
    const typ = m & 0x80000000 ? "d" : m & 0x08000000 ? "l" : "-";
    const bits = "rwxrwxrwx".split("").map((c, i) => (m & (1 << (8 - i)) ? c : "-"));
    if (m & 0x00800000) bits[2] = bits[2] === "x" ? "s" : "S";
    if (m & 0x00400000) bits[5] = bits[5] === "x" ? "s" : "S";
    if (m & 0x00100000) bits[8] = bits[8] === "x" ? "t" : "T";
    return typ + bits.join("");
  };
  const sev = s => `<span class="sev" data-c="${SEV[s] || SEV.info}">${esc(s)}</span>`;
  const kind = k => `<span class="kind">${esc(k)}</span>`;
  const tech = v => (v.technique ? `<a class="tag" href="#/attack" title="${esc(v.technique.name)}">${esc(v.technique.id)}</a>` : `<span class="dim">-</span>`);

  // CSP forbids inline style attributes, so dynamic styling goes through
  // data attributes and the CSSOM.
  function hydrate(root) {
    $$("[data-c]", root).forEach(el => el.style.setProperty("--c", el.dataset.c));
    $$("[data-w]", root).forEach(el => { el.style.width = el.dataset.w; });
    return root;
  }

  function empty(title, text) {
    return `<div class="empty">
      <svg viewBox="0 0 170 64" fill="none" stroke-linecap="round">
        <rect x="6" y="18" width="38" height="28" rx="7" stroke="#e8b04a" stroke-opacity=".45" stroke-width="2"/>
        <rect x="66" y="18" width="38" height="28" rx="7" stroke="#e8b04a" stroke-opacity=".45" stroke-width="2"/>
        <rect x="126" y="18" width="38" height="28" rx="7" stroke="#e8b04a" stroke-opacity=".25" stroke-width="2" stroke-dasharray="3 4"/>
        <path d="M44 32h22M104 32h22" stroke="#e8b04a" stroke-opacity=".45" stroke-width="2" stroke-dasharray="3 3"/>
      </svg>
      <b>${esc(title)}</b><span>${esc(text)}</span></div>`;
  }

  // ---------- tooltip & toasts ----------
  const tip = {
    el: $("#tip"),
    show(ev, html) {
      this.el.innerHTML = html;
      this.el.classList.add("on");
      const r = this.el.getBoundingClientRect();
      let x = ev.clientX + 14, y = ev.clientY + 14;
      if (x + r.width > innerWidth - 8) x = ev.clientX - r.width - 14;
      if (y + r.height > innerHeight - 8) y = ev.clientY - r.height - 14;
      this.el.style.left = x + "px";
      this.el.style.top = y + "px";
    },
    hide() { this.el.classList.remove("on"); },
  };

  function toast(e) {
    const stack = $("#toasts");
    const a = document.createElement("a");
    a.className = "toast";
    a.href = `#/change/${e.seq}`;
    a.innerHTML = `<i class="stripe" data-c="${SEV[e.verdict.severity]}"></i><div><b>${esc(e.verdict.title)}</b> ${sev(e.verdict.severity)}<p>${esc(e.change.path)}</p></div>`;
    hydrate(a);
    stack.prepend(a);
    while (stack.children.length > 3) stack.lastChild.remove();
    setTimeout(() => { a.classList.add("out"); setTimeout(() => a.remove(), 400); }, 6500);
  }

  // ---------- chrome ----------
  function chrome() {
    const s = state.summary, v = state.verify;
    if (s) {
      $("#root-chip").textContent = s.root;
      $("#head").textContent = s.head.slice(0, 12);
      $("#scans").textContent = n(s.scans);
      const urgent = (s.by_severity?.critical || 0) + (s.by_severity?.high || 0);
      $("#nav-changes").textContent = urgent;
      $("#nav-changes").hidden = !urgent;
    }
    if (v) {
      const pill = $("#seal-pill");
      pill.style.setProperty("--sc", v.ok ? "#e8b04a" : "#ff4d6d");
      pill.querySelector("b").textContent = v.ok ? "INTACT" : "BROKEN";
    }
    if (state.meta) $("#mode").textContent = `${state.meta.mode} · every ${Math.round(state.meta.interval / 1e9)}s · ${state.meta.version}`;
  }

  // ---------- pages ----------
  const pages = {};
  let current = null;

  pages.overview = {
    title: "Overview",
    sub: "What changed on the host, how much it matters, and whether the record of it is intact",
    async render(view) {
      const s = state.summary, v = state.verify;
      const top = state.events.filter(e => e.verdict.severity === "critical" || e.verdict.severity === "high")
        .sort((a, b) => SEV_ORDER.indexOf(a.verdict.severity) - SEV_ORDER.indexOf(b.verdict.severity) || b.seq - a.seq).slice(0, 5);
      const dmax = Math.max(1, ...s.top_dirs.map(d => d.changes));
      const tl = s.timeline || [];
      view.innerHTML = `
        <div class="grid g-hero">
          <div class="card"><div class="card-head"><h2>Latest blocks</h2><a class="hint" href="#/chain">whole chain</a></div><svg class="ribbon" id="ribbon"></svg></div>
          <div class="card seal-card">
            <svg class="seal" id="seal"></svg>
            <div class="verdict ${v.ok ? "ok" : "bad"}">${v.ok ? "Journal intact" : "Journal broken"}</div>
            <p>${v.ok ? `${n(v.records)} records link up${v.checked ? " and every signature matches" : ""}.` : `Record ${v.break.seq}: ${esc(v.break.reason)}`}</p>
            <div class="hash">${esc(s.head)}</div>
          </div>
        </div>
        <div class="grid g-kpi mt">
          ${kpi("Files watched", s.files, "#8b7bff", "", `${n(s.dirs)} directories, ${bytes(s.bytes)}`)}
          ${kpi("Changes journaled", s.changes, "#e8b04a", "k-changes", `${n(s.scans)} scans so far`)}
          ${kpi("Drift from baseline", s.drift, "#ff8a4c", "", `baseline ${Viz.shortHash(s.baseline)}`)}
          ${kpi("Journal records", s.records, "#34d399", "k-records", s.signed ? "signed with HMAC-SHA256" : "unsigned")}
        </div>
        <div class="grid g-2 mt">
          <div class="card"><div class="card-head"><h2>Changes over time</h2><span class="hint">stacked by severity</span></div><svg class="chart" id="tl"></svg></div>
          <div class="card"><div class="card-head"><h2>Where changes land</h2><span class="hint">by top-level directory</span></div>
            <div class="bars">${s.top_dirs.slice(0, 7).map(d => `
              <div class="bar-row"><span class="mono">/${esc(d.dir)}</span><div class="track"><span data-c="${SEV[d.worst] || "#8b7bff"}" data-w="${(d.changes / dmax) * 100}%"></span></div><b>${d.changes}</b></div>`).join("")}</div>
          </div>
        </div>
        <div class="grid g-2e mt">
          <div class="card"><div class="card-head"><h2>Needs attention</h2><a class="hint" href="#/changes">all changes</a></div>
            ${top.length ? top.map(e => mini(e)).join("") : empty("Nothing serious", "No high or critical change so far.")}</div>
          <div class="card"><div class="card-head"><h2>Latest changes</h2><span class="hint">streaming</span></div><div id="feed">${state.events.slice(0, 6).map(e => mini(e)).join("")}</div></div>
        </div>`;
      hydrate(view);
      const stopSeal = Viz.seal($("#seal"), v.ok, v.ok ? `SEALED · ${v.records} RECORDS · SHA-256 · ` : `CHAIN BROKEN AT RECORD ${v.break.seq} · `);
      Viz.sparkline($("#k-changes"), tl.map(b => b.critical + b.high + b.medium + b.low + b.info), "#e8b04a");
      Viz.sparkline($("#k-records"), tl.map((_, i) => i), "#34d399");
      Viz.timeline($("#tl"), tl, tip);
      const chain = await api("/api/chain?limit=12");
      const rib = $("#ribbon");
      if (!rib) { stopSeal(); return; }
      this.stopRibbon = Viz.ribbon(rib, chain.links, { tip, onSelect: l => { location.hash = l.kind === "change" ? `#/change/${l.seq}` : "#/chain"; } });
      return () => { stopSeal(); this.stopRibbon?.(); };
    },
    async live(u) {
      const feed = $("#feed");
      if (feed) {
        for (const e of u.events) feed.insertAdjacentHTML("afterbegin", mini(e, true));
        while (feed.children.length > 6) feed.lastElementChild.remove();
        hydrate(feed);
      }
      const rib = $("#ribbon");
      if (rib) {
        this.stopRibbon?.();
        const chain = await api("/api/chain?limit=12");
        this.stopRibbon = Viz.ribbon(rib, chain.links, { tip, onSelect: l => { location.hash = l.kind === "change" ? `#/change/${l.seq}` : "#/chain"; } });
      }
    },
  };

  function kpi(label, value, c, id, delta) {
    return `<div class="card kpi"><div class="label"><i data-c="${c}"></i>${label}</div>
      <div class="value">${n(value)}</div><div class="delta">${delta}</div>${id ? `<svg class="spark" id="${id}"></svg>` : ""}</div>`;
  }

  function mini(e, fresh) {
    return `<a class="cmini ${fresh ? "fresh" : ""}" href="#/change/${e.seq}" data-c="${SEV[e.verdict.severity]}">
      <i class="stripe"></i>
      <div><div class="p">${esc(e.change.path)}</div><div class="meta">${esc(e.verdict.title)} · ${esc(e.change.kind)}</div></div>
      <span class="t">${ago(e.time)}</span></a>`;
  }

  pages.chain = {
    title: "Chain",
    sub: "Every record links to the hash of the one before it; edit one and the links after it break",
    async render(view) {
      view.innerHTML = `
        <div class="card flush">
          <div class="verify-bar">
            <div class="verify-state" id="vstate"></div>
            <div class="chain-legend">
              <span><i data-c="#e8b04a"></i>genesis</span><span><i data-c="#8b7bff"></i>seal</span>
              ${["critical", "high", "medium", "low", "info"].map(k => `<span><i data-c="${SEV[k]}"></i>${k}</span>`).join("")}
            </div>
            <button class="btn" id="vbtn">Verify chain</button>
          </div>
          <div class="card-head"><h2>Records</h2><span class="hint" id="chint"></span></div>
          <div class="chain-wrap" id="cwrap"><svg class="chain-svg" id="chain"></svg></div>
        </div>`;
      hydrate(view);
      this.view = new Viz.ChainView($("#chain"), { tip, onSelect: l => { if (l.kind === "change") location.hash = `#/change/${l.seq}`; } });
      const data = await api("/api/chain?limit=300");
      this.view.set(data.links);
      this.next = data.total;
      $("#chint").textContent = data.from > 0 ? `newest ${data.links.length} of ${n(data.total)}` : `${n(data.total)} records`;
      this.paint();
      $("#vbtn").addEventListener("click", () => this.run());
      if (state.verify && !state.verify.ok) this.view.verify(state.verify.break.seq);
    },
    paint() {
      const v = state.verify, el = $("#vstate");
      if (!el || !v) return;
      el.innerHTML = v.ok
        ? `<i class="dot" data-c="#34d399"></i><span><b>${n(v.records)}</b> records intact · head <b>${esc(v.head.slice(0, 16))}</b>${v.checked ? " · signatures checked" : ""}</span>`
        : `<i class="dot" data-c="#ff4d6d"></i><span>broken at record <b>${v.break.seq}</b>: ${esc(v.break.reason)}</span>`;
      hydrate(el);
    },
    async run() {
      const btn = $("#vbtn");
      btn.disabled = true;
      btn.textContent = "Verifying…";
      state.verify = await api("/api/verify");
      chrome();
      this.view.verify(state.verify.ok ? null : state.verify.break.seq, () => {
        this.paint();
        btn.disabled = false;
        btn.textContent = "Verify again";
      });
    },
    async live() {
      if (!this.view) return;
      const data = await api(`/api/chain?from=${this.next}&limit=50`);
      for (const l of data.links) this.view.add(l);
      this.next = data.total;
      this.paint();
    },
  };

  pages.tree = {
    title: "File tree",
    sub: "The monitored tree by file count; coloured segments hold changes, the colour is the worst one",
    async render(view) {
      view.innerHTML = `
        <div class="grid g-side">
          <div class="card"><div class="card-head"><h2>Monitored tree</h2><span class="hint">click a segment to list its changes</span></div><svg class="chart tall" id="sun"></svg></div>
          <div class="card"><div class="card-head"><h2 id="tsel">Changed paths</h2><button class="btn ghost" id="tclear">all</button></div><div class="scroll" id="tlist"></div></div>
        </div>`;
      const tree = await api("/api/tree?depth=4&width=14");
      if (!$("#sun")) return;
      Viz.sunburst($("#sun"), tree, { tip, onSelect: node => this.list(node.path) });
      $("#tclear").addEventListener("click", () => this.list(""));
      this.list("");
    },
    list(prefix) {
      const el = $("#tlist");
      if (!el) return;
      $("#tsel").textContent = prefix ? `Under /${prefix}` : "Changed paths";
      const worst = new Map();
      for (const e of state.events) {
        const p = e.change.path;
        if (prefix && !(p === prefix || p.startsWith(prefix + "/"))) continue;
        const cur = worst.get(p);
        if (!cur || SEV_ORDER.indexOf(e.verdict.severity) < SEV_ORDER.indexOf(cur.verdict.severity)) worst.set(p, e);
      }
      const rows = [...worst.values()].sort((a, b) => SEV_ORDER.indexOf(a.verdict.severity) - SEV_ORDER.indexOf(b.verdict.severity));
      el.innerHTML = rows.length ? rows.map(e => mini(e)).join("") : empty("No changes here", "This part of the tree is as baselined.");
      hydrate(el);
    },
    refresh() { if (current === this) render(); },
  };

  pages.changes = {
    title: "Changes",
    sub: "Every journaled change, newest first, graded by the policy",
    floor: "info",
    q: "",
    render(view, arg) {
      if (arg) this.q = decodeURIComponent(arg);
      view.innerHTML = `
        <div class="toolbar">
          <div class="seg" id="floor">${["info", "low", "medium", "high", "critical"].map(k => `<button data-v="${k}" class="${k === this.floor ? "on" : ""}">${k === "info" ? "all" : k + "+"}</button>`).join("")}</div>
          <input class="input" id="q" placeholder="filter by path, rule or technique" value="${esc(this.q)}">
        </div>
        <div class="card flush"><div class="scroll" id="ctable"></div></div>`;
      $("#floor").addEventListener("click", e => {
        const b = e.target.closest("button");
        if (!b) return;
        this.floor = b.dataset.v;
        $$("#floor button").forEach(x => x.classList.toggle("on", x === b));
        this.table();
      });
      $("#q").addEventListener("input", e => { this.q = e.target.value.trim(); this.table(); });
      this.table();
    },
    table() {
      const el = $("#ctable");
      if (!el) return;
      const floor = SEV_ORDER.indexOf(this.floor), q = this.q.toLowerCase();
      const rows = state.events.filter(e => SEV_ORDER.indexOf(e.verdict.severity) <= floor &&
        (!q || [e.change.path, e.verdict.rule, e.verdict.title, e.verdict.technique?.id || ""].join(" ").toLowerCase().includes(q)));
      el.innerHTML = rows.length ? `<table class="tbl"><thead><tr><th class="num">#</th><th>When</th><th>Severity</th><th>Kind</th><th>Path</th><th>Rule</th><th>Technique</th></tr></thead><tbody>
        ${rows.map(e => `<tr class="click" data-seq="${e.seq}"><td class="num dim">${e.seq}</td><td class="dim">${when(e.time)}</td><td>${sev(e.verdict.severity)}</td><td>${kind(e.change.kind)}</td>
          <td class="path">${esc(e.change.path)}</td><td>${esc(e.verdict.title)}</td><td>${tech(e.verdict)}</td></tr>`).join("")}</tbody></table>`
        : empty("No changes match", "Lower the severity floor or clear the filter.");
      hydrate(el);
      $$("tr.click", el).forEach(tr => tr.addEventListener("click", ev => { if (!ev.target.closest("a")) location.hash = `#/change/${tr.dataset.seq}`; }));
    },
    refresh() { this.table(); },
  };

  function hexDiff(a, b) {
    if (!a || !b) return esc(b || a || "-");
    return [...b].map((ch, i) => (ch !== a[i] ? `<span class="d">${ch}</span>` : ch)).join("");
  }

  pages.change = {
    title: "Change",
    sub: "Before and after, why it was graded this way, and where it sits in the chain",
    nav: "changes",
    async render(view, seq) {
      let e;
      try {
        e = await api(`/api/events/${encodeURIComponent(seq)}`);
      } catch {
        view.innerHTML = `<a class="back" href="#/changes">&larr; changes</a><div class="card">${empty("Not found", "No change with that number.")}</div>`;
        return;
      }
      const o = e.change.old || {}, w = e.change.new || {};
      const row = (label, a, b, fmt = x => esc(x ?? "-"), diff) => {
        const changed = String(a ?? "") !== String(b ?? "");
        return `<div class="k">${label}</div><div class="v">${fmt(a)}</div><div class="v ${changed ? "changed" : ""}">${diff && changed ? diff(a, b) : fmt(b)}</div>`;
      };
      const exists = x => (x && x.path ? "present" : "absent");
      const lk = (r, me) => r ? `<div class="lk ${me ? "me" : ""}"><b>#${r.seq} ${r.kind}</b>prev ${esc(r.prev.slice(0, 12))}…<br>hash ${esc(r.hash.slice(0, 12))}…</div>` : "";
      view.innerHTML = `
        <a class="back" href="#/changes">&larr; all changes</a>
        <div class="card detail-head">
          <div>${sev(e.verdict.severity)} ${kind(e.change.kind)} <span class="tag">${esc(e.verdict.rule)}</span></div>
          <h2>${esc(e.change.path)}</h2>
          <p>${esc(e.verdict.title)} · ${esc(e.detail)} · journaled ${when(e.time)}</p>
        </div>
        <div class="grid g-2 mt">
          <div class="card"><div class="card-head"><h2>Before and after</h2></div>
            <div class="compare">
              <div class="h"></div><div class="h">before</div><div class="h">after</div>
              ${row("file", exists(o), exists(w))}
              ${row("size", o.size, w.size, x => (x == null ? "-" : `${n(x)} B`))}
              ${row("mode", o.mode, w.mode, modeStr)}
              ${row("sha-256", o.hash, w.hash, x => `<span class="hexdiff">${esc(x || "-")}</span>`, (a, b) => `<span class="hexdiff">${hexDiff(a, b)}</span>`)}
              ${row("link", o.link, w.link)}
              ${row("modified", o.mtime, w.mtime, x => (x ? when(x) : "-"))}
            </div>
          </div>
          <div class="card"><div class="card-head"><h2>Why</h2></div>
            <ul class="reasons">${(e.verdict.reasons || []).map(r => `<li>${esc(r)}</li>`).join("")}</ul>
            ${e.verdict.technique ? `<p class="mt"><a class="btn" href="${esc(e.technique_url)}" target="_blank" rel="noopener noreferrer">${esc(e.verdict.technique.id)} ${esc(e.verdict.technique.name)} &nearr;</a></p>` : ""}
          </div>
        </div>
        <div class="card mt"><div class="card-head"><h2>Position in the chain</h2><span class="hint">this record's prev is the hash before it</span></div>
          <div class="links">${lk(e.before)}${e.before ? `<span class="arrow">&rarr;</span>` : ""}${lk(e.record, true)}${e.after ? `<span class="arrow">&rarr;</span>` : ""}${lk(e.after)}</div>
          <dl class="kv mt"><dt>record hash</dt><dd>${esc(e.record.hash)}</dd><dt>signature</dt><dd>${esc(e.record.mac || "unsigned")}</dd></dl>
        </div>
        <div class="card flush mt"><div class="card-head"><h2>History of this path</h2><span class="hint">${e.history.length} change${e.history.length === 1 ? "" : "s"}</span></div>
          <div class="scroll">${e.history.slice().reverse().map(h => mini(h)).join("")}</div></div>`;
      hydrate(view);
    },
  };

  pages.drift = {
    title: "Drift",
    sub: "How the tree differs from its baseline right now, regardless of how it got there",
    async render(view) {
      const d = await api("/api/drift");
      view.innerHTML = `<div class="card flush"><div class="card-head"><h2>Differences from baseline</h2><span class="hint">${d.length} path${d.length === 1 ? "" : "s"}, worst first</span></div><div class="scroll">
        ${d.length ? `<table class="tbl"><thead><tr><th>Severity</th><th>Kind</th><th>Path</th><th>Rule</th><th>Detail</th></tr></thead><tbody>
          ${d.map(x => `<tr class="click" data-path="${esc(x.path)}"><td>${sev(x.verdict.severity)}</td><td>${kind(x.kind)}</td><td class="path">${esc(x.path)}</td><td>${esc(x.verdict.title)}</td><td class="dim mono">${esc(x.detail)}</td></tr>`).join("")}</tbody></table>`
        : empty("No drift", "The tree matches its baseline.")}</div></div>`;
      hydrate(view);
      $$("tr.click", view).forEach(tr => tr.addEventListener("click", () => { location.hash = `#/changes/${encodeURIComponent(tr.dataset.path)}`; }));
    },
    refresh() { if (current === this) render(); },
  };

  pages.policy = {
    title: "Policy",
    sub: "How changes are graded: first matching rule wins, then permission checks can raise it",
    render(view) {
      const hits = new Map((state.summary.rules || []).map(r => [r.name, r]));
      view.innerHTML = `<div class="card flush"><div class="card-head"><h2>Rules in order</h2><span class="hint">directories are graded apart; setuid, world-writable and permission checks can raise any grade</span></div>
        <table class="tbl"><thead><tr><th>Rule</th><th>Severity</th><th>Applies to</th><th>Paths</th><th>Technique</th><th class="num">Hits</th></tr></thead><tbody>
        ${state.rules.rules.map(r => `<tr class="click" data-rule="${esc(r.name)}"><td><b>${esc(r.title)}</b><div class="dim mono">${esc(r.name)}</div><div class="dim">${esc(r.describe)}</div></td>
          <td>${sev(["info", "low", "medium", "high", "critical"][r.severity] || r.severity)}</td><td>${(r.kinds || ["any"]).map(k => kind(k)).join(" ")}</td>
          <td class="mono dim">${esc(r.paths.slice(0, 3).join("  "))}${r.paths.length > 3 ? ` +${r.paths.length - 3}` : ""}</td>
          <td>${r.technique ? `<span class="tag">${esc(r.technique)}</span>` : `<span class="dim">-</span>`}</td><td class="num">${hits.get(r.name)?.count || 0}</td></tr>`).join("")}
        </tbody></table></div>`;
      hydrate(view);
      $$("tr.click", view).forEach(tr => tr.addEventListener("click", () => { location.hash = `#/changes/${encodeURIComponent(tr.dataset.rule)}`; }));
    },
  };

  pages.attack = {
    title: "ATT&CK",
    sub: "Techniques the file changes give evidence for",
    render(view) {
      const hits = new Map((state.summary.techniques || []).map(t => [t.id, t]));
      view.innerHTML = `<div class="card"><div class="card-head"><h2>Enterprise matrix, file-system slice</h2><span class="hint">tinted cells have at least one change</span></div>
        <div class="matrix">${state.rules.tactics.map(tac => {
          const ts = state.rules.techniques.filter(t => t.tactic === tac);
          const hot = ts.some(t => hits.get(t.id)?.count);
          return `<div class="tactic"><h3 class="${hot ? "hot" : ""}">${esc(tac)}</h3>${ts.map(t => {
            const h = hits.get(t.id);
            return `<a class="tcell ${h?.count ? "hit" : ""}" ${h?.count ? `data-c="${SEV[h.severity]}"` : ""} href="#/changes/${encodeURIComponent(t.id)}">
              <span class="id">${esc(t.id)}</span><span class="nm">${esc(t.name.replace(/^[^:]+: /, ""))}</span>
              <span class="ct">${h?.count ? `${h.count} change${h.count > 1 ? "s" : ""}, worst ${h.severity}` : "no evidence"}</span></a>`;
          }).join("")}</div>`;
        }).join("")}</div></div>`;
      hydrate(view);
    },
    refresh() { if (current === this) render(); },
  };

  pages.about = {
    title: "About",
    sub: "How the journal proves what happened",
    render(view) {
      const m = state.meta, s = state.summary;
      view.innerHTML = `
        <div class="grid g-2">
          <div class="card prose">
            <h2>A journal that tells on itself</h2>
            <p>Every scan compares the tree with the last state seen. Each difference becomes a record holding the change, its grade and the hash of the record before it; a scan that found anything ends with a seal record holding the digest of the whole tree. The first record, the genesis, holds the digest of the baseline.</p>
            <p>Changing any record changes its hash, so the next record no longer points at it. Removing or reordering records breaks the same links. With a key in <code>SEALFS_KEY</code> each record is also signed with HMAC-SHA256, so even someone who rewrites the whole file cannot produce valid signatures.</p>
            <p>A chain cannot notice its newest records being cut off. Keep the head hash somewhere else and pass it to <code>sealfs verify -head</code> to close that gap.</p>
            <p>sealfs only reads the tree; it never changes it and never sends anything over the network. The panel listens on loopback unless started with <code>-allow-remote</code>.</p>
          </div>
          <div class="card"><div class="card-head"><h2>This instance</h2></div>
            <dl class="kv">
              <dt>version</dt><dd>${esc(m.version)}</dd><dt>mode</dt><dd>${esc(m.mode)}</dd>
              <dt>root</dt><dd>${esc(s.root)}</dd><dt>journal</dt><dd>${esc(m.journal)}</dd>
              <dt>scan interval</dt><dd>${Math.round(m.interval / 1e9)}s</dd><dt>baseline taken</dt><dd>${when(s.taken)}</dd>
              <dt>baseline digest</dt><dd>${esc(s.baseline.slice(0, 24))}…</dd><dt>head</dt><dd>${esc(s.head.slice(0, 24))}…</dd>
              <dt>signed</dt><dd>${s.signed ? "yes, HMAC-SHA256" : "no"}</dd><dt>last scan</dt><dd>${s.last_scan && !s.last_scan.startsWith("0001") ? when(s.last_scan) : "-"}</dd>
            </dl>
          </div>
        </div>`;
    },
  };

  // ---------- routing ----------
  let cleanup = null;

  async function render() {
    const [, name = "overview", ...rest] = location.hash.replace(/^#/, "").split("/");
    const page = pages[name] || pages.overview;
    if (cleanup) { cleanup(); cleanup = null; }
    tip.hide();
    current = page;
    const navName = page.nav || (pages[name] ? name : "overview");
    $$(".nav a").forEach(a => a.classList.toggle("active", a.dataset.page === navName));
    $("#page-title").textContent = page.title;
    $("#page-sub").textContent = page.sub;
    document.title = `${page.title} · sealfs`;
    const view = $("#view");
    view.style.animation = "none";
    view.offsetHeight;
    view.style.animation = "";
    const out = await page.render(view, rest.join("/"));
    if (typeof out === "function") cleanup = out;
  }

  // ---------- data & live stream ----------
  let refreshTimer = 0;
  function scheduleRefresh() {
    if (refreshTimer) return;
    refreshTimer = setTimeout(async () => {
      refreshTimer = 0;
      try {
        [state.summary, state.verify] = await Promise.all([api("/api/summary"), api("/api/verify")]);
        chrome();
        current?.refresh?.();
      } catch { /* the next update retries */ }
    }, 500);
  }

  function connect() {
    const live = $("#live");
    const url = new URL("/api/stream", location.origin);
    if (token) url.searchParams.set("token", token);
    const es = new EventSource(url);
    es.addEventListener("hello", () => { live.className = "live on"; live.lastElementChild.textContent = "watching"; });
    es.addEventListener("update", ev => {
      const u = JSON.parse(ev.data);
      state.events.unshift(...u.events.slice().reverse());
      state.events.length = Math.min(state.events.length, 1000);
      $("#head").textContent = u.head.slice(0, 12);
      $("#scans").textContent = n(u.scans);
      for (const e of u.events) if (e.verdict.severity === "critical" || e.verdict.severity === "high") toast(e);
      current?.live?.(u);
      scheduleRefresh();
    });
    es.onerror = () => { live.className = "live off"; live.lastElementChild.textContent = "reconnecting"; };
  }

  async function boot() {
    try {
      [state.meta, state.summary, state.verify, state.events, state.rules] = await Promise.all([
        api("/api/meta"), api("/api/summary"), api("/api/verify"), api("/api/events?limit=1000"), api("/api/rules"),
      ]);
    } catch (err) {
      $("#view").innerHTML = `<div class="card">${empty("Cannot reach the API", String(err.message).includes("401") ? "This panel needs its token: open the URL printed by sealfs serve." : String(err.message))}</div>`;
      return;
    }
    chrome();
    window.addEventListener("hashchange", render);
    await render();
    connect();
  }

  boot();
})();
