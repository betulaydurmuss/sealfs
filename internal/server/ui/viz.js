// Visual building blocks: sparklines, the severity timeline, the wax
// seal, the chain ribbon, the chain explorer and the file-tree sunburst.
"use strict";

window.Viz = (() => {
  const NS = "http://www.w3.org/2000/svg";
  const TAU = Math.PI * 2;
  const reduced = () => matchMedia("(prefers-reduced-motion: reduce)").matches;
  const SEV = { critical: "#ff4d6d", high: "#ff8a4c", medium: "#ffd166", low: "#6aa8ff", info: "#6f6a88" };
  const KIND = { genesis: "#e8b04a", seal: "#8b7bff" };
  let gid = 0;

  function svg(tag, attrs = {}, parent) {
    const el = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
    if (parent) parent.appendChild(el);
    return el;
  }

  function gradient(defs, stops, vertical = true) {
    const id = "g" + (++gid);
    const g = svg("linearGradient", vertical ? { id, x1: 0, y1: 0, x2: 0, y2: 1 } : { id, x1: 0, y1: 0, x2: 1, y2: 0 }, defs);
    for (const [off, color, op = 1] of stops) svg("stop", { offset: off, "stop-color": color, "stop-opacity": op }, g);
    return `url(#${id})`;
  }

  const shortHash = h => (h ? h.slice(0, 6) + "…" + h.slice(-4) : "");
  const clip = (s, n) => (s && s.length > n ? "…" + s.slice(-(n - 1)) : s || "");
  const colorOf = l => (l.kind === "change" ? SEV[l.severity] || SEV.info : KIND[l.kind] || "#8b7bff");

  // ---------- sparkline ----------
  function sparkline(el, values, color) {
    el.replaceChildren();
    const w = 120, h = 40;
    el.setAttribute("viewBox", `0 0 ${w} ${h}`);
    el.setAttribute("preserveAspectRatio", "none");
    if (!values.length) return;
    const max = Math.max(1, ...values);
    const defs = svg("defs", {}, el);
    const step = values.length > 1 ? w / (values.length - 1) : w;
    const pts = values.map((v, i) => [i * step, h - 3 - (v / max) * (h - 8)]);
    const line = pts.map((p, i) => (i ? "L" : "M") + p[0].toFixed(1) + " " + p[1].toFixed(1)).join("");
    svg("path", { d: `${line}L${w} ${h}L0 ${h}Z`, fill: gradient(defs, [[0, color, 0.32], [1, color, 0]]) }, el);
    svg("path", { d: line, fill: "none", stroke: color, "stroke-width": 1.5, "vector-effect": "non-scaling-stroke" }, el);
  }

  // ---------- severity timeline ----------
  function timeline(el, buckets, tip) {
    el.replaceChildren();
    const w = el.clientWidth || 800, h = el.clientHeight || 210;
    el.setAttribute("viewBox", `0 0 ${w} ${h}`);
    const pad = { l: 34, r: 8, t: 10, b: 24 };
    if (!buckets.length) return;
    const keys = ["info", "low", "medium", "high", "critical"];
    const tot = b => keys.reduce((a, k) => a + b[k], 0);
    const max = Math.max(3, ...buckets.map(tot));
    const iw = w - pad.l - pad.r, ih = h - pad.t - pad.b, bw = iw / buckets.length;
    for (let k = 0; k <= 3; k++) {
      const v = Math.round((max * k) / 3), y = pad.t + ih - (v / max) * ih;
      svg("line", { x1: pad.l, x2: w - pad.r, y1: y, y2: y, class: "gridline" }, el);
      svg("text", { x: pad.l - 8, y: y + 3, "text-anchor": "end", class: "axis" }, el).textContent = v;
    }
    buckets.forEach((b, i) => {
      let y = pad.t + ih;
      const g = svg("g", {}, el);
      for (const k of keys) {
        if (!b[k]) continue;
        const bh = (b[k] / max) * ih;
        y -= bh;
        svg("rect", { x: pad.l + i * bw + 1.5, y, width: Math.max(1, bw - 3), height: bh, rx: 2, fill: SEV[k], opacity: k === "info" ? 0.5 : 0.92 }, g);
      }
      const hit = svg("rect", { x: pad.l + i * bw, y: pad.t, width: bw, height: ih, fill: "transparent" }, g);
      hit.addEventListener("mousemove", ev => tip?.show(ev, `<b>${new Date(b.start).toLocaleString("en-GB", { weekday: "short", hour: "2-digit", minute: "2-digit" })}</b><br>${keys.slice().reverse().filter(k => b[k]).map(k => `<span class="muted">${k}</span> ${b[k]}`).join(" &nbsp;") || "no changes"}`));
      hit.addEventListener("mouseleave", () => tip?.hide());
    });
    const ticks = Math.min(6, buckets.length);
    for (let k = 0; k < ticks; k++) {
      const i = Math.round((k / Math.max(1, ticks - 1)) * (buckets.length - 1));
      svg("text", { x: pad.l + i * bw + bw / 2, y: h - 6, "text-anchor": "middle", class: "axis" }, el).textContent =
        new Date(buckets[i].start).toLocaleDateString("en-GB", { day: "2-digit", month: "short" }) + " " + new Date(buckets[i].start).toLocaleTimeString("en-GB", { hour: "2-digit" }) + "h";
    }
  }

  // ---------- wax seal ----------
  function seal(el, ok, label) {
    el.replaceChildren();
    el.setAttribute("viewBox", "0 0 200 200");
    const defs = svg("defs", {}, el);
    const id = "wax" + (++gid);
    const rg = svg("radialGradient", { id, cx: 0.36, cy: 0.3, r: 0.85 }, defs);
    const tones = ok ? ["#f7d27a", "#d79b34", "#7a4c10"] : ["#ff8fa3", "#d23a57", "#5c0f1f"];
    [[0, tones[0]], [0.55, tones[1]], [1, tones[2]]].forEach(([o, c]) => svg("stop", { offset: o, "stop-color": c }, rg));
    const c = 100;
    let d = "";
    for (let i = 0; i <= 48; i++) {
      const a = (i / 48) * TAU, r = 78 + (i % 2 ? 6 : 0) + Math.sin(i * 1.7) * 2;
      d += (i ? "L" : "M") + (c + r * Math.cos(a)).toFixed(1) + " " + (c + r * Math.sin(a)).toFixed(1);
    }
    svg("path", { d: d + "Z", fill: `url(#${id})` }, el).style.filter = `drop-shadow(0 10px 24px ${ok ? "rgba(232,176,74,.35)" : "rgba(255,77,109,.35)"})`;
    svg("circle", { cx: c, cy: c, r: 58, fill: "none", stroke: tones[2], "stroke-opacity": 0.45, "stroke-width": 2 }, el);
    const ring = svg("g", {}, el);
    const pathId = "ring" + (++gid);
    svg("path", { id: pathId, d: `M ${c - 66} ${c} a 66 66 0 1 1 132 0 a 66 66 0 1 1 -132 0`, fill: "none" }, defs);
    const text = svg("text", { fill: tones[2], "font-size": 10.5, "font-family": "Georgia, serif", "letter-spacing": 3.2, "font-weight": 700 }, ring);
    const tp = svg("textPath", { href: `#${pathId}` }, text);
    tp.textContent = label;
    if (ok) {
      svg("path", { d: "M74 102l18 18 36-40", fill: "none", stroke: "#3f2706", "stroke-width": 9, "stroke-linecap": "round", "stroke-linejoin": "round", opacity: 0.85 }, el);
    } else {
      svg("path", { d: "M100 42l-8 30 14 12-12 22 10 16-6 36", fill: "none", stroke: "#2a0610", "stroke-width": 4, "stroke-linejoin": "round", opacity: 0.85 }, el);
      svg("path", { d: "M78 80l44 44M122 80l-44 44", stroke: "#2a0610", "stroke-width": 9, "stroke-linecap": "round", opacity: 0.8 }, el);
    }
    if (!reduced()) {
      let a = 0, raf = 0;
      const spin = () => { a = (a + 0.08) % 360; ring.setAttribute("transform", `rotate(${a} ${c} ${c})`); raf = requestAnimationFrame(spin); };
      raf = requestAnimationFrame(spin);
      return () => cancelAnimationFrame(raf);
    }
    return () => {};
  }

  // ---------- chain ribbon ----------
  // The newest blocks in a row, with light pulses travelling along links.
  function ribbon(el, links, { onSelect, tip } = {}) {
    el.replaceChildren();
    const w = el.clientWidth || 900, h = el.clientHeight || 230;
    el.setAttribute("viewBox", `0 0 ${w} ${h}`);
    const defs = svg("defs", {}, el);
    const bw = 104, bh = 118, gap = 24;
    const n = Math.max(1, Math.min(links.length, Math.floor((w + gap) / (bw + gap))));
    const shown = links.slice(-n);
    const total = shown.length * bw + (shown.length - 1) * gap;
    const x0 = (w - total) / 2, y0 = (h - bh) / 2 - 6;
    const pulses = [];
    shown.forEach((l, i) => {
      const x = x0 + i * (bw + gap), col = colorOf(l);
      if (i > 0) {
        const lx = x - gap;
        svg("line", { x1: lx, x2: x, y1: y0 + bh / 2, y2: y0 + bh / 2, stroke: "#e8b04a", "stroke-opacity": 0.45, "stroke-width": 2, "stroke-dasharray": "3 3" }, el);
        pulses.push(svg("circle", { cx: lx, cy: y0 + bh / 2, r: 3, fill: "#f7d27a" }, el));
        pulses.at(-1).dataset.x = lx;
      }
      const g = svg("g", { class: "block-g" }, el);
      const fill = gradient(defs, [[0, col, 0.22], [1, col, 0.04]]);
      const face = svg("rect", { x, y: y0, width: bw, height: bh, rx: 14, fill, stroke: col, "stroke-opacity": 0.7, class: "face" }, g);
      if (i === shown.length - 1) face.style.filter = `drop-shadow(0 0 14px ${col})`;
      svg("rect", { x, y: y0, width: bw, height: 5, rx: 2, fill: col }, g);
      svg("text", { x: x + 12, y: y0 + 26, fill: "#ecebf5", "font-size": 15, "font-weight": 700, "font-family": "Georgia, serif" }, g).textContent = "#" + l.seq;
      svg("text", { x: x + bw - 12, y: y0 + 26, "text-anchor": "end", fill: col, "font-size": 9.5, "font-weight": 700, "letter-spacing": 1, "font-family": "Consolas, monospace" }, g).textContent = (l.kind === "change" ? l.severity : l.kind).toUpperCase();
      const label = l.kind === "change" ? l.path.split("/").pop() : l.kind === "seal" ? `${l.changes} sealed` : "baseline";
      svg("text", { x: x + 12, y: y0 + 54, fill: "#b9b5cf", "font-size": 11.5, "font-family": "Consolas, monospace" }, g).textContent = clip(label, 14);
      svg("text", { x: x + 12, y: y0 + 72, fill: "#7d7896", "font-size": 10, "font-family": "Consolas, monospace" }, g).textContent = l.change || new Date(l.time).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });
      svg("text", { x: x + 12, y: y0 + bh - 14, fill: "#f7d27a", "font-size": 10, "font-family": "Consolas, monospace" }, g).textContent = shortHash(l.hash);
      svg("text", { x: x + bw / 2, y: y0 + bh + 20, "text-anchor": "middle", fill: "#7d7896", "font-size": 9.5, "font-family": "Consolas, monospace" }, el).textContent = "prev " + l.prev.slice(0, 6);
      g.addEventListener("click", () => onSelect?.(l));
      g.addEventListener("mousemove", ev => tip?.show(ev, `<b>#${l.seq} ${l.kind}</b>${l.path ? `<br>${l.path}` : ""}<br><span class="muted">hash</span> <code>${l.hash.slice(0, 24)}…</code>`));
      g.addEventListener("mouseleave", () => tip?.hide());
    });
    if (reduced() || !pulses.length) {
      pulses.forEach(p => p.setAttribute("cx", +p.dataset.x + gap / 2));
      return () => {};
    }
    let raf = 0;
    const t0 = performance.now();
    const frame = t => {
      pulses.forEach((p, i) => {
        const f = (((t - t0) / 1400 + i * 0.13) % 1);
        p.setAttribute("cx", (+p.dataset.x + f * gap).toFixed(1));
        p.setAttribute("opacity", Math.sin(f * Math.PI).toFixed(2));
      });
      raf = requestAnimationFrame(frame);
    };
    raf = requestAnimationFrame(frame);
    return () => cancelAnimationFrame(raf);
  }

  // ---------- chain explorer ----------
  // Every record as a block in a snake layout. verify() sweeps the chain
  // block by block and marks the first broken link.
  class ChainView {
    constructor(el, { onSelect, tip } = {}) {
      this.el = el;
      this.onSelect = onSelect;
      this.tip = tip;
      this.links = [];
      this.marks = new Map();
    }

    set(links) { this.links = links; this.draw(); }

    add(link) { this.links.push(link); this.draw(true); }

    layout() {
      const w = this.el.clientWidth || 1100;
      const bw = 150, bh = 84, gx = 28, gy = 40;
      const cols = Math.max(1, Math.floor((w - 20 + gx) / (bw + gx)));
      const pos = this.links.map((_, i) => {
        const row = Math.floor(i / cols), k = i % cols;
        const col = row % 2 ? cols - 1 - k : k;
        return { x: 10 + col * (bw + gx), y: 10 + row * (bh + gy), row };
      });
      const rows = Math.ceil(this.links.length / cols);
      return { w, h: 20 + rows * (bh + gy) - gy, bw, bh, pos };
    }

    draw(appear) {
      const el = this.el;
      el.replaceChildren();
      const { w, h, bw, bh, pos } = this.layout();
      el.setAttribute("viewBox", `0 0 ${w} ${Math.max(h, 60)}`);
      el.style.height = Math.max(h, 60) + "px";
      const defs = svg("defs", {}, el);
      this.nodes = [];
      this.links.forEach((l, i) => {
        const p = pos[i];
        if (i > 0) {
          const q = pos[i - 1];
          const mark = this.marks.get(i);
          const broken = mark === "broken";
          let d;
          if (q.row === p.row) {
            const y = p.y + bh / 2;
            d = q.x < p.x ? `M${q.x + bw} ${y}L${p.x} ${y}` : `M${q.x} ${y}L${p.x + bw} ${y}`;
          } else {
            const x = q.x + bw / 2;
            d = `M${x} ${q.y + bh}L${x} ${p.y}`;
          }
          const ln = svg("path", { d, fill: "none", stroke: broken ? "#ff4d6d" : mark === "ok" ? "#34d399" : "#e8b04a", "stroke-opacity": broken ? 1 : 0.55, "stroke-width": broken ? 3 : 2, "stroke-dasharray": broken ? "2 6" : "4 3" }, el);
          if (broken) ln.style.filter = "drop-shadow(0 0 6px #ff4d6d)";
        }
      });
      this.links.forEach((l, i) => {
        const p = pos[i], col = colorOf(l), mark = this.marks.get(i);
        const g = svg("g", { class: "block-g" }, el);
        const stroke = mark === "broken" ? "#ff4d6d" : mark === "ok" ? "#34d399" : col;
        const face = svg("rect", { x: p.x, y: p.y, width: bw, height: bh, rx: 12, fill: gradient(defs, [[0, col, 0.2], [1, col, 0.03]]), stroke, "stroke-width": mark ? 2 : 1, "stroke-opacity": mark ? 1 : 0.6, class: "face" }, g);
        if (mark === "broken") face.style.filter = "drop-shadow(0 0 12px #ff4d6d)";
        svg("rect", { x: p.x, y: p.y, width: 4, height: bh, rx: 2, fill: col }, g);
        svg("text", { x: p.x + 14, y: p.y + 20, fill: "#ecebf5", "font-size": 13, "font-weight": 700, "font-family": "Georgia, serif" }, g).textContent = "#" + l.seq;
        svg("text", { x: p.x + bw - 10, y: p.y + 20, "text-anchor": "end", fill: col, "font-size": 9, "font-weight": 700, "letter-spacing": 0.8, "font-family": "Consolas, monospace" }, g).textContent = (l.kind === "change" ? l.change : l.kind).toUpperCase();
        const label = l.kind === "change" ? l.path : l.kind === "seal" ? `${l.changes} change${l.changes === 1 ? "" : "s"} sealed` : `baseline, ${l.changes} files`;
        svg("text", { x: p.x + 14, y: p.y + 42, fill: "#b9b5cf", "font-size": 10.5, "font-family": "Consolas, monospace" }, g).textContent = clip(label, 19);
        svg("text", { x: p.x + 14, y: p.y + 66, fill: mark === "broken" ? "#ff4d6d" : "#f7d27a", "font-size": 10, "font-family": "Consolas, monospace" }, g).textContent = shortHash(l.hash);
        if (mark === "ok") svg("path", { d: `M${p.x + bw - 24} ${p.y + 62}l4 4 8-9`, fill: "none", stroke: "#34d399", "stroke-width": 2, "stroke-linecap": "round" }, g);
        if (mark === "broken") svg("text", { x: p.x + bw - 14, y: p.y + 68, "text-anchor": "end", fill: "#ff4d6d", "font-size": 16, "font-weight": 700 }, g).textContent = "✕";
        g.addEventListener("click", () => this.onSelect?.(l));
        g.addEventListener("mousemove", ev => this.tip?.show(ev, `<b>#${l.seq} ${l.kind}</b>${l.path ? `<br>${l.path}` : ""}${l.severity ? `<br><span class="muted">severity</span> ${l.severity}` : ""}<br><span class="muted">prev</span> <code>${l.prev.slice(0, 16)}…</code><br><span class="muted">hash</span> <code>${l.hash.slice(0, 16)}…</code>`));
        g.addEventListener("mouseleave", () => this.tip?.hide());
        if (appear && i === this.links.length - 1 && !reduced()) g.animate([{ opacity: 0, transform: "translateY(-10px)" }, { opacity: 1, transform: "none" }], { duration: 500, easing: "cubic-bezier(.2,.8,.2,1)" });
        this.nodes.push(g);
      });
    }

    // verify animates a sweep up to the result; brokenSeq marks the break.
    verify(brokenSeq, done) {
      this.marks.clear();
      const n = this.links.length;
      const stop = brokenSeq == null ? n : this.links.findIndex(l => l.seq >= brokenSeq);
      const end = stop < 0 ? n : stop;
      const finish = () => {
        for (let i = 0; i < end; i++) this.marks.set(i, "ok");
        if (brokenSeq != null && end < n) this.marks.set(end, "broken");
        this.draw();
        done?.();
      };
      if (reduced()) return finish();
      let i = 0;
      const step = Math.max(1, Math.ceil(n / 60));
      const tick = () => {
        for (let k = 0; k < step && i < end; k++, i++) this.marks.set(i, "ok");
        this.draw();
        if (i < end) setTimeout(tick, 16);
        else finish();
      };
      tick();
    }
  }

  // ---------- sunburst ----------
  function sunburst(el, tree, { tip, onSelect } = {}) {
    el.replaceChildren();
    const w = el.clientWidth || 600, h = el.clientHeight || 560;
    el.setAttribute("viewBox", `0 0 ${w} ${h}`);
    const cx = w / 2, cy = h / 2, R = Math.min(w, h) / 2 - 10;
    const depthOf = n => (n.children?.length ? 1 + Math.max(...n.children.map(depthOf)) : 0);
    const levels = Math.max(1, depthOf(tree));
    const r0 = R * 0.2, ring = (R - r0) / levels;
    const weight = n => Math.max(1, n.files);
    const arc = (a0, a1, ri, ro) => {
      const large = a1 - a0 > Math.PI ? 1 : 0;
      const p = (r, a) => `${(cx + r * Math.cos(a)).toFixed(2)} ${(cy + r * Math.sin(a)).toFixed(2)}`;
      return `M${p(ri, a0)}L${p(ro, a0)}A${ro} ${ro} 0 ${large} 1 ${p(ro, a1)}L${p(ri, a1)}A${ri} ${ri} 0 ${large} 0 ${p(ri, a0)}Z`;
    };
    const g = svg("g", {}, el);
    const draw = (n, a0, a1, depth) => {
      if (depth > 0) {
        const col = n.worst ? SEV[n.worst] : "#8b7bff";
        const ri = r0 + (depth - 1) * ring, ro = ri + ring - 1.5;
        const p = svg("path", { d: arc(a0, a1 - 0.004, ri, ro), fill: col, "fill-opacity": n.worst ? 0.85 : 0.13 + 0.05 * (levels - depth), stroke: "#07060d", "stroke-width": 1 }, g);
        if (n.worst === "critical") p.style.filter = "drop-shadow(0 0 6px #ff4d6d)";
        p.style.cursor = "pointer";
        p.addEventListener("mousemove", ev => tip?.show(ev, `<b>${n.path || "/"}</b><br><span class="muted">files</span> ${n.files} &nbsp;<span class="muted">changes</span> ${n.changes}${n.worst ? ` &nbsp;<span class="muted">worst</span> ${n.worst}` : ""}`));
        p.addEventListener("mouseleave", () => tip?.hide());
        p.addEventListener("click", () => onSelect?.(n));
        if (a1 - a0 > 0.22 && ring > 26) {
          const am = (a0 + a1) / 2, rm = ri + ring / 2;
          const t = svg("text", { x: cx + rm * Math.cos(am), y: cy + rm * Math.sin(am) + 3.5, "text-anchor": "middle", fill: n.worst ? "#16101a" : "#b9b5cf", "font-size": 10, "font-family": "Consolas, monospace", "pointer-events": "none" }, g);
          t.textContent = clip(n.name, Math.max(4, Math.floor(((a1 - a0) * rm) / 7)));
        }
      }
      const kids = n.children || [];
      const total = kids.reduce((a, k) => a + weight(k), 0) || 1;
      let a = a0;
      for (const k of kids) {
        const span = ((a1 - a0) * weight(k)) / total;
        draw(k, a, a + span, depth + 1);
        a += span;
      }
    };
    draw(tree, -Math.PI / 2, (3 * Math.PI) / 2, 0);
    svg("circle", { cx, cy, r: r0 - 4, fill: "#12101d", stroke: "rgba(232,176,74,.4)" }, el);
    svg("text", { x: cx, y: cy - 2, "text-anchor": "middle", fill: "#ecebf5", "font-size": 22, "font-family": "Georgia, serif", "font-weight": 700 }, el).textContent = tree.files.toLocaleString("en-US");
    svg("text", { x: cx, y: cy + 16, "text-anchor": "middle", fill: "#7d7896", "font-size": 9.5, "letter-spacing": 2 }, el).textContent = "FILES";
    if (!reduced()) {
      g.style.transformOrigin = `${cx}px ${cy}px`;
      g.animate([{ opacity: 0, transform: "scale(.92)" }, { opacity: 1, transform: "none" }], { duration: 700, easing: "cubic-bezier(.2,.8,.2,1)" });
    }
  }

  return { SEV, sparkline, timeline, seal, ribbon, ChainView, sunburst, shortHash };
})();
