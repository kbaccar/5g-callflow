/* ===== UI ===== */
"use strict";
(function () {
  const $ = (s, r = document) => r.querySelector(s);
  const el = (tag, attrs = {}, ...kids) => { const e = document.createElement(tag); for (const [k, v] of Object.entries(attrs)) { if (k === "class") e.className = v; else if (k === "text") e.textContent = v; else if (k.startsWith("on")) e.addEventListener(k.slice(2), v); else if (v !== undefined && v !== null && v !== false) e.setAttribute(k, v === true ? "" : v); } for (const k of kids.flat()) if (k != null) e.append(k.nodeType ? k : document.createTextNode(k)); return e; };
  const SVGNS = "http://www.w3.org/2000/svg";
  const sv = (tag, attrs = {}, ...kids) => { const e = document.createElementNS(SVGNS, tag); for (const [k, v] of Object.entries(attrs)) if (v !== undefined && v !== null) e.setAttribute(k, v); for (const k of kids.flat()) if (k != null) e.append(k.nodeType ? k : document.createTextNode(k)); return e; };
  const reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  const PROTO_VAR = { RRC: "--rrc", NGAP: "--ngap", NAS: "--nas", SBI: "--sbi", PFCP: "--pfcp", XnAP: "--xnap", MAP: "--map", NTN: "--ntn", "GTP-U": "--gtp", CBC: "--cbc", SIP: "--sip", Diameter: "--map", GTPv2: "--map", S1AP: "--map" };
  const PROTO_DESC = { RRC: "NR RRC (air)", NGAP: "NGAP (N2)", SBI: "HTTP/2 SBI", PFCP: "PFCP (N4)", XnAP: "XnAP", NTN: "NTN-specific", SIP: "SIP (IMS)", MAP: "Legacy (MAP, Diameter, GTPv2, S1AP)", "GTP-U": "GTP-U", NAS: "NAS / local", CBC: "CBC" };
  const cssv = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  const pcolor = (p) => `var(${PROTO_VAR[p] || "--muted"})`;

  const NODES = {
    UE: { x: 70, y: 250, label: "UE", sub: "User equipment" },
    SAT: { x: 175, y: 66, label: "Satellite", sub: "LEO, transparent" },
    SAT2: { x: 390, y: 66, label: "Next satellite", sub: "after switch" },
    gNB: { x: 270, y: 250, label: "gNB", sub: "source / serving" },
    gNBT: { x: 270, y: 425, label: "Target gNB", sub: "neighbour" },
    eNB: { x: 270, y: 425, label: "eNB", sub: "LTE" },
    NSSF: { x: 290, y: 80, label: "NSSF", sub: "slice selection" },
    NRF: { x: 565, y: 165, label: "NRF", sub: "NF repository" },
    AMF: { x: 470, y: 250, label: "AMF", sub: "access & mobility" },
    AUSF: { x: 470, y: 80, label: "AUSF", sub: "authentication" },
    LMF: { x: 470, y: 425, label: "LMF", sub: "location" },
    MME: { x: 470, y: 425, label: "MME", sub: "EPC mobility" },
    SGW: { x: 560, y: 515, label: "SGW", sub: "serving gateway" },
    UDM: { x: 665, y: 80, label: "UDM", sub: "subscriber data" },
    SMF: { x: 665, y: 250, label: "SMF", sub: "session mgmt" },
    GMLC: { x: 665, y: 340, label: "GMLC", sub: "LCS gateway" },
    UPF: { x: 665, y: 425, label: "UPF", sub: "user plane" },
    PCF: { x: 860, y: 80, label: "PCF", sub: "policy" },
    SMSF: { x: 860, y: 250, label: "SMSF", sub: "SMS function" },
    SMSC: { x: 980, y: 165, label: "SMS-SC", sub: "GMSC / IWMSC" },
    CBCF: { x: 860, y: 425, label: "CBCF", sub: "cell broadcast" },
    CBE: { x: 980, y: 340, label: "CBE", sub: "alert originator" },
    PCSCF: { x: 860, y: 425, label: "P-CSCF", sub: "IMS proxy" },
    ICSCF: { x: 1055, y: 250, label: "I-CSCF", sub: "IMS interrogating" },
    SCSCF: { x: 1055, y: 425, label: "S-CSCF", sub: "IMS serving" },
    HSS: { x: 1055, y: 80, label: "HSS", sub: "IMS subscriber" },
    REMOTE: { x: 1250, y: 425, label: "Remote party", sub: "terminating network" },
  };
  const ORDER = ["UE", "SAT", "SAT2", "gNB", "gNBT", "eNB", "NSSF", "AMF", "MME", "SGW", "NRF", "AUSF", "UDM", "PCF", "SMF", "UPF", "SMSF", "SMSC", "LMF", "GMLC", "CBCF", "CBE", "PCSCF", "ICSCF", "SCSCF", "HSS", "REMOTE"];
  const PROCS = FLOWS;
  const S = { proc: null, steps: [], idx: 0, playing: false, speed: 1, view: "topo", ntn: false, orbit: "leo600", timer: null, anim: null, pin: null, page: "proc" };
  try { const v = localStorage.getItem("cf.view"); if (v) S.view = v; } catch (e) { /* storage blocked */ }

  // ---------- building steps ----------
  const DT = { Uu: 4, N2: 1, "Xn-C": 1, N4: 1, local: 0 };
  const ORBITS = { leo600: { h: 600, name: "LEO 600 km" }, leo1200: { h: 1200, name: "LEO 1200 km" }, meo: { h: 10000, name: "MEO 10 000 km" }, geo: { h: 35786, name: "GEO 35 786 km" } };
  const RE = 6371, C = 299792.458;
  const slant = (h, eDeg) => { const e = (eDeg * Math.PI) / 180; return Math.sqrt((RE + h) ** 2 - (RE * Math.cos(e)) ** 2) - RE * Math.sin(e); };
  function uuOneWay() { const h = ORBITS[S.orbit].h; return ((slant(h, 40) + slant(h, 25)) / C) * 1000; }
  const cache = {};
  function buildSteps(proc, ntn) {
    const key = proc.id + (ntn ? ":ntn" : "");
    if (cache[key]) return cache[key];
    let raw = proc.steps();
    if (ntn) { const ex = proc.extra || []; ex.slice().reverse().forEach((x) => raw.splice(x.after + 1, 0, x.step)); }
    if (!ntn && !proc.ntnFlow) raw = raw.filter((s) => !s.ntnOnly);
    const steps = raw.map((s, i) => { const enc = s.enc(); return Object.assign({}, s, { n: i + 1, enc }); });
    cache[key] = steps;
    return steps;
  }
  function timing(steps) {
    let t = 0; const ow = uuOneWay();
    return steps.map((s) => { const air = s.i === "Uu" || s.i === "Uu via satellite"; const dt = air ? (S.ntn || S.proc.ntnFlow ? ow : DT.Uu) : s.p === "SBI" ? 2 : DT[s.i] !== undefined ? DT[s.i] : 1; t += dt; return { dt, t }; });
  }
  const isNtn = () => S.ntn || (S.proc && S.proc.ntnFlow);

  // ---------- nav ----------
  function renderNav() {
    const nav = $("#nav"); nav.textContent = "";
    const groups = {};
    PROCS.forEach((p) => { (groups[p.group] = groups[p.group] || []).push(p); });
    let gi = 0;
    for (const [g, ps] of Object.entries(groups)) {
      gi++;
      const box = el("div", { class: "grp" }, el("h3", {}, el("span", { class: "no", text: gi + "" }), g));
      ps.forEach((p, i) => { p.no = gi + "." + (i + 1); box.append(el("a", { href: "#" + p.id, "data-id": p.id }, el("span", { class: "no", text: p.no }), el("span", { class: "tt" }, p.title, el("small", { text: p.short })))); });
      if (g.startsWith("NTN")) box.append(el("a", { href: "#ntn-features", "data-id": "ntn-features", class: "ntn-link" }, el("span", { class: "no", text: gi + "." + (ps.length + 1) }), el("span", { class: "tt" }, "NTN features overview", el("small", { text: "Rel-17 / Rel-18 additions, delay and Doppler calculator" }))));
      nav.append(box);
    }
    const sel = $("#procsel"); sel.textContent = "";
    for (const [g, ps] of Object.entries(groups)) { const og = el("optgroup", { label: g }); ps.forEach((p) => og.append(el("option", { value: p.id, text: p.title }))); if (g.startsWith("NTN")) og.append(el("option", { value: "ntn-features", text: "NTN features overview" })); sel.append(og); }
    sel.addEventListener("change", () => { location.hash = sel.value; });
  }
  function markNav(id) { document.querySelectorAll("#nav a").forEach((a) => a.setAttribute("aria-current", a.dataset.id === id ? "page" : "false")); $("#procsel").value = id; }

  // ---------- routing ----------
  function route() {
    const id = (location.hash || "").slice(1) || "registration";
    if (id === "ntn-features") { showNtnPage(); markNav(id); return; }
    const p = PROCS.find((x) => x.id === id) || PROCS[0];
    openProc(p);
    markNav(p.id);
  }
  function openProc(p) {
    stop(); S.page = "proc"; S.proc = p; S.idx = 0; S.pin = null;
    $("#procview").hidden = false; $("#ntnview").hidden = true; $("#inspector").hidden = false; $(".shell").classList.remove("wide");
    S.steps = buildSteps(p, isNtn());
    renderHead(); renderAll();
  }
  function rebuild() { const cur = S.steps[S.idx]; S.steps = buildSteps(S.proc, isNtn()); const k = cur ? S.steps.findIndex((s) => s.m === cur.m && s.f === cur.f) : 0; S.idx = Math.max(0, k); renderAll(); }

  function renderHead() {
    const p = S.proc; const h = $("#prochead"); h.textContent = "";
    h.append(el("div", { class: "eyebrow" }, el("span", { text: p.group }), el("span", { class: "spec", text: p.ref })), el("h2", {}, el("span", { class: "no", text: p.no || "" }), p.title), el("p", { text: p.summary }));
    if (p.guess) h.append(el("div", { class: "note-box" }, el("b", { text: "Note: " }), p.guess));
    const sw = $("#ntnSwitch"); const lab = sw.closest(".switch");
    sw.checked = isNtn(); sw.disabled = !!p.ntnFlow; lab.classList.toggle("on", isNtn());
    lab.title = p.ntnFlow ? "This procedure is satellite-specific" : "Overlay NTN additions on this procedure";
  }

  // ---------- views ----------
  function renderAll() {
    document.querySelectorAll(".tabs button").forEach((b) => b.setAttribute("aria-selected", b.dataset.view === S.view));
    $("#seqPng").hidden = S.view !== "seq";
    $("#topo").hidden = S.view !== "topo"; $("#seq").hidden = S.view !== "seq"; $("#packets").hidden = S.view !== "packets";
    if (S.view === "topo") renderTopo(); else if (S.view === "seq") renderSeq(); else renderPackets();
    renderCaption(); renderInspector(); updateCounter();
  }
  function participants() {
    const set = new Set(); S.steps.forEach((s) => { set.add(s.f); set.add(s.t); });
    if (isNtn() && set.has("UE") && (set.has("gNB") || set.has("gNBT"))) set.add("SAT");
    return ORDER.filter((n) => set.has(n));
  }
  // Satellite illustration: cylindrical bus with a reflector at one end, two solar wings.
  // Fits x -52..52, y -18..18 around the node centre.
  let satN = 0;
  function satIcon(active) {
    const id = "sat" + (satN++);
    const grad = (gid, a, b, x2 = 1, y2 = 1) => sv("linearGradient", { id: gid, x1: 0, y1: 0, x2, y2 }, sv("stop", { offset: 0, "stop-color": a }), sv("stop", { offset: 1, "stop-color": b }));
    const g = sv("g", { "stroke-linejoin": "round" },
      sv("defs", {}, grad(id + "p", "#62c8e8", "#0d5a94"), grad(id + "d", "#efd99a", "#c4922f", 1, 0), grad(id + "b", "#ffffff", "#c9cdd1", 0, 1)));
    const wings = sv("g", { transform: "skewY(-10)" });
    [-1, 1].forEach((d) => {
      const x0 = d < 0 ? -52 : 15, w = 37;
      wings.append(sv("line", { x1: d * 8, y1: 0, x2: d * 15, y2: 0, stroke: "#8a96a2", "stroke-width": 1.6 }));
      wings.append(sv("rect", { x: x0, y: -7.5, width: w, height: 15, fill: `url(#${id}p)`, stroke: "#0b4a7a", "stroke-width": 0.8 }));
      for (let i = 1; i < 6; i++) wings.append(sv("line", { x1: x0 + (w * i) / 6, y1: -7.5, x2: x0 + (w * i) / 6, y2: 7.5, stroke: "#c4ecf8", "stroke-width": 0.5, "stroke-opacity": 0.75 }));
      wings.append(sv("line", { x1: x0, y1: 0, x2: x0 + w, y2: 0, stroke: "#c4ecf8", "stroke-width": 0.5, "stroke-opacity": 0.75 }));
      wings.append(sv("path", { d: `M${x0 + 2} -6 L${x0 + 10} -6 L${x0 + 4} 6 L${x0 + 2} 6 Z`, fill: "#fff", "fill-opacity": 0.22 }));
    });
    const sw = active ? 1.6 : 0.8, edge = active ? pcolor("NTN") : "#6f7f8e";
    const bus = sv("g", { transform: "rotate(35)" },
      sv("path", { d: "M9 -6.5 L15.5 -4 L15.5 4 L9 6.5 Z", fill: "#6d86a0", stroke: edge, "stroke-width": sw }),
      sv("rect", { x: -9, y: -7, width: 18, height: 14, rx: 1.5, fill: `url(#${id}b)`, stroke: edge, "stroke-width": sw }),
      sv("line", { x1: -3, y1: -7, x2: -3, y2: 7, stroke: "#5f7d9c", "stroke-width": 1.4 }),
      sv("line", { x1: 5, y1: -7, x2: 5, y2: 7, stroke: "#5f7d9c", "stroke-width": 1.4 }),
      sv("rect", { x: 0, y: -3.5, width: 3, height: 2, fill: "#4e6a86" }),
      sv("rect", { x: -12, y: -5.5, width: 3, height: 11, fill: "#8e979f", stroke: edge, "stroke-width": 0.6 }),
      sv("ellipse", { cx: -15, cy: 0, rx: 4, ry: 10, fill: `url(#${id}d)`, stroke: "#a3761f", "stroke-width": sw }),
      sv("path", { d: "M-15 -9.5 L-21.5 0 L-15 9.5 M-11.2 0 L-21.5 0", fill: "none", stroke: "#9b6f1c", "stroke-width": 0.8 }),
      sv("circle", { cx: -21.5, cy: 0, r: 1.6, fill: "#9b6f1c" }));
    g.append(wings, bus);
    return g;
  }
  // ----- geometry shared by the component diagram -----
  const isSat = (n) => n === "SAT" || n === "SAT2";
  function nodeRect(n, pad = 0) { const N = NODES[n]; if (isSat(n)) return { x0: N.x - 62 - pad, y0: N.y - 16 - pad, x1: N.x + 62 + pad, y1: N.y + 52 + pad }; return { x0: N.x - 56 - pad, y0: N.y - 23 - pad, x1: N.x + 56 + pad, y1: N.y + 23 + pad }; }
  const inR = (p, r) => p.x > r.x0 && p.x < r.x1 && p.y > r.y0 && p.y < r.y1;
  const hitR = (a, b) => a.x0 < b.x1 && a.x1 > b.x0 && a.y0 < b.y1 && a.y1 > b.y0;
  // which nodes a message visibly travels through
  function hops(s) {
    const a = s.f, b = s.t;
    if (a === b) return [a];
    if ((s.p === "SIP" || s.p === "GTP-U") && (a === "UE" || b === "UE")) { const o = a === "UE" ? b : a; const h = ["UE", "gNB", "UPF", o]; return a === "UE" ? h : h.reverse(); }
    if (a === "UE" && b === "MME") return ["UE", "eNB", "MME"];
    if (isNtn() && !isSat(a) && !isSat(b) && ((a === "UE" && /^gNB/.test(b)) || (b === "UE" && /^gNB/.test(a)))) return [a, "SAT", b];
    return [a, b];
  }
  const HOPLBL = { "UE|gNB": ["Uu", "RRC"], "UPF|gNB": ["N3", "GTP-U"], "PCSCF|UPF": ["N6", "SIP"], "REMOTE|UPF": ["N6", "GTP-U"], "SAT|UE": ["service link", "NTN"], "SAT|gNB": ["feeder link", "NTN"], "SAT|gNBT": ["feeder link", "NTN"], "UE|eNB": ["LTE-Uu", "RRC"], "MME|eNB": ["S1-MME", "S1AP"] };
  function routeSeg(u, v, obs) {
    const A = NODES[u], B = NODES[v]; const dx = B.x - A.x, dy = B.y - A.y, len = Math.hypot(dx, dy) || 1; const nx = -dy / len, ny = dx / len;
    let best = null;
    for (const off of [0, 46, -46, 92, -92, 140, -140, 200, -200]) {
      const C = { x: (A.x + B.x) / 2 + nx * off, y: (A.y + B.y) / 2 + ny * off };
      const pts = []; for (let i = 0; i <= 60; i++) { const t = i / 60, m = 1 - t; pts.push({ x: m * m * A.x + 2 * m * t * C.x + t * t * B.x, y: m * m * A.y + 2 * m * t * C.y + t * t * B.y }); }
      let hits = 0; for (const p of pts) for (const r of obs) if (inR(p, r)) hits++;
      if (!best || hits < best.hits) best = { hits, pts };
      if (!hits) break;
    }
    const clip = (n) => (isSat(n) ? { x0: NODES[n].x - 40, y0: NODES[n].y - 14, x1: NODES[n].x + 40, y1: NODES[n].y + 14 } : nodeRect(n));
    const ra = clip(u), rb = clip(v);
    const out = best.pts.filter((p) => !inR(p, ra) && !inR(p, rb));
    return out.length > 1 ? out : [A, B];
  }
  function polyAt(pts) {
    const seg = []; let tot = 0; for (let i = 0; i < pts.length - 1; i++) { const l = Math.hypot(pts[i + 1].x - pts[i].x, pts[i + 1].y - pts[i].y); seg.push(l); tot += l; }
    const at = (k) => { let d = k * tot; for (let i = 0; i < seg.length; i++) { if (d <= seg[i] || i === seg.length - 1) { const f = seg[i] ? Math.min(1, d / seg[i]) : 1; return { x: pts[i].x + (pts[i + 1].x - pts[i].x) * f, y: pts[i].y + (pts[i + 1].y - pts[i].y) * f }; } d -= seg[i]; } return pts[0]; };
    return { at, tot };
  }
  const dPath = (pts) => "M" + pts.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" L");

  // Topology
  function renderTopo() {
    const box = $("#topo .scroll"); box.textContent = "";
    const parts = participants();
    const rects = parts.map((n) => nodeRect(n));
    let x0 = Math.min(...rects.map((r) => r.x0)) - 24, x1 = Math.max(...rects.map((r) => r.x1)) + 24, y0 = Math.min(...rects.map((r) => r.y0)) - 40, y1 = Math.max(...rects.map((r) => r.y1)) + 40;
    if (x1 - x0 < 640) { const c = (x0 + x1) / 2; x0 = c - 320; x1 = c + 320; }
    if (y1 - y0 < 300) { const c = (y0 + y1) / 2; y0 = c - 150; y1 = c + 150; }
    // segments (deduplicated node pairs), routed around other boxes
    const obsFor = (u, v) => parts.filter((n) => n !== u && n !== v).map((n) => nodeRect(n, 10));
    const segs = new Map();
    S.steps.forEach((s, i) => {
      const hs = hops(s);
      for (let k = 0; k < hs.length - 1; k++) {
        const u = hs[k], v = hs[k + 1]; const key = [u, v].sort().join("|");
        if (segs.has(key)) continue;
        const hl = HOPLBL[key];
        const direct = hs.length === 2;
        const lbl = direct ? (s.i === "local" ? "" : s.i) : hl ? hl[0] : "";
        segs.set(key, { key, from: u, to: v, pts: routeSeg(u, v, obsFor(u, v)), p: direct ? s.p : hl ? hl[1] : s.p, lbl, first: i });
      }
    });
    for (const e of segs.values()) for (const p of e.pts) { x0 = Math.min(x0, p.x - 24); x1 = Math.max(x1, p.x + 24); y0 = Math.min(y0, p.y - 24); y1 = Math.max(y1, p.y + 24); }
    const vb = { x0, y0, x1, y1 };
    const svg = sv("svg", { viewBox: `${x0} ${y0} ${x1 - x0} ${y1 - y0}`, role: "img", "aria-label": `Component diagram for ${S.proc.title}` });
    svg.append(sv("defs", {}, sv("filter", { id: "glow", x: "-50%", y: "-50%", width: "200%", height: "200%" }, sv("feGaussianBlur", { stdDeviation: "3" }))));
    const gEdges = sv("g"), gPkt = sv("g", { id: "pkt" }), gNodes = sv("g"), gLabels = sv("g"), gMsg = sv("g", { id: "msg" });
    if (isNtn() && parts.includes("SAT") && parts.includes("UE")) { const sat = NODES.SAT, ue = NODES.UE; gEdges.append(sv("path", { d: `M${sat.x},${sat.y + 18} L${ue.x - 60},${ue.y + 34} L${ue.x + 60},${ue.y + 34} Z`, fill: pcolor("NTN"), "fill-opacity": "0.07", stroke: "none" })); }
    const used = new Set(); S.steps.slice(0, S.idx + 1).forEach((s) => { const hs = hops(s); for (let k = 0; k < hs.length - 1; k++) used.add([hs[k], hs[k + 1]].sort().join("|")); });
    for (const e of segs.values()) gEdges.append(sv("path", { d: dPath(e.pts), fill: "none", stroke: pcolor(e.p), "stroke-width": "2", "stroke-opacity": used.has(e.key) ? "0.75" : "0.22", "stroke-dasharray": e.p === "SBI" ? "6 4" : ["MAP", "CBC", "NTN", "Diameter", "GTPv2", "S1AP"].includes(e.p) ? "2 4" : null }));
    // interface labels: placed where they hit no box and no other label
    const blockers = parts.map((n) => nodeRect(n, 4)); const placed = [];
    for (const e of segs.values()) {
      if (!e.lbl) continue;
      const w = e.lbl.length * 6.4 + 12, h = 18; const pa = polyAt(e.pts); let spot = null;
      for (const t of [0.5, 0.38, 0.62, 0.26, 0.74, 0.15, 0.85]) { const p = pa.at(t); const r = { x0: p.x - w / 2, y0: p.y - h / 2, x1: p.x + w / 2, y1: p.y + h / 2 }; if (!blockers.some((b) => hitR(r, b)) && !placed.some((b) => hitR(r, b))) { spot = { p, r }; break; } }
      if (!spot) continue;
      placed.push(spot.r);
      gLabels.append(sv("g", { transform: `translate(${spot.p.x},${spot.p.y})`, opacity: used.has(e.key) ? 1 : 0.55 }, sv("rect", { x: -w / 2, y: -9, width: w, height: 18, rx: 1, fill: "var(--panel)", stroke: pcolor(e.p), "stroke-width": "1" }), sv("text", { x: 0, y: 4, "text-anchor": "middle", "font-size": "10.5", class: "svg-txt svg-mono" }, e.lbl)));
    }
    // nodes
    const cur = S.steps[S.idx];
    parts.forEach((n) => {
      const N = NODES[n]; const active = cur && (cur.f === n || cur.t === n);
      const g = sv("g", { transform: `translate(${N.x},${N.y})`, "data-node": n });
      if (isSat(n)) {
        g.append(satIcon(active),
          sv("rect", { x: -60, y: 21, width: 120, height: 30, rx: 4, fill: "var(--panel)" }),
          sv("text", { x: 0, y: 34, "text-anchor": "middle", "font-size": "12.5", "font-weight": "600", class: "svg-txt" }, n === "SAT" ? ORBITS[S.orbit].name : "Next satellite"), sv("text", { x: 0, y: 48, "text-anchor": "middle", "font-size": "10.5", class: "svg-txt svg-muted" }, n === "SAT" ? "transparent payload" : "after switch"));
      } else {
        const label = n === "gNB" && isNtn() ? "gNB + NTN GW" : N.label;
        g.append(sv("rect", { x: -56, y: -23, width: 112, height: 46, rx: n === "UE" ? 6 : 1, fill: "var(--panel)", stroke: active ? "var(--accent)" : "var(--line)", "stroke-width": active ? 2.5 : 1.2 }), sv("text", { x: 0, y: -2, "text-anchor": "middle", "font-size": "14", "font-weight": "600", class: "svg-txt" }, label), sv("text", { x: 0, y: 14, "text-anchor": "middle", "font-size": "10.5", class: "svg-txt svg-muted" }, N.sub));
      }
      gNodes.append(g);
    });
    // packet layer sits under the boxes so moving dots never cover node text; labels sit on top
    svg.append(gEdges, gPkt, gNodes, gLabels, gMsg);
    box.append(svg);
    S.topo = { segs, blockers, placed, vb };
    animateStep();
  }
  function stepPath(s) {
    const hs = hops(s); let pts = [];
    for (let k = 0; k < hs.length - 1; k++) { const e = S.topo.segs.get([hs[k], hs[k + 1]].sort().join("|")); if (!e) continue; const p = e.from === hs[k] ? e.pts : e.pts.slice().reverse(); pts = pts.concat(p); }
    return pts;
  }
  function placePill(s, pts, w) {
    const h = 24; const T = S.topo; const cands = [];
    if (s.f === s.t) { const N = NODES[s.f]; const r = nodeRect(s.f); cands.push({ x: N.x, y: r.y0 - 18 }, { x: N.x, y: r.y1 + 18 }, { x: r.x1 + w / 2 + 10, y: N.y }, { x: r.x0 - w / 2 - 10, y: N.y }); }
    else { const pa = polyAt(pts); for (const t of [0.5, 0.36, 0.64, 0.22, 0.78]) { const p = pa.at(t); for (const dy of [-22, 22, -42, 42, -62, 62]) cands.push({ x: p.x, y: p.y + dy }); } }
    for (const c of cands) {
      c.x = Math.max(T.vb.x0 + w / 2 + 4, Math.min(T.vb.x1 - w / 2 - 4, c.x)); c.y = Math.max(T.vb.y0 + h / 2 + 2, Math.min(T.vb.y1 - h / 2 - 2, c.y));
      const r = { x0: c.x - w / 2, y0: c.y - h / 2, x1: c.x + w / 2, y1: c.y + h / 2 };
      if (!T.blockers.some((b) => hitR(r, b)) && !T.placed.some((b) => hitR(r, b))) return c;
    }
    return { x: (T.vb.x0 + T.vb.x1) / 2, y: T.vb.y0 + 16 };
  }
  function animateStep() {
    if (S.view !== "topo" || !S.topo) return;
    const g = $("#pkt"), gm = $("#msg"); if (!g) return; g.textContent = ""; gm.textContent = "";
    cancelAnimationFrame(S.anim);
    const s = S.steps[S.idx]; if (!s) return;
    const col = pcolor(s.p);
    const lab = pill(s.m, 0, 0, col);
    if (s.f === s.t) {
      const N = NODES[s.f]; const ring = sv("circle", { cx: N.x, cy: N.y, r: 34, fill: "none", stroke: col, "stroke-width": 3 }); g.append(ring);
      const c = placePill(s, null, lab._w); lab.setAttribute("transform", `translate(${c.x},${c.y})`); gm.append(lab);
      if (reduced) return; const t0 = performance.now();
      const tick = (t) => { const k = ((t - t0) / (1100 / S.speed)) % 1; ring.setAttribute("r", 34 + k * 26); ring.setAttribute("stroke-opacity", 1 - k); S.anim = requestAnimationFrame(tick); };
      S.anim = requestAnimationFrame(tick); return;
    }
    const pts = stepPath(s); if (pts.length < 2) return;
    const pa = polyAt(pts);
    const trail = sv("path", { d: dPath(pts), fill: "none", stroke: col, "stroke-width": 4, "stroke-linecap": "round", "stroke-dasharray": `0 ${pa.tot}` });
    const dot = sv("circle", { r: 7, fill: col, filter: "url(#glow)" }); const dot2 = sv("circle", { r: 5, fill: col });
    g.append(trail, dot, dot2);
    const c = placePill(s, pts, lab._w); lab.setAttribute("transform", `translate(${c.x},${c.y})`); gm.append(lab);
    const place = (k) => { const p = pa.at(k); dot.setAttribute("cx", p.x); dot.setAttribute("cy", p.y); dot2.setAttribute("cx", p.x); dot2.setAttribute("cy", p.y); trail.setAttribute("stroke-dasharray", `${k * pa.tot} ${pa.tot}`); };
    if (reduced) { place(1); return; }
    const dur = (1000 / S.speed) * Math.max(1, pts.length / 60); const t0 = performance.now();
    const tick = (t) => { const k = Math.min(1, (t - t0) / dur); place(1 - (1 - k) * (1 - k)); if (k < 1) S.anim = requestAnimationFrame(tick); };
    place(0); S.anim = requestAnimationFrame(tick);
  }
  function pill(text, x, y, col) {
    const t = text.length > 46 ? text.slice(0, 45) + "…" : text; const w = t.length * 6.3 + 16;
    const g = sv("g", { transform: `translate(${x},${y})`, "pointer-events": "none" }, sv("rect", { x: -w / 2, y: -12, width: w, height: 24, rx: 1, fill: "var(--panel)", stroke: col, "stroke-width": 1.5 }), sv("text", { x: 0, y: 4, "text-anchor": "middle", "font-size": "11.5", "font-weight": "600", class: "svg-txt" }, t));
    g._w = w; return g;
  }

  // Sequence diagram
  function renderSeq() {
    const box = $("#seq .scroll"); box.textContent = "";
    const parts = participants().filter((n) => !isSat(n) || S.steps.some((s) => s.f === n || s.t === n));
    const colW = 140, padL = 54, head = 58, rowH = 44;
    const W = padL + parts.length * colW + 40, H = head + S.steps.length * rowH + 24;
    const X = (n) => padL + parts.indexOf(n) * colW + colW / 2;
    const svg = sv("svg", { width: W, height: H, viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": `Sequence diagram for ${S.proc.title}` });
    const defs = sv("defs");
    Object.keys(PROTO_VAR).forEach((p) => defs.append(sv("marker", { id: "ah-" + p.replace(/\W/g, ""), viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: "auto-start-reverse" }, sv("path", { d: "M0,0 L10,5 L0,10 z", fill: pcolor(p) }))));
    svg.append(defs);
    const tm = timing(S.steps);
    const rowY = (i) => head + i * rowH + rowH / 2 + 6;
    const fillOf = (s, i) => (i === S.idx ? "var(--sel)" : s.ntnOnly ? "var(--ntn-soft)" : "var(--panel)");
    // 1) row backgrounds, 2) lifelines, 3) arrows and text (each label on its own opaque chip, so no line crosses text)
    S.steps.forEach((s, i) => { if (i === S.idx || s.ntnOnly) svg.append(sv("rect", { x: 0, y: rowY(i) - rowH / 2 - 6, width: W, height: rowH, fill: fillOf(s, i) })); });
    parts.forEach((n) => { const x = X(n); svg.append(sv("line", { x1: x, y1: head - 6, x2: x, y2: H - 10, stroke: "var(--line)", "stroke-dasharray": "3 4" })); });
    const chip = (g, cx, cy, text, size, bg, attrs) => { const w = text.length * size * 0.56 + 8; g.append(sv("rect", { x: cx - w / 2, y: cy - size + 1, width: w, height: size + 4, rx: 3, fill: bg })); g.append(sv("text", Object.assign({ x: cx, y: cy, "text-anchor": "middle", "font-size": size, class: "svg-txt" }, attrs), text)); };
    S.steps.forEach((s, i) => {
      const y = rowY(i), cur = i === S.idx, bg = fillOf(s, i);
      const g = sv("g", { class: "row", "data-i": i, tabindex: 0, role: "button", "aria-label": `Step ${i + 1}: ${s.m}` });
      g.append(sv("rect", { class: "rowbg", x: 0, y: y - rowH / 2 - 6, width: W, height: rowH, fill: "transparent" }));
      g.append(sv("text", { x: 8, y: y + 4, "font-size": "11", class: "svg-txt svg-muted svg-mono" }, String(i + 1).padStart(2, "0")));
      const col = pcolor(s.p);
      if (s.f === s.t) {
        const x = X(s.f); const maxc = Math.max(12, Math.floor((W - x - 30) / 6.1)); const t = s.m.length > maxc ? s.m.slice(0, maxc - 1) + "…" : s.m;
        g.append(sv("rect", { x: x + 6, y: y - 12, width: t.length * 6.1 + 14, height: 22, rx: 1, fill: bg, stroke: col, "stroke-dasharray": "3 2" }), sv("text", { x: x + 13, y: y + 3, "font-size": "11", class: "svg-txt" }, t));
      } else {
        const x1 = X(s.f), x2 = X(s.t); const dir = x2 > x1 ? 1 : -1;
        g.append(sv("line", { x1, y1: y, x2: x2 - dir * 2, y2: y, stroke: col, "stroke-width": cur ? 2.6 : 1.6, "stroke-dasharray": s.p === "SBI" && s.enc.wire && s.enc.wire.sbi && s.enc.wire.sbi.status ? "5 3" : null, "marker-end": `url(#ah-${s.p.replace(/\W/g, "")})` }));
        const span = Math.abs(x2 - x1); const maxc = Math.max(14, Math.floor((span - 10) / 6.2));
        const label = s.m.length > maxc ? s.m.slice(0, maxc - 1) + "…" : s.m;
        chip(g, (x1 + x2) / 2, y - 8, label, 11, bg, { "font-weight": cur ? "600" : "400" });
        if (s.i === "Uu" && isNtn()) chip(g, (x1 + x2) / 2, y + 15, `via satellite +${tm[i].dt.toFixed(1)} ms`, 9.5, bg, { fill: pcolor("NTN"), class: "svg-mono" });
      }
      if (s.ntnOnly || (s.ntn && isNtn())) g.append(sv("text", { x: W - 8, y: y + 4, "text-anchor": "end", "font-size": "9.5", "font-weight": "700", fill: pcolor("NTN"), class: "svg-mono" }, "NTN"));
      g.append(sv("title", {}, `${i + 1}. ${lab(s.f)} → ${lab(s.t)}: ${s.m}`));
      svg.append(g);
    });
    parts.forEach((n) => { const x = X(n); svg.append(sv("rect", { x: x - 58, y: 8, width: 116, height: 36, rx: 1, fill: isSat(n) ? "var(--ntn-soft)" : "var(--panel-2)", stroke: "var(--line)" }), sv("text", { x, y: 31, "text-anchor": "middle", "font-size": "13", "font-weight": "600", class: "svg-txt" }, lab(n))); });
    svg.addEventListener("click", (e) => { const r = e.target.closest(".row"); if (r) go(+r.dataset.i, true); });
    svg.addEventListener("keydown", (e) => { const r = e.target.closest(".row"); if (r && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); go(+r.dataset.i, true); } });
    box.append(svg);
    const y = head + S.idx * rowH; if (y < box.scrollTop + 40 || y > box.scrollTop + box.clientHeight - 60) box.scrollTop = Math.max(0, y - box.clientHeight / 2);
  }

  // Packet list
  function renderPackets() {
    const box = $("#packets .scroll"); box.textContent = "";
    const tm = timing(S.steps);
    const tb = el("tbody");
    S.steps.forEach((s, i) => {
      const w = s.enc.wire; const inP = !!w;
      const tr = el("tr", { class: i === S.idx ? "cur" : "", "data-i": i },
        el("td", { class: "num", text: i + 1 }), el("td", { class: "tm", text: tm[i].t.toFixed(1) }),
        el("td", { text: `${lab(s.f)} → ${lab(s.t)}` }), el("td", {}, ptag(s.p)), el("td", { class: "mono", text: s.i }),
        el("td", { class: "msg", text: s.m }), el("td", { class: "len", text: s.enc.bytes.length || "" }),
        el("td", {}, el("span", { class: "st " + s.enc.status, text: inP ? (s.enc.status === "best" ? "in PCAP, partial" : "in PCAP") : s.enc.status === "nas" ? "NAS hex only" : "decoded only" })));
      tr.addEventListener("click", () => go(i, true));
      tb.append(tr);
    });
    box.append(el("table", {}, el("thead", {}, el("tr", {}, ["#", "t (ms)", "From → to", "Protocol", "If", "Message", "Bytes", "Export"].map((h) => el("th", { text: h })))), tb));
    const cur = tb.children[S.idx]; if (cur) { const top = cur.offsetTop; if (top < box.scrollTop + 30 || top > box.scrollTop + box.clientHeight - 30) box.scrollTop = top - box.clientHeight / 2; }
  }
  const lab = (n) => (n === "SAT" ? "Satellite" : NODES[n] ? NODES[n].label : n);
  const ptag = (p) => { const t = el("span", { class: "tag", text: p }); t.style.background = pcolor(p); return t; };

  // ---------- caption + inspector ----------
  function renderCaption() {
    const s = S.steps[S.idx]; const c = $("#caption"); c.textContent = ""; if (!s) return;
    c.append(el("div", { class: "num", text: String(S.idx + 1).padStart(2, "0") }), el("div", { class: "t" }, `${lab(s.f)} → ${lab(s.t)} · `, s.m), el("div", { class: "d", text: s.d || " " }));
    if (s.ntn && isNtn()) c.append(el("div", { class: "ntnnote" }, el("b", { text: "NTN: " }), s.ntn));
  }
  function renderInspector() {
    const s = S.steps[S.idx]; const box = $("#inspector"); box.textContent = ""; if (!s) return;
    const enc = s.enc;
    const stTxt = { spec: "Encoded per spec, checked in Wireshark 4.2", best: "Partly encoded: some IEs are placeholders", nas: "Air message: hex shows the NAS PDU only", none: "No byte encoding (decoded view only)" }[enc.status];
    const head = el("div", { class: "insp-h" },
      el("div", { class: "route" }, ptag(s.p), el("span", { text: s.i }), el("span", { text: `${lab(s.f)} → ${lab(s.t)}` }), el("span", { text: `#${S.idx + 1}` })),
      el("h3", { text: s.m }), s.ref ? el("div", { class: "ref", text: s.ref }) : null,
      el("div", {}, el("span", { class: "st " + enc.status, text: stTxt })));
    const body = el("div", { class: "insp-body" });
    if (s.d) body.append(el("div", { class: "sect" }, el("p", { style: "margin:0;font-size:13px", text: s.d })));
    if (s.ntn) body.append(el("div", { class: "sect" }, el("div", { class: "note-box" }, el("b", { text: "NTN: " }), s.ntn)));
    // tree
    const flat = [];
    CF.layout(enc.tree, 0);
    const treeBox = el("div", { class: "tree" });
    treeBox.append(renderNode(enc.tree, 0, flat));
    body.append(el("div", { class: "sect" }, el("h4", {}, el("span", { text: "Decoded fields" }), el("span", { class: "sp" })), treeBox));
    // hex
    const hexSect = el("div", { class: "sect" });
    if (enc.bytes.length) {
      const copyBtn = el("button", { class: "btn", type: "button", text: "Copy hex", onclick: () => copyText(CF.hex(enc.bytes), "Hex copied") });
      hexSect.append(el("h4", {}, el("span", { text: `Hex · ${enc.bytes.length} bytes${enc.wire ? " · " + (enc.wire.proto === "HTTP2" ? "HTTP/2 DATA (JSON)" : enc.wire.proto + " PDU") : " · NAS PDU"}` }), el("span", { class: "sp" }), copyBtn), renderHex(enc.bytes, flat));
    } else hexSect.append(el("h4", { text: "Hex" }), el("div", { class: "empty", text: "This step has no byte-level encoding here (air-interface RRC uses UPER and is shown decoded)." }));
    body.append(hexSect);
    box.append(head, body);
  }
  function renderNode(node, depth, flat) {
    const wrap = el("div");
    const hasKids = node.c && node.c.length;
    const row = el("div", { class: "n", tabindex: 0 });
    const tw = el("span", { class: "tw", text: hasKids ? (depth < 2 || node.c.length <= 1 ? "▾" : "▸") : "" });
    const range = node._l ? `[${node._o}..${node._o + node._l - 1}]` : "";
    row.append(tw, el("span", { class: "k" + (node.info ? " info" : ""), text: node.n }), el("span", { class: "v", text: node.v ? node.v : range && !node.c ? range : "" }));
    row.title = range ? `bytes ${range}` : "";
    node._row = row; flat.push(node);
    wrap.append(row);
    if (hasKids) {
      const kids = el("div", { class: "kids" });
      if (!(depth < 2 || node.c.length <= 1)) kids.hidden = true;
      node.c.forEach((ch) => kids.append(renderNode(ch, depth + 1, flat)));
      wrap.append(kids);
      tw.addEventListener("click", (e) => { e.stopPropagation(); kids.hidden = !kids.hidden; tw.textContent = kids.hidden ? "▸" : "▾"; });
    }
    const act = () => highlight(node);
    row.addEventListener("mouseenter", act); row.addEventListener("focus", act); row.addEventListener("click", () => { S.pin = node; act(); if (hasKids) { const k = row.nextSibling; k.hidden = !k.hidden; tw.textContent = k.hidden ? "▸" : "▾"; } });
    return wrap;
  }
  function highlight(node) {
    document.querySelectorAll(".tree .n.on").forEach((r) => r.classList.remove("on"));
    document.querySelectorAll(".hex .on").forEach((r) => r.classList.remove("on"));
    if (!node) return; node._row && node._row.classList.add("on");
    for (let i = node._o; i < node._o + (node._l || 0); i++) { const b = document.getElementById("hb" + i); const a = document.getElementById("ha" + i); if (b) b.classList.add("on"); if (a) a.classList.add("on"); }
  }
  function renderHex(bytes, flat) {
    const box = el("div", { class: "hex" });
    for (let o = 0; o < bytes.length; o += 16) {
      const line = el("div", { class: "line" }, el("span", { class: "off", text: o.toString(16).padStart(4, "0") }));
      const hx = el("span"); const as = el("span", { class: "asc" });
      for (let i = o; i < Math.min(o + 16, bytes.length); i++) {
        const b = el("span", { class: "b", id: "hb" + i, "data-i": i, text: bytes[i].toString(16).padStart(2, "0") });
        hx.append(b, i % 8 === 7 ? "  " : "");
        as.append(el("span", { id: "ha" + i, text: bytes[i] >= 32 && bytes[i] < 127 ? String.fromCharCode(bytes[i]) : "." }));
      }
      line.append(hx, as); box.append(line);
    }
    box.addEventListener("click", (e) => {
      const b = e.target.closest(".b"); if (!b) return; const i = +b.dataset.i;
      let best = null; for (const n of flat) if (!n.info && n._l && i >= n._o && i < n._o + n._l && (!best || n._l <= best._l)) best = n;
      if (best) { let p = best._row; while (p) { if (p.classList && p.classList.contains("kids")) { p.hidden = false; } p = p.parentElement; } highlight(best); best._row.scrollIntoView({ block: "nearest" }); }
    });
    return box;
  }

  // ---------- player ----------
  function updateCounter() { $("#counter").textContent = `${S.idx + 1} / ${S.steps.length}`; $("#playBtn").innerHTML = S.playing ? ICON.pause + "<span>Pause</span>" : ICON.play + "<span>Play</span>"; }
  function go(i, user) {
    if (user) stop();
    S.idx = Math.max(0, Math.min(S.steps.length - 1, i));
    if (S.view === "topo") renderTopo(); else if (S.view === "seq") renderSeq(); else renderPackets();
    renderCaption(); renderInspector(); updateCounter();
  }
  function play() { if (S.idx >= S.steps.length - 1) S.idx = -1; S.playing = true; tickPlay(); updateCounter(); }
  function tickPlay() { if (!S.playing) return; if (S.idx >= S.steps.length - 1) { stop(); return; } go(S.idx + 1); S.timer = setTimeout(tickPlay, 1700 / S.speed); }
  function stop() { S.playing = false; clearTimeout(S.timer); if ($("#playBtn")) updateCounter(); }
  const ICON = { play: '<svg viewBox="0 0 16 16"><path d="M4 2.5v11l9-5.5z"/></svg>', pause: '<svg viewBox="0 0 16 16"><path d="M3.5 2.5h3v11h-3zM9.5 2.5h3v11h-3z"/></svg>' };

  // ---------- export ----------
  function download(name, bytes, type) {
    const url = URL.createObjectURL(new Blob([bytes], { type: type || "application/octet-stream" }));
    const a = el("a", { href: url, download: name, style: "display:none" }); document.body.append(a); a.click();
    setTimeout(() => { URL.revokeObjectURL(url); a.remove(); }, 1000);
  }
  function pcapFor(proc) {
    const steps = buildSteps(proc, proc === S.proc ? isNtn() : !!proc.ntnFlow);
    const saved = S.proc; const tmp = S.proc; S.proc = proc; const tm = timing(steps); S.proc = saved; void tmp;
    return CF.buildPcap(steps.map((s, i) => ({ enc: s.enc, dt: tm[i].dt })));
  }
  const README = "FlowTrace - example 5G captures\n\nOpen the .pcap files in Wireshark (3.6+, checked with 4.2).\n- NGAP over SCTP port 38412 (PPID 60), XnAP over SCTP 38422 (PPID 61), PFCP over UDP 8805, SBI as HTTP/2 cleartext on TCP 80, IMS SIP over UDP 5060 (cleartext, no IPsec).\n- S1AP, GTPv2-C, Diameter Cx and MAP legs are shown on the page but not included.\n- NAS messages after security activation use 5G-EA0 (null ciphering). To see their content enable\n  Preferences > Protocols > NAS-5GS > 'Try to detect and decode 5G-EA0 ciphered messages'.\n- MACs, RAND/AUTN/RES*, keys and SUCI scheme output are illustrative random values.\n- Messages marked 'partial' (handover containers, some list IEs) carry placeholder bytes; Wireshark flags those IEs as malformed.\n- Air-interface RRC and MAP/SGd legs are not included.\n";
  async function saveZip(procs, name) {
    const files = procs.map((p) => ({ name: p.id + ".pcap", data: pcapFor(p).bytes }));
    files.push({ name: "README.txt", data: CF.str(README) });
    const z = CF.zip(files);
    try { download(name, z, "application/zip"); toast("Saved " + name); }
    catch (e) { toast("Could not save the file. Use “Copy text2pcap” instead."); }
  }
  // Sequence diagram → PNG: inline computed colours and fonts so the SVG renders on its own, then rasterise at 2x.
  function exportSeqPng() {
    // Re-render without the current-step highlight for a clean export, then restore.
    const keep = S.idx, box = $("#seq .scroll"), sx = box.scrollLeft, sy = box.scrollTop;
    S.idx = -1; renderSeq();
    const src = $("#seq svg"); if (!src) { S.idx = keep; renderSeq(); return; }
    const clone = src.cloneNode(true);
    const a = src.querySelectorAll("*"), b = clone.querySelectorAll("*");
    a.forEach((o, i) => {
      const c = b[i], cs = getComputedStyle(o);
      for (const [attr, prop] of [["fill", "fill"], ["stroke", "stroke"], ["stop-color", "stopColor"]]) {
        const v = c.getAttribute(attr); if (v && v.includes("var(")) c.setAttribute(attr, cs[prop]);
      }
      if (o.tagName === "text" || o.tagName === "tspan") c.setAttribute("style", `font-family:${cs.fontFamily};font-size:${cs.fontSize};font-weight:${cs.fontWeight};fill:${cs.fill}`);
      c.removeAttribute("class");
    });
    const w = +src.getAttribute("width"), h = +src.getAttribute("height"), top = 44, pad = 16;
    const bg = cssv("--panel") || "#ffffff", ink = cssv("--ink") || "#1b2a36", muted = cssv("--muted") || "#5d6a74";
    const font = getComputedStyle(document.body).fontFamily;
    const out = sv("svg", { width: w + pad * 2, height: h + top + pad, viewBox: `0 0 ${w + pad * 2} ${h + top + pad}` },
      sv("rect", { x: 0, y: 0, width: w + pad * 2, height: h + top + pad, fill: bg }),
      sv("text", { x: pad + 4, y: 26, style: `font-family:${font};font-size:16px;font-weight:600;fill:${ink}` }, (S.proc.no ? S.proc.no + "  " : "") + S.proc.title + (isNtn() && !S.proc.ntnFlow ? " (NTN)" : "")),
      sv("text", { x: w + pad * 2 - pad - 4, y: 26, "text-anchor": "end", style: `font-family:${font};font-size:11px;fill:${muted}` }, (S.proc.ref || "") + "  ·  FlowTrace"),
      sv("line", { x1: pad, y1: top - 6, x2: w + pad, y2: top - 6, stroke: ink, "stroke-width": 1 }));
    S.idx = keep; renderSeq(); box.scrollLeft = sx; box.scrollTop = sy;
    clone.setAttribute("x", pad); clone.setAttribute("y", top); clone.setAttribute("width", w); clone.setAttribute("height", h);
    out.append(clone);
    const url = URL.createObjectURL(new Blob([new XMLSerializer().serializeToString(out)], { type: "image/svg+xml;charset=utf-8" }));
    const img = new Image();
    img.onload = () => {
      const k = 2, cv = document.createElement("canvas"); cv.width = (w + pad * 2) * k; cv.height = (h + top + pad) * k;
      const ctx = cv.getContext("2d"); ctx.scale(k, k); ctx.drawImage(img, 0, 0); URL.revokeObjectURL(url);
      cv.toBlob((blob) => {
        if (!blob) { toast("Could not create the image"); return; }
        blob.arrayBuffer().then((buf) => { const name = `${S.proc.id}${isNtn() && !S.proc.ntnFlow ? "-ntn" : ""}-sequence.png`; download(name, new Uint8Array(buf), "image/png"); toast("Saved " + name); });
      }, "image/png");
    };
    img.onerror = () => { URL.revokeObjectURL(url); toast("Could not create the image"); };
    img.src = url;
  }
  function copyText(text, msg) {
    const fallback = () => { const ta = el("textarea", { style: "position:fixed;left:-9999px" }); ta.value = text; document.body.append(ta); ta.select(); try { document.execCommand("copy"); toast(msg); } catch (e) { toast("Select and copy manually"); } ta.remove(); };
    try { navigator.clipboard.writeText(text).then(() => toast(msg), fallback); } catch (e) { fallback(); }
  }
  let toastT = null;
  function toast(m) { let t = $(".toast"); if (!t) { t = el("div", { class: "toast", role: "status" }); document.body.append(t); } t.textContent = m; t.hidden = false; clearTimeout(toastT); toastT = setTimeout(() => { t.hidden = true; }, 2600); }

  // ---------- NTN page ----------
  const FEATS = [
    ["17", "Transparent payload", "The satellite is an RF repeater; the gNB sits on the ground behind an NTN gateway. Feeder link + service link add delay that the gNB and UE must absorb.", "TS 38.300 §16.14.1"],
    ["17", "SIB19 (ntn-Config)", "Ephemeris (state vectors or orbital elements), epoch time, ta-Common with drift, cell-specific K_offset, k_mac, UL sync validity duration, t-Service, reference location.", "TS 38.331 SIB19-r17"],
    ["17", "UE timing advance and Doppler pre-compensation", "UE uses GNSS + ephemeris to compute its UE-specific TA and pre-compensate frequency before PRACH. Rel-17 NR NTN assumes a GNSS-capable UE.", "TS 38.213 §4.2, TS 38.211 §4.3.1"],
    ["17", "Timing relationships: K_offset, k_mac, RAR window offset", "Scheduling offsets (K1/K2, CSI, MAC CE activation) are extended so the UE can respond after a long RTT.", "TS 38.213, TS 38.321 §5.1.4"],
    ["17", "HARQ for long delay", "Up to 32 HARQ processes and per-process HARQ feedback disabling to keep throughput when RTT exceeds the HARQ loop.", "TS 38.321"],
    ["17", "Earth-fixed tracking areas, several TACs per cell", "SIB1 trackingAreaList lists up to 12 TACs per PLMN; NGAP carries NR NTN TAI Information; registration update only when no broadcast TAC is in the TAI list.", "TS 23.501 §5.4.11.6, TS 38.413"],
    ["17", "Satellite RAT types", "NR(LEO), NR(MEO), NR(GEO), NR(OTHERSAT) RAT types let the core apply satellite-specific policy, charging and timers.", "TS 23.501 §5.4.10 [check clause]"],
    ["17", "UE location verification, cause #78", "A beam can cross borders: the AMF can verify the UE location and reject with #78 “PLMN not allowed to operate at the present UE location”.", "TS 23.501 §5.4.11.4, TS 24.501"],
    ["17", "Conditional handover with time / location triggers", "condEventT1 (time window) and condEventD1 (distance to reference locations) for CHO; location- and time-based cell reselection in idle mode.", "TS 38.331, TS 38.304"],
    ["17", "Extended NAS timers", "NAS timer values are extended when the UE uses satellite NR access so GEO round trips do not trigger retransmissions.", "TS 24.501 §4.x [check clause]"],
    ["18", "Network-verified UE location", "NR positioning methods (multi-RTT) adapted to NTN so the network can verify a UE-reported location for regulatory reasons.", "Rel-18 NR_NTN_enh [FFS]"],
    ["18", "RACH-less handover and satellite switch with resync", "Pre-configured target TA and UL grant skip RACH; satellite switch keeping the same PCI (hard or soft switch) avoids a full handover.", "TS 38.300 §16.14 (Rel-18)"],
    ["18", "NTN–TN mobility", "Measurement and reselection enhancements between satellite and terrestrial cells, including location-based measurement triggering.", "TS 38.300, TS 38.304 (Rel-18)"],
    ["18", "Coverage enhancements", "PUCCH repetition for Msg4 HARQ-ACK and PUSCH DMRS bundling to close the uplink link budget of handheld UEs.", "TS 38.213 / 38.214 (Rel-18)"],
    ["18", "Discontinuous coverage", "With sparse constellations the network and UE use coverage availability information to save power and avoid failing procedures during gaps.", "TS 23.501 (5GSAT_Ph2) [FFS]"],
  ];
  function showNtnPage() {
    stop(); S.page = "ntn"; $("#procview").hidden = true; $("#ntnview").hidden = false; $("#inspector").hidden = true; $(".shell").classList.add("wide");
    const v = $("#ntnview"); v.textContent = "";
    const page = el("div", { class: "card ntnpage" });
    page.append(el("div", {}, el("div", { class: "eyebrow" }, el("span", { text: "NTN (satellite)" }), el("span", { class: "spec", text: "3GPP Rel-17 NR-NTN, Rel-18 enhancements" })), el("h2", { text: "What NTN adds to 5G procedures" }), el("p", { class: "sub", text: "Switch on “NTN overlay” on any procedure to see where these additions land, or open the three satellite-specific procedures in the menu. Items marked FFS have clause references still to be verified." })));
    const calc = el("div", { class: "calc" });
    const ctl = el("div", { class: "ctl" });
    const orbitSel = el("select", { id: "calcOrbit" }, Object.entries(ORBITS).map(([k, o]) => el("option", { value: k, text: o.name })));
    orbitSel.value = S.orbit;
    const elev = el("input", { type: "range", id: "calcElev", min: 10, max: 90, value: 40 });
    const elevLab = el("span", { class: "mono" });
    const fsel = el("select", { id: "calcFreq" }, el("option", { value: 2, text: "S-band 2 GHz (n256 / n255)" }), el("option", { value: 20, text: "Ka-band 20 GHz" }));
    ctl.append(el("h3", { text: "Delay and Doppler" }), el("label", {}, "Orbit", orbitSel), el("label", {}, el("span", {}, "UE elevation angle ", elevLab), elev), el("label", {}, "Carrier", fsel), el("p", { class: "sub", text: "Feeder link assumed at 25° elevation. Simple spherical geometry, enough to see orders of magnitude." }));
    const out = el("div", { class: "kpis" }); const geo = el("div", { class: "geo" });
    const right = el("div", { style: "display:flex;flex-direction:column;gap:10px;min-width:0" }, out, geo);
    calc.append(ctl, right);
    const upd = () => {
      S.orbit = orbitSel.value; const h = ORBITS[S.orbit].h; const e = +elev.value; elevLab.textContent = e + "°";
      const d = slant(h, e), df = slant(h, 25); const ow = (d + df) / C * 1000; const ta = 2 * d / C * 1000;
      const mu = 398600.4418; const vs = Math.sqrt(mu / (RE + h)); const f = +fsel.value * 1e9;
      const dop = S.orbit === "geo" ? 0 : f * (vs / C) * (RE / (RE + h)) * Math.cos((e * Math.PI) / 180);
      const T = 2 * Math.PI * Math.sqrt((RE + h) ** 3 / mu) / 60;
      out.textContent = "";
      [[d.toFixed(0) + " km", "slant range UE–satellite"], [ta.toFixed(2) + " ms", "UE-specific TA (2·d/c)"], [ow.toFixed(1) + " ms", "one-way UE → gNB (service + feeder)"], [(2 * ow).toFixed(1) + " ms", "RTT UE ↔ gNB (≈ K_offset scale)"], [(dop / 1e3).toFixed(1) + " kHz", "service-link Doppler at this elevation"], [S.orbit === "geo" ? "fixed" : T.toFixed(0) + " min", "orbital period"]].forEach(([b, s]) => out.append(el("div", { class: "kpi" }, el("b", { text: b }), el("span", { text: s }))));
      geo.textContent = ""; geo.append(geoSvg(h, e));
    };
    [orbitSel, elev, fsel].forEach((x) => x.addEventListener("input", upd));
    page.append(calc);
    const r17 = el("div", { class: "feat" }), r18 = el("div", { class: "feat" });
    FEATS.forEach(([r, t, p, ref]) => (r === "17" ? r17 : r18).append(el("article", {}, el("div", { class: "meta" }, el("span", { class: "rel" + r, text: "Rel-" + r }), el("span", { text: ref })), el("h5", { text: t }), el("p", { text: p }))));
    page.append(el("h3", { text: "Release 17" }), r17, el("h3", { text: "Release 18" }), r18);
    const links = el("div", { style: "display:flex;gap:8px;flex-wrap:wrap" }, PROCS.filter((p) => p.ntnFlow).map((p) => el("a", { class: "btn", href: "#" + p.id, text: p.title })));
    page.append(el("h3", { text: "Satellite procedures" }), links);
    v.append(page); upd();
  }
  function geoSvg(h, e) {
    const W = 560, Hh = 210; const scale = 150 / Math.log10(35786 + 10);
    const alt = 30 + Math.log10(h + 10) * scale * 0.95;
    const er = 900; const cx = W / 2, cy = Hh + er - 22;
    const ue = { x: cx - 80, y: Hh - 22 - 3 }, gw = { x: cx + 150, y: Hh - 22 - 10 };
    const ang = (90 - e) * Math.PI / 180; const sat = { x: ue.x + Math.tan(ang) * Math.min(alt, 170) * 0.6, y: Hh - 22 - Math.min(alt, 170) };
    return sv("svg", { viewBox: `0 0 ${W} ${Hh}`, role: "img", "aria-label": "Schematic of service and feeder links" },
      sv("circle", { cx, cy, r: er, fill: "var(--panel-2)", stroke: "var(--line)" }),
      sv("line", { x1: ue.x, y1: ue.y, x2: sat.x, y2: sat.y, stroke: "var(--ntn)", "stroke-width": 2 }),
      sv("line", { x1: sat.x, y1: sat.y, x2: gw.x, y2: gw.y, stroke: "var(--ngap)", "stroke-width": 2, "stroke-dasharray": "5 4" }),
      sv("circle", { cx: ue.x, cy: ue.y, r: 5, fill: "var(--accent)" }), sv("text", { x: ue.x - 8, y: ue.y + 18, "font-size": 11, class: "svg-txt" }, "UE"),
      sv("rect", { x: gw.x - 6, y: gw.y - 6, width: 12, height: 12, fill: "var(--ngap)" }), sv("text", { x: gw.x - 30, y: gw.y + 22, "font-size": 11, class: "svg-txt" }, "NTN GW + gNB"),
      sv("g", { transform: `translate(${sat.x},${sat.y}) scale(0.8)` }, satIcon(false)), sv("text", { x: sat.x + 46, y: sat.y + 4, "font-size": 11, class: "svg-txt" }, `${ORBITS[S.orbit].name} (not to scale)`),
      sv("text", { x: (ue.x + sat.x) / 2 - 70, y: (ue.y + sat.y) / 2, "font-size": 10.5, class: "svg-txt svg-muted" }, "service link"),
      sv("text", { x: (gw.x + sat.x) / 2 + 6, y: (gw.y + sat.y) / 2, "font-size": 10.5, class: "svg-txt svg-muted" }, "feeder link"));
  }

  // ---------- wire up ----------
  function init() {
    renderNav();
    document.querySelectorAll(".tabs button").forEach((b) => b.addEventListener("click", () => { S.view = b.dataset.view; try { localStorage.setItem("cf.view", S.view); } catch (e) { /* ignore */ } renderAll(); }));
    $("#playBtn").addEventListener("click", () => (S.playing ? stop() : play()));
    $("#prevBtn").addEventListener("click", () => go(S.idx - 1, true));
    $("#nextBtn").addEventListener("click", () => go(S.idx + 1, true));
    $("#firstBtn").addEventListener("click", () => go(0, true));
    $("#speed").addEventListener("change", (e) => { S.speed = +e.target.value; });
    $("#ntnSwitch").addEventListener("change", (e) => { S.ntn = e.target.checked; e.target.closest(".switch").classList.toggle("on", S.ntn); rebuild(); });
    $("#seqPng").addEventListener("click", exportSeqPng);
    $("#savePcap").addEventListener("click", () => saveZip([S.proc], `${S.proc.id}${isNtn() && !S.proc.ntnFlow ? "-ntn" : ""}.zip`));
    $("#saveAll").addEventListener("click", () => saveZip(PROCS, "5g-callflows-all.zip"));
    $("#copyT2p").addEventListener("click", () => copyText(CF.pcapToText(pcapFor(S.proc).bytes), "Copied. In Wireshark: File › Import from Hex Dump, encapsulation Ethernet"));
    document.addEventListener("keydown", (e) => {
      if (S.page !== "proc" || e.target.closest("input,select,textarea")) return;
      if (e.key === "ArrowRight") { e.preventDefault(); go(S.idx + 1, true); } else if (e.key === "ArrowLeft") { e.preventDefault(); go(S.idx - 1, true); } else if (e.key === " " && !e.target.closest("button,[role=button]")) { e.preventDefault(); S.playing ? stop() : play(); }
    });
    window.addEventListener("hashchange", route);
    const lg = $("#legend"); ["RRC", "NGAP", "XnAP", "SBI", "PFCP", "SIP", "NTN"].forEach((p) => { const i = el("i"); i.style.background = pcolor(p); lg.append(el("span", {}, i, PROTO_DESC[p])); });
    route();
  }
  init();
})();
