(function () {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";
  const SEVERITY_COLORS = {
    Critical: "#e86b64",
    High: "#e68c5c",
    Medium: "#e6a85c",
    Low: "#4de0d2",
  };

  function el(tag, attrs, text) {
    const node = document.createElementNS(SVG_NS, tag);
    Object.keys(attrs || {}).forEach(function (k) {
      node.setAttribute(k, String(attrs[k]));
    });
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function setupUploadDrawer() {
    const drawer = document.getElementById("upload_drawer");
    if (!drawer) return;
    document.querySelectorAll("[data-open-upload]").forEach(function (btn) {
      btn.addEventListener("click", function (ev) {
        ev.preventDefault();
        drawer.hidden = false;
        drawer.scrollIntoView({ behavior: "smooth", block: "nearest" });
      });
    });
    document.querySelectorAll("[data-close-upload]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        drawer.hidden = true;
      });
    });
  }

  function setupUploadFilename() {
    const input = document.getElementById("log_file");
    const label = document.getElementById("selected_file_name");
    if (!input || !label) return;
    input.addEventListener("change", function () {
      const file = input.files && input.files[0];
      label.textContent = file
        ? file.name + " (" + Math.max(1, Math.round(file.size / 1024)) + " KB)"
        : "CSV or JSON · 10 MB max · preserved with SHA-256 digest";
    });
  }

  function renderHealthGauge(container) {
    const rawScore = container.getAttribute("data-score");
    const hasScore = rawScore !== null && rawScore !== "";
    const score = hasScore ? Math.max(0, Math.min(100, Number(rawScore) || 0)) : 0;
    const label = container.getAttribute("data-label") || (hasScore ? "Healthy" : "No Data");
    const ariaText = hasScore
      ? "Security posture score " + score + " out of 100"
      : "No security posture score yet";
    const svg = el("svg", { viewBox: "0 0 220 132", class: "gauge-svg", role: "img", "aria-label": ariaText });

    const defs = el("defs");
    const grad = el("linearGradient", { id: "tpGaugeGrad", x1: "0%", y1: "50%", x2: "100%", y2: "50%" });
    grad.appendChild(el("stop", { offset: "0%", "stop-color": "#e86b64" }));
    grad.appendChild(el("stop", { offset: "45%", "stop-color": "#e6a85c" }));
    grad.appendChild(el("stop", { offset: "100%", "stop-color": "#4de0d2" }));
    defs.appendChild(grad);
    svg.appendChild(defs);

    const cx = 110;
    const cy = 110;
    const r = 82;
    const arcLen = Math.PI * r;
    const d = "M " + (cx - r) + " " + cy + " A " + r + " " + r + " 0 0 1 " + (cx + r) + " " + cy;

    svg.appendChild(el("path", { d: d, fill: "none", stroke: "#182830", "stroke-width": 12, "stroke-linecap": "round" }));
    if (hasScore) {
      svg.appendChild(el("path", {
        d: d,
        fill: "none",
        stroke: "url(#tpGaugeGrad)",
        "stroke-width": 12,
        "stroke-linecap": "round",
        "stroke-dasharray": ((score / 100) * arcLen).toFixed(1) + " " + arcLen.toFixed(1),
      }));
    }

    if (hasScore) {
      svg.appendChild(el("text", { x: cx - 10, y: 92, "text-anchor": "middle", class: "gauge-value" }, String(score)));
      svg.appendChild(el("text", { x: cx + 24, y: 91, "text-anchor": "start", class: "gauge-denom" }, "/100"));
    } else {
      svg.appendChild(el("text", { x: cx, y: 92, "text-anchor": "middle", class: "gauge-value" }, "—"));
    }
    svg.appendChild(el("text", { x: cx, y: 112, "text-anchor": "middle", class: "gauge-label" }, label));

    container.innerHTML = "";
    container.appendChild(svg);
  }

  function renderTopologyGraph(container) {
    let graph;
    try {
      graph = JSON.parse(container.getAttribute("data-graph") || "{}");
    } catch (_err) {
      return;
    }
    const nodes = graph.nodes || [];
    const edges = graph.edges || [];
    container.innerHTML = "";
    if (!nodes.length) {
      const msg = document.createElement("p");
      msg.className = "muted";
      msg.textContent = "Upload a log file to visualize observed Source IP → User → Event relationships.";
      container.appendChild(msg);
      return;
    }

    const w = 640;
    const h = 215;
    const svg = el("svg", { viewBox: "0 0 " + w + " " + h, class: "topology-svg", role: "img", "aria-label": "Observed correlation topology graph" });

    // Subtle background dot grid
    for (let gx = 40; gx < w; gx += 32) {
      for (let gy = 30; gy < h; gy += 28) {
        svg.appendChild(el("circle", { cx: gx, cy: gy, r: 0.7, fill: "rgba(94,152,160,0.16)" }));
      }
    }

    const colX = [95, 320, 545];
    const tiers = ["SOURCE IP", "USER", "EVENT TYPE"];
    tiers.forEach(function (t, idx) {
      svg.appendChild(el("text", { x: colX[idx], y: 18, "text-anchor": "middle", class: "topo-tier" }, t));
    });

    const pos = {};
    nodes.forEach(function (n) {
      const total = Math.max(1, n.total || 1);
      const span = Math.max(1, h - 70);
      const y = total === 1 ? 114 : 48 + (n.index / (total - 1)) * span;
      pos[n.id] = { x: colX[n.col] || 95, y: y };
    });

    edges.forEach(function (e) {
      const a = pos[e.from];
      const b = pos[e.to];
      if (!a || !b) return;
      const mx = (a.x + b.x) / 2;
      const pathD = "M " + a.x + " " + a.y + " C " + mx + " " + a.y + ", " + mx + " " + b.y + ", " + b.x + " " + b.y;
      svg.appendChild(el("path", {
        d: pathD,
        fill: "none",
        stroke: e.flagged ? "#e86b64" : "#34aba4",
        "stroke-opacity": e.flagged ? 0.85 : 0.45,
        "stroke-width": e.flagged ? 2.1 : 1.4,
      }));
    });

    nodes.forEach(function (n) {
      const p = pos[n.id];
      if (!p) return;
      const stroke = n.flagged ? "#e86b64" : "#4de0d2";
      const fill = n.flagged ? "rgba(64, 24, 26, 0.9)" : "rgba(14, 46, 50, 0.92)";
      const g = el("g");
      g.appendChild(el("title", {}, n.full_label || n.label));
      g.appendChild(el("circle", { cx: p.x, cy: p.y, r: 16, fill: n.flagged ? "rgba(232,107,100,0.14)" : "rgba(77,224,210,0.12)" }));
      g.appendChild(el("circle", { cx: p.x, cy: p.y, r: 9.5, fill: fill, stroke: stroke, "stroke-width": 1.6 }));
      g.appendChild(el("circle", { cx: p.x, cy: p.y, r: 2.5, fill: stroke }));
      g.appendChild(el("text", { x: p.x, y: p.y + 22, "text-anchor": "middle", class: "topo-label" }, n.label));
      svg.appendChild(g);
    });

    container.appendChild(svg);
  }

  function renderVolumeTrend(container) {
    let data;
    try {
      data = JSON.parse(container.getAttribute("data-trend") || "[]");
    } catch (_err) {
      return;
    }
    container.innerHTML = "";
    if (!data.length) {
      const msg = document.createElement("p");
      msg.className = "muted";
      msg.textContent = "No timestamped events yet.";
      container.appendChild(msg);
      return;
    }

    const w = 280;
    const h = 148;
    const padL = 24;
    const padR = 12;
    const padT = 14;
    const padB = 26;
    const plotW = w - padL - padR;
    const plotH = h - padT - padB;
    const maxY = Math.max(1, Math.max.apply(null, data.map(function (d) { return Number(d.total) || 0; })));

    const svg = el("svg", { viewBox: "0 0 " + w + " " + h, class: "trend-svg", role: "img", "aria-label": "Event volume trend chart" });

    const defs = el("defs");
    const areaGrad = el("linearGradient", { id: "tpAreaGrad", x1: "0%", y1: "0%", x2: "0%", y2: "100%" });
    areaGrad.appendChild(el("stop", { offset: "0%", "stop-color": "#4de0d2", "stop-opacity": "0.35" }));
    areaGrad.appendChild(el("stop", { offset: "100%", "stop-color": "#4de0d2", "stop-opacity": "0.02" }));
    defs.appendChild(areaGrad);
    svg.appendChild(defs);

    [0, 0.5, 1].forEach(function (frac) {
      const y = padT + plotH * (1 - frac);
      svg.appendChild(el("line", { x1: padL, y1: y, x2: w - padR, y2: y, stroke: "rgba(94,152,160,0.14)", "stroke-dasharray": "3 3" }));
      svg.appendChild(el("text", { x: padL - 5, y: y + 3, "text-anchor": "end", class: "trend-axis" }, String(Math.round(maxY * frac))));
    });

    function xAt(i) {
      return data.length === 1 ? padL + plotW / 2 : padL + (i / (data.length - 1)) * plotW;
    }
    function yAt(val) {
      return padT + plotH * (1 - (Number(val) || 0) / maxY);
    }

    const totalPts = data.map(function (d, i) { return xAt(i) + "," + yAt(d.total); }).join(" ");
    const areaD = "M " + xAt(0) + " " + (padT + plotH) + " " +
      data.map(function (d, i) { return "L " + xAt(i) + " " + yAt(d.total); }).join(" ") +
      " L " + xAt(data.length - 1) + " " + (padT + plotH) + " Z";
    svg.appendChild(el("path", { d: areaD, fill: "url(#tpAreaGrad)" }));
    svg.appendChild(el("polyline", { points: totalPts, fill: "none", stroke: "#4de0d2", "stroke-width": 2 }));

    const flagPts = data.map(function (d, i) { return xAt(i) + "," + yAt(d.flagged); }).join(" ");
    svg.appendChild(el("polyline", { points: flagPts, fill: "none", stroke: "#e86b64", "stroke-width": 1.6 }));

    data.forEach(function (d, i) {
      const cx = xAt(i);
      const cy = yAt(d.total);
      const dot = el("circle", { cx: cx, cy: cy, r: 3.2, fill: "#4de0d2", stroke: "#071014", "stroke-width": 1.2 });
      dot.appendChild(el("title", {}, d.full + " — Total: " + d.total + ", Flagged: " + d.flagged));
      svg.appendChild(dot);

      if (i === 0 || i === data.length - 1 || data.length <= 5 || i === Math.floor(data.length / 2)) {
        svg.appendChild(el("text", { x: cx, y: h - 8, "text-anchor": "middle", class: "trend-axis" }, d.label));
      }
    });

    container.appendChild(svg);
  }

  function renderSeverityDonut(container) {
    let counts;
    try {
      counts = JSON.parse(container.getAttribute("data-counts") || "{}");
    } catch (_err) {
      return;
    }
    const order = ["Critical", "High", "Medium", "Low"];
    const total = order.reduce(function (sum, key) { return sum + (Number(counts[key]) || 0); }, 0);
    const size = 140;
    const stroke = 15;
    const radius = (size - stroke) / 2;
    const circumference = 2 * Math.PI * radius;

    const svg = el("svg", { viewBox: "0 0 " + size + " " + size, class: "donut-svg", role: "img", "aria-label": "Incident severity distribution chart" });
    svg.appendChild(el("circle", { cx: size / 2, cy: size / 2, r: radius, fill: "none", stroke: "#18262e", "stroke-width": stroke }));

    if (total > 0) {
      let offset = 0;
      order.forEach(function (level) {
        const value = Number(counts[level]) || 0;
        if (!value) return;
        const segment = (value / total) * circumference;
        svg.appendChild(el("circle", {
          cx: size / 2, cy: size / 2, r: radius, fill: "none",
          stroke: SEVERITY_COLORS[level], "stroke-width": stroke,
          "stroke-dasharray": segment + " " + circumference,
          "stroke-dashoffset": -offset,
          transform: "rotate(-90 " + size / 2 + " " + size / 2 + ")",
        }));
        offset += segment;
      });
    }

    svg.appendChild(el("text", { x: size / 2, y: size / 2 + 3, "text-anchor": "middle", class: "donut-total" }, String(total)));
    svg.appendChild(el("text", { x: size / 2, y: size / 2 + 20, "text-anchor": "middle", class: "donut-label" }, total === 1 ? "INCIDENT" : "INCIDENTS"));

    container.innerHTML = "";
    container.appendChild(svg);

    const legend = document.createElement("div");
    legend.className = "chart-legend";
    order.forEach(function (level) {
      const row = document.createElement("div");
      row.className = "legend-row";
      const dot = document.createElement("span");
      dot.className = "legend-dot";
      dot.style.backgroundColor = SEVERITY_COLORS[level];
      const name = document.createElement("span");
      name.textContent = level;
      const count = document.createElement("strong");
      count.textContent = String(Number(counts[level]) || 0);
      row.appendChild(dot);
      row.appendChild(name);
      row.appendChild(count);
      legend.appendChild(row);
    });
    container.appendChild(legend);
  }

  function renderRuleBars(container) {
    let rules;
    try {
      rules = JSON.parse(container.getAttribute("data-rules") || "[]");
    } catch (_err) {
      return;
    }
    container.innerHTML = "";
    if (!rules.length) {
      const empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = "No rule matches recorded yet.";
      container.appendChild(empty);
      return;
    }
    const maxCount = Math.max.apply(null, rules.map(function (r) { return Number(r.count) || 0; }));
    rules.slice(0, 6).forEach(function (entry) {
      const count = Number(entry.count) || 0;
      const pct = maxCount ? Math.max(5, Math.round((count / maxCount) * 100)) : 0;
      const item = document.createElement("div");
      item.className = "bar-row";
      const head = document.createElement("div");
      head.className = "bar-meta";
      const label = document.createElement("span");
      label.textContent = String(entry.rule || "").replace(/_/g, " ");
      const num = document.createElement("strong");
      num.textContent = String(count);
      head.appendChild(label);
      head.appendChild(num);
      const track = document.createElement("div");
      track.className = "bar-track";
      const fill = document.createElement("div");
      fill.className = "bar-fill";
      fill.style.width = pct + "%";
      track.appendChild(fill);
      item.appendChild(head);
      item.appendChild(track);
      container.appendChild(item);
    });
  }

  function setupDashboardFilter() {
    const search = document.getElementById("history_search");
    const severity = document.getElementById("history_severity");
    const format = document.getElementById("history_format");
    const rule = document.getElementById("history_rule");
    const rows = Array.from(document.querySelectorAll("[data-history-row]"));
    const countEl = document.getElementById("history_count");
    if (!rows.length) {
      if (countEl) countEl.textContent = "0 cases";
      return;
    }

    function apply() {
      const q = search ? search.value.trim().toLowerCase() : "";
      const sev = severity ? severity.value.toLowerCase() : "all";
      const fmt = format ? format.value.toLowerCase() : "all";
      const rl = rule ? rule.value.toLowerCase() : "all";
      let visible = 0;
      rows.forEach(function (row) {
        const hay = (row.getAttribute("data-search") || "").toLowerCase();
        const rowSev = (row.getAttribute("data-severity") || "").toLowerCase();
        const rowFmt = (row.getAttribute("data-format") || "").toLowerCase();
        const rowRules = (row.getAttribute("data-rules") || "").toLowerCase();
        const show =
          (!q || hay.indexOf(q) !== -1) &&
          (sev === "all" || rowSev === sev) &&
          (fmt === "all" || rowFmt === fmt) &&
          (rl === "all" || rowRules.split(/\s+/).indexOf(rl) !== -1);
        row.hidden = !show;
        if (show) visible += 1;
      });
      if (countEl) countEl.textContent = visible + " / " + rows.length + " shown";
    }

    [search, severity, format, rule].forEach(function (ctrl) {
      if (!ctrl) return;
      ctrl.addEventListener(ctrl.tagName === "INPUT" ? "input" : "change", apply);
    });
    apply();
  }

  function setupInvestigationFilters() {
    const search = document.getElementById("case_search");
    const sevFilter = document.getElementById("case_severity");
    const flagFilter = document.getElementById("event_flag_filter");
    const status = document.getElementById("filter_status");
    const incidents = Array.from(document.querySelectorAll("[data-incident-card]"));
    const eventRows = Array.from(document.querySelectorAll("[data-event-row]"));
    const findingRows = Array.from(document.querySelectorAll("[data-finding-row]"));
    if (!search && !sevFilter && !flagFilter) return;

    function apply() {
      const q = search ? search.value.trim().toLowerCase() : "";
      const sev = sevFilter ? sevFilter.value.toLowerCase() : "all";
      const flag = flagFilter ? flagFilter.value : "all";
      let incVis = 0;
      incidents.forEach(function (card) {
        const hay = (card.getAttribute("data-search") || "").toLowerCase();
        const cardSev = (card.getAttribute("data-severity") || "").toLowerCase();
        const show = (!q || hay.indexOf(q) !== -1) && (sev === "all" || cardSev === sev);
        card.hidden = !show;
        if (show) incVis += 1;
      });
      let evVis = 0;
      eventRows.forEach(function (row) {
        const hay = (row.getAttribute("data-search") || "").toLowerCase();
        const isFlagged = row.getAttribute("data-flagged") === "true";
        const rowSev = (row.getAttribute("data-severity") || "").toLowerCase();
        const show =
          (!q || hay.indexOf(q) !== -1) &&
          (flag === "all" || (flag === "flagged" && isFlagged) || (flag === "normal" && !isFlagged)) &&
          (sev === "all" || rowSev === sev);
        row.hidden = !show;
        if (show) evVis += 1;
      });
      findingRows.forEach(function (row) {
        const hay = (row.getAttribute("data-search") || "").toLowerCase();
        const rowSev = (row.getAttribute("data-severity") || "").toLowerCase();
        row.hidden = !((!q || hay.indexOf(q) !== -1) && (sev === "all" || rowSev === sev));
      });
      if (status) status.textContent = incVis + " incident(s) · " + evVis + " event(s) shown";
    }

    [search, sevFilter, flagFilter].forEach(function (ctrl) {
      if (!ctrl) return;
      ctrl.addEventListener(ctrl.tagName === "INPUT" ? "input" : "change", apply);
    });
    apply();
  }

  function setupTabs() {
    const buttons = Array.from(document.querySelectorAll("[data-tab-target]"));
    if (!buttons.length) return;
    buttons.forEach(function (btn) {
      btn.addEventListener("click", function () {
        const target = btn.getAttribute("data-tab-target");
        buttons.forEach(function (b) { b.classList.toggle("active", b === btn); });
        document.querySelectorAll("[data-tab-panel]").forEach(function (panel) {
          panel.hidden = panel.getAttribute("data-tab-panel") !== target;
        });
      });
    });
  }

  function setupClickableRows() {
    document.querySelectorAll("tr.clickable-row").forEach(function (row) {
      row.addEventListener("click", function (ev) {
        if (ev.target && ev.target.closest("a, button, input")) return;
        const link = row.querySelector("a.case-link");
        if (link && link.getAttribute("href")) {
          window.location.href = link.getAttribute("href");
        }
      });
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    setupUploadDrawer();
    setupUploadFilename();
    document.querySelectorAll(".health-gauge").forEach(renderHealthGauge);
    document.querySelectorAll(".topology-graph").forEach(renderTopologyGraph);
    document.querySelectorAll(".volume-trend").forEach(renderVolumeTrend);
    document.querySelectorAll(".severity-donut").forEach(renderSeverityDonut);
    document.querySelectorAll(".rule-bars").forEach(renderRuleBars);
    setupDashboardFilter();
    setupInvestigationFilters();
    setupTabs();
    setupClickableRows();
  });
})();
