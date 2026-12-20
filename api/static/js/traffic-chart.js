/*
 * OVS traffic chart (Network page and attack detail page).
 *
 *   OVSTrafficChart.mount({
 *     root:    element the SVG is drawn into (needs a height),
 *     data:    {start, end, bucket, series: [{node, points: [{t, pps, mbps, out_pps, out_mbps}]}],
 *               attacks: [{id, start, until, target, node, label, href}]},
 *     keys:    legend buttons, one per series in order (.tr-key, aria-pressed, swatch child),
 *     attackSwatch: element whose background is the attack colour,
 *     measureButtons: buttons with data-measure,
 *     resetZoom: button shown while zoomed, zoomLabel: shows the zoomed range,
 *     hint: usage hint hidden while zoomed,
 *   })
 *
 * One measure at a time (never two y-axes). Series colours are read from the
 * legend swatches (series-N tokens), so no colour values live here. Drag
 * across the plot to zoom into a time range; double-click or "Reset zoom"
 * to go back. Legend keys hide or show a line, and the y-axis rescales to the
 * lines shown. Attack windows are shaded and the attacked line is redrawn in
 * the attack colour inside the window. Times follow OVSTime (UTC or UTC+8).
 */
(function () {
  var NS = "http://www.w3.org/2000/svg";
  var MONO = "JetBrains Mono, IBM Plex Mono, monospace";
  var MIN_SPAN = 10 * 60e3;
  var uid = 0;

  function el(tag, attrs, parent) {
    var n = document.createElementNS(NS, tag);
    for (var k in attrs) n.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(n);
    return n;
  }
  function niceStep(v) {  // 1, 2, 2.5 or 5 x 10^n, so the 4 gridlines get round labels
    if (!(v > 0)) return 1;
    var p = Math.pow(10, Math.floor(Math.log10(v))), f = v / p;
    return (f <= 1 ? 1 : f <= 2 ? 2 : f <= 2.5 ? 2.5 : f <= 5 ? 5 : 10) * p;
  }
  function trim(v) { return String(parseFloat(v.toFixed(2))); }
  function fmtTime(t, fmt) {
    if (window.OVSTime) return window.OVSTime.format(t, fmt);
    var d = new Date(t);
    return ("0" + d.getUTCHours()).slice(-2) + ":" + ("0" + d.getUTCMinutes()).slice(-2);
  }
  function tzLabel() { return window.OVSTime ? window.OVSTime.label() : "UTC"; }

  function mount(opts) {
    var root = opts.root, data = opts.data;
    var id = ++uid;
    var measure = "pps";
    var keys = opts.keys || [];
    var series = data.series.map(function (s, i) {
      return {
        node: s.node, key: keys[i] || null, hidden: false,
        swatch: keys[i] ? keys[i].querySelector(".tr-swatch") : null,
        points: s.points.map(function (p) {
          return { t: Date.parse(p.t), pps: p.pps, mbps: p.mbps, out_pps: p.out_pps, out_mbps: p.out_mbps };
        }),
      };
    });
    var attacks = (data.attacks || []).map(function (a) {
      return { start: Date.parse(a.start), until: a.until ? Date.parse(a.until) : Date.parse(data.end),
               target: a.target, node: a.node, label: a.label, href: a.href, ongoing: !!a.ongoing };
    });
    var full = { s: Date.parse(data.start), e: Date.parse(data.end) };
    var view = { s: full.s, e: full.e };
    var gap = Math.max(data.bucket * 2.5, 900) * 1000;  // don't draw across missing samples
    var upHandler = null;  // set by each render; a drag may end outside the chart
    window.addEventListener("mouseup", function (ev) { if (upHandler) upHandler(ev); });

    function colorOf(node) { return node ? getComputedStyle(node).backgroundColor : "currentColor"; }
    function isMbps() { return measure.indexOf("mbps") >= 0; }
    function fmt(v) {
      if (isMbps()) return trim(v);
      return v >= 1e6 ? trim(v / 1e6) + "M" : v >= 1e3 ? trim(v / 1e3) + "k" : trim(v);
    }
    // Attacks that hit a given series: by IP on a per-IP chart, by node otherwise.
    function hits(s, a) { return s.node === a.target || s.node === a.node; }

    function render() {
      var attackColor = colorOf(opts.attackSwatch);
      series.forEach(function (s) { s.color = colorOf(s.swatch); });
      root.innerHTML = "";
      var W = root.clientWidth, H = root.clientHeight, m = { l: 48, r: 8, t: 24, b: 22 };
      var iw = W - m.l - m.r, ih = H - m.t - m.b;
      var svg = el("svg", { viewBox: "0 0 " + W + " " + H, role: "img" }, root);
      var shown = series.filter(function (s) { return !s.hidden; });
      var maxV = 0;
      shown.forEach(function (s) {
        s.points.forEach(function (p) {
          if (p.t >= view.s - gap && p.t <= view.e + gap && p[measure] != null) maxV = Math.max(maxV, p[measure]);
        });
      });
      var yMax = 4 * niceStep(maxV * 1.05 / 4);
      var x = function (t) { return m.l + (t - view.s) / (view.e - view.s) * iw; };
      var y = function (v) { return m.t + ih - v / yMax * ih; };
      var clipId = "trc-" + id;
      var clip = el("clipPath", { id: clipId }, el("defs", {}, svg));
      el("rect", { x: m.l, y: 0, width: iw, height: H }, clip);

      // Attack windows: shaded band + label above the plot (a link to the details).
      var visibleAttacks = attacks.filter(function (a) { return a.until >= view.s && a.start <= view.e; });
      var taken = [];  // [x0, x1] of labels already placed, so labels never overlap
      function free(a0, a1) { return taken.every(function (r) { return a1 < r[0] - 6 || a0 > r[1] + 6; }); }
      visibleAttacks.forEach(function (a) {
        var x0 = Math.max(x(a.start), m.l), x1 = Math.min(x(a.until), m.l + iw);
        el("rect", { x: x0, y: m.t, width: Math.max(x1 - x0, 2), height: ih, fill: attackColor, "fill-opacity": 0.1 }, svg);
        el("line", { x1: x0, x2: x0, y1: m.t, y2: m.t + ih, stroke: attackColor, "stroke-opacity": 0.6, "stroke-width": 1, "stroke-dasharray": "3 3" }, svg);
        // Full name where it fits, else just the marker (the tooltip and the
        // attacks table still name it). Near the right edge it ends at the edge.
        var text = "▲ " + (a.label || "attack"), w = text.length * 6.1, lx = x0 + 3;
        if (lx + w > m.l + iw) lx = m.l + iw - w;
        if (!free(lx, lx + w)) { text = "▲"; w = 8; lx = x0 - 4; if (!free(lx, lx + w)) return; }
        taken.push([lx, lx + w]);
        var link = a.href ? el("a", { href: a.href }, svg) : svg;
        var lab = el("text", { x: lx, y: m.t - 8, "font-size": 10, "font-family": MONO, fill: attackColor }, link);
        lab.textContent = text;
        var tt = el("title", {}, lab);
        tt.textContent = (a.label || "Attack") + " on " + (a.target || a.node) + (a.href ? " · open details" : "");
      });

      for (var i = 0; i <= 4; i++) {
        var v = yMax * i / 4, yy = y(v);
        el("line", { x1: m.l, x2: m.l + iw, y1: yy, y2: yy, class: "stroke-line", "stroke-width": 1 }, svg);
        var lab = el("text", { x: m.l - 8, y: yy + 3, "text-anchor": "end", class: "fill-text-dim", "font-size": 10, "font-family": MONO }, svg);
        lab.textContent = fmt(v);
      }
      var unit = el("text", { x: 0, y: 10, "text-anchor": "start", class: "fill-text-dim", "font-size": 10, "font-family": MONO }, svg);
      unit.textContent = (measure.indexOf("out") === 0 ? "out " : "in ") + (isMbps() ? "Mbps" : "pps");
      var span = view.e - view.s, tf = span > 36 * 3600e3 ? "md-hm" : "hm";
      for (var j = 0; j <= 5; j++) {
        var t = view.s + span * j / 5;
        var tl = el("text", { x: x(t), y: H - 6, "text-anchor": j === 0 ? "start" : j === 5 ? "end" : "middle", class: "fill-text-dim", "font-size": 10, "font-family": MONO }, svg);
        tl.textContent = fmtTime(t, tf) + (j === 5 ? " " + tzLabel() : "");
      }

      function pathOf(s) {
        var d = "", prev = null;
        s.points.forEach(function (p) {
          if (p[measure] == null) { prev = null; return; }   // older sampler: no outbound
          d += (prev === null || p.t - prev > gap ? "M" : "L") + x(p.t).toFixed(1) + "," + y(p[measure]).toFixed(1);
          prev = p.t;
        });
        return d;
      }
      var lines = el("g", { "clip-path": "url(#" + clipId + ")" }, svg);
      shown.forEach(function (s) {
        var d = pathOf(s);
        el("path", { d: d, fill: "none", stroke: s.color, "stroke-width": 2, "stroke-linejoin": "round", "stroke-linecap": "round" }, lines);
        if (s.points.length === 1 && s.points[0][measure] != null) {
          el("circle", { cx: x(s.points[0].t), cy: y(s.points[0][measure]), r: 4, fill: s.color }, lines);
        }
        // The same line again in the attack colour, clipped to each attack window on it.
        visibleAttacks.forEach(function (a, k) {
          if (!hits(s, a)) return;
          var cid = clipId + "-a" + k + "-" + series.indexOf(s);
          var c = el("clipPath", { id: cid }, svg);
          el("rect", { x: x(a.start), y: 0, width: Math.max(x(a.until) - x(a.start), 2), height: H }, c);
          el("path", { d: d, fill: "none", stroke: attackColor, "stroke-width": 2.5, "stroke-linejoin": "round",
                       "stroke-linecap": "round", "clip-path": "url(#" + cid + ")" }, lines);
        });
      });
      if (!shown.length) {
        var none = el("text", { x: m.l + iw / 2, y: m.t + ih / 2, "text-anchor": "middle", class: "fill-text-dim", "font-size": 12 }, svg);
        none.textContent = "No lines selected. Pick one in the legend.";
      }

      // Hover crosshair + tooltip, and drag-to-zoom on the same hit area.
      var cross = el("line", { y1: m.t, y2: m.t + ih, class: "stroke-line-strong", "stroke-width": 1, visibility: "hidden" }, svg);
      var dots = shown.map(function (s) { return el("circle", { r: 4, fill: s.color, class: "stroke-card-dark", "stroke-width": 2, visibility: "hidden" }, svg); });
      var sel = el("rect", { y: m.t, height: ih, class: "fill-primary", "fill-opacity": 0.15, visibility: "hidden" }, svg);
      var tip = document.createElement("div");
      tip.className = "tr-tip bg-elev border border-line-strong text-text-main font-mono";
      tip.style.display = "none";
      root.appendChild(tip);
      var hit = el("rect", { x: m.l, y: m.t, width: iw, height: ih, fill: "transparent", style: "cursor:crosshair" }, svg);

      function toT(ev) {
        var r = svg.getBoundingClientRect(), px = (ev.clientX - r.left) * (W / r.width);
        return { px: Math.min(Math.max(px, m.l), m.l + iw), t: view.s + (px - m.l) / iw * span };
      }
      function nearest(s, t) {
        var best = null;
        s.points.forEach(function (p) {
          if (p[measure] == null) return;
          if (!best || Math.abs(p.t - t) < Math.abs(best.t - t)) best = p;
        });
        return best && Math.abs(best.t - t) <= gap / 2 ? best : null;
      }
      function hide() {
        cross.setAttribute("visibility", "hidden"); tip.style.display = "none";
        dots.forEach(function (d) { d.setAttribute("visibility", "hidden"); });
      }
      var drag = null;
      hit.addEventListener("mousedown", function (ev) {
        if (ev.button !== 0) return;
        ev.preventDefault();
        drag = { x0: toT(ev).px };
        hide();
      });
      upHandler = function (ev) {
        if (!drag) return;
        var x1 = toT(ev).px, a = Math.min(drag.x0, x1), b = Math.max(drag.x0, x1);
        drag = null;
        sel.setAttribute("visibility", "hidden");
        if (b - a < 6) return;
        var s0 = view.s + (a - m.l) / iw * span, e0 = view.s + (b - m.l) / iw * span;
        if (e0 - s0 < MIN_SPAN) { var c = (s0 + e0) / 2; s0 = c - MIN_SPAN / 2; e0 = c + MIN_SPAN / 2; }
        view = { s: Math.max(s0, full.s), e: Math.min(e0, full.e) };
        zoomed();
      };
      hit.addEventListener("dblclick", function () { resetZoom(); });
      hit.addEventListener("mousemove", function (ev) {
        var pos = toT(ev);
        if (drag) {
          sel.setAttribute("x", Math.min(drag.x0, pos.px));
          sel.setAttribute("width", Math.abs(pos.px - drag.x0));
          sel.setAttribute("visibility", "visible");
          return;
        }
        var rows = [], anchor = null;
        shown.forEach(function (s, i) {
          var p = nearest(s, pos.t);
          if (!p) { dots[i].setAttribute("visibility", "hidden"); return; }
          anchor = anchor || p.t;
          dots[i].setAttribute("cx", x(p.t)); dots[i].setAttribute("cy", y(p[measure]));
          dots[i].setAttribute("visibility", "visible");
          rows.push({ s: s, p: p });
        });
        if (!rows.length) { hide(); return; }
        cross.setAttribute("x1", x(anchor)); cross.setAttribute("x2", x(anchor));
        cross.setAttribute("visibility", "visible");
        tip.textContent = "";
        var head = document.createElement("div");
        head.className = "text-text-dim";
        head.textContent = fmtTime(anchor, "ymd-hm") + " " + tzLabel();
        tip.appendChild(head);
        rows.sort(function (a, b) { return (b.p[measure] || 0) - (a.p[measure] || 0); }).forEach(function (row) {
          var line = document.createElement("div");
          line.style.cssText = "display:flex;gap:8px;align-items:center";
          var sw = document.createElement("span");
          sw.style.cssText = "display:inline-block;width:10px;height:2px;border-radius:2px;background:" + row.s.color;
          var name = document.createElement("span"); name.textContent = row.s.node; name.style.flex = "1";
          var val = document.createElement("span");
          var mb = function (v) { return v.toFixed(v >= 10 ? 1 : 2); };
          val.textContent = "in " + row.p.pps.toLocaleString(undefined, { maximumFractionDigits: 0 }) + " pps · " +
                            mb(row.p.mbps) + " Mbps" +
                            (row.p.out_mbps != null ? "  ·  out " + row.p.out_pps.toLocaleString(undefined, { maximumFractionDigits: 0 }) +
                             " pps · " + mb(row.p.out_mbps) + " Mbps" : "");
          line.appendChild(sw); line.appendChild(name); line.appendChild(val);
          tip.appendChild(line);
        });
        visibleAttacks.forEach(function (a) {
          if (anchor < a.start || anchor > a.until) return;
          var line = document.createElement("div");
          line.style.cssText = "display:flex;gap:8px;align-items:center;margin-top:4px";
          var sw = document.createElement("span");
          sw.style.cssText = "display:inline-block;width:10px;height:10px;opacity:.35;background:" + attackColor;
          var txt = document.createElement("span");
          txt.textContent = "Attack on " + (a.target || a.node) + (a.ongoing ? " (ongoing)" : "");
          line.appendChild(sw); line.appendChild(txt);
          tip.appendChild(line);
        });
        var left = x(anchor) / W * root.clientWidth;
        tip.style.display = "block";
        tip.style.top = (m.t + ih / 2) + "px";
        // Flip to the left of the crosshair when the tooltip would overflow.
        if (left + tip.offsetWidth + 12 > root.clientWidth) { tip.style.left = ""; tip.style.right = (root.clientWidth - left + 12) + "px"; tip.style.transform = "translate(0,-50%)"; }
        else { tip.style.right = ""; tip.style.left = left + "px"; tip.style.transform = ""; }
      });
      hit.addEventListener("mouseleave", function () { if (!drag) hide(); });
    }

    function zoomed() {
      var isZoomed = view.s > full.s || view.e < full.e;
      if (opts.resetZoom) opts.resetZoom.hidden = !isZoomed;
      if (opts.hint) opts.hint.hidden = isZoomed;
      if (opts.zoomLabel) {
        opts.zoomLabel.hidden = !isZoomed;
        opts.zoomLabel.textContent = isZoomed ? fmtTime(view.s, "md-hm") + " – " + fmtTime(view.e, "md-hm") + " " + tzLabel() : "";
      }
      render();
    }
    function resetZoom() { view = { s: full.s, e: full.e }; zoomed(); }
    if (opts.resetZoom) opts.resetZoom.addEventListener("click", resetZoom);

    keys.forEach(function (k, i) {
      if (!series[i]) return;
      k.addEventListener("click", function () {
        series[i].hidden = !series[i].hidden;
        k.setAttribute("aria-pressed", series[i].hidden ? "false" : "true");
        render();
      });
    });
    (opts.measureButtons || []).forEach(function (b) {
      b.addEventListener("click", function () {
        measure = b.dataset.measure;
        opts.measureButtons.forEach(function (o) { o.setAttribute("aria-pressed", o === b ? "true" : "false"); });
        render();
      });
    });
    document.addEventListener("keydown", function (ev) { if (ev.key === "Escape" && (view.s > full.s || view.e < full.e)) resetZoom(); });
    document.addEventListener("ovs:tz", zoomed);
    window.addEventListener("resize", render);
    window.addEventListener("load", render);
    render();
    return { render: render, resetZoom: resetZoom };
  }

  window.OVSTrafficChart = { mount: mount };
})();
