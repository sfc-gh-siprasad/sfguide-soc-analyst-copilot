// Hosted no-install example. Data from data.js (synthetic); priority scoring from score.js.
(function () {
  "use strict";
  var D = window.SOC_DATA, S = window.SocScore;
  var queue = S.rank(D.alerts), selected = queue[0].alert_id, decided = {};
  var filt = { pri: { P1: true, P2: true, P3: true, P4: false }, src: {}, team: "" };
  var SOURCES = ["Cloud", "EDR", "Email", "Identity", "Network"];

  function el(tag, attrs, text) {
    var n = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) { n.setAttribute(k, attrs[k]); });
    if (text !== undefined && text !== null) n.textContent = text;
    return n;
  }
  function svg(tag, attrs) {
    var n = document.createElementNS("http://www.w3.org/2000/svg", tag);
    Object.keys(attrs || {}).forEach(function (k) { n.setAttribute(k, attrs[k]); });
    return n;
  }
  function css(v) { return "var(--" + v + ")"; }
  function kpis(target, items) {
    target.textContent = "";
    items.forEach(function (k) {
      var c = el("div", { class: "kpi" }); c.appendChild(el("span", {}, k[0])); c.appendChild(el("strong", {}, k[1]));
      if (k[2]) c.appendChild(el("small", k[3] ? { class: "good" } : {}, k[2]));
      target.appendChild(c);
    });
  }
  // Minimal, safe markdown: **bold** and *italic* only, everything else as text.
  function md(target, text) {
    text.split("\n\n").forEach(function (para) {
      var p = el("p");
      para.split(/(\*\*[^*]+\*\*|\*[^*]+\*)/).forEach(function (part) {
        if (/^\*\*[^*]+\*\*$/.test(part)) p.appendChild(el("strong", {}, part.slice(2, -2)));
        else if (/^\*[^*]+\*$/.test(part)) p.appendChild(el("em", {}, part.slice(1, -1)));
        else p.appendChild(document.createTextNode(part));
      });
      target.appendChild(p);
    });
  }
  function staged(list, steps, done) {
    // Simulated AI pacing: 4-8 seconds with jitter, staged steps naming the live path.
    var total = 4000 + Math.random() * 4000, i = 0;
    list.textContent = ""; list.hidden = false;
    var items = steps.map(function (s) { var li = el("li", {}, s); list.appendChild(li); return li; });
    (function next() {
      if (i > 0) items[i - 1].className = "done";
      if (i === items.length) { setTimeout(done, 150); return; }
      items[i].className = "doing"; i += 1;
      setTimeout(next, total / steps.length);
    })();
  }

  // ---------- inbox ----------
  var K = D.kpis;
  kpis(document.getElementById("kpis"), [
    ["Open alerts", String(K.open)],
    ["High priority open (P1–P2)", String(K.high_priority_open), K.p1_open + " are P1"],
    ["Mean time to acknowledge, 7 days", Math.round(K.mtta_7d) + " min",
     (K.mtta_7d - K.mtta_prev_7d > 0 ? "+" : "") + Math.round(K.mtta_7d - K.mtta_prev_7d) + " min vs prior 7 days", K.mtta_7d < K.mtta_prev_7d],
    ["True-positive rate, 7 days", Math.round(K.tpr_7d * 100) + "%",
     (K.tpr_7d >= K.tpr_prev_7d ? "+" : "") + Math.round((K.tpr_7d - K.tpr_prev_7d) * 100) + " pts vs prior 7 days", K.tpr_7d >= K.tpr_prev_7d]]);

  (function volume() {
    var days = [], byDay = {};
    D.daily.forEach(function (r) { if (!byDay[r.day]) { byDay[r.day] = {}; days.push(r.day); } byDay[r.day][r.source] = r.n; });
    days.sort();
    var W = 620, H = 210, P = { l: 30, b: 22, t: 6 }, bw = (W - P.l) / days.length;
    var max = Math.max.apply(null, days.map(function (d) { return SOURCES.reduce(function (a, s) { return a + (byDay[d][s] || 0); }, 0); }));
    var s = svg("svg", { viewBox: "0 0 " + W + " " + H, role: "img", "aria-label": "Daily alert volume stacked by detection source over 30 days" });
    [0, 50, 100].forEach(function (v) {
      var y = H - P.b - (H - P.b - P.t) * v / max;
      s.appendChild(svg("line", { x1: P.l, x2: W, y1: y, y2: y, stroke: css("border") }));
      var t = svg("text", { x: P.l - 4, y: y + 4, "text-anchor": "end" }); t.textContent = v; s.appendChild(t);
    });
    days.forEach(function (d, i) {
      var y = H - P.b;
      SOURCES.forEach(function (src) {
        var h = (H - P.b - P.t) * (byDay[d][src] || 0) / max;
        y -= h;
        s.appendChild(svg("rect", { x: P.l + i * bw + 1, y: y, width: Math.max(bw - 2, 1), height: h, fill: css("src-" + src.toLowerCase()) }));
      });
      if (i % 7 === 1) { var t = svg("text", { x: P.l + i * bw, y: H - 6 }); t.textContent = d.slice(5); s.appendChild(t); }
    });
    document.getElementById("chart-volume").appendChild(s);
    var lg = document.getElementById("legend-volume");
    SOURCES.forEach(function (src) {
      var span = el("span"); var i = el("i"); i.style.background = css("src-" + src.toLowerCase());
      span.appendChild(i); span.appendChild(document.createTextNode(src)); lg.appendChild(span);
    });
  })();

  (function priorityChart() {
    var bands = ["P1", "P2", "P3", "P4"], n = bands.map(function (b) { return queue.filter(function (a) { return a.priority === b; }).length; });
    var W = 360, H = 210, max = Math.max.apply(null, n), bw = W / 4;
    var s = svg("svg", { viewBox: "0 0 " + W + " " + H, role: "img", "aria-label": "Number of open alerts at each priority level" });
    bands.forEach(function (b, i) {
      var h = (H - 40) * n[i] / max;
      s.appendChild(svg("rect", { x: i * bw + 14, y: H - 22 - h, width: bw - 28, height: h, fill: css(b.toLowerCase()), rx: 3 }));
      var v = svg("text", { x: i * bw + bw / 2, y: H - 26 - h, "text-anchor": "middle" }); v.textContent = n[i]; s.appendChild(v);
      var l = svg("text", { x: i * bw + bw / 2, y: H - 6, "text-anchor": "middle" }); l.textContent = b; s.appendChild(l);
    });
    document.getElementById("chart-priority").appendChild(s);
  })();

  function chips(boxId, values, state) {
    var box = document.getElementById(boxId);
    values.forEach(function (v) {
      var b = el("button", { class: "chip", type: "button", "aria-pressed": String(!!state[v]) }, v);
      b.addEventListener("click", function () { state[v] = !state[v]; b.setAttribute("aria-pressed", String(state[v])); renderQueue(); });
      box.appendChild(b);
    });
  }
  chips("f-pri", ["P1", "P2", "P3", "P4"], filt.pri);
  chips("f-src", SOURCES, filt.src);
  var teamSel = document.getElementById("f-team");
  teamSel.appendChild(el("option", { value: "" }, "All teams"));
  Array.from(new Set(queue.map(function (a) { return a.owner_team; }))).sort().forEach(function (t) { teamSel.appendChild(el("option", { value: t }, t)); });
  teamSel.addEventListener("change", function () { filt.team = teamSel.value; renderQueue(); });

  function renderQueue() {
    var anySrc = SOURCES.some(function (s) { return filt.src[s]; });
    var view = queue.filter(function (a) {
      return filt.pri[a.priority] && (!anySrc || filt.src[a.source]) && (!filt.team || a.owner_team === filt.team);
    });
    var t = document.getElementById("queue"); t.textContent = "";
    var head = el("tr");
    ["#", "Priority", "Score", "Time", "Detection", "Host", "User", "Owner", "Status", "Why this priority"].forEach(function (h, i) {
      head.appendChild(el("th", i === 0 || i === 2 ? { class: "num", scope: "col" } : { scope: "col" }, h));
    });
    var th = el("thead"); th.appendChild(head); t.appendChild(th);
    var tb = el("tbody");
    view.forEach(function (a) {
      var tr = el("tr", { class: "click", tabindex: "0", title: "Investigate " + a.alert_id });
      tr.appendChild(el("td", { class: "num" }, a.rank));
      var p = el("td"); p.appendChild(el("span", { class: "pri " + a.priority }, a.priority)); tr.appendChild(p);
      tr.appendChild(el("td", { class: "num" }, a.score));
      tr.appendChild(el("td", { class: "mono" }, a.ts.slice(5)));
      tr.appendChild(el("td", {}, a.rule_name));
      tr.appendChild(el("td", { class: "mono" }, a.hostname));
      tr.appendChild(el("td", {}, a.user_name));
      tr.appendChild(el("td", {}, a.owner_team));
      tr.appendChild(el("td", {}, decided[a.alert_id] || a.status));
      tr.appendChild(el("td", { class: "why" }, S.why(a, D.factors).slice(0, 3).join(" · ")));
      var open = function () { selected = a.alert_id; show("investigate"); };
      tr.addEventListener("click", open);
      tr.addEventListener("keydown", function (e) { if (e.key === "Enter") open(); });
      tb.appendChild(tr);
    });
    t.appendChild(tb);
    document.getElementById("queue-note").textContent = view.length
      ? view.length + " of " + queue.length + " open alerts. Select a row to investigate it."
      : "No open alerts match these filters. Clear a filter to see more.";
  }

  // ---------- investigate ----------
  var pick = document.getElementById("pick");
  queue.forEach(function (a) { pick.appendChild(el("option", { value: a.alert_id }, a.priority + " · " + a.alert_id + " · " + a.rule_name + " · " + a.hostname)); });
  pick.addEventListener("change", function () { selected = pick.value; renderInvestigate(); });
  var action = "Escalate";
  var actBox = document.getElementById("actions");
  ["Escalate", "Contain", "Close as benign"].forEach(function (a) {
    var b = el("button", { class: "chip", type: "button", "aria-pressed": String(a === action) }, a);
    b.addEventListener("click", function () {
      action = a; actBox.querySelectorAll("button").forEach(function (x) { x.setAttribute("aria-pressed", String(x.textContent === a)); });
    });
    actBox.appendChild(b);
  });

  function renderInvestigate() {
    var a = queue.find(function (x) { return x.alert_id === selected; });
    pick.value = a.alert_id;
    kpis(document.getElementById("inv-kpis"), [
      ["Priority", a.priority + " · " + a.score], ["Detection", a.rule_name, a.source + " · " + a.severity],
      ["Host", a.hostname, a.asset_type + " · criticality " + a.criticality], ["Raised", a.ts.slice(5), decided[a.alert_id] || a.status]]);
    document.getElementById("inv-desc").textContent = a.description;
    var facts = document.getElementById("facts"); facts.textContent = "";
    [["Business service", a.business_service + " (Tier " + a.service_tier + ")"], ["Owner", a.owner_team],
     ["Internet-facing", a.internet_facing ? "Yes" : "No"], ["User", a.user_name || "No user on this alert"],
     ["Privileged", a.privileged ? "Yes" : "No"], ["Known-exploited vulnerabilities", String(a.kev_count)],
     ["Threat intel", a.threat_name ? a.dest_indicator + ": " + a.threat_name + " (" + a.ti_confidence + ")" : "No match"],
     ["Related alerts (24 h)", String(a.related_alerts)],
     ["Rule true-positive rate", a.rule_tp_rate === null ? "No closed alerts yet" : Math.round(a.rule_tp_rate * 100) + "% of " + a.rule_closed_alerts + " closed"]
    ].forEach(function (r) { var tr = el("tr"); tr.appendChild(el("td", {}, r[0])); tr.appendChild(el("td", {}, r[1])); facts.appendChild(tr); });

    var parts = Object.keys(a.pts).filter(function (k) { return a.pts[k]; }).sort(function (x, y) { return a.pts[y] - a.pts[x]; });
    var W = 520, rowH = 26, L = 200, max = Math.max.apply(null, parts.map(function (k) { return Math.abs(a.pts[k]); }));
    var s = svg("svg", { viewBox: "0 0 " + W + " " + (parts.length * rowH + 6), role: "img", "aria-label": "Points each context factor adds to this alert's priority" });
    parts.forEach(function (k, i) {
      var y = 3 + i * rowH, v = a.pts[k], w = (W - L - 40) * Math.abs(v) / max;
      var t = svg("text", { x: L - 8, y: y + 16, "text-anchor": "end" }); t.textContent = D.factors[k]; s.appendChild(t);
      s.appendChild(svg("rect", { x: L, y: y + 5, width: Math.max(w, 1), height: rowH - 12, rx: 2, fill: v < 0 ? css("p4") : css("primary") }));
      var n = svg("text", { x: L + w + 6, y: y + 16 }); n.textContent = (v > 0 ? "+" : "") + v; s.appendChild(n);
    });
    var cw = document.getElementById("chart-why"); cw.textContent = ""; cw.appendChild(s);

    var sim = document.getElementById("similar"); sim.textContent = "";
    a.similar.forEach(function (r) {
      var d = el("div", { class: "inc" }); d.appendChild(el("strong", {}, r.id + " · " + r.title)); d.appendChild(el("p", {}, r.text)); sim.appendChild(d);
    });
    document.getElementById("rb-title").textContent = "Runbook: " + a.runbook.title;
    var ol = document.getElementById("rb-steps"); ol.textContent = "";
    a.runbook.steps.forEach(function (st) { ol.appendChild(el("li", {}, st)); });
    document.getElementById("note").textContent = ""; document.getElementById("draft-steps").hidden = true;
    document.getElementById("note-hint").hidden = false; document.getElementById("recorded").textContent = "";
    document.getElementById("analyst-note").value = "";
  }
  document.getElementById("draft").addEventListener("click", function () {
    var btn = this, a = queue.find(function (x) { return x.alert_id === selected; }), note = document.getElementById("note");
    btn.disabled = true; note.textContent = ""; document.getElementById("note-hint").hidden = true;
    note.appendChild(el("div", { class: "skeleton" })); note.appendChild(el("div", { class: "skeleton" }));
    staged(document.getElementById("draft-steps"), ["Enriching with asset and owner context",
      "Searching past incidents with Cortex Search", "Matching the runbook", "Drafting the triage note with the Cortex Agent"], function () {
      note.textContent = "";
      note.appendChild(el("span", { class: "badge sample" }, "Sample AI response"));
      md(note, a.note);
      note.appendChild(el("p", { class: "sub" }, "A draft for the analyst to review. It does not decide the alert."));
      document.getElementById("analyst-note").value = a.note.replace(/\*/g, "");
      btn.disabled = false;
    });
  });
  document.getElementById("record").addEventListener("click", function () {
    decided[selected] = action === "Close as benign" ? "Closed" : action === "Contain" ? "Contained" : "Escalated";
    var kept = document.getElementById("analyst-note").value;
    renderInvestigate(); renderQueue();
    document.getElementById("analyst-note").value = kept;
    var r = document.getElementById("recorded"); r.textContent = "";
    r.appendChild(el("div", { class: "ok" }, "Recorded " + action + " for " + selected +
      " in this browser session. In Live mode the app writes decisions to the TRIAGE_DECISIONS table."));
  });

  // ---------- ask ----------
  var chat = document.getElementById("chat"), sug = document.getElementById("suggest"), busy = false;
  function addMsg(cls, build) { var m = el("div", { class: "msg " + cls }); build(m); chat.appendChild(m); return m; }
  function answer(q) {
    if (busy) return;
    busy = true; sug.hidden = true; document.getElementById("suggest-label").hidden = true;
    addMsg("user", function (m) { m.textContent = q; });
    var hit = D.chat.find(function (c) { return c.q.toLowerCase() === q.toLowerCase(); });
    var holder = addMsg("bot", function (m) { m.appendChild(el("ul", { class: "steps" })); });
    staged(holder.firstChild, ["Planning with the Cortex Agent", "Querying the SOC_OPERATIONS semantic view with Cortex Analyst",
      "Searching past incidents and runbooks with Cortex Search", "Writing the answer"], function () {
      holder.textContent = "";
      holder.appendChild(el("span", { class: "badge sample" }, "Sample AI response"));
      if (!hit) { md(holder, "Sample mode answers the suggested questions. Run the app in Live mode to ask the Cortex Agent anything about the alert data, past incidents and runbooks."); }
      else {
        md(holder, hit.a);
        if (hit.table) {
          var wrap = el("div", { class: "scroll" }), t = el("table"), tr = el("tr");
          hit.table.cols.forEach(function (c) { tr.appendChild(el("th", { scope: "col" }, c)); });
          var thd = el("thead"); thd.appendChild(tr); t.appendChild(thd);
          var tb = el("tbody");
          hit.table.rows.forEach(function (r) {
            var row = el("tr"); r.forEach(function (v) { row.appendChild(el("td", {}, typeof v === "number" && v < 1 && v > 0 ? Math.round(v * 100) + "%" : v)); });
            tb.appendChild(row);
          });
          t.appendChild(tb); wrap.appendChild(t); holder.appendChild(wrap);
        }
        if (hit.sources.length) holder.appendChild(el("p", { class: "sub" }, "Sources: " + hit.sources.map(function (s) { return s.id + " " + s.title; }).join(", ")));
      }
      busy = false;
    });
  }
  D.chat.forEach(function (c) {
    var b = el("button", { class: "chip", type: "button" }, c.q);
    b.addEventListener("click", function () { answer(c.q); });
    sug.appendChild(b);
  });
  document.getElementById("ask-form").addEventListener("submit", function (e) {
    e.preventDefault(); var i = document.getElementById("ask-input"); if (i.value.trim()) { answer(i.value.trim()); i.value = ""; }
  });

  // ---------- navigation ----------
  function show(id) {
    document.querySelectorAll(".page").forEach(function (p) { p.hidden = p.id !== id; });
    document.querySelectorAll(".nav").forEach(function (b) {
      var on = b.getAttribute("data-page") === id;
      b.classList.toggle("active", on);
      if (on) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current");
    });
    if (id === "investigate") renderInvestigate();
    if (location.hash !== "#" + id) history.replaceState(null, "", "#" + id);
    window.scrollTo(0, 0);
  }
  document.querySelectorAll(".nav").forEach(function (b) { b.addEventListener("click", function () { show(b.getAttribute("data-page")); }); });
  document.querySelectorAll("[data-asof]").forEach(function (n) { n.textContent = D.asOf; });
  renderQueue();
  var start = location.hash.slice(1);
  show(["inbox", "investigate", "ask"].indexOf(start) >= 0 ? start : "inbox");
})();
