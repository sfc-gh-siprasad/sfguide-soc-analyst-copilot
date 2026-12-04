// Priority scoring for the hosted example. Mirrors enrich() and queue() in app/priority.py.
(function (root) {
  "use strict";
  function score(a) {
    var s = 0;
    Object.keys(a.pts).forEach(function (k) { s += a.pts[k]; });
    return Math.max(0, s);
  }
  function band(s) { return s >= 70 ? "P1" : s >= 50 ? "P2" : s >= 30 ? "P3" : "P4"; }
  function rank(alerts) {
    var out = alerts.map(function (a) { var o = Object.assign({}, a); o.score = score(a); o.priority = band(o.score); return o; });
    out.sort(function (x, y) {
      return (y.score - x.score) || (x.ts < y.ts ? 1 : x.ts > y.ts ? -1 : 0) ||
        (x.alert_id < y.alert_id ? -1 : x.alert_id > y.alert_id ? 1 : 0);
    });
    out.forEach(function (a, i) { a.rank = i + 1; });
    return out;
  }
  function why(a, labels) {
    return Object.keys(a.pts).filter(function (k) { return a.pts[k] !== 0; })
      .sort(function (x, y) { return Math.abs(a.pts[y]) - Math.abs(a.pts[x]); })
      .map(function (k) { return labels[k] + " " + (a.pts[k] > 0 ? "+" : "") + a.pts[k]; });
  }
  var api = { score: score, band: band, rank: rank, why: why };
  if (typeof module !== "undefined" && module.exports) module.exports = api; else root.SocScore = api;
})(this);
