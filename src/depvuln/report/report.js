(function () {
  "use strict";
  var q = document.getElementById("q");
  var findings = Array.prototype.slice.call(document.querySelectorAll(".finding"));
  var groups = Array.prototype.slice.call(document.querySelectorAll("[data-group]"));
  var shown = document.getElementById("shown");
  var showDev = document.getElementById("show-dev");
  var showIgnored = document.getElementById("show-ignored");

  function checked(sel) {
    return Array.prototype.slice
      .call(document.querySelectorAll(sel))
      .filter(function (el) { return el.checked; })
      .map(function (el) { return el.value; });
  }

  function apply() {
    var text = (q && q.value || "").trim().toLowerCase();
    var sevs = checked("[data-filter-sev]");
    var ecos = checked("[data-filter-eco]");
    var visible = 0;
    findings.forEach(function (el) {
      var ok =
        sevs.indexOf(el.dataset.sev) !== -1 &&
        ecos.indexOf(el.dataset.eco) !== -1 &&
        (!showDev || showDev.checked || el.dataset.dev !== "1") &&
        (el.dataset.ignored !== "1" || (showIgnored && showIgnored.checked)) &&
        (!text || el.dataset.search.indexOf(text) !== -1);
      el.hidden = !ok;
      if (ok) visible++;
    });
    groups.forEach(function (g) {
      var n = g.querySelectorAll(".finding:not([hidden])").length;
      g.hidden = n === 0;
      var c = g.querySelector("[data-count]");
      if (c) c.textContent = n;
    });
    if (shown) shown.textContent = "Showing " + visible + " of " + findings.length + " findings";
  }

  document.addEventListener("input", function (ev) {
    if (ev.target.matches("input")) apply();
  });
  var toggle = document.getElementById("toggle-all");
  if (toggle) {
    toggle.addEventListener("click", function () {
      var open = toggle.textContent === "Expand all";
      findings.forEach(function (el) { if (!el.hidden) el.open = open; });
      toggle.textContent = open ? "Collapse all" : "Expand all";
    });
  }
  apply();
})();
