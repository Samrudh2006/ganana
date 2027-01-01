// Every number on the page comes from results/measurement.json. Nothing is typed in by hand.
"use strict";
var $ = function (id) { return document.getElementById(id); };
function n(x) { return Number(x).toLocaleString("en-US"); }
function pct(a, b) { return b ? (100 * a / b).toFixed(1) + "%" : "-"; }
function esc(s) { return String(s).replace(/[&<>"]/g, function (c) { return ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]; }); }

function hero(m) {
  var d = m.duplication, c = m.catalog;
  $("dup-count").textContent = n(d.cves_in_more_than_one_advisory);
  $("cve-count").textContent = n(d.cves);
  $("max-adv").textContent = n(d.max_advisories_for_one_cve);
  $("extra").textContent = n(d.extra_records_beyond_one_per_cve);
  $("adv-count").textContent = n(c.advisories);
  $("dup-bar").style.width = (100 * d.cves_in_more_than_one_advisory / d.cves).toFixed(2) + "%";
  $("dup-share").textContent = pct(d.cves_in_more_than_one_advisory, d.cves);
  $("mean-adv").textContent = d.mean_advisories_per_duplicated_cve.toFixed(2);
}

function classes(m) {
  var host = $("class-cards");
  var order = ["GHSA", "PYSEC", "MAL", "OSV"];
  host.innerHTML = "";
  order.forEach(function (k) {
    var v = m.classes[k]; if (!v) return;
    var el = document.createElement("div");
    el.className = "card";
    el.innerHTML = '<h3>' + esc(k) + '</h3><div class="n">' + n(v.advisories) + '</div>' +
      '<div class="d">no CVSS <b>' + n(v.without_cvss) + '</b> (' + pct(v.without_cvss, v.advisories) + ')</div>' +
      '<div class="d">no fixed version <b>' + n(v.without_fixed) + '</b> (' + pct(v.without_fixed, v.advisories) + ')</div>';
    host.appendChild(el);
  });
}

function dupes(m) {
  var d = m.duplication;
  var mixes = Object.keys(d.prefix_mixes).map(function (k) { return n(d.prefix_mixes[k]) + " " + k; });
  $("mixes-note").textContent = "Of the " + n(d.cves_in_more_than_one_advisory) +
    " duplicated CVEs, the record mixes are: " + mixes.join(", ") +
    ". A scanner that folds on the GHSA/PYSEC prefix alone still merges those, but a scanner that dedupes on record id reports the same CVE twice.";
  var tb = $("dup-table").querySelector("tbody");
  tb.innerHTML = "";
  d.examples.forEach(function (e) {
    var tr = document.createElement("tr");
    tr.innerHTML = '<td class="mono">' + esc(e.cve) + '</td><td class="num">' + e.advisories.length +
      '</td><td class="mono">' + e.advisories.map(esc).join("<br>") + '</td>';
    tb.appendChild(tr);
  });
  var hist = Object.keys(d.advisories_per_cve).map(function (k) {
    return k + " record" + (k === "1" ? "" : "s") + ": " + n(d.advisories_per_cve[k]) + " CVEs";
  });
  $("hist-note").textContent = hist.join(" · ");
}

function scores(m) {
  var tb = $("score-table").querySelector("tbody");
  tb.innerHTML = "";
  ["GHSA", "PYSEC", "MAL", "OSV"].forEach(function (k) {
    var v = m.classes[k]; if (!v) return;
    var tr = document.createElement("tr");
    tr.innerHTML = '<td class="mono">' + esc(k) + '</td><td class="num">' + n(v.advisories) +
      '</td><td class="num">' + n(v.with_cvss) + '</td><td class="num">' + n(v.without_cvss) +
      '</td><td class="num">' + n(v.without_fixed) + '</td><td class="num">' + n(v.without_ranges) + '</td>';
    tb.appendChild(tr);
  });
  var c = m.coverage;
  $("scores-note").textContent = "Across GHSA and PYSEC together, " + n(c.vuln_without_cvss) +
    " vulnerability records carry no score and " + n(c.vuln_without_fixed) + " name no fixed version.";
}

function packages(m) {
  var c = m.coverage, top = c.top_packages, max = top.length ? top[0].advisories : 1;
  var host = $("pkg-rows");
  host.innerHTML = "";
  top.forEach(function (p) {
    var el = document.createElement("div");
    el.className = "row";
    el.innerHTML = '<div class="k">' + esc(p.package) + '</div>' +
      '<div class="bar2"><i style="width:' + (100 * p.advisories / max).toFixed(2) + '%"></i></div>' +
      '<div class="num" style="text-align:right">' + n(p.advisories) + '</div>';
    host.appendChild(el);
  });
  $("pkg-note").textContent = n(c.packages_with_multiple_advisories) + " of " + n(m.catalog.distinct_packages) +
    " distinct packages carry more than one record.";
}

function source(m) {
  var s = m.source, dl = $("source-list");
  var rows = [
    ["archive", s.archive || "data/osv-pypi-all.zip"],
    ["sha256", s.sha256 || ""],
    ["bytes", s.bytes ? n(s.bytes) : ""],
    ["files in archive", s.files_in_zip ? n(s.files_in_zip) : ""],
    ["url", s.url || ""],
    ["records parsed", n(m.catalog.advisories)],
    ["distinct packages", n(m.catalog.distinct_packages)],
    ["report sha256", m.report_sha256 || ""]
  ];
  dl.innerHTML = rows.map(function (r) {
    return "<dt>" + esc(r[0]) + "</dt><dd>" + esc(r[1]) + "</dd>";
  }).join("");
  $("foot").textContent = "ganana · counts over one pinned archive · " + n(m.catalog.advisories) +
    " records, " + n(m.catalog.distinct_cves) + " CVEs, " + n(m.catalog.distinct_packages) + " packages";
}

function buildLine() {
  var el = $("build-line");
  fetch("build.json?cb=" + Date.now(), { cache: "no-store" })
    .then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
    .then(function (b) {
      // The keys here are the ones tools/build_info.py writes: sha, short, generated, and files as
      // an object keyed by path. Reading commit / generated_at / files.length rendered
      // "build  generated undefined, undefined files hashed" on the live page until 2027-01-01,
      // which is worse than no stamp because it looks like one.
      var files = Object.keys(b.files || {}).length;
      el.textContent = "build " + String(b.short || (b.sha || "").slice(0, 7)) + " generated " +
        String(b.generated || "unknown") + ", " + files + " files hashed";
      document.querySelector('meta[name="build"]').setAttribute("content", String(b.sha || ""));
    })
    .catch(function () { el.textContent = "build line unavailable: build.json did not load"; });
}

fetch("results/measurement.json?cb=" + Date.now(), { cache: "no-store" })
  .then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
  .then(function (m) { hero(m); classes(m); dupes(m); scores(m); packages(m); source(m); })
  .catch(function (e) { document.querySelector("main").insertAdjacentHTML("afterbegin",
    '<p class="note">measurement.json did not load (' + esc(e.message) + '), so no figure on this page is trustworthy.</p>'); });
buildLine();
