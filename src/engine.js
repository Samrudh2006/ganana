// The second engine: the same figures as tools/measure.py, computed in JavaScript
// from the same data/advisories.json. tools/engine_check.py diffs the two.
"use strict";
var fs = require("fs");
var path = require("path");
var ROOT = path.join(__dirname, "..");
var CLASSES = ["GHSA", "PYSEC", "MAL", "OSV"];

function load() {
  return JSON.parse(fs.readFileSync(path.join(ROOT, "data", "advisories.json"), "utf8"));
}

function compute() {
  var d = load();
  var adv = d.advisories;
  var byClass = {};
  CLASSES.forEach(function (k) {
    var sub = adv.filter(function (a) { return a.prefix === k; });
    if (!sub.length) return;
    byClass[k] = {
      advisories: sub.length,
      with_cvss: sub.filter(function (a) { return a.has_cvss; }).length,
      without_cvss: sub.filter(function (a) { return !a.has_cvss; }).length,
      with_fixed: sub.filter(function (a) { return a.has_fixed; }).length,
      without_fixed: sub.filter(function (a) { return !a.has_fixed; }).length,
      without_ranges: sub.filter(function (a) { return !a.has_ranges; }).length,
      without_alias: sub.filter(function (a) { return !a.aliases.length; }).length,
      with_db_severity: sub.filter(function (a) { return a.database_severity; }).length
    };
  });

  var vuln = adv.filter(function (a) { return a.prefix === "GHSA" || a.prefix === "PYSEC"; });
  var cveToAdv = {};
  vuln.forEach(function (a) {
    a.aliases.forEach(function (al) {
      if (al.indexOf("CVE-") === 0) {
        (cveToAdv[al] = cveToAdv[al] || {})[a.id] = 1;
      }
    });
  });
  var cves = Object.keys(cveToAdv);
  var multi = cves.filter(function (c) { return Object.keys(cveToAdv[c]).length > 1; });
  var hist = {};
  cves.forEach(function (c) {
    var n = String(Object.keys(cveToAdv[c]).length);
    hist[n] = (hist[n] || 0) + 1;
  });
  var mixes = {};
  multi.forEach(function (c) {
    var pre = {};
    Object.keys(cveToAdv[c]).forEach(function (id) { pre[id.split("-")[0]] = 1; });
    var k = Object.keys(pre).sort().join(" + ");
    mixes[k] = (mixes[k] || 0) + 1;
  });
  var extra = 0, dupTotal = 0;
  cves.forEach(function (c) {
    var n = Object.keys(cveToAdv[c]).length;
    extra += n - 1;
    if (n > 1) dupTotal += n;
  });

  var years = {}, noCvssYears = {};
  vuln.forEach(function (a) {
    var y = (a.published || "").slice(0, 4);
    if (!y) return;
    years[y] = (years[y] || 0) + 1;
    if (!a.has_cvss) noCvssYears[y] = (noCvssYears[y] || 0) + 1;
  });
  var pkgs = {};
  vuln.forEach(function (a) { a.packages.forEach(function (p) { pkgs[p] = (pkgs[p] || 0) + 1; }); });
  var pkgKeys = Object.keys(pkgs);
  var top = pkgKeys.slice().sort(function (a, b) { return (pkgs[b] - pkgs[a]) || (a < b ? -1 : 1); })
    .slice(0, 10).map(function (p) { return { package: p, advisories: pkgs[p] }; });

  var sortedHist = {}, sortedMixes = {}, sortedYears = {}, sortedNoCvss = {};
  Object.keys(hist).sort(function (a, b) { return Number(a) - Number(b); }).forEach(function (k) { sortedHist[k] = hist[k]; });
  Object.keys(mixes).sort(function (a, b) { return mixes[b] - mixes[a]; }).forEach(function (k) { sortedMixes[k] = mixes[k]; });
  Object.keys(years).sort().forEach(function (k) { sortedYears[k] = years[k]; });
  Object.keys(noCvssYears).sort().forEach(function (k) { sortedNoCvss[k] = noCvssYears[k]; });

  return {
    source: d.source,
    catalog: {
      advisories: adv.length,
      by_class: (function () { var o = {}; Object.keys(byClass).forEach(function (k) { o[k] = byClass[k].advisories; }); return o; })(),
      vulnerability_records: vuln.length,
      distinct_packages: pkgKeys.length,
      distinct_cves: cves.length
    },
    classes: byClass,
    duplication: {
      cves: cves.length,
      cves_in_more_than_one_advisory: multi.length,
      share: cves.length ? multi.length / cves.length : 0,
      max_advisories_for_one_cve: cves.reduce(function (m, c) { return Math.max(m, Object.keys(cveToAdv[c]).length); }, 0),
      advisories_per_cve: sortedHist,
      prefix_mixes: sortedMixes,
      extra_records_beyond_one_per_cve: extra,
      mean_advisories_per_duplicated_cve: multi.length ? dupTotal / multi.length : 0,
      examples: multi.slice().sort(function (a, b) {
        var d0 = Object.keys(cveToAdv[b]).length - Object.keys(cveToAdv[a]).length;
        return d0 !== 0 ? d0 : (a < b ? -1 : 1);
      }).slice(0, 10).map(function (c) { return { cve: c, advisories: Object.keys(cveToAdv[c]).sort() }; })
    },
    coverage: {
      vuln_without_cvss: vuln.filter(function (a) { return !a.has_cvss; }).length,
      vuln_without_fixed: vuln.filter(function (a) { return !a.has_fixed; }).length,
      by_year: sortedYears,
      without_cvss_by_year: sortedNoCvss,
      packages_with_multiple_advisories: pkgKeys.filter(function (p) { return pkgs[p] > 1; }).length,
      top_packages: top
    }
  };
}

if (require.main === module) { process.stdout.write(JSON.stringify(compute(), null, 1)); }
module.exports = { compute: compute };
