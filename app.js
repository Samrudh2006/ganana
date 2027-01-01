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

/* ---- Use now: the package check ------------------------------------------------
 * Reads one shard of data/index/<c>.json, built from the same pinned archive the rest
 * of the page measures. No server, no account, no key: a static file on this site. */
(function () {
  var form = document.getElementById("ask-form");
  if (!form) return;
  var input = document.getElementById("pkg");
  var button = document.getElementById("ask-go");
  var status = document.getElementById("ask-status");
  var out = document.getElementById("ask-out");
  var buildPromise = null;
  var cache = {};
  var answeredFor = null;   // the normalised name the card on screen describes

  function buildVersion() {
    // The index changes only when the feed does, which is when a new build ships. Naming the
    // build in the URL keeps a returning visitor's cached shard and this page in step.
    if (!buildPromise) {
      buildPromise = fetch("build.json?cb=" + Date.now(), { cache: "no-store" })
        .then(function (r) { return r.ok ? r.json() : {}; })
        .catch(function () { return {}; });
    }
    return buildPromise.then(function (b) { return String(b.short || "").slice(0, 7); });
  }

  function normalise(name) {
    return String(name || "").trim().toLowerCase().replace(/[-_.]+/g, "-");
  }
  function shardOf(name) {
    var c = name.slice(0, 1);
    return /^[a-z]$/.test(c) ? c : "other";
  }
  function say(msg, bad) {
    status.textContent = msg;
    status.className = "ask-status" + (bad ? " bad" : "");
  }
  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"]/g, function (c) {
      return ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c];
    });
  }

  function getShard(shard) {
    if (cache[shard]) return Promise.resolve(cache[shard]);
    return buildVersion().then(function (v) {
      var url = "data/index/" + shard + ".json" + (v ? "?v=" + v : "");
      return fetch(url, { cache: "no-store" }).then(function (r) {
        if (r.status === 404) return null;           // that letter has no packages at all
        if (!r.ok) throw new Error("HTTP " + r.status);
        return r.json();
      });
    }).then(function (doc) { cache[shard] = doc; return doc; });
  }

  function getNames() {
    if (cache.__names) return Promise.resolve(cache.__names);
    return buildVersion().then(function (v) {
      return fetch("data/index/names.json" + (v ? "?v=" + v : ""), { cache: "no-store" })
        .then(function (r) { if (!r.ok) throw new Error("HTTP " + r.status); return r.json(); })
        .then(function (n) { cache.__names = n; return n; });
    });
  }

  function ratio(a, b) {
    // Damerau-Levenshtein, because the commonest typo is two letters swapped: without the
    // transposition rule "reqeusts" looks closer to "reqeosts" than to "requests", which is
    // the one suggestion a reader would find absurd.
    if (a === b) return 1;
    var la = a.length, lb = b.length;
    if (!la || !lb) return 0;
    var d = [], i, j;
    for (i = 0; i <= la; i++) { d[i] = [i]; }
    for (j = 0; j <= lb; j++) { d[0][j] = j; }
    for (i = 1; i <= la; i++) {
      for (j = 1; j <= lb; j++) {
        var cost = a[i - 1] === b[j - 1] ? 0 : 1;
        d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost);
        if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
          d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
        }
      }
    }
    return 1 - d[la][lb] / Math.max(la, lb);
  }

  function suggest(name, names, doc) {
    // A typo's nearest neighbours in this archive are often the typosquats filed against it,
    // which is the wrong thing to hand someone who mistyped a real package. Names the feed
    // files as something other than a malicious package rank first.
    var best = [];
    for (var i = 0; i < names.length; i++) {
      var r = ratio(name, names[i]);
      if (r < 0.8) continue;   // only a plausible misspelling earns a suggestion
      var ids = doc && doc.packages ? doc.packages[names[i]] : null;
      var real = ids && ids.length ? ids.some(function (j) { return !doc.records[j].m; }) : false;
      best.push([r + (real ? 0.25 : 0), names[i]]);
    }
    best.sort(function (a, b) { return b[0] - a[0]; });
    return best.slice(0, 3).map(function (p) { return p[1]; });
  }

  function table(doc, recs) {
    var rows = recs.map(function (r) {
      var fixed = (r.v || []).length ? r.v.join(", ") : '<span class="mal">no fixed version named</span>';
      var cves = (r.c || []).length ? r.c.join(", ") : "no CVE alias";
      var tag = r.m ? ' <span class="mal">malicious package</span>' : (r.s ? "" : " no CVSS in feed");
      return "<tr><td class=\"mono\">" + esc(r.i) + "</td><td class=\"mono\">" + esc(cves) + "</td>" +
        '<td class="mono">' + esc(r.p) + "</td><td>" + fixed + "</td>" +
        '<td class="sum">' + esc(r.t) + tag + "</td></tr>";
    }).join("");
    return '<div class="tablewrap"><table><thead><tr><th>advisory</th><th>CVE</th><th>published</th>' +
      "<th>fixed version</th><th>summary</th></tr></thead><tbody>" + rows + "</tbody></table></div>";
  }

  function render(doc, name, asked) {
    var ids = doc && doc.packages ? doc.packages[name] : null;
    if (!ids || !ids.length) {
      getNames().then(function (names) {
        var near = suggest(name, names, doc);
        var html = '<div class="ask-card none"><h3>no record: ' + esc(asked) + '</h3>' +
          '<p class="ask-facts">The pinned archive carries no advisory naming <b>' + esc(name) + "</b>.</p>" +
          "<p>That is not a statement that the package is safe. The archive only holds packages some advisory " +
          "names, so a package with no record is one nobody in this feed has filed against, or a name that is " +
          "not on PyPI at all, and it cannot tell those apart.</p>";
        if (near.length) {
          html += '<p class="ask-suggest">Did you mean: ' + near.map(function (n) {
            return '<button type="button" data-name="' + esc(n) + '">' + esc(n) + "</button>";
          }).join(" ") + "</p>";
        }
        html += "</div>";
        out.innerHTML = html;
        say("no record for " + name);
      }).catch(function () {
        out.innerHTML = '<div class="ask-card none"><h3>no record: ' + esc(asked) + "</h3><p>The pinned " +
          "archive carries no advisory naming <b>" + esc(name) + "</b>. That is not a statement that it is safe.</p></div>";
        say("no record for " + name);
      });
      return;
    }
    var recs = ids.map(function (i) { return doc.records[i]; })
      .sort(function (a, b) { return a.p < b.p ? 1 : a.p > b.p ? -1 : (a.i < b.i ? 1 : -1); });
    var cves = {};
    recs.forEach(function (r) { (r.c || []).forEach(function (c) { cves[c] = 1; }); });
    var nofix = recs.filter(function (r) { return !(r.v || []).length; }).length;
    var mal = recs.filter(function (r) { return r.m; }).length;
    var src = doc.source || {};
    out.innerHTML = '<div class="ask-card"><h3>' + esc(asked) + "</h3>" +
      '<p class="ask-facts"><b>' + recs.length + "</b> records across <b>" + Object.keys(cves).length +
      "</b> CVEs · <b>" + nofix + "</b> name no fixed version" +
      (mal ? " · <b>" + mal + "</b> malicious-package records" : "") + "</p>" +
      '<p class="ask-facts">source: OSV PyPI export, archive sha256 <b>' + esc(String(src.sha256 || "").slice(0, 16)) +
      "…</b>, " + (src.fetched || "fetch time not recorded") + "</p></div>" + table(doc, recs);
    say(recs.length + " records for " + name);
  }

  function ask(asked) {
    var name = normalise(asked);
    answeredFor = name;
    if (!name) {
      say("type a package name first", true);
      input.focus();
      return;
    }
    button.disabled = true;
    say("reading the index for " + name + "…");
    out.innerHTML = "";
    getShard(shardOf(name)).then(function (doc) {
      render(doc, name, asked);
    }).catch(function (err) {
      say("the index did not load (" + err.message + ")", true);
      out.innerHTML = '<div class="ask-card none"><h3>the index did not load</h3>' +
        "<p>This check reads one static file from this site, so a blocked connection, an offline device or a " +
        "proxy in the way is the usual cause. Nothing was sent anywhere: there is no server behind this box.</p>" +
        "<p>Try again, or use the command line, which reads the same index: " +
        "<code>python3 tools/ask.py " + esc(name) + "</code></p></div>";
    }).then(function () {
      button.disabled = false;
    });
  }

  form.addEventListener("submit", function (e) {
    e.preventDefault();
    ask(input.value);
  });
  // A field and an answer that disagree is worse than no answer: the reader cannot tell which
  // one the number belongs to. Autofill, a paste or a keystroke can all change the field without
  // going through Check, so any edit that leaves the answered name behind clears the card.
  function edited() {
    if (!answeredFor) return;
    if (normalise(input.value) === answeredFor) return;
    answeredFor = null;
    out.innerHTML = "";
    say("nothing checked yet");
  }
  input.addEventListener("input", edited);
  input.addEventListener("change", edited);
  out.addEventListener("click", function (e) {
    var b = e.target.closest ? e.target.closest("button[data-name]") : null;
    if (!b) return;
    input.value = b.getAttribute("data-name");
    ask(input.value);
  });
})();
