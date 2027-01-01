#!/usr/bin/env node
/* build_reader_check.js - does the page actually meet the build record?

build_info.py --check proves the files on disk match the commit build.json names.
It cannot see the page, so it passes while the page renders "build  generated
undefined, undefined files hashed": the writer and the reader disagreed on key
names and nothing in the pipeline read what a person meets.

This loads app.js in a stub DOM with a fetch that serves the repository's own
files, lets every promise settle, and then checks the rendered text:

  1. no field renders "undefined", "NaN" or "[object Object]";
  2. when build.json names a commit, that commit's short sha appears on the page;
  3. the page did not throw.

    node tools/build_reader_check.js              check the repository this file lives in
    node tools/build_reader_check.js <repo-dir>   check another checkout
    node tools/build_reader_check.js --verbose    also print the rendered text

Exit 0 clean, 1 defect, 3 nothing to check (no app.js or no build.json).
*/
"use strict";
const fs = require("fs");
const path = require("path");
const vm = require("vm");

// The interface. A reference that only works in the repository that wrote it is a reference
// nobody can adopt without forking, and two forks of one check is how they come to disagree:
// ioctrace's console loads six scripts in order and beaconhunter's page and record are both
// under docs/, and each of those lanes hit the same-directory assumption independently.
//   --page <path>    the HTML a reader loads (default index.html, relative to the repository)
//   --record <path>  the build record it should be meeting (default build.json)
//   --dir <path>     the repository root (default: the one this file lives in)
// The script order is read from the page's own <script src> tags, in document order, because
// that is what a browser does - a lane that has to change this file's logic rather than pass it
// a path is reporting a defect here, not a quirk of its own page.
const argv = process.argv.slice(2);
const opts = { dir: null, page: "index.html", record: "build.json", verbose: false };
for (let i = 0; i < argv.length; i++) {
  const a = argv[i];
  if (a === "--page") opts.page = argv[++i];
  else if (a === "--record") opts.record = argv[++i];
  else if (a === "--dir") opts.dir = argv[++i];
  else if (a === "--verbose") opts.verbose = true;
  else if (!a.startsWith("--")) opts.dir = opts.dir || a;
}
const ROOT = opts.dir ? path.resolve(opts.dir) : path.join(__dirname, "..");
const PAGE = path.resolve(ROOT, opts.page);
const RECORD = path.resolve(ROOT, opts.record);
const VERBOSE = opts.verbose;
const sink = [];
const listeners = {};

function makeEl(name) {
  const t = { __n: name, textContent: "", innerHTML: "", innerText: "", value: "", children: [] };
  return new Proxy(t, {
    get(o, p) {
      // style, classList and dataset are objects even when nothing has touched them yet, so they
      // are answered before the "already set" branch: a page that calls
      // document.documentElement.classList.add() on its first line threw
      // "classList.add is not a function" until this moved up.
      if (p === "style") return o.style || (o.style = makeEl(name + ".style"));
      if (p === "classList") return o.classList || (o.classList = makeEl(name + ".classList"));
      if (p === "dataset") return o.dataset || (o.dataset = makeEl(name + ".dataset"));
      if (p in o) return o[p];
      if (typeof p === "symbol") return undefined;
      if (p === "toString" || p === Symbol.toPrimitive) return () => "";
      if (p === "querySelectorAll" || p === "getElementsByTagName" || p === "getElementsByClassName") return () => [];
      if (p === "getBoundingClientRect") return () => ({ width: 800, height: 600, top: 0, left: 0 });
      if (p === "appendChild") return (c) => { o.children.push(c); return c; };
      if (p === "insertAdjacentHTML") return (pos, html) => sink.push(String(html));
      if (p === "addEventListener") return (k, fn) => (listeners[k] = listeners[k] || []).push(fn);
      if (p === "removeEventListener" || p === "setAttribute" || p === "focus" || p === "remove") return () => {};
      if (p === "querySelector") return (sel) => makeEl(name + " " + sel);
      return () => makeEl(name + "." + String(p));
    },
    set(o, p, v) {
      o[p] = v;
      if (p === "textContent" || p === "innerHTML" || p === "innerText" || p === "value") sink.push(String(v));
      return true;
    },
  });
}

const ids = new Map();
const document = {
  getElementById(id) { if (!ids.has(id)) ids.set(id, makeEl("#" + id)); return ids.get(id); },
  querySelector(sel) { if (!ids.has(sel)) ids.set(sel, makeEl(sel)); return ids.get(sel); },
  querySelectorAll: () => [],
  getElementsByTagName: () => [],
  getElementsByClassName: () => [],
  createElement: (t) => makeEl(t),
  createTextNode: () => makeEl("text"),
  addEventListener: (k, fn) => (listeners[k] = listeners[k] || []).push(fn),
  body: makeEl("body"), head: makeEl("head"), documentElement: makeEl("html"),
};

let pending = 0;
let lastFetchAt = 0;
const missing = [];
function localFetch(url) {
  pending++;
  lastFetchAt = Date.now();
  const rel = String(url).split("?")[0].replace(/^\.?\//, "");
  let body = null;
  // Relative to the repository first, then to the page that asked: a console under docs/demo/
  // fetches ../data.json, which is neither the repository root nor a mistake.
  for (const base of [ROOT, path.dirname(PAGE)]) {
    try { body = fs.readFileSync(path.join(base, rel), "utf8"); break; } catch (e) { /* try the next */ }
  }
  if (body === null) missing.push(rel);
  return new Promise((resolve) => {
    setImmediate(() => {
      pending--;
      resolve({
        ok: body !== null,
        status: body === null ? 404 : 200,
        json: () => Promise.resolve(JSON.parse(body)),
        text: () => Promise.resolve(body),
      });
    });
  });
}

const sandbox = {
  console: { log() {}, warn() {}, error() {} },
  document, fetch: localFetch,
  location: { href: "http://localhost/", hostname: "localhost", pathname: "/", search: "",
              hash: "", protocol: "http:", origin: "http://localhost" },
  navigator: { userAgent: "build-reader-check" },
  localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
  sessionStorage: { getItem: () => null, setItem() {}, removeItem() {} },
  matchMedia: () => ({ matches: false, addEventListener() {} }),
  requestAnimationFrame: (f) => setTimeout(f, 0),
  setTimeout, clearTimeout, setInterval: () => 0, clearInterval() {},
  URL, URLSearchParams, TextEncoder, TextDecoder, Intl, Date, Math, JSON, Promise, Error, Object, Array, String, Number,
  crypto: require("crypto").webcrypto,
  performance: { now: () => Date.now() },
};
sandbox.window = sandbox; sandbox.globalThis = sandbox; sandbox.self = sandbox;
// A page may attach its listeners to window rather than to document; beaconhunter's console did,
// and threw "window.addEventListener is not a function" until these existed here.
sandbox.addEventListener = (k, fn) => (listeners[k] = listeners[k] || []).push(fn);
sandbox.removeEventListener = () => {};
sandbox.dispatchEvent = () => true;
sandbox.getComputedStyle = () => makeEl("style");
// A page that lays out on boot reads these; a stub without them throws before rendering, which
// reads as a page defect when it is a missing stub.
sandbox.scrollTo = () => {};
sandbox.innerWidth = 1280;
sandbox.innerHeight = 900;

function scriptsFor(page) {
  let html;
  try { html = fs.readFileSync(page, "utf8"); } catch (e) { return null; }
  const out = [];
  // Both shapes a page can carry: a src, and an inline block. The inline ones matter because a
  // page that builds its own DOM in a <script> renders nothing when only the src files are run -
  // kapala's console was exactly that, and a check reading its app.js alone passed on a page that
  // showed nothing.
  const re = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let m;
  while ((m = re.exec(html))) {
    const attrs = m[1] || "";
    const type = /type\s*=\s*["']([^"']+)["']/i.exec(attrs);
    if (type && !/javascript|module/i.test(type[1])) continue;   // JSON-LD and other data blocks
    const src = /\bsrc\s*=\s*["']([^"']+)["']/i.exec(attrs);
    if (src) {
      const url = src[1];
      if (/^[a-z][a-z0-9+.-]*:/i.test(url) || url.startsWith("//")) continue;  // not this repository
      const file = path.resolve(path.dirname(page), url.split("?")[0]);
      if (fs.existsSync(file)) out.push({ label: url, file: file });
    } else if (m[2].trim()) {
      out.push({ label: "inline", code: m[2] });
    }
  }
  return out;
}

if (!fs.existsSync(PAGE)) {
  console.error("NOTHING TO CHECK: there is no page at " + PAGE + " (--page names the HTML a reader loads)");
  process.exit(3);
}
if (!fs.existsSync(RECORD)) {
  console.error("NOTHING TO CHECK: there is no build record at " + RECORD + " (--record names it), so the page cannot be meeting one");
  process.exit(3);
}
let scripts = scriptsFor(PAGE);
if (scripts === null || !scripts.length) {
  const fallback = path.join(path.dirname(PAGE), "app.js");
  scripts = fs.existsSync(fallback) ? [{ label: "app.js", file: fallback }] : [];
}
if (!scripts.length) {
  console.error("NOTHING TO CHECK: " + PAGE + " loads no script of this repository, so there is nothing to render");
  process.exit(3);
}
const build = JSON.parse(fs.readFileSync(RECORD, "utf8"));
const sha = String(build.sha || build.commit || "");
const short = String(build.short || sha.slice(0, 7));

let thrown = null;
for (const script of scripts) {
  // A browser runs the next script after one throws, so this does too: the rendered text then
  // shows what a reader would actually get, which is the point of reading it.
  const code = script.code !== undefined ? script.code : fs.readFileSync(script.file, "utf8");
  const name = script.code !== undefined ? script.label : (path.relative(ROOT, script.file) || script.file);
  try {
    vm.runInNewContext(code, sandbox, { filename: name, timeout: 20000 });
  } catch (e) { thrown = thrown || e; }
}
["DOMContentLoaded", "load"].forEach((k) => (listeners[k] || []).forEach((fn) => { try { fn({}); } catch (e) { thrown = thrown || e; } }));

const started = Date.now();
(function wait() {
  const quiet = Date.now() - lastFetchAt > 400;
  if ((pending > 0 || !quiet) && Date.now() - started < 20000) return setTimeout(wait, 60);
  setTimeout(judge, 250);
})();

function staticText(page) {
  // The words the HTML itself carries. Some pages bake the build stamp into the markup instead of
  // rendering it from the record - beaconhunter's does - and a check that only read what the
  // scripts wrote would report "the page never shows it" about a page that shows it plainly.
  let html;
  try { html = fs.readFileSync(page, "utf8"); } catch (e) { return ""; }
  return html
    .replace(/<script\b[\s\S]*?<\/script>/gi, " ")
    .replace(/<style\b[\s\S]*?<\/style>/gi, " ")
    .replace(/<!--[\s\S]*?-->/g, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/g, " ").replace(/&middot;/g, "\u00b7").replace(/&amp;/g, "&")
    .replace(/\s+/g, " ").trim();
}

function visible(str) {
  // What a reader meets, not what the DOM string says: a build line is often written as
  // "build <code>abc1234</code> generated ...", and matching the raw innerHTML would miss a line
  // that renders perfectly. Tags are markup, so they come out before anything is matched.
  return String(str)
    .replace(/<[^>]*>/g, " ")
    .replace(/&nbsp;/g, " ").replace(/&middot;/g, "\u00b7").replace(/&amp;/g, "&")
    .replace(/\s+/g, " ");
}

function judge() {
  const text = visible(sink.join(" \u00b7 ")) + " \u00b7 " + staticText(PAGE);
  const problems = [];
  if (thrown) problems.push("a page script threw: " + String(thrown.message || thrown));
  ["undefined", "NaN", "[object Object]"].forEach((tok) => {
    const lit = tok.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    if (new RegExp("(^|[^A-Za-z0-9])" + lit + "($|[^A-Za-z0-9])").test(text)) {
      const i = text.indexOf(tok);
      problems.push('a field rendered "' + tok + '": ...' + text.slice(Math.max(0, i - 70), i + 70).replace(/\s+/g, " ") + "...");
    }
  });
  // The record's sha appearing anywhere is not the same as a reader meeting a build line: a sha in
  // a <meta> tag, an HTML comment or a script's source is metadata, and a page whose only build
  // line is one of those shows nothing. beaconhunter's landing page was exactly that, and a check
  // satisfied by any mention passed it. The line has to read as a line.
  if (short) {
    const asLine = new RegExp("build\\s+" + short.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "\\b", "i");
    if (!asLine.test(text)) {
      const bare = text.includes(short) || text.toUpperCase().includes(short.toUpperCase());
      problems.push("no rendered line says \"build " + short + "\"" +
                    (bare ? " - the sha is on the page, but not in a build line a reader meets"
                          : " and the page never shows it"));
    }
  }
  if (VERBOSE) console.log("rendered: " + text.slice(0, 2000));
  if (problems.length) {
    problems.forEach((p) => console.error("READER: " + p));
    console.error("READER: the page and build.json disagree, so a reader meets a broken build line");
    process.exit(1);
  }
  console.log("the page shows build " + short + " and renders no undefined, NaN or [object Object] field");
  process.exit(0);
}
