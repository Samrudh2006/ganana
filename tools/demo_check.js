#!/usr/bin/env node
/* demo_check.js - does the "Use now" box actually answer, in the page, with no server?

Reading app.js tells you what the code intends. This runs the page's own script in a stub
DOM, submits the form the way a visitor does, and reads what the box shows: the record
count for a real package, the "no record" answer for a typo with its suggestion, and the
message a visitor meets when the index cannot be fetched at all.

    node tools/demo_check.js
Exit 0 when every case behaves, 1 otherwise, 3 when the index has not been built.
*/
"use strict";
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const ROOT = path.join(__dirname, "..");
if (!fs.existsSync(path.join(ROOT, "data", "index", "manifest.json"))) {
  console.error("NOTHING TO CHECK: run python3 tools/index_feed.py first");
  process.exit(3);
}

function run(opts) {
  const sink = {};
  const listeners = {};
  function makeEl(name) {
    const t = { __n: name, textContent: "", innerHTML: "", value: "", disabled: false, children: [] };
    return new Proxy(t, {
      get(o, p) {
        if (p in o) return o[p];
        if (typeof p === "symbol") return undefined;
        if (p === "toString") return () => "";
        if (p === "addEventListener") return (k, fn) => ((listeners[name] = listeners[name] || {}), (listeners[name][k] = listeners[name][k] || []).push(fn));
        if (p === "closest") return () => null;
        if (p === "focus" || p === "setAttribute" || p === "remove") return () => {};
        if (p === "querySelectorAll") return () => [];
        if (p === "appendChild") return (c) => { o.children.push(c); return c; };
        if (p === "querySelector") return () => makeEl(name + " q");
        return () => makeEl(name + "." + String(p));
      },
      set(o, p, v) { o[p] = v; if (p === "textContent" || p === "innerHTML") sink[name + "." + p] = v; return true; },
    });
  }
  const ids = new Map();
  const document = {
    getElementById(id) { if (!ids.has(id)) ids.set(id, makeEl(id)); return ids.get(id); },
    querySelector(sel) { if (!ids.has(sel)) ids.set(sel, makeEl(sel)); return ids.get(sel); },
    querySelectorAll: () => [], getElementsByTagName: () => [],
    createElement: (t) => makeEl(t), createTextNode: () => makeEl("text"),
    addEventListener: () => {}, body: makeEl("body"), head: makeEl("head"), documentElement: makeEl("html"),
  };
  let pending = 0, lastFetch = 0;
  function localFetch(url) {
    const rel = String(url).split("?")[0].replace(/^\.?\//, "");
    pending++; lastFetch = Date.now();
    return new Promise((resolve, reject) => {
      setImmediate(() => {
        pending--;
        if (opts.failIndex && rel.startsWith("data/index/")) return reject(new Error("network blocked"));
        let body = null;
        try { body = fs.readFileSync(path.join(ROOT, rel), "utf8"); } catch (e) {}
        resolve({ ok: body !== null, status: body === null ? 404 : 200,
                  json: () => Promise.resolve(JSON.parse(body)),
                  text: () => Promise.resolve(body) });
      });
    });
  }
  const sandbox = {
    console: { log() {}, warn() {}, error() {} }, document, fetch: localFetch,
    location: { href: "http://localhost/", hostname: "localhost", pathname: "/", search: "" },
    navigator: { userAgent: "demo-check" },
    localStorage: { getItem: () => null, setItem() {} },
    matchMedia: () => ({ matches: false, addEventListener() {} }),
    requestAnimationFrame: (f) => setTimeout(f, 0), setTimeout, clearTimeout,
    setInterval: () => 0, clearInterval() {},
    URL, URLSearchParams, TextEncoder, TextDecoder, Intl, Date, Math, JSON, Promise, Error, Object, Array, String, Number,
    crypto: require("crypto").webcrypto, performance: { now: () => Date.now() },
  };
  sandbox.window = sandbox; sandbox.globalThis = sandbox; sandbox.self = sandbox;
  vm.runInNewContext(fs.readFileSync(path.join(ROOT, "app.js"), "utf8"), sandbox, { filename: "app.js", timeout: 20000 });
  return { ids, listeners, sink, wait: () => new Promise((res) => {
    const started = Date.now();
    (function poll() {
      if ((pending > 0 || Date.now() - lastFetch < 300) && Date.now() - started < 20000) return setTimeout(poll, 50);
      setTimeout(res, 200);
    })();
  }) };
}

async function submit(asked, opts) {
  const env = run(opts || {});
  const input = env.ids.get("pkg");
  const form = env.ids.get("ask-form");
  input.value = asked;
  const onSubmit = env.listeners["ask-form"] && env.listeners["ask-form"].submit;
  if (!onSubmit || !onSubmit.length) throw new Error("the form has no submit handler, so the button does nothing");
  onSubmit[0]({ preventDefault() {} });
  await env.wait();
  return {
    status: env.ids.get("ask-status").textContent,
    out: env.ids.get("ask-out").innerHTML,
    button: env.ids.get("ask-go"),
  };
}

const cases = [];
function check(label, ok, detail) { cases.push({ label, ok, detail }); }

(async () => {
  const good = await submit("requests");
  check("a real package answers with its records",
    /16<\/b> records across <b>8<\/b> CVEs/.test(good.out) && /archive sha256 <b>675a23733846d888/.test(good.out),
    good.status);
  check("the answer names its source", /OSV PyPI export, archive sha256/.test(good.out), "");
  check("the answer is a table a reader can use", /<th>advisory<\/th>/.test(good.out) && /PYSEC-/.test(good.out), "");
  check("the button is usable again afterwards", good.button.disabled === false, "disabled=" + good.button.disabled);

  const typo = await submit("reqeusts");
  check("a typo says no record rather than failing",
    /no record: reqeusts/.test(typo.out) && /not a statement that the package is safe/.test(typo.out), typo.status);
  check("a typo suggests the real name", /data-name="requests"/.test(typo.out), "");

  // A real package nobody has filed against must not be handed unrelated names as if the
  // query were a typo: `six` is absent from this archive, which is an answer, not a mistake.
  const absent = await submit("six");
  check("a real package with no records gets no did-you-mean",
    /no record: six/.test(absent.out) && !/data-name=/.test(absent.out), absent.status);

  const missing = await submit("this-package-does-not-exist-xyz");
  check("an unknown name answers no record", /no record: this-package-does-not-exist-xyz/.test(missing.out), missing.status);

  // A name whose first character is not a letter lands in the catch-all shard. That shard was
  // once named "_", which GitHub Pages refuses to serve, and every local check passed while the
  // live page answered "no record" for these names.
  const digit = await submit("0requests");
  check("a name that starts with a digit answers from the catch-all shard",
    /records across/.test(digit.out) && !/no record/.test(digit.out), digit.status);

  const dotted = await submit("Zope.Interface");
  check("a name with dots and capitals is read as its normal form",
    /no record: Zope\.Interface/.test(dotted.out) || /records for zope-interface/.test(dotted.status), dotted.status);

  // The field and the answer must never disagree: an edit that leaves the answered name behind
  // clears the card, and tapping a suggestion re-runs the check instead of filling and waiting.
  {
    const env = run({});
    const input = env.ids.get("pkg");
    const form = env.ids.get("ask-form");
    input.value = "requests";
    env.listeners["ask-form"].submit[0]({ preventDefault() {} });
    await env.wait();
    const hadAnswer = /records across/.test(env.ids.get("ask-out").innerHTML);
    input.value = "django";
    (env.listeners["pkg"].input || []).forEach((fn) => fn({}));
    check("editing the field clears the answer it no longer belongs to",
      hadAnswer && env.ids.get("ask-out").innerHTML === "" && /nothing checked yet/.test(env.ids.get("ask-status").textContent),
      env.ids.get("ask-status").textContent);
  }
  {
    const env = run({});
    const input = env.ids.get("pkg");
    input.value = "reqeusts";
    env.listeners["ask-form"].submit[0]({ preventDefault() {} });
    await env.wait();
    const sugg = (env.ids.get("ask-out").innerHTML.match(/data-name="([^"]+)"/) || [])[1];
    env.ids.get("ask-out").__click = true;
    (env.listeners["ask-out"].click || []).forEach((fn) => fn({ target: { closest: () => ({ getAttribute: () => sugg }) } }));
    await env.wait();
    check("tapping a suggestion answers for it rather than leaving the old card",
      /records across/.test(env.ids.get("ask-out").innerHTML) && /records for requests/.test(env.ids.get("ask-status").textContent),
      env.ids.get("ask-status").textContent);
  }

  const offline = await submit("requests", { failIndex: true });
  check("a blocked index says so instead of hanging",
    /the index did not load/.test(offline.out) && /ask\.py/.test(offline.out) && /did not load/.test(offline.status),
    offline.status);
  check("the button comes back after a failure", offline.button.disabled === false, "disabled=" + offline.button.disabled);

  let failed = 0;
  cases.forEach((c) => {
    if (!c.ok) failed++;
    console.log((c.ok ? "ok   " : "FAIL ") + c.label + (c.detail ? "  [" + c.detail + "]" : ""));
  });
  console.log(failed ? failed + " of " + cases.length + " failed" : "the Use now box answers every case it is meant to");
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error("DEMO: " + e.message); process.exit(1); });
