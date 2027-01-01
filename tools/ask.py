#!/usr/bin/env python3
"""Ask the pinned OSV PyPI export what it holds for one package.

This reads the same sharded index the page's "Use now" demo reads, so the number you get
on the command line is the number a visitor gets in the browser. The index is checked
against the feed by tools/index_feed.py --check, and the feed is checked against the
archive by tools/verify.py.

    python3 tools/ask.py requests
    python3 tools/ask.py tensorflow --format markdown --out tensorflow.md
    python3 tools/ask.py reqeusts                  # a typo: says so and suggests the real name

Exit 0 when the archive holds records for the package, 1 when it holds none (which is an
answer, not an error), 2 for a usage mistake, 3 when the index has not been built.
"""
import argparse, difflib, json, os, re, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INDEX = os.path.join(ROOT, "data", "index")


def norm(name):
    return re.sub(r"[-_.]+", " ", str(name)).strip().lower().replace(" ", "-")


def shard_of(name):
    c = name[:1]
    return c if c.isalpha() and c.isascii() else "other"


def load(name):
    path = os.path.join(INDEX, shard_of(name) + ".json")
    if not os.path.exists(path):
        return None
    return json.load(open(path, encoding="utf-8"))


def manifest():
    path = os.path.join(INDEX, "manifest.json")
    return json.load(open(path, encoding="utf-8")) if os.path.exists(path) else {"counts": {}, "source": {}}


_cache = {}


def shard_doc(name):
    key = shard_of(name)
    if key not in _cache:
        path = os.path.join(INDEX, key + ".json")
        _cache[key] = json.load(open(path, encoding="utf-8")) if os.path.exists(path) else None
    return _cache[key]


def real_package(name):
    """A name the feed files against as a vulnerability, not only as a squatter of someone else's."""
    doc = shard_doc(name)
    if not doc or name not in doc["packages"]:
        return False
    return any(not doc["records"][i]["m"] for i in doc["packages"][name])


def suggestions(name):
    """Closest names, preferring packages the feed treats as real: a typo's nearest neighbours
    in this archive are often the typosquats filed against it, which is the wrong thing to
    hand someone who mistyped a real package."""
    path = os.path.join(INDEX, "names.json")
    if not os.path.exists(path):
        return []
    names = json.load(open(path, encoding="utf-8"))
    scored = []
    # A name that is simply absent from the feed - `six` is a real package nobody has filed
    # against - must not be handed three unrelated names as if it were a typo. The floor is
    # high enough that only a plausible misspelling gets a suggestion.
    for cand in difflib.get_close_matches(name, names, n=12, cutoff=0.8):
        ratio = difflib.SequenceMatcher(None, name, cand).ratio()
        scored.append((ratio + (0.25 if real_package(cand) else 0.0), ratio, cand))
    scored.sort(reverse=True)
    return [c for _, _, c in scored[:3]]


def rows(name):
    """Every record naming this package, newest first, with the facts a report needs."""
    doc = load(name)
    if doc is None:
        return None, []
    ids = doc["packages"].get(name)
    if not ids:
        return doc, []
    recs = [doc["records"][i] for i in ids]
    recs.sort(key=lambda r: (r["p"], r["i"]), reverse=True)
    return doc, recs


def line_for(rec):
    kind = "MALICIOUS PACKAGE" if rec["m"] else ("CVSS in feed" if rec["s"] else "no CVSS in feed")
    fixed = ", ".join(rec["v"]) if rec["v"] else "no fixed version named"
    cves = ", ".join(rec["c"]) if rec["c"] else "no CVE alias"
    return rec["i"], cves, kind, fixed, rec["p"], rec["t"]


def render_text(name, doc, recs, asks):
    out = []
    src = doc["source"]
    out.append("ganana - OSV PyPI export")
    out.append("source  %s" % src["url"])
    counts = manifest()["counts"]
    out.append("archive sha256 %s (%s bytes, %s records, %s packages)" % (
        src["sha256"], "{:,}".format(src["bytes"]), "{:,}".format(counts.get("records", 0)),
        "{:,}".format(counts.get("packages", 0))))
    out.append("")
    if not recs:
        out.append("package  %s" % asks)
        out.append("records  none")
        out.append("")
        out.append("The pinned archive carries no record naming %s." % name)
        out.append("That is not a statement that the package is safe: this archive only holds packages")
        out.append("that some advisory names, so a package with no record is a package nobody has filed")
        out.append("against in this feed - or a name that is not on PyPI at all. The archive cannot tell")
        out.append("those two apart, and neither can this tool.")
        near = suggestions(name)
        if near:
            out.append("")
            out.append("Did you mean: %s?" % ", ".join(near))
        return "\n".join(out)
    cves = sorted({c for r in recs for c in r["c"]})
    nofix = sum(1 for r in recs if not r["v"])
    mal = sum(1 for r in recs if r["m"])
    out.append("package  %s" % asks)
    out.append("records  %d across %d CVEs; %d name no fixed version%s" % (
        len(recs), len(cves), nofix, "; %d are malicious-package records" % mal if mal else ""))
    out.append("")
    width = max(len(r["i"]) for r in recs)
    for rec in recs:
        i, c, kind, fixed, pub, t = line_for(rec)
        out.append("%-*s  %s  %s  %s" % (width, i, c, pub, kind))
        out.append("%s  fixed: %s" % (" " * width, fixed))
        if t:
            out.append("%s  %s" % (" " * width, t))
    out.append("")
    out.append("What this does not claim: a record with no CVSS is not unscorable, it is unscored in this")
    out.append("feed; a record with no fixed version does not mean no fix exists, only that this record")
    out.append("names none. The counts are of one pinned archive, not of PyPI today.")
    return "\n".join(out)


def render_markdown(name, doc, recs, asks):
    src = doc["source"]
    out = ["# %s - advisories in the pinned OSV PyPI export" % asks, ""]
    out.append("- source: `%s`" % src["url"])
    out.append("- archive sha256: `%s`, %s bytes, fetched %s" % (
        src["sha256"], "{:,}".format(src["bytes"]), src.get("fetched") or "unknown"))
    out.append("")
    if not recs:
        out.append("The pinned archive carries **no record** naming `%s`. That is not a statement that the" % name)
        out.append("package is safe: the archive only holds packages some advisory names.")
        return "\n".join(out) + "\n"
    cves = sorted({c for r in recs for c in r["c"]})
    out.append("%d records across %d CVEs, %d naming no fixed version." % (len(recs), len(cves),
                                                                          sum(1 for r in recs if not r["v"])))
    out.append("")
    out.append("| advisory | CVE | published | CVSS in feed | fixed version | summary |")
    out.append("| --- | --- | --- | --- | --- | --- |")
    for rec in recs:
        i, c, kind, fixed, pub, t = line_for(rec)
        out.append("| `%s` | %s | %s | %s | %s | %s |" % (
            i, c, pub, "yes" if rec["s"] else "no", fixed, t.replace("|", "\\|")))
    out.append("")
    out.append("Reproduce: `python3 tools/ask.py %s --format markdown`." % name)
    return "\n".join(out) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description="What does the pinned OSV PyPI export hold for one package?")
    ap.add_argument("package")
    ap.add_argument("--format", choices=["text", "markdown", "json"], default="text")
    ap.add_argument("--out", help="write the answer to this file instead of stdout")
    args = ap.parse_args(argv)

    asks = args.package.strip()
    if not asks:
        print("ask.py: give a package name, for example: python3 tools/ask.py requests", file=sys.stderr)
        return 2
    name = norm(asks)
    if not os.path.isdir(INDEX) or not os.listdir(INDEX):
        print("ask.py: the index is not built. Run:\n\n    python3 tools/pin.py\n    python3 tools/index_feed.py",
              file=sys.stderr)
        return 3
    doc, recs = rows(name)
    if doc is None:
        # No shard for that letter: the name is not in the archive at all.
        doc = {"source": json.load(open(os.path.join(INDEX, "manifest.json")))["source"],
               "packages": {}, "records": []}
    if not recs and args.format == "text":
        near = suggestions(name)
        if near:
            print("ask.py: no package named %r in the pinned archive. Did you mean: %s?"
                  % (asks, ", ".join(near)), file=sys.stderr)
    if args.format == "json":
        payload = {"asked": asks, "package": name, "source": doc["source"],
                   "records": [] if not recs else [dict(zip(
                       ("advisory", "cves", "cvss_in_feed", "fixed_versions", "published", "summary"),
                       (r["i"], r["c"], bool(r["s"]), r["v"], r["p"], r["t"]))) for r in recs]}
        text = json.dumps(payload, indent=1, sort_keys=True) + "\n"
    elif args.format == "markdown":
        text = render_markdown(name, doc, recs, asks)
    else:
        text = render_text(name, doc, recs, asks) + "\n"
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text)
        print("wrote %s (%d bytes)" % (args.out, len(text.encode())))
    else:
        sys.stdout.write(text)
    return 0 if recs else 1


if __name__ == "__main__":
    sys.exit(main())
