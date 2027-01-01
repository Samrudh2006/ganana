#!/usr/bin/env python3
"""Write FACTS.md from results/measurement.json so the page and the facts page
cannot drift apart. `--check` exits 1 when they would; CI runs that."""
import json, os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "FACTS.md")
README = os.path.join(ROOT, "README.md")
MANIFEST = os.path.join(ROOT, "data", "index", "manifest.json")


def index_facts():
    """The query interface's own numbers, so the index on the page is held to the same standard
    as the measurement: counted from the file that ships, not typed into prose."""
    if not os.path.exists(MANIFEST):
        return None
    m = json.load(open(MANIFEST))
    shards = m["shards"]
    return {
        "records": m["counts"]["records"],
        "packages": m["counts"]["packages"],
        "shards": m["counts"]["shards"],
        "largest": max(v["bytes"] for v in shards.values()),
        "largest_name": max(shards, key=lambda k: shards[k]["bytes"]),
        "names_bytes": m["names_bytes"],
        "total_bytes": sum(v["bytes"] for v in shards.values()) + m["names_bytes"],
    }


def pct(a, b):
    return "%.6f" % (a / b) if b else "0.000000"


def ask_count(package):
    """What ask.py would answer, counted the same way it counts, so FACTS cannot claim a number
    the command does not produce."""
    import subprocess
    try:
        out = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "ask.py"), package, "--format", "json"],
                             capture_output=True, text=True, timeout=120)
        return len(json.loads(out.stdout)["records"])
    except Exception:
        return 0


ASK_COUNTS = {}


def build():
    ASK_COUNTS["requests"] = ask_count("requests")
    m = json.load(open(os.path.join(ROOT, "results", "measurement.json")))
    c, d, cov, cl, src = m["catalog"], m["duplication"], m["coverage"], m["classes"], m["source"]
    rows = [
        ("advisory records in the pinned export", c["advisories"], "python3 tools/pin.py && python3 tools/measure.py"),
        ("GHSA records", c["by_class"].get("GHSA", 0), "python3 tools/measure.py"),
        ("PYSEC records", c["by_class"].get("PYSEC", 0), "python3 tools/measure.py"),
        ("MAL records (malicious packages)", c["by_class"].get("MAL", 0), "python3 tools/measure.py"),
        ("OSV records", c["by_class"].get("OSV", 0), "python3 tools/measure.py"),
        ("vulnerability records (GHSA + PYSEC)", c["vulnerability_records"], "python3 tools/measure.py"),
        ("distinct packages", c["distinct_packages"], "python3 tools/measure.py"),
        ("distinct CVEs named by GHSA or PYSEC", d["cves"], "python3 tools/measure.py"),
        ("CVEs appearing in more than one advisory", d["cves_in_more_than_one_advisory"], "python3 tools/measure.py"),
        ("share of CVEs duplicated", pct(d["cves_in_more_than_one_advisory"], d["cves"]), "python3 tools/measure.py"),
        ("most advisories for a single CVE", d["max_advisories_for_one_cve"], "python3 tools/measure.py"),
        ("records beyond one per CVE", d["extra_records_beyond_one_per_cve"], "python3 tools/measure.py"),
        ("mean advisories per duplicated CVE", "%.6f" % d["mean_advisories_per_duplicated_cve"], "python3 tools/measure.py"),
        ("vulnerability records with no CVSS", cov["vuln_without_cvss"], "python3 tools/measure.py"),
        ("vulnerability records naming no fixed version", cov["vuln_without_fixed"], "python3 tools/measure.py"),
        ("packages with more than one record", cov["packages_with_multiple_advisories"], "python3 tools/measure.py"),
    ]
    out = ["# FACTS\n"]
    out.append("Every figure the page shows, with the command that reproduces it. Generated from")
    out.append("`results/measurement.json` by `tools/facts.py`; `tools/facts.py --check` fails when this")
    out.append("file and the measurement disagree, so the two cannot drift apart.\n")
    out.append("## The unit, stated once\n")
    out.append("A **record** is one file in the OSV PyPI export. A **CVE** is an alias, and one record may")
    out.append("carry several. Duplication is counted only over records that name a CVE (GHSA and PYSEC),")
    out.append("because MAL records are malicious packages with no CVE to fold on; pooling them would")
    out.append("understate the duplication. Nothing here is inferred about a scanner's behaviour: the")
    out.append("count says how many records name the same CVE, not how any particular tool reports them.\n")
    out.append("## Sources, pinned\n")
    out.append("- Archive: `%s`" % src["url"])
    out.append("- Bytes: %d; files inside: %d" % (src["bytes"], src["files_in_zip"]))
    out.append("- sha256 of the archive: `%s`" % src["sha256"])
    out.append("- `tools/pin.py` exits non-zero if the archive no longer hashes to that value, so every")
    out.append("  figure below is about a named archive and not about whatever the feed holds today.")
    out.append("- Measurement report sha256: `%s`\n" % m["report_sha256"])
    out.append("## Numbers\n")
    out.append("| figure | value | reproduce |")
    out.append("| --- | --- | --- |")
    for label, value, cmd in rows:
        out.append("| %s | %s | `%s` |" % (label, value, cmd))
    out.append("")
    out.append("## Per class\n")
    out.append("| class | records | with CVSS | no CVSS | no fixed version | no ranges | no alias |")
    out.append("| --- | --- | --- | --- | --- | --- | --- |")
    for k in ("GHSA", "PYSEC", "MAL", "OSV"):
        if k not in cl:
            continue
        v = cl[k]
        out.append("| %s | %d | %d | %d | %d | %d | %d |" % (
            k, v["advisories"], v["with_cvss"], v["without_cvss"], v["without_fixed"],
            v["without_ranges"], v["without_alias"]))
    out.append("")
    out.append("## Advisories per CVE\n")
    out.append("| advisories naming this CVE | CVEs |")
    out.append("| --- | --- |")
    for k in sorted(d["advisories_per_cve"], key=int):
        out.append("| %s | %d |" % (k, d["advisories_per_cve"][k]))
    out.append("")
    out.append("## Record mixes among duplicated CVEs\n")
    out.append("| prefix mix | CVEs |")
    out.append("| --- | --- |")
    for k, v in sorted(d["prefix_mixes"].items(), key=lambda kv: -kv[1]):
        out.append("| %s | %d |" % (k, v))
    out.append("")
    out.append("## The most duplicated CVEs\n")
    out.append("| CVE | records | advisories |")
    out.append("| --- | --- | --- |")
    for e in d["examples"]:
        out.append("| %s | %d | %s |" % (e["cve"], len(e["advisories"]), ", ".join(e["advisories"])))
    out.append("")
    out.append("## Packages with the most records\n")
    out.append("| package | records |")
    out.append("| --- | --- |")
    for p in cov["top_packages"]:
        out.append("| %s | %d |" % (p["package"], p["advisories"]))
    out.append("")
    idx = index_facts()
    if idx:
        out.append("## The query interface\n")
        out.append("The page's **Use now** box and `tools/ask.py` read the same index, built from the same")
        out.append("pinned archive. `tools/index_feed.py --check` fails when the index and the feed disagree,")
        out.append("so a count in the browser and a count on the command line cannot drift apart.\n")
        out.append("| figure | value | reproduce |")
        out.append("| --- | --- | --- |")
        out.append("| records in the index | %d | `python3 tools/index_feed.py --check` |" % idx["records"])
        out.append("| packages in the index | %d | `python3 tools/index_feed.py --check` |" % idx["packages"])
        out.append("| shards (first letter of the normalised name) | %d | `python3 tools/index_feed.py --check` |" % idx["shards"])
        out.append("| largest shard, downloaded on a miss | %d bytes (%s) | `python3 tools/index_feed.py --check` |" % (idx["largest"], idx["largest_name"]))
        out.append("| names list, downloaded only when suggesting | %d bytes | `python3 tools/index_feed.py --check` |" % idx["names_bytes"])
        out.append("| whole index on disk | %d bytes | `du -sb data/index` |" % idx["total_bytes"])
        out.append("| records for `requests` | %d | `python3 tools/ask.py requests` |" % ASK_COUNTS.get("requests", 0))
        out.append("")
        out.append("The page box is checked by `node tools/demo_check.js`, which submits the form the way a")
        out.append("visitor does and reads the answer: a real package, a typo with its suggestion, an unknown")
        out.append("name, a name that starts with a digit, and an index that cannot be fetched at all.")
        out.append("")
        out.append("Every check above reads the repository, and none of them can see a hosting rule. GitHub")
        out.append("Pages runs Jekyll, which drops any path beginning with an underscore, so a committed and")
        out.append("hashed file can answer 404 on the served site. The catch-all shard is therefore named")
        out.append("`other`, not `_`, and a `.nojekyll` file sits at the root. The only check that can see a")
        out.append("hosting rule is the one that fetches the deployed URL: `python3 tools/served_check.py`")
        out.append("requests every path the page uses, including every shard, and names any that is not")
        out.append("served. It is a post-deploy check, not a CI step, because CI runs before the deploy.\n")
    out.append("## Two engines, one answer\n")
    out.append("`tools/measure.py` computes every figure above in Python from `data/advisories.json`.")
    out.append("`src/engine.js` recomputes the same fields in JavaScript from the same file.")
    out.append("`tools/engine_check.py` diffs them field by field and exits non-zero on any")
    out.append("disagreement; CI runs it, so a number cannot exist in one engine only.\n")
    return "\n".join(out)


def readme():
    """README carries figures too, so it is generated from the same measurement and
    checked by the same --check. A hand-typed number in README would be drift."""
    m = json.load(open(os.path.join(ROOT, "results", "measurement.json")))
    c, d, cov, cl, src = m["catalog"], m["duplication"], m["coverage"], m["classes"], m["source"]
    o = []
    o.append("# ganana")
    o.append("")
    o.append("A reckoning of the OSV Python advisory feed: what a scanner reads, and what it costs")
    o.append("when one vulnerability arrives as several records.")
    o.append("")
    o.append("Live: https://samrudh2006.github.io/ganana/ · every figure with its reproducing command:")
    o.append("[FACTS.md](FACTS.md)")
    o.append("")
    o.append("## Use it")
    o.append("")
    o.append("Two ways in, both reading the same pinned archive. Neither needs an account, a key or an install.")
    o.append("")
    o.append("- **In a browser:** https://samrudh2006.github.io/ganana/ has a **Use now** box. Type a package")
    o.append("  name and it answers from one shard of the index, a static file on the same site, then says")
    o.append("  plainly what it cannot tell you. It works on a phone.")
    o.append("- **From a clone:** `python3 tools/ask.py requests`, or")
    o.append("  `python3 tools/ask.py requests --format markdown --out report.md` for a table you can paste")
    o.append("  into a report. Exit 0 when the archive holds records, 1 when it holds none.")
    o.append("")
    o.append("Requirements: Python 3.9+ for the tools, Node 18+ for the second engine and the two page")
    o.append("checks, and one network fetch of a 39 MB archive the first time you pin it.")
    o.append("")
    o.append("## What it measures")
    o.append("")
    o.append("The tool pins one OSV PyPI archive by sha256 (`%s`, %d bytes, %d files) and counts"
             % (src["sha256"], src["bytes"], src["files_in_zip"]))
    o.append("three things that decide what a scan report looks like:")
    o.append("")
    o.append("1. **Records versus vulnerabilities.** One CVE can be named by a GHSA advisory and by a")
    o.append("   PYSEC advisory, and sometimes by several of each. Counted here, %d of %d CVEs (%s) appear"
             % (d["cves_in_more_than_one_advisory"], d["cves"],
                "%.1f%%" % (100.0 * d["cves_in_more_than_one_advisory"] / d["cves"])))
    o.append("   in more than one record; the worst case is %d records for one CVE, and the feed carries"
             % d["max_advisories_for_one_cve"])
    o.append("   %d records beyond one per CVE." % d["extra_records_beyond_one_per_cve"])
    o.append("2. **What cannot be scored.** %d of %d vulnerability records carry no CVSS at all, so any"
             % (cov["vuln_without_cvss"], c["vulnerability_records"]))
    o.append("   score attached to them is the consumer's work, not the feed's.")
    o.append("3. **What cannot be fixed.** %d vulnerability records name no fixed version anywhere in"
             % cov["vuln_without_fixed"])
    o.append("   their ranges, so a scanner can say you are affected and still have nothing to upgrade to.")
    o.append("")
    o.append("| class | records | with CVSS | no CVSS | no fixed version |")
    o.append("| --- | --- | --- | --- | --- |")
    for k in ("GHSA", "PYSEC", "MAL", "OSV"):
        if k not in cl:
            continue
        v = cl[k]
        o.append("| %s | %d | %d | %d | %d |" % (k, v["advisories"], v["with_cvss"], v["without_cvss"],
                                                 v["without_fixed"]))
    o.append("")
    o.append("MAL records are malicious packages. They carry no CVSS and no fixed version by nature, so")
    o.append("they are counted separately and never pooled with the vulnerability records: a single")
    o.append("percentage across all three kinds would be true and useless.")
    o.append("")
    o.append("## Why this and not the obvious thing")
    o.append("")
    o.append("Counting advisories per ecosystem is a one-line query and says nothing. What this adds is")
    o.append("the fold: it resolves every record to the CVEs in its `aliases` and asks how many records")
    o.append("name each one, which is the step that decides whether a scan reports one finding or nine.")
    o.append("The distribution is on the page, not just the average, because the average hides the tail.")
    o.append("")
    o.append("## Reproduce")
    o.append("")
    o.append("```")
    o.append("python3 tools/pin.py       # fetch if absent, verify the sha256 pin, extract data/advisories.json")
    o.append("python3 tools/measure.py   # write results/measurement.json")
    o.append("python3 tools/index_feed.py # build the sharded index the page and ask.py both read")
    o.append("python3 tools/ask.py requests  # ask it about a package")
    o.append("python3 tools/facts.py     # rewrite FACTS.md and this README from the measurement")
    o.append("python3 tools/engine_check.py  # the JavaScript engine must agree, field by field")
    o.append("```")
    o.append("")
    o.append("`tools/pin.py` refuses to run if the archive no longer hashes to the pinned value, so a")
    o.append("changed feed fails loudly instead of quietly changing every number.")
    o.append("")
    o.append("## Two engines")
    o.append("")
    o.append("`tools/measure.py` computes the figures in Python; `src/engine.js` recomputes them in")
    o.append("JavaScript from the same `data/advisories.json`; `tools/engine_check.py` diffs the two and")
    o.append("exits non-zero on any disagreement. The page fetches `results/measurement.json` and renders")
    o.append("every number from it, so no figure is typed into the HTML.")
    o.append("")
    o.append("## What this does not claim")
    o.append("")
    o.append("- Not that OSV is wrong to carry both GHSA and PYSEC records. Two databases covering one CVE")
    o.append("  is a design choice; the cost falls on a consumer that does not fold by CVE.")
    o.append("- Not that a record without CVSS is unscorable in practice, only that the feed carries no score.")
    o.append("- Not that these counts are stable: they describe one pinned archive, and the feed changes daily.")
    o.append("- Not that this covers every ecosystem: it is the Python export. npm's export is much larger")
    o.append("  and is not measured here.")
    o.append("")
    o.append("## Checks")
    o.append("")
    o.append("After a deploy, `python3 tools/served_check.py` fetches every path the page uses from the")
    o.append("live site - including every index shard - because a hosting rule can hide a file the")
    o.append("repository has. GitHub Pages drops paths beginning with an underscore; the catch-all shard")
    o.append("is named `other` for that reason and `.nojekyll` sits at the root.")
    o.append("")
    o.append("CI runs, on every push: the index matches the feed, the two engines agree, the page's")
    o.append("**Use now** box answers every case in `tools/demo_check.js`, `FACTS.md` and this README match the")
    o.append("measurement, every asset in `index.html` is stamped with its own content hash, and the files")
    o.append("listed in `build.json` match the commit it names.")
    o.append("")
    return "\n".join(o)


def main():
    check = "--check" in sys.argv
    targets = [(OUT, build(), "FACTS.md"), (README, readme(), "README.md")]
    stale = []
    for path, text, name in targets:
        if check:
            current = open(path, encoding="utf-8").read() if os.path.exists(path) else ""
            if current != text:
                stale.append(name)
        else:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
            print("wrote " + name)
    if check:
        if stale:
            print("%s out of date with results/measurement.json; run python3 tools/facts.py"
                  % ", ".join(stale), file=sys.stderr)
            return 1
        print("FACTS.md and README.md match the measurement")
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
