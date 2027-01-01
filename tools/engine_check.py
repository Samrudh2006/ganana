#!/usr/bin/env python3
"""Diff the two engines. Python writes results/measurement.json; src/engine.js
recomputes the same fields from the same data. If they disagree, the page is wrong
and this says which field and both values."""
import json, os, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def walk(a, b, path, out):
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a) | set(b)):
            if k not in a or k not in b:
                out.append((path + "." + k, a.get(k, "<missing>"), b.get(k, "<missing>")))
            else:
                walk(a[k], b[k], path + "." + k, out)
    elif isinstance(a, list) and isinstance(b, list):
        if len(a) != len(b):
            out.append((path + ".length", len(a), len(b)))
        for i, (x, y) in enumerate(zip(a, b)):
            walk(x, y, "%s[%d]" % (path, i), out)
    elif isinstance(a, (int, float)) and isinstance(b, (int, float)):
        if a != b:
            out.append((path, a, b))
    elif a != b:
        out.append((path, a, b))


def main():
    py = json.load(open(os.path.join(ROOT, "results", "measurement.json")))
    run = subprocess.run(["node", os.path.join(ROOT, "src", "engine.js")], capture_output=True, text=True)
    if run.returncode != 0:
        print("node failed:", run.stderr[:2000])
        return 2
    js = json.loads(run.stdout)
    diffs = []
    for section in ("source", "catalog", "classes", "duplication", "coverage"):
        walk(py.get(section), js.get(section), section, diffs)
    if diffs:
        print("the two engines disagree on %d field(s):" % len(diffs))
        for p, a, b in diffs[:20]:
            print("  %s\n    python %r\n    js     %r" % (p, a, b))
        return 1
    print("the two engines agree on every published field")
    print("  advisories %d, cves %d, duplicated %d, max %d, extra records %d" % (
        py["catalog"]["advisories"], py["duplication"]["cves"],
        py["duplication"]["cves_in_more_than_one_advisory"],
        py["duplication"]["max_advisories_for_one_cve"],
        py["duplication"]["extra_records_beyond_one_per_cve"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
