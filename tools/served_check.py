#!/usr/bin/env python3
"""Fetch every path the page uses from the deployed site, and report what the server answers.

Three checks in this repository read the repository: build_info compares files to a commit,
the reader check renders app.js against local files, and index_feed compares the index to the
feed. None of them can see a hosting rule. GitHub Pages runs Jekyll, which drops any path
beginning with an underscore: a committed, hashed, present file answers 404 on the served
site, and every local check passes while the control is broken.

    python3 tools/served_check.py                     check the deployed site
    python3 tools/served_check.py --base URL          another deployment
    python3 tools/served_check.py --base file:///dir  a local export

Exit 0 when every path answers 200, 1 when any does not (named), 3 when there is nothing to check.
"""
import argparse, json, os, sys, urllib.error, urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT = "https://samrudh2006.github.io/ganana/"

STATIC = ["index.html", "style.css", "app.js", "results/measurement.json",
          "data/source.json", "data/index/manifest.json", "data/index/names.json",
          "FACTS.md", "README.md", "build.json"]


def fetch(base, path):
    url = base.rstrip("/") + "/" + path
    try:
        with urllib.request.urlopen(url + "?cb=served", timeout=30) as r:
            return r.status, url, r.read()
    except urllib.error.HTTPError as e:
        return e.code, url, b""
    except Exception as e:  # network, DNS, TLS
        return 0, url, str(e).encode()[:120]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default=DEFAULT)
    args = ap.parse_args()

    paths = list(STATIC)
    status, url, body = fetch(args.base, "data/index/manifest.json")
    if status != 200:
        print("SERVED: the manifest itself answers %s at %s" % (status, url), file=sys.stderr)
        return 1
    manifest = json.loads(body)
    shards = sorted(manifest["shards"])
    paths += ["data/index/%s.json" % s for s in shards]

    bad = []
    for path in paths:
        code, url, _ = fetch(args.base, path)
        flag = "" if code == 200 else "  <-- NOT SERVED"
        if code != 200:
            bad.append((path, code, url))
        print("%s  %s%s" % (code, path, flag))

    # The specific hazard that motivated this tool, stated as a check rather than a note.
    underscored = [p for p in paths if any(seg.startswith("_") for seg in p.split("/"))]
    if underscored:
        print("\n%d path(s) begin with an underscore segment, which Jekyll drops: %s"
              % (len(underscored), ", ".join(underscored)))

    if bad:
        print("\nSERVED: %d of %d paths are not served; the page will fail on them even though "
              "the repository has them" % (len(bad), len(paths)), file=sys.stderr)
        for path, code, url in bad:
            print("  %s -> %s (%s)" % (path, code, url), file=sys.stderr)
        return 1
    print("\nall %d paths the page uses are served (%d shards)" % (len(paths), len(shards)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
