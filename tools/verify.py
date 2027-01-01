#!/usr/bin/env python3
"""Verify what can be verified in a checkout that does not carry the 39 MB archive.

The archive itself is not committed, so CI cannot re-hash it. This tool says so out
loud instead of reporting a pass for a check it did not run, and it does check the
things that are present: the derived data against the pinned counts, and the pin
against the archive whenever the archive happens to be on disk.

    python3 tools/verify.py    exit 1 if the derived data disagrees with the pin
"""
import hashlib, json, os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ZIP = os.path.join(ROOT, "data", "osv-pypi-all.zip")


def digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    src = json.load(open(os.path.join(ROOT, "data", "source.json")))
    adv = json.load(open(os.path.join(ROOT, "data", "advisories.json")))["advisories"]
    m = json.load(open(os.path.join(ROOT, "results", "measurement.json")))
    bad = []
    if len(adv) != src["advisories"]:
        bad.append("data/advisories.json holds %d records but source.json pinned %d"
                   % (len(adv), src["advisories"]))
    if m["catalog"]["advisories"] != len(adv):
        bad.append("results/measurement.json counted %d records but data/advisories.json holds %d"
                   % (m["catalog"]["advisories"], len(adv)))
    if m["source"]["sha256"] != src["sha256"]:
        bad.append("the measurement names archive %s but the pin is %s"
                   % (m["source"]["sha256"][:16], src["sha256"][:16]))
    if os.path.exists(ZIP):
        sha = digest(ZIP)
        if sha != src["sha256"]:
            bad.append("the archive on disk hashes to %s, not the pinned %s" % (sha[:16], src["sha256"][:16]))
        else:
            print("archive sha256 matches the pin: %s" % sha[:16])
    else:
        print("the archive is not in this checkout, so the sha256 pin was NOT re-checked here; "
              "run python3 tools/pin.py locally to check it against the live feed")
    if bad:
        for b in bad:
            print("VERIFY: " + b, file=sys.stderr)
        return 1
    print("derived data matches the pin: %d records, archive %s" % (len(adv), src["sha256"][:16]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
