#!/usr/bin/env python3
"""Pin OSV's PyPI export and extract the fields this tool measures.

The zip is the source of record: its sha256, its byte size and the moment it was
fetched go into data/source.json, and every run refuses to proceed unless the zip on
disk still hashes to that value. When the archive is absent it is downloaded once and
checked against the pin, so a clean checkout can reproduce the numbers; the archive
itself is not committed (39 MB) and is not needed once data/advisories.json exists.

    python3 tools/pin.py           fetch if needed, verify the pin, write data/advisories.json
"""
import hashlib, json, os, sys, time, urllib.request, zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ZIP = os.path.join(ROOT, "data", "osv-pypi-all.zip")
SOURCE = os.path.join(ROOT, "data", "source.json")
OUT = os.path.join(ROOT, "data", "advisories.json")
URL = "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"


def digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch():
    """Download the archive. The pin below decides whether it is the same archive."""
    os.makedirs(os.path.dirname(ZIP), exist_ok=True)
    tmp = ZIP + ".part"
    print("fetching %s" % URL, file=sys.stderr)
    with urllib.request.urlopen(URL, timeout=300) as r, open(tmp, "wb") as fh:
        while True:
            chunk = r.read(1 << 20)
            if not chunk:
                break
            fh.write(chunk)
    os.replace(tmp, ZIP)
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def main():
    stamp = None
    if not os.path.exists(ZIP):
        stamp = fetch()
    sha = digest(ZIP)
    if os.path.exists(SOURCE):
        meta = json.load(open(SOURCE))
        if meta.get("sha256") and meta["sha256"] != sha:
            print("the zip on disk hashes to %s, but source.json pinned %s" % (sha[:16], meta["sha256"][:16]),
                  file=sys.stderr)
            return 1
    else:
        meta = {"url": URL, "sha256": sha, "bytes": os.path.getsize(ZIP)}
    # The moment the archive arrived belongs to the archive, not to this run. When the pin already
    # names this exact sha256 it is the same archive, so the recorded moment stays: re-running the
    # documented commands must not rewrite tracked files, or a stranger's first `git status` reads
    # as "the numbers moved" when only a timestamp did.
    same_archive = meta.get("sha256") == sha and meta.get("fetched")
    if stamp and not same_archive:
        meta["fetched"] = stamp
        meta.pop("fetched_basis", None)
    elif not meta.get("fetched"):
        meta["fetched"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(os.path.getmtime(ZIP)))
        meta["fetched_basis"] = ("the archive's write time on disk; the archive is not committed, so this is "
                                 "the only record of when it arrived")
    advisories = []
    with zipfile.ZipFile(ZIP) as z:
        names = sorted(n for n in z.namelist() if n.endswith(".json"))
        for n in names:
            try:
                d = json.loads(z.read(n))
            except Exception:
                continue
            affected = d.get("affected") or []
            ranges = [r for a in affected for r in (a.get("ranges") or [])]
            events = [ev for r in ranges for ev in (r.get("events") or [])]
            advisories.append({
                "id": d.get("id"),
                "prefix": (d.get("id") or "").split("-")[0],
                "aliases": d.get("aliases") or [],
                "published": d.get("published"),
                "modified": d.get("modified"),
                "summary": (d.get("summary") or "")[:120],
                "severity_types": sorted({s.get("type") for s in (d.get("severity") or []) if s.get("type")}),
                "has_cvss": any(str(s.get("type", "")).startswith("CVSS") for s in (d.get("severity") or [])),
                "database_severity": (d.get("database_specific") or {}).get("severity"),
                "packages": sorted({a.get("package", {}).get("name") for a in affected if a.get("package")}),
                "package_count": len({a.get("package", {}).get("name") for a in affected if a.get("package")}),
                "range_count": len(ranges),
                "has_ranges": bool(ranges),
                "has_fixed": any(ev.get("fixed") for ev in events),
                "fixed_versions": sorted({ev.get("fixed") for ev in events if ev.get("fixed")}),
                "ecosystems": sorted({a.get("package", {}).get("ecosystem") for a in affected
                                      if a.get("package", {}).get("ecosystem")}),
            })
    meta["advisories"] = len(advisories)
    meta["files_in_zip"] = len(names)
    json.dump(meta, open(SOURCE, "w"), indent=1, sort_keys=True)
    json.dump({"source": meta, "advisories": advisories}, open(OUT, "w"), indent=1, sort_keys=True)
    print("pinned %d advisories from %s (%d bytes, sha256 %s)" % (
        len(advisories), os.path.basename(ZIP), meta["bytes"], sha[:16]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
