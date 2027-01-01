#!/usr/bin/env python3
"""Build the sharded index the page's "Use now" demo reads.

The demo answers one question in the browser, with no install, no account and no key:
which advisories does the pinned OSV PyPI export carry for this package? It cannot ask a
server, so the answer has to be static files. One 4 MB file would be the wrong shape for
a phone, so the index is split by the first character of the normalised package name and
the page fetches only the shard it needs.

    data/index/manifest.json   source pin, counts, and the size of every shard
    data/index/<c>.json        packages starting with <c>: their record ids and the records
    data/index/names.json      every package name, for "did you mean" on a miss

    python3 tools/index_feed.py            write the index
    python3 tools/index_feed.py --check    exit 1 if any file is out of date
"""
import hashlib, json, os, re, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FEED = os.path.join(ROOT, "data", "advisories.json")
SOURCE = os.path.join(ROOT, "data", "source.json")
OUTDIR = os.path.join(ROOT, "data", "index")
SUMMARY_CHARS = 110
MANIFEST = os.path.join(OUTDIR, "manifest.json")
NAMES = os.path.join(OUTDIR, "names.json")


def norm(name):
    """PEP 503 normalisation: the name a person types is rarely the name a record stores."""
    return re.sub(r"[-_.]+", "-", str(name)).strip().lower()


def shard_of(name):
    c = name[:1]
    return c if c.isalpha() and c.isascii() else "other"


def dumps(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"


def build():
    feed = json.load(open(FEED))
    src = json.load(open(SOURCE))
    source = {"url": src["url"], "sha256": src["sha256"], "bytes": src["bytes"],
              "fetched": src.get("fetched"), "fetched_basis": src.get("fetched_basis")}
    records, by_id = [], {}
    packages = {}
    for adv in feed["advisories"]:
        names = adv.get("packages") or []
        if not names:
            continue
        rec = {
            "i": adv["id"],
            "c": [a for a in adv.get("aliases") or [] if a.startswith("CVE-")],
            "p": (adv.get("published") or "")[:10],
            "v": (adv.get("fixed_versions") or [])[:6],
            "s": 1 if adv.get("has_cvss") else 0,
            "m": 1 if adv.get("prefix") == "MAL" else 0,
            "t": (adv.get("summary") or "")[:SUMMARY_CHARS],
        }
        by_id[adv["id"]] = len(records)
        records.append(rec)
        for name in names:
            key = norm(name)
            packages.setdefault(key, [])
            if by_id[adv["id"]] not in packages[key]:
                packages[key].append(by_id[adv["id"]])

    shards = {}
    for key, ids in packages.items():
        ids.sort()
        shards.setdefault(shard_of(key), {})[key] = ids

    files = {}
    for letter, table in sorted(shards.items()):
        used = sorted({i for ids in table.values() for i in ids})
        remap = {old: new for new, old in enumerate(used)}
        doc = {
            "schema": 1,
            "source": source,
            "packages": {k: [remap[i] for i in ids] for k, ids in sorted(table.items())},
            "records": [records[i] for i in used],
        }
        files["%s.json" % letter] = dumps(doc)

    names = sorted(packages)
    files["names.json"] = dumps(names)
    manifest = {
        "schema": 1,
        "source": source,
        "counts": {"records": len(records), "packages": len(packages), "shards": len(shards)},
        "shards": {letter: {"packages": len(table),
                            "bytes": len(files["%s.json" % letter].encode())}
                   for letter, table in sorted(shards.items())},
        "names_bytes": len(files["names.json"].encode()),
    }
    files["manifest.json"] = dumps(manifest)
    return files, manifest


def main():
    files, manifest = build()
    if "--check" in sys.argv:
        stale = []
        for name, text in files.items():
            path = os.path.join(OUTDIR, name)
            current = open(path, encoding="utf-8").read() if os.path.exists(path) else ""
            if current != text:
                stale.append(name)
        on_disk = set(os.listdir(OUTDIR)) if os.path.isdir(OUTDIR) else set()
        extra = sorted(on_disk - set(files))
        if stale or extra:
            if stale:
                print("out of date: " + ", ".join(sorted(stale)), file=sys.stderr)
            if extra:
                print("in the directory but not in the feed: " + ", ".join(extra), file=sys.stderr)
            print("run python3 tools/index_feed.py", file=sys.stderr)
            return 1
        print("the index matches the feed: %d records, %d packages in %d shards"
              % (manifest["counts"]["records"], manifest["counts"]["packages"], manifest["counts"]["shards"]))
        return 0
    os.makedirs(OUTDIR, exist_ok=True)
    for name, text in files.items():
        with open(os.path.join(OUTDIR, name), "w", encoding="utf-8") as fh:
            fh.write(text)
    total = sum(len(t.encode()) for t in files.values())
    print("wrote %d files, %d bytes total: %d records, %d packages in %d shards"
          % (len(files), total, manifest["counts"]["records"], manifest["counts"]["packages"],
             manifest["counts"]["shards"]))
    print("largest shard: %d bytes; names.json: %d bytes"
          % (max(v["bytes"] for v in manifest["shards"].values()), manifest["names_bytes"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
