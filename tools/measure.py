#!/usr/bin/env python3
"""Every number the page prints, from data/advisories.json.

The feed mixes three kinds of record - GHSA advisories, PYSEC advisories and MAL
malicious-package records - and they do not mean the same thing. MAL records are
malware-in-a-package, which by their nature carry no CVSS and no fixed version, so a
single "56% cannot be scored" across the whole feed would be true and useless. Every
figure here is reported per class, and the page says which class it is about.
"""
import collections, hashlib, json, os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLASSES = ["GHSA", "PYSEC", "MAL", "OSV"]


def main():
    d = json.load(open(os.path.join(ROOT, "data", "advisories.json")))
    adv = d["advisories"]
    src = d["source"]

    by_class = {}
    for k in CLASSES:
        sub = [a for a in adv if a["prefix"] == k]
        if not sub:
            continue
        n = len(sub)
        by_class[k] = {
            "advisories": n,
            "with_cvss": sum(1 for a in sub if a["has_cvss"]),
            "without_cvss": sum(1 for a in sub if not a["has_cvss"]),
            "with_fixed": sum(1 for a in sub if a["has_fixed"]),
            "without_fixed": sum(1 for a in sub if not a["has_fixed"]),
            "without_ranges": sum(1 for a in sub if not a["has_ranges"]),
            "without_alias": sum(1 for a in sub if not a["aliases"]),
            "with_db_severity": sum(1 for a in sub if a["database_severity"]),
        }

    vuln = [a for a in adv if a["prefix"] in ("GHSA", "PYSEC")]
    cve_to_adv = collections.defaultdict(set)
    for a in vuln:
        for al in a["aliases"]:
            if al.startswith("CVE-"):
                cve_to_adv[al].add(a["id"])
    multi = {c: s for c, s in cve_to_adv.items() if len(s) > 1}
    hist = collections.Counter(len(s) for s in cve_to_adv.values())

    mixes = collections.Counter()
    for c, ids in cve_to_adv.items():
        if len(ids) > 1:
            prefixes = tuple(sorted({i.split("-")[0] for i in ids}))
            mixes[prefixes] += 1
    extra = sum(len(s) - 1 for s in cve_to_adv.values())

    years = collections.Counter((a["published"] or "")[:4] for a in vuln)
    pkgs = collections.Counter(p for a in vuln for p in a["packages"])
    shared = {p: c for p, c in pkgs.items() if c > 1}
    no_cvss_by_year = collections.Counter(
        (a["published"] or "")[:4] for a in vuln if not a["has_cvss"])

    out = {
        "source": src,
        "catalog": {
            "advisories": len(adv),
            "by_class": {k: v["advisories"] for k, v in by_class.items()},
            "vulnerability_records": len(vuln),
            "distinct_packages": len(pkgs),
            "distinct_cves": len(cve_to_adv),
        },
        "classes": by_class,
        "duplication": {
            "cves": len(cve_to_adv),
            "cves_in_more_than_one_advisory": len(multi),
            "share": (len(multi) / len(cve_to_adv)) if cve_to_adv else 0.0,
            "max_advisories_for_one_cve": max((len(s) for s in cve_to_adv.values()), default=0),
            "advisories_per_cve": {str(k): v for k, v in sorted(hist.items())},
            "prefix_mixes": {" + ".join(k): v for k, v in sorted(mixes.items(), key=lambda kv: -kv[1])},
            "extra_records_beyond_one_per_cve": extra,
            "mean_advisories_per_duplicated_cve": (
                sum(len(s) for s in cve_to_adv.values() if len(s) > 1) / len(multi)) if multi else 0.0,
            "examples": [
                {"cve": c, "advisories": sorted(s)}
                for c, s in sorted(multi.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:10]
            ],
        },
        "coverage": {
            "vuln_without_cvss": sum(1 for a in vuln if not a["has_cvss"]),
            "vuln_without_fixed": sum(1 for a in vuln if not a["has_fixed"]),
            "by_year": {k: v for k, v in sorted(years.items()) if k},
            "without_cvss_by_year": {k: v for k, v in sorted(no_cvss_by_year.items()) if k},
            "packages_with_multiple_advisories": len(shared),
            "top_packages": [{"package": p, "advisories": c} for p, c in pkgs.most_common(10)],
        },
    }
    body = json.dumps(out, indent=1, sort_keys=True)
    out["report_sha256"] = hashlib.sha256(body.encode()).hexdigest()
    os.makedirs(os.path.join(ROOT, "results"), exist_ok=True)
    open(os.path.join(ROOT, "results", "measurement.json"), "w").write(json.dumps(out, indent=1, sort_keys=True))
    print("advisories %d (%s)" % (len(adv), ", ".join("%s %d" % (k, v["advisories"]) for k, v in by_class.items())))
    for k, v in by_class.items():
        print("  %-5s cvss %5d/%5d (%5.1f%%)  no fixed %5d (%5.1f%%)  no ranges %5d  no alias %5d" % (
            k, v["with_cvss"], v["advisories"], 100 * v["with_cvss"] / v["advisories"],
            v["without_fixed"], 100 * v["without_fixed"] / v["advisories"],
            v["without_ranges"], v["without_alias"]))
    print("CVEs %d, in more than one advisory %d (%.1f%%), max %d" % (
        len(cve_to_adv), len(multi), 100 * len(multi) / max(1, len(cve_to_adv)),
        max((len(s) for s in cve_to_adv.values()), default=0)))
    print("top packages:", [(p, c) for p, c in pkgs.most_common(3)])
    return 0


if __name__ == "__main__":
    sys.exit(main())
