# FACTS

Every figure the page shows, with the command that reproduces it. Generated from
`results/measurement.json` by `tools/facts.py`; `tools/facts.py --check` fails when this
file and the measurement disagree, so the two cannot drift apart.

## The unit, stated once

A **record** is one file in the OSV PyPI export. A **CVE** is an alias, and one record may
carry several. Duplication is counted only over records that name a CVE (GHSA and PYSEC),
because MAL records are malicious packages with no CVE to fold on; pooling them would
understate the duplication. Nothing here is inferred about a scanner's behaviour: the
count says how many records name the same CVE, not how any particular tool reports them.

## Sources, pinned

- Archive: `https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip`
- Bytes: 39237449; files inside: 27538
- sha256 of the archive: `675a23733846d88896b7d4f816d30ae0f05ec52d25159415a9e1046cb0a79d06`
- `tools/pin.py` exits non-zero if the archive no longer hashes to that value, so every
  figure below is about a named archive and not about whatever the feed holds today.
- Measurement report sha256: `957fd3844ebce6fceec82d69240f88cc4d22d57423dafc9d4071246c86d6ce08`

## Numbers

| figure | value | reproduce |
| --- | --- | --- |
| advisory records in the pinned export | 27538 | `python3 tools/pin.py && python3 tools/measure.py` |
| GHSA records | 7138 | `python3 tools/measure.py` |
| PYSEC records | 8030 | `python3 tools/measure.py` |
| MAL records (malicious packages) | 12358 | `python3 tools/measure.py` |
| OSV records | 12 | `python3 tools/measure.py` |
| vulnerability records (GHSA + PYSEC) | 15168 | `python3 tools/measure.py` |
| distinct packages | 2086 | `python3 tools/measure.py` |
| distinct CVEs named by GHSA or PYSEC | 7077 | `python3 tools/measure.py` |
| CVEs appearing in more than one advisory | 6117 | `python3 tools/measure.py` |
| share of CVEs duplicated | 0.864349 | `python3 tools/measure.py` |
| most advisories for a single CVE | 9 | `python3 tools/measure.py` |
| records beyond one per CVE | 7383 | `python3 tools/measure.py` |
| mean advisories per duplicated CVE | 2.206964 | `python3 tools/measure.py` |
| vulnerability records with no CVSS | 3192 | `python3 tools/measure.py` |
| vulnerability records naming no fixed version | 1996 | `python3 tools/measure.py` |
| packages with more than one record | 1581 | `python3 tools/measure.py` |

## Per class

| class | records | with CVSS | no CVSS | no fixed version | no ranges | no alias |
| --- | --- | --- | --- | --- | --- | --- |
| GHSA | 7138 | 6836 | 302 | 864 | 27 | 475 |
| PYSEC | 8030 | 5140 | 2890 | 1132 | 75 | 299 |
| MAL | 12358 | 0 | 12358 | 12353 | 5943 | 11694 |
| OSV | 12 | 0 | 12 | 1 | 1 | 12 |

## Advisories per CVE

| advisories naming this CVE | CVEs |
| --- | --- |
| 1 | 960 |
| 2 | 5396 |
| 3 | 240 |
| 4 | 453 |
| 5 | 14 |
| 6 | 6 |
| 7 | 1 |
| 9 | 7 |

## Record mixes among duplicated CVEs

| prefix mix | CVEs |
| --- | --- |
| GHSA + PYSEC | 6096 |
| PYSEC | 21 |

## The most duplicated CVEs

| CVE | records | advisories |
| --- | --- | --- |
| CVE-2026-56260 | 9 | GHSA-365w-hqf6-vxfg, GHSA-8qrg-7j2f-rf2h, PYSEC-2026-229, PYSEC-2026-230, PYSEC-2026-239, PYSEC-2026-3443, PYSEC-2026-3449, PYSEC-2026-596, PYSEC-2026-798 |
| CVE-2026-56261 | 9 | GHSA-365w-hqf6-vxfg, GHSA-8qrg-7j2f-rf2h, PYSEC-2026-229, PYSEC-2026-230, PYSEC-2026-239, PYSEC-2026-3443, PYSEC-2026-3449, PYSEC-2026-596, PYSEC-2026-798 |
| CVE-2026-56262 | 9 | GHSA-365w-hqf6-vxfg, GHSA-8qrg-7j2f-rf2h, PYSEC-2026-229, PYSEC-2026-230, PYSEC-2026-239, PYSEC-2026-3443, PYSEC-2026-3449, PYSEC-2026-596, PYSEC-2026-798 |
| CVE-2026-56263 | 9 | GHSA-365w-hqf6-vxfg, GHSA-8qrg-7j2f-rf2h, PYSEC-2026-229, PYSEC-2026-230, PYSEC-2026-239, PYSEC-2026-3443, PYSEC-2026-3449, PYSEC-2026-596, PYSEC-2026-798 |
| CVE-2026-56264 | 9 | GHSA-365w-hqf6-vxfg, GHSA-8qrg-7j2f-rf2h, PYSEC-2026-229, PYSEC-2026-230, PYSEC-2026-239, PYSEC-2026-3443, PYSEC-2026-3449, PYSEC-2026-596, PYSEC-2026-798 |
| CVE-2026-56265 | 9 | GHSA-365w-hqf6-vxfg, GHSA-8qrg-7j2f-rf2h, PYSEC-2026-229, PYSEC-2026-230, PYSEC-2026-239, PYSEC-2026-3443, PYSEC-2026-3449, PYSEC-2026-596, PYSEC-2026-798 |
| CVE-2026-56266 | 9 | GHSA-365w-hqf6-vxfg, GHSA-8qrg-7j2f-rf2h, PYSEC-2026-229, PYSEC-2026-230, PYSEC-2026-239, PYSEC-2026-3443, PYSEC-2026-3449, PYSEC-2026-596, PYSEC-2026-798 |
| CVE-2026-41490 | 7 | GHSA-mjw2-v2hm-wj34, PYSEC-2026-2432, PYSEC-2026-2433, PYSEC-2026-2434, PYSEC-2026-2435, PYSEC-2026-2436, PYSEC-2026-2437 |
| CVE-2020-28734 | 6 | GHSA-wq6x-g685-w5f2, PYSEC-2020-246, PYSEC-2026-2880, PYSEC-2026-2883, PYSEC-2026-2886, PYSEC-2026-736 |
| CVE-2020-28735 | 6 | GHSA-x7wf-5mjc-6x76, PYSEC-2020-247, PYSEC-2026-2881, PYSEC-2026-2884, PYSEC-2026-2887, PYSEC-2026-737 |

## Packages with the most records

| package | records |
| --- | --- |
| tensorflow | 861 |
| tensorflow-gpu | 848 |
| tensorflow-cpu | 847 |
| django | 356 |
| open-webui | 331 |
| apache-airflow | 306 |
| praisonai | 226 |
| pillow | 218 |
| plone | 205 |
| vllm | 203 |

## The query interface

The page's **Use now** box and `tools/ask.py` read the same index, built from the same
pinned archive. `tools/index_feed.py --check` fails when the index and the feed disagree,
so a count in the browser and a count on the command line cannot drift apart.

| figure | value | reproduce |
| --- | --- | --- |
| records in the index | 27538 | `python3 tools/index_feed.py --check` |
| packages in the index | 14388 | `python3 tools/index_feed.py --check` |
| shards (first letter of the normalised name) | 27 | `python3 tools/index_feed.py --check` |
| largest shard, downloaded on a miss | 659758 bytes (p) | `python3 tools/index_feed.py --check` |
| names list, downloaded only when suggesting | 224335 bytes | `python3 tools/index_feed.py --check` |
| whole index on disk | 4343310 bytes | `du -sb data/index` |
| records for `requests` | 16 | `python3 tools/ask.py requests` |

The page box is checked by `node tools/demo_check.js`, which submits the form the way a
visitor does and reads the answer: a real package, a typo with its suggestion, an unknown
name, a name that starts with a digit, and an index that cannot be fetched at all.

Every check above reads the repository, and none of them can see a hosting rule. GitHub
Pages runs Jekyll, which drops any path beginning with an underscore, so a committed and
hashed file can answer 404 on the served site. The catch-all shard is therefore named
`other`, not `_`, and a `.nojekyll` file sits at the root. The only check that can see a
hosting rule is the one that fetches the deployed URL: `python3 tools/served_check.py`
requests every path the page uses, including every shard, and names any that is not
served. It is a post-deploy check, not a CI step, because CI runs before the deploy.

## Two engines, one answer

`tools/measure.py` computes every figure above in Python from `data/advisories.json`.
`src/engine.js` recomputes the same fields in JavaScript from the same file.
`tools/engine_check.py` diffs them field by field and exits non-zero on any
disagreement; CI runs it, so a number cannot exist in one engine only.
