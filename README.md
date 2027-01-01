# ganana

A reckoning of the OSV Python advisory feed: what a scanner reads, and what it costs
when one vulnerability arrives as several records.

Live: https://samrudh2006.github.io/ganana/ · every figure with its reproducing command:
[FACTS.md](FACTS.md)

## Use it

Two ways in, both reading the same pinned archive. Neither needs an account, a key or an install.

- **In a browser:** https://samrudh2006.github.io/ganana/ has a **Use now** box. Type a package
  name and it answers from one shard of the index, a static file on the same site, then says
  plainly what it cannot tell you. It works on a phone.
- **From a clone:** `python3 tools/ask.py requests`, or
  `python3 tools/ask.py requests --format markdown --out report.md` for a table you can paste
  into a report. Exit 0 when the archive holds records, 1 when it holds none.

Requirements: Python 3.9+ for the tools, Node 18+ for the second engine and the two page
checks, and one network fetch of a 39 MB archive the first time you pin it.

## What it measures

The tool pins one OSV PyPI archive by sha256 (`675a23733846d88896b7d4f816d30ae0f05ec52d25159415a9e1046cb0a79d06`, 39237449 bytes, 27538 files) and counts
three things that decide what a scan report looks like:

1. **Records versus vulnerabilities.** One CVE can be named by a GHSA advisory and by a
   PYSEC advisory, and sometimes by several of each. Counted here, 6117 of 7077 CVEs (86.4%) appear
   in more than one record; the worst case is 9 records for one CVE, and the feed carries
   7383 records beyond one per CVE.
2. **What cannot be scored.** 3192 of 15168 vulnerability records carry no CVSS at all, so any
   score attached to them is the consumer's work, not the feed's.
3. **What cannot be fixed.** 1996 vulnerability records name no fixed version anywhere in
   their ranges, so a scanner can say you are affected and still have nothing to upgrade to.

| class | records | with CVSS | no CVSS | no fixed version |
| --- | --- | --- | --- | --- |
| GHSA | 7138 | 6836 | 302 | 864 |
| PYSEC | 8030 | 5140 | 2890 | 1132 |
| MAL | 12358 | 0 | 12358 | 12353 |
| OSV | 12 | 0 | 12 | 1 |

MAL records are malicious packages. They carry no CVSS and no fixed version by nature, so
they are counted separately and never pooled with the vulnerability records: a single
percentage across all three kinds would be true and useless.

## Why this and not the obvious thing

Counting advisories per ecosystem is a one-line query and says nothing. What this adds is
the fold: it resolves every record to the CVEs in its `aliases` and asks how many records
name each one, which is the step that decides whether a scan reports one finding or nine.
The distribution is on the page, not just the average, because the average hides the tail.

## Reproduce

```
python3 tools/pin.py       # fetch if absent, verify the sha256 pin, extract data/advisories.json
python3 tools/measure.py   # write results/measurement.json
python3 tools/index_feed.py # build the sharded index the page and ask.py both read
python3 tools/ask.py requests  # ask it about a package
python3 tools/facts.py     # rewrite FACTS.md and this README from the measurement
python3 tools/engine_check.py  # the JavaScript engine must agree, field by field
```

`tools/pin.py` refuses to run if the archive no longer hashes to the pinned value, so a
changed feed fails loudly instead of quietly changing every number.

## Two engines

`tools/measure.py` computes the figures in Python; `src/engine.js` recomputes them in
JavaScript from the same `data/advisories.json`; `tools/engine_check.py` diffs the two and
exits non-zero on any disagreement. The page fetches `results/measurement.json` and renders
every number from it, so no figure is typed into the HTML.

## What this does not claim

- Not that OSV is wrong to carry both GHSA and PYSEC records. Two databases covering one CVE
  is a design choice; the cost falls on a consumer that does not fold by CVE.
- Not that a record without CVSS is unscorable in practice, only that the feed carries no score.
- Not that these counts are stable: they describe one pinned archive, and the feed changes daily.
- Not that this covers every ecosystem: it is the Python export. npm's export is much larger
  and is not measured here.

## Checks

After a deploy, `python3 tools/served_check.py` fetches every path the page uses from the
live site - including every index shard - because a hosting rule can hide a file the
repository has. GitHub Pages drops paths beginning with an underscore; the catch-all shard
is named `other` for that reason and `.nojekyll` sits at the root.

CI runs, on every push: the index matches the feed, the two engines agree, the page's
**Use now** box answers every case in `tools/demo_check.js`, `FACTS.md` and this README match the
measurement, every asset in `index.html` is stamped with its own content hash, and the files
listed in `build.json` match the commit it names.
