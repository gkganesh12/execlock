"""Compare `execlock deps --json` with `osv-scanner scan source -r --format json`
on the same folder: per package, the advisory IDs each reports.

usage: python3 -I compare.py <execlock.json> <osv-scanner.json>
"""
import json
import sys
from collections import defaultdict

ex = json.load(open(sys.argv[1]))
osv = json.load(open(sys.argv[2]))

def pep440_release(v):
    """`2.10` and `2.10.0` are the same PyPI version (osv-scanner prints the latter)."""
    parts = v.split(".")
    while len(parts) > 1 and parts[-1] == "0":
        parts.pop()
    return ".".join(parts)


def key(eco, name, version):
    eco = {"PyPI": "pypi", "crates.io": "crates.io"}.get(eco, eco).lower()
    name = name.lower().replace("_", "-") if eco == "pypi" else name
    if eco == "pypi":
        version = pep440_release(version)
    return (eco, name, version.lstrip("v") if eco == "go" else version)

ours = defaultdict(set)
for f in ex["findings"]:
    p = f["package"]
    ours[key(p["ecosystem"] if isinstance(p["ecosystem"], str) else p["ecosystem"], p["name"], p["version"])] |= {a["id"] for a in f["advisories"]}
theirs = defaultdict(set)
sources = set()
for r in osv.get("results", []):
    sources.add(r["source"]["path"].split("evals/deps/corpus/")[-1])
    for p in r.get("packages", []):
        pk = p["package"]
        ids = {v["id"] for v in p.get("vulnerabilities", [])}
        if ids:
            theirs[key(pk["ecosystem"], pk["name"], pk["version"])] |= ids

# execlock's ecosystem names are Rust enum names in JSON; map them.
remap = {"npm": "npm", "pypi": "pypi", "cratesio": "crates.io", "go": "go", "rubygems": "rubygems", "packagist": "packagist"}
ours = {(remap.get(k[0], k[0]),) + k[1:]: v for k, v in ours.items()}
ours = {(e, n.lower().replace("_", "-") if e == "pypi" else n,
         pep440_release(v) if e == "pypi" else v.lstrip("v") if e == "go" else v): ids
        for (e, n, v), ids in ours.items()}

print("osv-scanner read:", ", ".join(sorted(sources)))
allk = sorted(set(ours) | set(theirs))
same = 0
print(f"\n| Package | execlock | osv-scanner | Only execlock | Only osv-scanner |\n|---|---:|---:|---|---|")
for k in allk:
    a, b = ours.get(k, set()), theirs.get(k, set())
    same += a == b
    only_a = ", ".join(sorted(a - b)) or ""
    only_b = ", ".join(sorted(b - a)) or ""
    print(f"| {k[0]} `{k[1]}@{k[2]}` | {len(a)} | {len(b)} | {only_a} | {only_b} |")
print(f"\nPackages with advisories: execlock {len(ours)}, osv-scanner {len(theirs)}; identical ID sets: {same}/{len(allk)}.")
print(f"Advisories: execlock {sum(map(len, ours.values()))}, osv-scanner {sum(map(len, theirs.values()))}.")
