"""Score a gitleaks JSON report against the corpus labels, the way
tests/secrets_corpus.rs scores execlock: a finding is found if its line is
inside a planted secret's lines, a second finding on the same secret is
ignored, and any other finding is a false positive.

usage: python3 -I score.py <out-dir> <gitleaks-report.json> <gitleaks-version>
Prints the markdown block for RESULTS.md. Never prints secret values.
"""
import json
import sys
from collections import Counter

out, report, version = sys.argv[1], sys.argv[2], sys.argv[3]
labels = json.load(open(f"{out}/labels.json"))
findings = json.load(open(report)) or []
prefix = f"{out}/corpus/"
matched = [False] * len(labels)
fps = []
for f in findings:
    path = f["File"].split(prefix, 1)[-1]
    line = f["StartLine"]
    hit = next((i for i, l in enumerate(labels)
                if l["path"] == path and l["start"] <= line <= l["end"]), None)
    if hit is None:
        fps.append(f"{path}:{line} {f['RuleID']}")
    else:
        matched[hit] = True

planted = Counter(l["rule"] for l in labels)
found = Counter(l["rule"] for l, m in zip(labels, matched) if m)
files = sum(1 for _ in __import__("pathlib").Path(prefix).rglob("*") if _.is_file())
print("| Rule (execlock's name) | Planted | Found |\n|---|---:|---:|")
for rule in sorted(planted):
    print(f"| `{rule}` | {planted[rule]} | {found[rule]} |")
total, hits = len(labels), sum(matched)
prec = 100.0 * hits / max(hits + len(fps), 1)
print(f"\ngitleaks {version}: {hits}/{total} planted secrets found "
      f"(recall {100.0 * hits / total:.1f}%), {len(fps)} false positive(s) on "
      f"{files} files (precision {prec:.1f}%).")
for fp in sorted(fps):
    print(f"- false positive: `{fp}`")
