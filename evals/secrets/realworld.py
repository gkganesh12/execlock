"""Run `execlock secrets` on the real-world sample (the 1,100 public config files
of evals/realworld, rebuilt as one folder per repository by its run.py) and
count findings by rule and severity.

usage: python3 -I realworld.py <trees-dir> <execlock-binary> <out.json>

Only counts and 4-character previews are kept. Findings are read by hand (see
RESULTS.md); repositories and paths of findings are not written anywhere,
since a true positive is someone's leaked credential.
"""
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

trees, exe, out = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
files = 0
by_rule = Counter()
rows = []
for repo in sorted(p for p in trees.iterdir() if p.is_dir()):
    files += sum(1 for f in repo.rglob("*") if f.is_file())
    r = subprocess.run([exe, "secrets", "--json", "--fail-on", "high", str(repo)],
                       capture_output=True, text=True, check=False)
    if r.returncode not in (0, 1):
        sys.exit(f"execlock failed on a repository: {r.stderr.strip()}")
    for f in json.loads(r.stdout):
        by_rule[(f["rule"], f["severity"])] += 1
        # For hand review on this machine only: file name (not path), rule, preview.
        rows.append({"file": Path(f["path"]).name, "rule": f["rule"],
                     "severity": f["severity"], "preview": f["preview"]})
json.dump({
    "repositories": sum(1 for p in trees.iterdir() if p.is_dir()),
    "files": files,
    "findings_by_rule": [{"rule": k[0], "severity": k[1], "count": v}
                         for k, v in sorted(by_rule.items())],
}, open(out, "w"), indent=2)
json.dump(rows, open(out + ".review.json", "w"), indent=1)
print(json.dumps({"files": files, "findings": sum(by_rule.values()),
                  "by_rule": {f"{k[0]}/{k[1]}": v for k, v in by_rule.items()}}, indent=1))
