#!/usr/bin/env python3
"""Run `execlock fix --all --online` on copies of the sampled repositories.

Usage:
  python3 -I evals/realworld/fix_run.py TREES_DIR EXECLOCK_BIN OUT_DIR

TREES_DIR is the `trees` folder that run.py rebuilt. Each repository that has an
unpinned-package finding is copied to a temporary folder and fixed there (the
cache is never changed). The engine re-parses and re-scans every edited file and
restores it unless the finding is gone and nothing new appeared, so a FIXED line
means the edit was verified. Writes OUT_DIR/fix.tsv (one row per pin) and
OUT_DIR/fix_summary.json. Needs network access to npm, PyPI, Docker Hub and GHCR.
Nothing in the copies is executed.
"""

import collections
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

RULE = "suspicious/unpinned-package"
LINE = re.compile(r"^(FIXED|REFUSED|ROLLED BACK|RESTORE FAILED)\s+(\S+)\s+(.*)$")
CHANGE = re.compile(r"\(`(.*)` -> `(.*)`\)$")


def unpinned(binary, root):
    r = subprocess.run([binary, "scan", "--json", root], capture_output=True, text=True)
    return [f for f in json.loads(r.stdout)["findings"] if f["rule"] == RULE]


def reason(text):
    """Group refusal texts: drop names, versions and URLs."""
    t = re.sub(r"`[^`]*`", "`X`", text)
    t = re.sub(r"https?://\S+", "URL", t)
    t = re.sub(r"HTTP \d+", "HTTP N", t)
    return t.split(":")[0] if t.startswith("registry request failed") else t


def main():
    trees, binary, out = sys.argv[1:4]
    rows = []
    before_total = after_total = repos = 0
    for name in sorted(os.listdir(trees)):
        src = os.path.join(trees, name)
        before = unpinned(binary, src)
        if not before:
            continue
        repos += 1
        before_total += len(before)
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "repo")
            shutil.copytree(src, root, symlinks=True)
            r = subprocess.run(
                [binary, "fix", "--all", "--online", "--timeout", "20", root],
                capture_output=True,
                text=True,
            )
            for line in r.stdout.splitlines():
                m = LINE.match(line)
                if m and f"#{RULE}#" in m.group(2):
                    c = CHANGE.search(m.group(3)) if m.group(1) == "FIXED" else None
                    before, after = (c.group(1), c.group(2)) if c else ("", "")
                    detail = m.group(3)[: c.start()].strip() if c else m.group(3)
                    rows.append((name.replace("__", "/", 1), m.group(2), m.group(1), before, after, detail))
            after_total += len(unpinned(binary, root))

    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "fix.tsv"), "w") as fh:
        fh.write("repo\tfix\toutcome\tspec_before\tpinned_to\tdetail\n")
        for row in rows:
            fh.write("\t".join(c.replace("\t", " ") for c in row) + "\n")
    outcomes = collections.Counter(r[2] for r in rows)
    reasons = collections.Counter(reason(r[5]) for r in rows if r[2] != "FIXED")
    summary = {
        "repositories_with_unpinned": repos,
        "unpinned_findings_before": before_total,
        "unpinned_findings_after": after_total,
        "fixes_attempted": len(rows),
        "outcomes": dict(outcomes),
        "manual_not_attempted": before_total - len(rows),
        "not_fixed_by_reason": dict(reasons.most_common()),
    }
    with open(os.path.join(out, "fix_summary.json"), "w") as fh:
        json.dump(summary, fh, indent=2)
        fh.write("\n")
    json.dump(summary, sys.stdout, indent=2)


if __name__ == "__main__":
    main()
