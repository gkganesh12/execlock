#!/usr/bin/env python3
"""Scan the files listed in sample.tsv and summarise what execlock reports.

Usage:
  python3 -I evals/realworld/run.py SAMPLE.tsv CACHE_DIR EXECLOCK_BIN OUT_DIR

Downloads each blob by SHA into CACHE_DIR (outside the repository: these files
belong to their authors and are not redistributed here), rebuilds each repository's
layout with just those files, runs `execlock scan --json` on it, and writes
OUT_DIR/findings.tsv (every finding) and OUT_DIR/summary.json (counts).
The files are only parsed, never executed.
"""

import base64
import collections
import concurrent.futures
import json
import os
import subprocess
import sys
import time


def fetch(cache, repo, sha):
    path = os.path.join(cache, "blobs", sha)
    if os.path.exists(path):
        return path
    r = subprocess.run(["gh", "api", f"repos/{repo}/git/blobs/{sha}"], capture_output=True, text=True)
    if r.returncode != 0:
        return None
    data = base64.b64decode(json.loads(r.stdout)["content"])
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".part"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)
    return path


def main():
    sample, cache, binary, out = sys.argv[1:5]
    with open(sample) as f:
        rows = [line.rstrip("\n").split("\t") for line in f][1:]

    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        blobs = list(pool.map(lambda r: fetch(cache, r[1], r[3]), rows))

    repos = collections.defaultdict(list)
    missing = 0
    for (surface, repo, path, sha), blob in zip(rows, blobs):
        if blob is None:
            missing += 1
            continue
        repos[repo].append((surface, path, blob))

    trees = os.path.join(cache, "trees")
    findings, per_surface = [], collections.Counter()
    entries = unparseable = files_seen = 0
    timings = []
    for repo, files in sorted(repos.items()):
        root = os.path.join(trees, repo.replace("/", "__"))
        for _, path, blob in files:
            dest = os.path.join(root, path)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(blob, "rb") as src, open(dest, "wb") as dst:
                dst.write(src.read())
        t0 = time.perf_counter()
        r = subprocess.run([binary, "scan", "--json", root], capture_output=True, text=True)
        timings.append(time.perf_counter() - t0)
        report = json.loads(r.stdout)
        for f in report["files"]:
            files_seen += 1
            per_surface[f["surface"]] += 1
            for e in f.get("entry", []):
                entries += 1
                if e["trigger"] == "unparseable":
                    unparseable += 1
        for f in report["findings"]:
            findings.append((repo, f["path"], f["severity"], f["rule"], f["message"].replace("\t", " ").replace("\n", " ")))

    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "findings.tsv"), "w") as fh:
        fh.write("repo\tpath\tseverity\trule\tmessage\n")
        for row in sorted(findings, key=lambda x: ({"high": 0, "medium": 1, "low": 2}[x[2]], x[3], x[0])):
            fh.write("\t".join(row) + "\n")

    by_rule = collections.Counter((f[2], f[3]) for f in findings)
    timings.sort()
    summary = {
        "sampled_files": len(rows),
        "downloaded_files": len(rows) - missing,
        "unavailable_files": missing,
        "repositories": len(repos),
        "files_recognised": files_seen,
        "files_by_surface": dict(per_surface.most_common()),
        "entries": entries,
        "unparseable_files": unparseable,
        "findings_by_severity": dict(collections.Counter(f[2] for f in findings)),
        "findings_by_rule": {f"{s} {r}": n for (s, r), n in by_rule.most_common()},
        "repositories_with_medium_or_high": len({f[0] for f in findings if f[2] != "low"}),
        "scan_seconds_median": round(timings[len(timings) // 2], 4) if timings else None,
        "scan_seconds_max": round(timings[-1], 4) if timings else None,
    }
    with open(os.path.join(out, "summary.json"), "w") as fh:
        json.dump(summary, fh, indent=2)
        fh.write("\n")
    json.dump(summary, sys.stdout, indent=2)


if __name__ == "__main__":
    main()
