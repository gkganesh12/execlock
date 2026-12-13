#!/usr/bin/env python3
"""Pick a sample of real auto-exec config files from public GitHub repositories.

Writes sample.tsv (repo, path, blob sha) so a run can be reproduced exactly:
the blobs are content-addressed, so the same rows always give the same bytes.

Usage: python3 evals/realworld/collect.py > evals/realworld/sample.tsv
Needs the GitHub CLI (`gh auth login`); code search requires authentication.
"""

import json
import subprocess
import sys
import time

# One query per surface. GitHub code search ranks by "best match", so this is a
# convenience sample, not a uniform random one: see evals/README.md.
QUERIES = [
    ("claude.settings", "hooks filename:settings.json path:.claude"),
    ("claude.settings", "filename:settings.local.json path:.claude"),
    ("mcp.config", "mcpServers filename:.mcp.json"),
    ("mcp.config", "mcpServers filename:mcp.json path:.cursor"),
    ("mcp.config", "servers filename:mcp.json path:.vscode"),
    ("vscode.tasks", "folderOpen filename:tasks.json path:.vscode"),
    ("agent.config", "filename:settings.json path:.gemini"),
    ("codex.config", "mcp_servers filename:config.toml path:.codex"),
    ("agent.hooks", "hooks filename:hooks.json path:.cursor"),
    ("agent.hooks", "hooks extension:json path:.github/hooks"),
    ("zed.tasks", "filename:tasks.json path:.zed"),
]
PER_QUERY = 100


def search(q):
    out = subprocess.run(
        ["gh", "api", "-X", "GET", "search/code", "-f", f"q={q}", "-f", f"per_page={PER_QUERY}"],
        check=True, capture_output=True, text=True,
    ).stdout
    return json.loads(out)["items"]


def main():
    seen = set()
    print("surface\trepo\tpath\tblob_sha")
    for surface, q in QUERIES:
        items = search(q)
        print(f"{surface}: {len(items)} results for {q!r}", file=sys.stderr)
        for it in items:
            key = (it["repository"]["full_name"], it["path"])
            if key in seen:
                continue
            seen.add(key)
            print(f"{surface}\t{key[0]}\t{key[1]}\t{it['sha']}")
        time.sleep(7)  # code search allows 10 requests a minute


if __name__ == "__main__":
    main()
