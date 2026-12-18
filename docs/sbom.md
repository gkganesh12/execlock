# execlock sbom

`execlock sbom` writes a [CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/)
JSON bill of materials, offline.

```bash
execlock sbom                 # to stdout
execlock sbom -o bom.json
SOURCE_DATE_EPOCH=1765000000 execlock sbom -o bom.json   # same input, same bytes
```

What it lists:

- **Libraries:** every package from the lockfiles `execlock deps` reads, and
  packages agents run at an exact version, with a [purl](https://github.com/package-url/purl-spec)
  (`pkg:npm/...`, `pkg:pypi/...`, `pkg:cargo/...`, `pkg:golang/...`, `pkg:gem/...`,
  `pkg:composer/...`) and an `execlock:source` property.
- **Services:** each MCP server, with its remote endpoint (credentials, query
  and fragment removed) or its redacted command, the packages it runs, its env
  variable *names*, the hash of its config and, from `agent.lock`, the hashes of
  its tools.
- **Files:** each hook, folder-open task, git hook and other auto-run entry,
  with its SHA-256 and trigger.

Agent entries come from `agent.lock` when there is one (the approved state),
otherwise from a fresh scan. Env and header values are never included.

The output is validated in tests against the official CycloneDX 1.6 schema.
