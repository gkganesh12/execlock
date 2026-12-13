# Security policy

## Reporting a vulnerability

Please report security issues privately through GitHub:
**Security → Report a vulnerability** on this repository
(<https://github.com/gkganesh12/execlock/security/advisories/new>).
Do not open a public issue for a vulnerability.

Include what you found, how to reproduce it, and the impact. You should get an
acknowledgement within 7 days. Fixes are released as soon as they are ready, and
reporters are credited unless they ask not to be.

## What counts

execlock is a detection and integrity tool, so these are in scope:

- a way to change an auto-executing file without `verify` or `watch` noticing
  (a parser that misses an executable field, a glob that misses a location);
- a secret value written to `agent.lock`, the event log, SARIF or terminal output;
- bypassing signature verification, or making `watch --revert` write outside the
  scanned root;
- crashes or hangs on crafted input files.

Out of scope: an attacker who already runs as root, or as your user and targets
execlock specifically (for example by killing `watch` or clearing a macOS
user-immutable flag). Those limits are documented in the README. A missing surface
for a tool we do not cover yet is a feature request; open an issue.

## Supported versions

Only the latest release receives fixes until 1.0.
