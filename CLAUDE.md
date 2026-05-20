# npm Supply Chain Scanner — Agent Guide

This project detects supply chain attacks in npm dependencies before they reach production.

## Core Architecture

Two complementary scanners:

- `scan-quick.sh` — Fast shell-based gate for every CI run
  - Lockfile integrity & sync checks
  - `npm audit` at configurable severity
  - Lifecycle script detection (`preinstall`/`postinstall`)
  - `.npmrc` and credential file warnings

- `scan-deep.mjs` — Heuristic + registry analysis
  - Package age (< 60 days by default)
  - Typosquatting detection (Levenshtein against popular packages)
  - Publish cadence anomalies (10+ versions in < 7 days)
  - Download volume, maintainer count
  - Socket.dev live attack feed integration (when `SOCKET_API_KEY` is set)

## Running the Tools

```bash
# Quick scan (recommended for CI)
bash scan-quick.sh /path/to/project

# Deep scan
node scan-deep.mjs /path/to/project

# Deep scan with Socket.dev
SOCKET_API_KEY=xxx node scan-deep.mjs /path/to/project --strict
```

## CI Integration

- Reusable workflow: `.github/workflows/supply-chain-scan.yml`
- Self-contained inline workflow: copy `scan-inline.yml` into target repo
- Recommended hardened config: `.npmrc.recommended`

## Exit Codes

- `0` = Clean
- `1` = Critical/high findings (or medium with `--strict`)
- `2` = Scanner error

Results are written to `.supply-chain-report.json` in the target directory.

## Development Notes

- No runtime dependencies beyond Node 18+ and bash
- Keep the quick scanner lightweight — it runs on every PR/push
- The deep scanner can be slower and network-dependent
- When adding new heuristics, update both the README and this file

## GitHub Actions Workflow Scope

The reusable workflow file requires a token with `workflow` scope to push via API. Current OAuth tokens often lack this.