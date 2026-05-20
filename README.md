# npm Supply Chain Scanner

A reusable, multi-layered security scanner for npm projects that detects supply chain attacks before they reach production.

Two complementary tools — a **shell script** for fast CI gating and a **Node.js deep scanner** for heuristic analysis — plus ready-to-use **GitHub Actions workflows**.

## Why

npm's supply chain is the most targeted package ecosystem. Attacks like [Shai-Hulud](https://socket.dev/blog/ongoing-supply-chain-attack-targets-crowdstrike-npm-packages) compromised nearly 500 packages by stealing tokens and self-propagating through GitHub. This scanner catches:

- **Known compromised packages** via Socket.dev's live attack feed
- **Suspiciously new packages** (< 60 days old, per [CIS Supply Chain Benchmark](https://www.cisecurity.org/benchmark/software-supply-chain-security))
- **Typosquatting** against 50+ popular packages (Levenshtein distance)
- **Abnormal publish cadence** (10+ versions in < 7 days)
- **Low download volume** on unscoped packages
- **Lifecycle scripts** (`preinstall`/`postinstall`) in dependencies
- **Lockfile drift** between `package.json` and `package-lock.json`
- **npm audit** vulnerabilities at configurable severity thresholds

## Quick Start

### Option 1: Run locally

```bash
# Clone
git clone https://github.com/theartificial/npm-supply-chain-scanner.git
cd npm-supply-chain-scanner

# Quick scan (lockfile, audit, lifecycle scripts)
bash scan-quick.sh /path/to/your/project

# Deep scan (registry metadata, typosquatting, Socket.dev)
node scan-deep.mjs /path/to/your/project

# Deep scan with Socket.dev feed
SOCKET_API_KEY=your_key node scan-deep.mjs /path/to/your/project
```

### Option 2: Reusable GitHub Actions workflow

Reference the workflow from any repo:

```yaml
# .github/workflows/supply-chain.yml
name: Supply Chain Scan
on:
  pull_request:
    paths: ["package.json", "package-lock.json"]
  push:
    branches: [main]
    paths: ["package.json", "package-lock.json"]
  schedule:
    - cron: "0 9 * * 1"  # weekly Monday 9am

jobs:
  supply-chain:
    uses: theartificial/npm-supply-chain-scanner/.github/workflows/supply-chain-scan.yml@main
    secrets:
      SOCKET_API_KEY: ${{ secrets.SOCKET_API_KEY }}  # optional
    with:
      audit-level: high       # low, moderate, high, critical
      min-age-days: 60        # flag packages younger than this
      strict: false           # true = also fail on medium findings
```

### Option 3: Self-contained inline workflow

Copy `scan-inline.yml` into your repo's `.github/workflows/` directory. No external dependencies — everything runs inline.

## Tools

### `scan-quick.sh`

Fast shell-based checks suitable for every CI run:

| Check | What it does |
|-------|-------------|
| Lockfile exists | Ensures `package-lock.json` is present |
| Lockfile sync | Verifies lockfile matches `package.json` |
| npm audit | Runs `npm audit` at configurable severity |
| Lifecycle scripts | Finds `preinstall`/`postinstall` in dependencies |
| .npmrc safety | Warns on custom registries or risky settings |
| Credential files | Flags `.env`, `credentials.json`, etc. |

```bash
# Override audit level (default: high)
AUDIT_LEVEL=critical bash scan-quick.sh /path/to/project
```

### `scan-deep.mjs`

Node.js heuristic scanner that queries the npm registry and Socket.dev:

```bash
node scan-deep.mjs /path/to/project [options]

Options:
  --json              Output machine-readable JSON
  --strict            Exit non-zero on medium findings too
  --min-age-days=N    Package age threshold (default: 60)
  --concurrency=N     Parallel registry queries (default: 10)
```

**Exit codes:**
- `0` — clean (or medium-only without `--strict`)
- `1` — critical or high severity findings
- `2` — scanner error

**Output:** Writes `.supply-chain-report.json` to the target directory.

## Socket.dev Integration

The deep scanner integrates with [Socket.dev's supply chain attack feed](https://socket.dev). When `SOCKET_API_KEY` is set:

1. Pulls the latest known-compromised packages from the feed
2. Cross-references every dependency in your lockfile
3. Flags exact version matches as **critical** and same-package matches as **high**

Without a key, the scanner still works using npm registry metadata and heuristics.

```bash
# Set in CI secrets or local env
export SOCKET_API_KEY=sk_live_...
node scan-deep.mjs .
```

## Hardening Your .npmrc

Copy the included `.npmrc.recommended` to your project root:

```bash
cp .npmrc.recommended /path/to/your/project/.npmrc
```

Key settings:
- `ignore-scripts=true` — blocks lifecycle scripts during install
- `save-exact=true` — pins exact versions (no `^` drift)
- `audit=true` — runs audit on every install
- `package-lock=true` — enforces lockfile usage

## Detection Coverage

| Attack Vector | Detection Method | Severity |
|--------------|-----------------|----------|
| Known compromised package | Socket.dev feed match | Critical |
| Compromised package (other version) | Socket.dev feed match | High |
| Package < 60 days old | npm registry `time.created` | High |
| Rapid version churn | Version count vs package age | High |
| Typosquatting | Levenshtein distance to popular packages | High |
| No maintainers listed | npm registry metadata | Medium |
| Very low downloads | npm downloads API | Medium |
| Lifecycle scripts | `package.json` inspection | Warn |
| Lockfile out of sync | `npm ci --dry-run` | Fail |
| Known vulnerabilities | `npm audit` | Configurable |

## Requirements

- Node.js >= 18 (for deep scanner)
- npm (for quick scanner and audit)
- `bash` (for quick scanner)
- Socket.dev API key (optional, for live feed)

## License

MIT
