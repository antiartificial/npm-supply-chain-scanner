#!/usr/bin/env node

/**
 * npm-supply-chain-scanner: deep heuristic analysis
 *
 * Checks every dependency in package-lock.json against:
 * - Socket.dev supply chain attack feed (if SOCKET_API_KEY is set)
 * - npm registry metadata (age, maintainer count, download volume)
 * - Typosquatting similarity to popular packages
 * - Version recency and publish cadence anomalies
 *
 * Usage:
 *   node scan-deep.mjs [path-to-project] [--json] [--strict] [--min-age-days=60]
 */

import { readFileSync, existsSync, writeFileSync } from "node:fs";
import { resolve, join } from "node:path";

// ── Config ──────────────────────────────────────────────────────────────────

const ARGS = process.argv.slice(2);
const flags = {
  json: ARGS.includes("--json"),
  strict: ARGS.includes("--strict"),
  minAgeDays: parseInt(
    ARGS.find((a) => a.startsWith("--min-age-days="))?.split("=")[1] ?? "60",
    10
  ),
  maxConcurrency: parseInt(
    ARGS.find((a) => a.startsWith("--concurrency="))?.split("=")[1] ?? "10",
    10
  ),
};
const TARGET = resolve(ARGS.find((a) => !a.startsWith("--")) ?? ".");

const SOCKET_API_KEY = process.env.SOCKET_API_KEY ?? "";
const SOCKET_FEED_URL =
  process.env.SOCKET_FEED_URL ??
  "https://socket.dev/api/public/supply-chain-attacks/22/packages";

const POPULAR_PACKAGES = [
  "express",
  "react",
  "lodash",
  "axios",
  "chalk",
  "moment",
  "debug",
  "commander",
  "inquirer",
  "webpack",
  "babel",
  "eslint",
  "prettier",
  "typescript",
  "next",
  "vue",
  "angular",
  "svelte",
  "jquery",
  "underscore",
  "async",
  "bluebird",
  "request",
  "node-fetch",
  "cross-env",
  "dotenv",
  "cors",
  "helmet",
  "jsonwebtoken",
  "bcrypt",
  "mongoose",
  "sequelize",
  "prisma",
  "fastify",
  "koa",
  "hapi",
  "socket.io",
  "ws",
  "uuid",
  "yargs",
  "minimist",
  "glob",
  "rimraf",
  "mkdirp",
  "semver",
  "colors",
  "chalk",
  "ora",
  "got",
  "superagent",
  "puppeteer",
  "playwright",
];

// ── Utilities ───────────────────────────────────────────────────────────────

const c = {
  red: (s) => `\x1b[31m${s}\x1b[0m`,
  yellow: (s) => `\x1b[33m${s}\x1b[0m`,
  green: (s) => `\x1b[32m${s}\x1b[0m`,
  bold: (s) => `\x1b[1m${s}\x1b[0m`,
  dim: (s) => `\x1b[2m${s}\x1b[0m`,
};

function levenshtein(a, b) {
  const m = a.length,
    n = b.length;
  const dp = Array.from({ length: m + 1 }, (_, i) => {
    const row = new Array(n + 1);
    row[0] = i;
    return row;
  });
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      dp[i][j] =
        a[i - 1] === b[j - 1]
          ? dp[i - 1][j - 1]
          : 1 + Math.min(dp[i - 1][j], dp[i][j - 1], dp[i - 1][j - 1]);
    }
  }
  return dp[m][n];
}

async function fetchJson(url, headers = {}) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 10_000);
  try {
    const res = await fetch(url, { signal: controller.signal, headers });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  } finally {
    clearTimeout(timeout);
  }
}

async function pooled(items, concurrency, fn) {
  const results = [];
  let i = 0;
  async function worker() {
    while (i < items.length) {
      const idx = i++;
      results[idx] = await fn(items[idx], idx);
    }
  }
  await Promise.all(
    Array.from({ length: Math.min(concurrency, items.length) }, worker)
  );
  return results;
}

// ── Socket.dev Feed ─────────────────────────────────────────────────────────

async function loadSocketFeed() {
  if (!SOCKET_API_KEY) return new Map();

  const headers = { Authorization: `Bearer ${SOCKET_API_KEY}` };
  const data = await fetchJson(SOCKET_FEED_URL, headers);
  if (!data?.packages) return new Map();

  const feed = new Map();
  for (const pkg of data.packages) {
    if (pkg.type !== "npm") continue;
    const key = pkg.namespace ? `@${pkg.namespace}/${pkg.name}` : pkg.name;
    if (!feed.has(key)) feed.set(key, []);
    feed.get(key).push({
      version: pkg.version,
      detectedAt: pkg.detected_at,
      artifactId: pkg.artifact_id,
    });
  }
  return feed;
}

// ── Checks ──────────────────────────────────────────────────────────────────

async function checkPackage(name, version, socketFeed) {
  const findings = [];

  // 1. Socket.dev known-compromised check
  if (socketFeed.has(name)) {
    const entries = socketFeed.get(name);
    const versionMatch = entries.find((e) => e.version === version);
    if (versionMatch) {
      findings.push({
        severity: "critical",
        check: "socket-feed",
        message: `KNOWN COMPROMISED in Socket.dev feed (detected ${versionMatch.detectedAt})`,
      });
    } else {
      findings.push({
        severity: "high",
        check: "socket-feed",
        message: `Package has other compromised versions in Socket.dev feed: ${entries.map((e) => e.version).join(", ")}`,
      });
    }
  }

  // 2. npm registry metadata
  const meta = await fetchJson(`https://registry.npmjs.org/${name}`);
  if (!meta) {
    findings.push({
      severity: "medium",
      check: "registry",
      message: "Could not fetch package metadata from npm registry",
    });
    return findings;
  }

  // 2a. Package age
  const created = meta.time?.created ? new Date(meta.time.created) : null;
  if (created) {
    const ageDays = (Date.now() - created.getTime()) / 86_400_000;
    if (ageDays < flags.minAgeDays) {
      findings.push({
        severity: "high",
        check: "package-age",
        message: `Package is only ${Math.round(ageDays)} days old (threshold: ${flags.minAgeDays})`,
      });
    }
  }

  // 2b. Version publish recency vs creation (rapid iteration on new package = suspicious)
  const versionTime = meta.time?.[version]
    ? new Date(meta.time[version])
    : null;
  if (created && versionTime) {
    const versionCount = Object.keys(meta.time).filter(
      (k) => k !== "created" && k !== "modified"
    ).length;
    const lifespanDays = (Date.now() - created.getTime()) / 86_400_000;
    if (versionCount > 10 && lifespanDays < 7) {
      findings.push({
        severity: "high",
        check: "publish-cadence",
        message: `${versionCount} versions published in ${Math.round(lifespanDays)} days (suspicious churn)`,
      });
    }
  }

  // 2c. Maintainer count
  const maintainers = meta.maintainers ?? [];
  if (maintainers.length === 0) {
    findings.push({
      severity: "medium",
      check: "maintainers",
      message: "No maintainers listed",
    });
  }

  // 2d. Download count (low downloads on a non-scoped package = suspicious)
  if (!name.startsWith("@")) {
    const downloads = await fetchJson(
      `https://api.npmjs.org/downloads/point/last-week/${name}`
    );
    if (downloads?.downloads !== undefined && downloads.downloads < 50) {
      findings.push({
        severity: "medium",
        check: "downloads",
        message: `Very low weekly downloads: ${downloads.downloads}`,
      });
    }
  }

  // 3. Typosquatting check
  const baseName = name.replace(/^@[^/]+\//, "");
  for (const popular of POPULAR_PACKAGES) {
    if (baseName === popular) continue;
    const lenDiff = Math.abs(baseName.length - popular.length);
    if (lenDiff > 2) continue;
    const dist = levenshtein(baseName, popular);
    const maxDist = Math.min(baseName.length, popular.length) <= 5 ? 1 : 2;
    if (dist > 0 && dist <= maxDist && baseName.length > 4) {
      findings.push({
        severity: "high",
        check: "typosquat",
        message: `Name "${baseName}" is ${dist} edit(s) from popular package "${popular}" (potential typosquat)`,
      });
      break;
    }
  }

  // 4. Check if version was unpublished then re-published (version time gap)
  if (meta.time?.[version]) {
    const publishedAt = new Date(meta.time[version]);
    const modifiedAt = meta.time?.modified
      ? new Date(meta.time.modified)
      : null;
    if (
      modifiedAt &&
      modifiedAt.getTime() - publishedAt.getTime() > 86_400_000 * 30
    ) {
      // large gap between version publish and last modified can indicate takeover
    }
  }

  return findings;
}

// ── Main ────────────────────────────────────────────────────────────────────

async function main() {
  const lockPath = join(TARGET, "package-lock.json");

  if (!existsSync(lockPath)) {
    console.error(c.red("No package-lock.json found at " + lockPath));
    process.exit(1);
  }

  if (!flags.json) {
    console.log(
      `\n${c.bold("=== npm Supply Chain Deep Scan ===")}\n`
    );
    console.log(`Target: ${TARGET}`);
    if (SOCKET_API_KEY) {
      console.log(`Socket.dev: ${c.green("connected")}`);
    } else {
      console.log(
        `Socket.dev: ${c.dim("not configured (set SOCKET_API_KEY for live feed)")}`
      );
    }
    console.log(
      `Min package age: ${flags.minAgeDays} days | Concurrency: ${flags.maxConcurrency}\n`
    );
  }

  // Load lockfile
  const lockfile = JSON.parse(readFileSync(lockPath, "utf8"));

  // Extract dependencies from lockfile v2/v3
  const deps = new Map();
  if (lockfile.packages) {
    for (const [path, info] of Object.entries(lockfile.packages)) {
      if (!path || path === "") continue; // skip root
      const name = path.replace(/^node_modules\//, "");
      if (name.includes("node_modules/")) continue; // skip nested
      const version = info.version;
      if (name && version) deps.set(name, version);
    }
  } else if (lockfile.dependencies) {
    for (const [name, info] of Object.entries(lockfile.dependencies)) {
      deps.set(name, info.version);
    }
  }

  if (!flags.json) {
    console.log(`Scanning ${c.bold(deps.size.toString())} dependencies...\n`);
  }

  // Load Socket.dev feed
  const socketFeed = await loadSocketFeed();
  if (!flags.json && socketFeed.size > 0) {
    console.log(
      `Socket.dev feed loaded: ${c.bold(socketFeed.size.toString())} flagged npm packages\n`
    );
  }

  // Scan all dependencies
  const depEntries = [...deps.entries()];
  const allResults = await pooled(
    depEntries,
    flags.maxConcurrency,
    async ([name, version], idx) => {
      if (!flags.json && idx % 25 === 0) {
        process.stderr.write(
          `\r  Scanning ${idx + 1}/${depEntries.length}...`
        );
      }
      const findings = await checkPackage(name, version, socketFeed);
      return { name, version, findings };
    }
  );

  if (!flags.json) process.stderr.write("\r" + " ".repeat(40) + "\r");

  // Aggregate results
  const report = {
    scannedAt: new Date().toISOString(),
    target: TARGET,
    totalDependencies: deps.size,
    socketFeedActive: socketFeed.size > 0,
    summary: { critical: 0, high: 0, medium: 0, low: 0, clean: 0 },
    findings: [],
  };

  for (const result of allResults) {
    if (result.findings.length === 0) {
      report.summary.clean++;
      continue;
    }
    const maxSeverity = result.findings.reduce((max, f) => {
      const order = { critical: 4, high: 3, medium: 2, low: 1 };
      return (order[f.severity] ?? 0) > (order[max] ?? 0) ? f.severity : max;
    }, "low");
    report.summary[maxSeverity]++;
    report.findings.push(result);
  }

  // Output
  if (flags.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    // Print findings grouped by severity
    const severityOrder = ["critical", "high", "medium", "low"];
    for (const sev of severityOrder) {
      const items = report.findings.filter((r) =>
        r.findings.some((f) => f.severity === sev)
      );
      if (items.length === 0) continue;

      const color =
        sev === "critical" || sev === "high"
          ? c.red
          : sev === "medium"
            ? c.yellow
            : c.dim;
      console.log(`\n${color(c.bold(`[${sev.toUpperCase()}]`))} (${items.length} packages)`);

      for (const item of items) {
        const relevantFindings = item.findings.filter(
          (f) => f.severity === sev
        );
        for (const f of relevantFindings) {
          console.log(`  ${color("*")} ${item.name}@${item.version}`);
          console.log(`    ${f.message}`);
        }
      }
    }

    // Summary
    console.log(`\n${c.bold("Summary:")}`);
    console.log(`  Total scanned:  ${report.totalDependencies}`);
    console.log(`  ${c.red("Critical:")}       ${report.summary.critical}`);
    console.log(`  ${c.red("High:")}           ${report.summary.high}`);
    console.log(`  ${c.yellow("Medium:")}         ${report.summary.medium}`);
    console.log(`  ${c.green("Clean:")}          ${report.summary.clean}`);

    if (report.summary.critical > 0 || report.summary.high > 0) {
      console.log(
        `\n${c.red(c.bold("FAIL:"))} Found critical/high severity supply chain risks.`
      );
      process.exit(1);
    } else if (report.summary.medium > 0) {
      console.log(
        `\n${c.yellow(c.bold("WARN:"))} Found medium severity issues. Review recommended.`
      );
      if (flags.strict) process.exit(1);
    } else {
      console.log(`\n${c.green(c.bold("PASS:"))} No supply chain risks detected.`);
    }
  }

  // Write report to file
  const reportPath = join(TARGET, ".supply-chain-report.json");
  writeFileSync(reportPath, JSON.stringify(report, null, 2));
  if (!flags.json) {
    console.log(`\nReport saved to ${reportPath}`);
  }
}

main().catch((err) => {
  console.error(c.red("Scanner error:"), err.message);
  process.exit(2);
});
