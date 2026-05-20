# AGENTS.md — npm Supply Chain Scanner

Instructions for AI coding assistants working on this repository.

## Project Purpose

This is a lightweight, production-oriented tool for detecting npm supply chain attacks. It must remain fast, dependency-free (beyond Node + bash), and easy to integrate into CI.

## Development Guidelines

- Keep `scan-quick.sh` extremely lightweight — it should run in < 2 seconds on most projects.
- `scan-deep.mjs` can be heavier and network-dependent. Optimize for clarity over micro-optimizations.
- Prefer POSIX-compliant shell in `scan-quick.sh` (avoid bashisms when possible).
- All new heuristics should be added to `scan-deep.mjs` with clear comments.
- Update both `README.md` and `CLAUDE.md` when changing behavior or adding features.

## Testing

- Test `scan-quick.sh` against real projects with various lockfile states.
- Test `scan-deep.mjs` with and without `SOCKET_API_KEY`.
- Verify exit codes are respected (0 = clean, 1 = findings, 2 = error).
- Check that `.supply-chain-report.json` is written correctly.

## CI / GitHub Actions

- The reusable workflow lives in `.github/workflows/supply-chain-scan.yml`.
- `scan-inline.yml` is a self-contained alternative for repos that don't want to reference this one.
- Note: Pushing workflow files via the GitHub API often requires a token with `workflow` scope.

## Commit Style

- Use clear, imperative commit messages.
- Keep commits focused (one logical change per commit when possible).

## When Modifying Heuristics

- Document the rationale in code comments.
- Consider false positive rate — this tool is meant to be usable daily, not just in high-security environments.
- Update the thresholds and behavior in `CLAUDE.md` and `README.md`.

## Repository Notes

- This project has no runtime dependencies by design.
- The goal is maximum portability and zero-install usage in CI.