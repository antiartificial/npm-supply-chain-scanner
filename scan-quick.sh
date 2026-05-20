#!/usr/bin/env bash
set -euo pipefail

# npm-supply-chain-scanner: fast CI gating checks
# Run this in a directory with package.json / package-lock.json

RED='\033[0;31m'
YELLOW='\033[1;33m'
GREEN='\033[0;32m'
BOLD='\033[1m'
NC='\033[0m'

EXIT_CODE=0
TARGET_DIR="${1:-.}"

log_pass()  { echo -e "${GREEN}[PASS]${NC} $1"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC} $1"; }
log_fail()  { echo -e "${RED}[FAIL]${NC} $1"; EXIT_CODE=1; }
log_info()  { echo -e "${BOLD}[INFO]${NC} $1"; }

echo -e "\n${BOLD}=== npm Supply Chain Quick Scan ===${NC}\n"
echo "Target: $(cd "$TARGET_DIR" && pwd)"
echo ""

# --- 1. Lockfile exists ---
if [ ! -f "$TARGET_DIR/package-lock.json" ]; then
    log_fail "No package-lock.json found. Lockfile is required for reproducible builds."
else
    log_pass "package-lock.json exists"
fi

# --- 2. Lockfile integrity (npm ci would fail if out of sync) ---
if [ -f "$TARGET_DIR/package-lock.json" ]; then
    if command -v npm &>/dev/null; then
        SYNC_CHECK=$(cd "$TARGET_DIR" && npm ci --dry-run 2>&1) || true
        if echo "$SYNC_CHECK" | grep -qi "out of sync\|does not satisfy\|invalid"; then
            log_fail "package-lock.json is out of sync with package.json"
        else
            log_pass "Lockfile is in sync with package.json"
        fi
    fi
fi

# --- 3. npm audit ---
if [ -f "$TARGET_DIR/package-lock.json" ] && command -v npm &>/dev/null; then
    log_info "Running npm audit..."
    AUDIT_LEVEL="${AUDIT_LEVEL:-high}"
    AUDIT_OUTPUT=$(cd "$TARGET_DIR" && npm audit --audit-level="$AUDIT_LEVEL" 2>&1) || AUDIT_EXIT=$?
    AUDIT_EXIT=${AUDIT_EXIT:-0}
    if [ "$AUDIT_EXIT" -ne 0 ]; then
        VULN_COUNT=$(echo "$AUDIT_OUTPUT" | grep -oE '[0-9]+ vulnerabilit' | head -1 | grep -oE '[0-9]+' || echo "unknown")
        log_fail "npm audit found $VULN_COUNT vulnerabilities at level $AUDIT_LEVEL or above"
        echo "$AUDIT_OUTPUT" | tail -20
    else
        log_pass "npm audit clean (threshold: $AUDIT_LEVEL)"
    fi
fi

# --- 4. Detect suspicious lifecycle scripts in dependencies ---
if [ -f "$TARGET_DIR/package-lock.json" ]; then
    log_info "Scanning for lifecycle scripts in dependencies..."
    SUSPECT_SCRIPTS=0

    if [ -d "$TARGET_DIR/node_modules" ]; then
        while IFS= read -r pkg_json; do
            PKG_NAME=$(python3 -c "
import json, sys
try:
    d = json.load(open('$pkg_json'))
    name = d.get('name','?')
    scripts = d.get('scripts', {})
    risky = {k:v for k,v in scripts.items() if k in ('preinstall','install','postinstall','preuninstall','postuninstall')}
    if risky:
        print(f'{name}: {risky}')
except: pass
" 2>/dev/null) || true
            if [ -n "$PKG_NAME" ]; then
                log_warn "Lifecycle script: $PKG_NAME"
                SUSPECT_SCRIPTS=$((SUSPECT_SCRIPTS + 1))
            fi
        done < <(find "$TARGET_DIR/node_modules" -maxdepth 3 -name package.json -not -path "*/node_modules/*/node_modules/*" 2>/dev/null)

        if [ "$SUSPECT_SCRIPTS" -eq 0 ]; then
            log_pass "No suspicious lifecycle scripts found in direct dependencies"
        else
            log_warn "Found $SUSPECT_SCRIPTS packages with lifecycle scripts (review manually)"
        fi
    else
        log_info "node_modules not present, skipping lifecycle script scan (run npm ci first)"
    fi
fi

# --- 5. Check .npmrc for risky settings ---
for NPMRC in "$TARGET_DIR/.npmrc" "$HOME/.npmrc"; do
    if [ -f "$NPMRC" ]; then
        if grep -qi "registry=" "$NPMRC" | grep -v "registry.npmjs.org" 2>/dev/null; then
            log_warn ".npmrc uses a custom registry: $(grep -i 'registry=' "$NPMRC")"
        fi
        if grep -qi "ignore-scripts=false" "$NPMRC" 2>/dev/null; then
            log_warn ".npmrc has ignore-scripts=false (scripts will run on install)"
        fi
    fi
done
log_pass ".npmrc configuration checked"

# --- 6. Check for .env or credential files that shouldn't be committed ---
LEAKED_FILES=$(find "$TARGET_DIR" -maxdepth 2 \( -name ".env" -o -name ".env.local" -o -name "credentials.json" -o -name ".npmrc" -name "*_rsa" \) -not -path "*/node_modules/*" 2>/dev/null | head -10)
if [ -n "$LEAKED_FILES" ]; then
    log_warn "Potential credential files found (ensure these are in .gitignore):"
    echo "$LEAKED_FILES" | while read -r f; do echo "  $f"; done
else
    log_pass "No obvious credential files in project root"
fi

echo ""
if [ "$EXIT_CODE" -eq 0 ]; then
    echo -e "${GREEN}${BOLD}Quick scan passed.${NC}"
else
    echo -e "${RED}${BOLD}Quick scan found issues. See failures above.${NC}"
fi

exit $EXIT_CODE
