#!/usr/bin/env bash
# Semgrep SAST scan used by Jenkins, and runnable by hand with the same result.
#
# Usage: devsecops/scripts/semgrep-scan.sh [BASE_COMMIT]
#   Reports ONLY findings that are new compared with a baseline commit:
#   BASE_COMMIT if given and an ancestor of HEAD (Jenkins: last green build),
#   otherwise the reviewed commit in devsecops/config/semgrep-baseline-commit.
#   The gate is never skipped.
#
# Accepting a reviewed new finding: add  // nosemgrep: <rule-id> -- <reason>  on that line.
# Exit: 0 = no new findings | 1 = new finding (security gate fails) | other = scanner error
set -euo pipefail

# Pinned: tag for humans, digest so the image can't change under us.
SEMGREP_IMAGE="semgrep/semgrep:1.189.0@sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40"
RULESET="p/default"   # registry rules are fetched at scan time; baseline mode compares both commits with the same rules

REPO_DIR="$(git rev-parse --show-toplevel)"
REPORT_REL="devsecops/reports/semgrep-new.json"   # NEW findings only (the full audit is semgrep-full.json); relative to the repo, so the same path works on host and in the container
REVIEWED="$(tr -d '[:space:]' < "$REPO_DIR/devsecops/config/semgrep-baseline-commit")"
BASE="${1:-}"

is_ancestor() { [[ -n "$1" ]] && git -C "$REPO_DIR" merge-base --is-ancestor "$1" HEAD 2>/dev/null; }

if is_ancestor "$BASE"; then
  echo "[semgrep] new findings since last green build: ${BASE:0:9}..HEAD"
elif is_ancestor "$REVIEWED"; then
  BASE="$REVIEWED"
  echo "[semgrep] no usable last-green commit; using reviewed baseline: ${BASE:0:9}..HEAD"
else
  echo "[semgrep] ERROR: reviewed baseline commit '$REVIEWED' is not an ancestor of HEAD" >&2
  exit 2
fi

mkdir -p "$REPO_DIR/devsecops/reports"

# --user/-e HOME: run as the caller (no root-owned files), with a writable home for Semgrep's cache.
# Not :ro: --baseline-commit temporarily checks out the old commit inside the repo.
# NOTE: Jenkins talks to the HOST Docker daemon, so -v paths are host paths (jenkins_home is
#       mounted at the same path on host and container).
docker run --rm \
  --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -v "$REPO_DIR:/src" -w /src \
  "$SEMGREP_IMAGE" \
  semgrep scan \
    --config "$RULESET" \
    --baseline-commit "$BASE" \
    --exclude data/static/codefixes \
    --metrics=off \
    --json --output "$REPORT_REL" \
    --error
