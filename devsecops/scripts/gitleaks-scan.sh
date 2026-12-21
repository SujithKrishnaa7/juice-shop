#!/usr/bin/env bash
# Gitleaks secret scan used by Jenkins, and runnable by hand with the same result.
#
# Usage: devsecops/scripts/gitleaks-scan.sh [BASE_COMMIT]
#   BASE_COMMIT given and an ancestor of HEAD -> scan only BASE_COMMIT..HEAD (seconds)
#   otherwise                                  -> scan the full history (~3 min)
#
# Fingerprints in devsecops/config/.gitleaksignore are reviewed findings and are skipped.
# Exit: 0 = no new leaks | 1 = new leak found (security gate fails) | other = scanner error
set -euo pipefail

# Pinned: tag for humans, digest so the image can't change under us.
GITLEAKS_IMAGE="zricethezav/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f"

REPO_DIR="$(git rev-parse --show-toplevel)"
REPORT_DIR="${REPORT_DIR:-$REPO_DIR/devsecops/reports}"
BASE="${1:-}"

mkdir -p "$REPORT_DIR"

log_opts=()
if [[ -n "$BASE" ]] && git -C "$REPO_DIR" merge-base --is-ancestor "$BASE" HEAD 2>/dev/null; then
  echo "[gitleaks] incremental scan: ${BASE:0:9}..HEAD"
  log_opts=(--log-opts="$BASE..HEAD")
else
  echo "[gitleaks] full history scan (no usable base commit)"
fi

# --user: report files belong to the caller, not root, so Jenkins can clean its workspace.
# :ro    : the scanner only ever reads the source code.
# NOTE: Jenkins talks to the HOST Docker daemon, so these -v paths are host paths.
#       It works because jenkins_home is mounted at the same path on host and container.
docker run --rm \
  --user "$(id -u):$(id -g)" \
  -v "$REPO_DIR:/repo:ro" \
  -v "$REPORT_DIR:/reports" \
  "$GITLEAKS_IMAGE" git /repo \
    ${log_opts[@]+"${log_opts[@]}"} \
    --gitleaks-ignore-path /repo/devsecops/config/.gitleaksignore \
    --redact \
    --report-format json --report-path /reports/gitleaks.json \
    --no-banner \
    --exit-code 1
