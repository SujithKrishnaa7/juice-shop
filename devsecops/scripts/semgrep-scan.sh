#!/usr/bin/env bash
# Semgrep SAST gate used by Jenkins, and runnable by hand with the same result.
#
# Usage: devsecops/scripts/semgrep-scan.sh [LAST_GREEN_COMMIT]
#
# The policy depends on the branch (BRANCH_NAME in multibranch Jenkins, else GIT_BRANCH, else the
# current git branch; MAIN_BRANCH defaults to master):
#
#   feature branch  Incremental scan against `git merge-base origin/<main> HEAD`, i.e. what the
#                   branch would add to main. The branch's own green builds are NOT trusted as a
#                   baseline: a finding hidden in an ignored path, then renamed into scanned code,
#                   would otherwise count as "already existing" (baseline poisoning).
#                   Fetching main or computing the merge-base fails -> exit 2 (fail closed).
#
#   main (master)   1. Incremental scan since LAST_GREEN_COMMIT (fallback: the reviewed commit in
#                      devsecops/config/semgrep-baseline-commit).
#                   2. Full-scope scan compared with the reviewed inventory
#                      devsecops/config/semgrep-inventory.json (semgrep_inventory.py). Every finding
#                      must be in the inventory; a previous green build is not enough.
#
# Reports (always both on main, incremental only on branches):
#   devsecops/reports/semgrep-new.json   incremental: findings new versus the baseline commit
#   devsecops/reports/semgrep-full.json  full scope:  every finding in the scanned tree
#
# Ignore policy: .semgrepignore at the repo root (test directories ARE scanned).
# Accepting one reviewed new finding in code: // nosemgrep: <full.rule.id> -- <reason>
# Exit: 0 = pass | 1 = security gate failed | 2 = configuration/scanner error (fail closed)
set -uo pipefail

# Pinned: tag for humans, digest so the image can't change under us.
SEMGREP_IMAGE="semgrep/semgrep:1.189.0@sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40"
RULESET="p/default"   # fetched from the Semgrep Registry at scan time (see limitations in the triage doc)
MAIN_BRANCH="${MAIN_BRANCH:-master}"

REPO_DIR="$(git rev-parse --show-toplevel)" || exit 2
cd "$REPO_DIR" || exit 2
NEW_REPORT="devsecops/reports/semgrep-new.json"     # relative: same path on host and in the container
FULL_REPORT="devsecops/reports/semgrep-full.json"
INVENTORY="devsecops/config/semgrep-inventory.json"
FULL_TIMEOUT="${SEMGREP_FULL_TIMEOUT:-30}"          # seconds per rule per file, full scan only
LAST_GREEN="${1:-}"

die() { echo "[semgrep] ERROR: $*" >&2; exit 2; }
is_ancestor() { [[ -n "$1" ]] && git merge-base --is-ancestor "$1" HEAD 2>/dev/null; }

# --user/-e HOME: run as the caller (no root-owned files), writable home for Semgrep's cache.
# Not :ro: --baseline-commit temporarily checks out the old commit inside the repo.
# NOTE: Jenkins talks to the HOST Docker daemon, so -v paths are host paths (jenkins_home is
#       mounted at the same path on host and container).
in_image() {
  docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$REPO_DIR:/src" -w /src "$@"
}
semgrep_scan() {
  in_image "$SEMGREP_IMAGE" semgrep scan --config "$RULESET" --metrics=off "$@"
}

# --- which policy? -----------------------------------------------------------------------------
BRANCH="${BRANCH_NAME:-}"
[[ -z "$BRANCH" && -n "${GIT_BRANCH:-}" ]] && BRANCH="${GIT_BRANCH#origin/}"
[[ -z "$BRANCH" ]] && BRANCH="$(git branch --show-current)"
[[ -n "$BRANCH" ]] || die "cannot tell which branch this is (detached HEAD and no BRANCH_NAME/GIT_BRANCH)"

mkdir -p devsecops/reports
rm -f "$NEW_REPORT" "$FULL_REPORT"   # never archive a stale report from an earlier build

# --- 1. incremental scan ----------------------------------------------------------------------
if [[ "$BRANCH" == "$MAIN_BRANCH" ]]; then
  REVIEWED="$(tr -d '[:space:]' < devsecops/config/semgrep-baseline-commit 2>/dev/null)"
  if is_ancestor "$LAST_GREEN"; then
    BASE="$LAST_GREEN"; echo "[semgrep] $BRANCH: incremental since last green build ${BASE:0:9}..HEAD"
  elif is_ancestor "$REVIEWED"; then
    BASE="$REVIEWED"; echo "[semgrep] $BRANCH: no usable last-green commit; incremental since reviewed ${BASE:0:9}..HEAD"
  else
    die "reviewed baseline commit '${REVIEWED}' is missing or not an ancestor of HEAD"
  fi
else
  git fetch --no-tags --quiet origin "+refs/heads/$MAIN_BRANCH:refs/remotes/origin/$MAIN_BRANCH" \
    || die "could not fetch origin/$MAIN_BRANCH (needed to compare branch '$BRANCH' with $MAIN_BRANCH)"
  BASE="$(git merge-base "origin/$MAIN_BRANCH" HEAD)" \
    || die "no merge-base between origin/$MAIN_BRANCH and HEAD (unrelated history?)"
  echo "[semgrep] branch '$BRANCH': incremental against merge-base with $MAIN_BRANCH ${BASE:0:9}..HEAD" \
       "(the branch's own green builds are not trusted)"
fi

semgrep_scan --baseline-commit "$BASE" --json --output "$NEW_REPORT" --error
rc_new=$?
case $rc_new in
  0) echo "[semgrep] incremental: no new findings" ;;
  1) echo "[semgrep] incremental: NEW findings -> gate fails (see $NEW_REPORT)" ;;
  *) echo "[semgrep] incremental: scanner error (exit $rc_new)" >&2 ;;
esac

# --- 2. full-scope scan vs reviewed inventory (main only) --------------------------------------
rc_full=0
if [[ "$BRANCH" == "$MAIN_BRANCH" ]]; then
  if [[ ! -f "$INVENTORY" ]]; then
    echo "[semgrep] ERROR: $INVENTORY missing; cannot run the full-scope check" >&2
    rc_full=2
  else
    echo "[semgrep] $BRANCH: full-scope scan vs reviewed inventory (per-rule timeout ${FULL_TIMEOUT}s)"
    # A rule that hits --timeout on a file drops its results there without failing the scan
    # (default 5s; on a loaded runner that lost 6 of 84 findings in master #6). 30s keeps the
    # full scan deterministic; remaining timeouts are still reported by the inventory check.
    semgrep_scan --timeout "$FULL_TIMEOUT" --json --output "$FULL_REPORT"
    rc=$?
    if [[ $rc -ne 0 ]]; then
      echo "[semgrep] full scan: scanner error (exit $rc)" >&2
      rc_full=2
    else
      in_image --entrypoint python3 "$SEMGREP_IMAGE" -I devsecops/scripts/semgrep_inventory.py \
        check "$FULL_REPORT" "$INVENTORY"
      rc_full=$?
      [[ $rc_full -gt 1 ]] && rc_full=2
    fi
  fi
fi

# --- result: any error wins, then any gate failure ---------------------------------------------
if   [[ $rc_new -ge 2 || $rc_full -ge 2 ]]; then echo "[semgrep] RESULT: error (fail closed)"; exit 2
elif [[ $rc_new -eq 1 || $rc_full -eq 1 ]]; then echo "[semgrep] RESULT: gate FAILED"; exit 1
else echo "[semgrep] RESULT: pass"; exit 0
fi
