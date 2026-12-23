#!/usr/bin/env bash
# Regression tests for the Semgrep gate (devsecops/scripts/semgrep-scan.sh), including the
# baseline-poisoning scenario: a vulnerable file first committed in an IGNORED directory (green),
# then renamed into scanned code. Semgrep's --baseline-commit follows the rename and calls the
# finding "already existing", so the incremental scan alone passes it.
#
# Usage: devsecops/scripts/test-semgrep-gate.sh [WORK_DIR]
#   Runs in a throwaway copy: a local bare "origin" + a clone, with the CURRENT working-tree
#   pipeline files copied in (so uncommitted changes are what gets tested). Nothing is pushed
#   anywhere else. Takes ~15 min: the master cases run full-scope scans.
# Exit: 0 = all cases passed, 1 = at least one case failed.
set -uo pipefail

REPO="$(git rev-parse --show-toplevel)"
W="${1:-$(mktemp -d)}"
mkdir -p "$W/logs"
echo "[test] work dir: $W"

# Vulnerable sample: user input concatenated into SQL (Semgrep: tainted-sql-string)
VULN='<?php
  $comment = $_POST["comment"];
  $query = "INSERT INTO comments (content) VALUES ('"'"'$comment'"'"')";
  mysqli_query($conn, $query);
?>'

# --- set up origin + clone with the pipeline under test ----------------------------------------
rm -rf "$W/origin.git" "$W/work"
git clone -q --bare "$REPO" "$W/origin.git" || exit 1
git clone -q "$W/origin.git" "$W/work" || exit 1
cd "$W/work" || exit 1
git config user.name "gate-test"; git config user.email "gate-test@example.invalid"
git switch -q master
for f in .semgrepignore Jenkinsfile devsecops/scripts devsecops/config; do
  rm -rf "./$f"; cp -a "$REPO/$f" "./$f"
done
git add -A && git commit -qm "pipeline under test" --allow-empty && git push -q origin master || exit 1
M0="$(git rev-parse HEAD)"
# Run a copy kept outside the clone, so a test that empties the tree (orphan branch) still has it.
cp devsecops/scripts/semgrep-scan.sh "$W/semgrep-scan.sh"; GATE="$W/semgrep-scan.sh"

pass=0; fail=0
# expect NAME WANT_EXIT [env VAR=... ] -- runs the gate, logs to logs/NAME.log
expect() {
  local name="$1" want="$2"; shift 2
  env -u BRANCH_NAME -u GIT_BRANCH "$@" "$GATE" ${LAST_GREEN:+"$LAST_GREEN"} > "$W/logs/$name.log" 2>&1
  local got=$?
  if [[ "$got" == "$want" ]]; then pass=$((pass+1)); echo "  PASS  $name (exit $got)"
  else fail=$((fail+1)); echo "  FAIL  $name: want exit $want, got $got (log: $W/logs/$name.log)"; fi
  grep -E '^\[semgrep\]|NEW:' "$W/logs/$name.log" | sed 's/^/          /'
}
commit() { git add -A && git commit -qm "$1"; }

echo "[test] FEATURE BRANCH policy (baseline = merge-base with origin/master)"
git switch -q -c feat/poison "$M0"
mkdir -p data/static/codefixes && printf '%s\n' "$VULN" > data/static/codefixes/zzGateTest.php
commit "test: vulnerable file in ignored dir"; A="$(git rev-parse HEAD)"
LAST_GREEN="" expect feature_ignored_dir_only 0 BRANCH_NAME=feat/poison   # ignored path: not scanned (by policy)
git mv data/static/codefixes/zzGateTest.php routes/zzGateTest.php
commit "test: rename into scanned code"
# Pretend commit A had a green build on this branch: the old gate used it as baseline and passed.
LAST_GREEN="$A" expect feature_poisoned_rename_blocked 1 BRANCH_NAME=feat/poison

git switch -q -c feat/testdir "$M0"
mkdir -p test/api && printf '%s\n' "$VULN" > test/api/zzGateTest.php
commit "test: vulnerable file in test/"
LAST_GREEN="" expect feature_test_dir_now_scanned 1 BRANCH_NAME=feat/testdir

git switch -q -c feat/clean "$M0"
echo "gate test" >> README.md; commit "docs: harmless change"
LAST_GREEN="" expect feature_clean_change_passes 0 BRANCH_NAME=feat/clean

git remote set-url origin "$W/does-not-exist.git"
LAST_GREEN="" expect feature_no_origin_fails_closed 2 BRANCH_NAME=feat/clean
git remote set-url origin "$W/origin.git"

git switch -q --orphan feat/orphan-test; echo x > x.txt; git add x.txt && git commit -qm "unrelated history"
LAST_GREEN="" expect feature_no_merge_base_fails_closed 2 BRANCH_NAME=feat/orphan-test

echo "[test] MASTER policy (incremental since last green + full scope vs inventory)"
git switch -q --detach "$M0"   # Jenkins checks out a detached HEAD
LAST_GREEN="$M0" expect master_clean_old_job_GIT_BRANCH 0 GIT_BRANCH=origin/master

git switch -q -c master-poison "$M0"
mkdir -p data/static/codefixes && printf '%s\n' "$VULN" > data/static/codefixes/zzGateTest.php
commit "test: vulnerable file in ignored dir (on master)"; A="$(git rev-parse HEAD)"
git mv data/static/codefixes/zzGateTest.php routes/zzGateTest.php; commit "test: rename into scanned code (on master)"
LAST_GREEN="$A" expect master_poisoned_rename_blocked_by_inventory 1 BRANCH_NAME=master
grep -q 'incremental: no new findings' "$W/logs/master_poisoned_rename_blocked_by_inventory.log" \
  && echo "          (confirmed: the incremental scan alone passed it; the inventory check blocked it)"

git switch -q -c master-noinv "$M0"
git rm -q devsecops/config/semgrep-inventory.json; commit "test: inventory missing"
LAST_GREEN="$M0" expect master_missing_inventory_fails_closed 2 BRANCH_NAME=master

echo "[test] RESULT: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
