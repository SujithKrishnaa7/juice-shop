#!/usr/bin/env bash
# DAST gate: start IMAGE on a private network without internet, scan it with ZAP, compare with
# the reviewed baseline. Used by Jenkins and runnable by hand.
#
# Usage: devsecops/scripts/zap-scan.sh IMAGE
#
# Nothing is published on the host; network and containers are removed on every exit.
# Reports: devsecops/reports/zap-ci.json, zap-ci.html, zap-ci-urls.txt
# Exit: 0 = pass | 1 = security gate failed | 2 = scanner or setup error (fail closed)
set -uo pipefail

# Built from devsecops/zap/Dockerfile (base pinned by digest, rule add-ons baked in).
ZAP_IMAGE="devsecops-zap:local"
PY_IMAGE="semgrep/semgrep:1.189.0@sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40"

REPO_DIR="$(git rev-parse --show-toplevel)" || exit 2
cd "$REPO_DIR" || exit 2
BASELINE="devsecops/config/zap-baseline.json"
REPORT="devsecops/reports/zap-ci.json"
HTML="devsecops/reports/zap-ci.html"
URLS="devsecops/reports/zap-ci-urls.txt"

die() { echo "[zap] ERROR: $*" >&2; echo "[zap] RESULT: error (fail closed)"; exit 2; }

IMAGE="${1:-}"
[[ -n "$IMAGE" ]] || die "usage: $0 IMAGE"
docker image inspect "$IMAGE" >/dev/null 2>&1 || die "image $IMAGE not found"
[[ -f "$BASELINE" ]] || die "$BASELINE missing"
if ! docker image inspect "$ZAP_IMAGE" >/dev/null 2>&1; then
  echo "[zap] building $ZAP_IMAGE (first time only, needs internet)"
  docker build -t "$ZAP_IMAGE" devsecops/zap || die "cannot build $ZAP_IMAGE"
fi
mkdir -p devsecops/reports || die "cannot create report directory"
rm -f "$REPORT" "$HTML" "$URLS"     # never gate on a previous run's report

ID="$$-$RANDOM"
NET="zap-net-$ID"; APP="zap-app-$ID"; SCANNER="zap-scan-$ID"
cleanup() {
  docker rm -f "$SCANNER" "$APP" >/dev/null 2>&1
  docker network rm "$NET" >/dev/null 2>&1
}
trap cleanup EXIT
trap 'exit 2' INT TERM

docker network create --internal "$NET" >/dev/null || die "cannot create network"
docker run -d --name "$APP" --network "$NET" --network-alias juice-shop-dast "$IMAGE" >/dev/null \
  || die "cannot start the app"

echo "[zap] waiting for the app"
docker run --rm --network "$NET" "$ZAP_IMAGE" sh -c \
  'for i in $(seq 60); do curl -sf -o /dev/null http://juice-shop-dast:3000/ && exit 0; sleep 2; done; exit 1' \
  || { docker logs --tail 20 "$APP" >&2; die "app did not answer within 2 minutes"; }

echo "[zap] scanning (plan: devsecops/config/zap-plan.yaml)"
docker run --name "$SCANNER" --network "$NET" --shm-size=2g \
  -v "$REPO_DIR/devsecops/config:/zap/config:ro" \
  -v "$REPO_DIR/devsecops/reports:/zap/wrk:rw" \
  "$ZAP_IMAGE" zap.sh -cmd -autorun /zap/config/zap-plan.yaml
zap_rc=$?
[[ $zap_rc -eq 0 || $zap_rc -eq 2 ]] || die "ZAP plan failed (exit $zap_rc)"   # 2 = plan warnings
[[ -s "$REPORT" && -s "$URLS" ]] || die "ZAP did not write its report"

docker run --rm --user "$(id -u):$(id -g)" -v "$REPO_DIR:/src" -w /src --entrypoint python3 \
  "$PY_IMAGE" -I -B devsecops/scripts/zap_baseline.py check "$REPORT" "$URLS" "$BASELINE"
rc=$?
case $rc in
  0) echo "[zap] RESULT: pass" ;;
  1) echo "[zap] RESULT: gate FAILED" ;;
  *) echo "[zap] RESULT: error (fail closed)"; rc=2 ;;
esac
exit $rc
