#!/usr/bin/env bash
# Trivy gates used by Jenkins, and runnable by hand with the same result.
#
# Usage: devsecops/scripts/trivy-scan.sh fs            (before docker build)
#        devsecops/scripts/trivy-scan.sh image IMAGE   (after docker build)
#
#   fs     SCA on the lock files (package-lock.json, frontend/package-lock.json), compared with the
#          reviewed baseline devsecops/config/trivy-baseline.json by trivy_baseline.py (option B):
#            new/changed package with HIGH/CRITICAL            -> fail
#            new CVE in an existing package                    -> warning
#            ... unless it is CRITICAL with a fix available    -> fail
#          The Node packages in the image are exactly those of package-lock.json (verified
#          2026-12-28), so they are gated here, before a ~40 min build is wasted.
#
#   image  OS packages of the built image only (distroless base): fail on HIGH/CRITICAL that have
#          a fix (--ignore-unfixed). Unfixable OS CVEs can't be acted on except by a newer base.
#          The image is exported with `docker save` and scanned as a file: the scanner container
#          never gets the Docker socket (that would make a third-party image root on the host).
#
# Reports: devsecops/reports/trivy-fs-ci.json, devsecops/reports/trivy-image-ci.json (full, all severities)
# DB cache: $TRIVY_CACHE_DIR, default $HOME/.cache/trivy (Jenkins: /var/jenkins_home/.cache/trivy,
#           same path on host and container). The fs stage updates the DB; the image stage reuses
#           it (--skip-db-update), so both gates of one build see the same vulnerability data.
# Exit: 0 = pass | 1 = security gate failed | 2 = configuration/scanner error (fail closed)
set -uo pipefail

# Pinned: tag for humans, digest so the image can't change under us.
TRIVY_IMAGE="aquasec/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb"
# The gate logic is Python; Jenkins has no python3, the pinned Semgrep image does.
PY_IMAGE="semgrep/semgrep:1.189.0@sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40"

REPO_DIR="$(git rev-parse --show-toplevel)" || exit 2
cd "$REPO_DIR" || exit 2
BASELINE="devsecops/config/trivy-baseline.json"
FS_REPORT="devsecops/reports/trivy-fs-ci.json"        # relative: same path on host and in the container
IMAGE_REPORT="devsecops/reports/trivy-image-ci.json"
CACHE_DIR="${TRIVY_CACHE_DIR:-$HOME/.cache/trivy}"

die() { echo "[trivy] ERROR: $*" >&2; exit 2; }

mkdir -p devsecops/reports "$CACHE_DIR" || die "cannot create report/cache directories"

# --user: no root-owned files. NOTE: Jenkins talks to the HOST Docker daemon, so -v paths are
# host paths (jenkins_home is mounted at the same path on host and container).
trivy() {
  docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp \
    -v "$REPO_DIR:/src" -w /src -v "$CACHE_DIR:/cache" \
    "$TRIVY_IMAGE" "$@" --cache-dir /cache --timeout 15m --quiet
}

scan_fs() {
  [[ -f "$BASELINE" ]] || die "$BASELINE missing; cannot gate dependencies"
  rm -f "$FS_REPORT"
  echo "[trivy] fs: lock files vs reviewed baseline ($BASELINE)"
  trivy fs --scanners vuln --list-all-pkgs --format json --output "$FS_REPORT" . \
    || die "trivy fs failed (exit $?)"
  docker run --rm --user "$(id -u):$(id -g)" -v "$REPO_DIR:/src" -w /src --entrypoint python3 \
    "$PY_IMAGE" -I -B devsecops/scripts/trivy_baseline.py check "$FS_REPORT" "$BASELINE"
  local rc=$?
  [[ $rc -gt 1 ]] && rc=2
  return $rc
}

scan_image() {
  local image="$1"
  docker image inspect "$image" >/dev/null 2>&1 || die "image $image not found"
  rm -f "$IMAGE_REPORT"
  tar="$(mktemp -p devsecops/reports trivy-image-XXXXXX.tar)" || die "mktemp failed"
  trap 'rm -f "$REPO_DIR/$tar"' EXIT   # also on die/abort: never leave a 350 MB tar behind
  echo "[trivy] image $image: exporting with docker save (no Docker socket for the scanner)"
  docker save "$image" -o "$tar" || die "docker save failed"
  chmod 644 "$tar"

  # 1. full report for triage and evidence (all package types, all severities)
  trivy image --input "/src/$tar" --skip-db-update --scanners vuln --format json --output "$IMAGE_REPORT" \
    || die "trivy image (report) failed"
  # 2. the gate: fixable HIGH/CRITICAL in OS packages; the table goes to the build log
  echo "[trivy] image gate: OS packages, HIGH/CRITICAL with a fix available"
  trivy image --input "/src/$tar" --skip-db-update --scanners vuln --pkg-types os \
    --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 --format table
  local rc=$?
  case $rc in
    0) echo "[trivy] image: no fixable HIGH/CRITICAL OS vulnerabilities" ;;
    1) echo "[trivy] image: fixable HIGH/CRITICAL OS vulnerabilities -> gate fails (rebuild on a patched base image)" ;;
    *) echo "[trivy] image: scanner error (exit $rc)" >&2; rc=2 ;;
  esac
  return $rc
}

case "${1:-}" in
  fs)    scan_fs ;;
  image) [[ -n "${2:-}" ]] || die "usage: $0 image IMAGE"; scan_image "$2" ;;
  *)     die "usage: $0 fs | $0 image IMAGE" ;;
esac
rc=$?
case $rc in
  0) echo "[trivy] RESULT: pass" ;;
  1) echo "[trivy] RESULT: gate FAILED" ;;
  *) echo "[trivy] RESULT: error (fail closed)"; rc=2 ;;
esac
exit $rc
