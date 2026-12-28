# SCA and image scanning with Trivy: triage and gates

> **Real results**: everything below comes from scans of this fork and Jenkins builds on
> 2026-12-28 (Trivy 0.76.2, pinned image). Cases marked **synthetic** use deliberately modified
> copies of a real report to test the gate logic; they are not Trivy output.

## How the gates work

| Piece | File |
|---|---|
| Scan script (CI and local) | `devsecops/scripts/trivy-scan.sh` (`fs` and `image IMAGE`) |
| Reviewed baseline (146 accepted findings, 1,103 package versions) | `devsecops/config/trivy-baseline.json` |
| Baseline tool and gate logic (`build` / `check`) | `devsecops/scripts/trivy_baseline.py` |
| Jenkins stages | `SCA (Trivy fs)` **before** `Build image`; `Image scan (Trivy)` after it |

Trivy runs as `aquasec/trivy:0.76.2@sha256:8f6bb947…` (pinned by digest: tags are mutable, and
Trivy's own release tags were hijacked in a 2026 supply-chain attack). The gate logic is
standard-library Python and runs in the already pinned Semgrep image, because the Jenkins
container has no `python3`.

### Stage 1: `SCA (Trivy fs)`, the dependency gate (option B)

`trivy fs --scanners vuln --list-all-pkgs` reads `package-lock.json` and `frontend/package-lock.json`.
`trivy_baseline.py check` compares the result with the baseline:

| Finding not in the baseline… | Severity | Result |
|---|---|---|
| …in a **new or changed package** (name@version not in the baseline for that lock file) | HIGH / CRITICAL | **fail** |
| | MEDIUM / LOW / UNKNOWN | listed (INFO) |
| …in a package **already in the baseline** (a newly published CVE) | CRITICAL **with a fix** | **fail** |
| | anything else | **WARNING**: re-triage, then rebuild the baseline |

**Why option B.** The vulnerability database changes every day. "Any finding not in the baseline
fails" (option A) would turn master red without a code change, every time a CVE is published
for a package we already use. Gates that fail at random get ignored. Option B makes the person
who changes a dependency responsible for its risk. The CRITICAL-with-a-fix exception keeps the
worst new CVEs from waiting for the next re-triage. Option C ("only fixable CRITICAL, no
baseline") was rejected: 9 such findings exist already, so the build would always be red.

The baseline stores **every package version**, not only the findings. That's what lets the gate
tell a dependency change apart from a database update. `--list-all-pkgs` is therefore required;
a report without it fails closed.

**Why before the build.** The Node packages in the image are exactly those in `package-lock.json`.
We compared all 119 findings one by one: 0 difference, because the Dockerfile runs
`npm ci --omit=dev` and Trivy skips dev dependencies in lock files by default. A risky dependency
therefore fails in about a second instead of after a build that can take about 40 minutes.

### Stage 2: `Image scan (Trivy)`, the OS-layer gate

The image stage covers what the lock file can't see: the base image's OS packages. It fails only
on **HIGH/CRITICAL with a fix available** (`--pkg-types os --ignore-unfixed`). An unfixable OS
CVE can only be dealt with by moving to a newer base image, so blocking on it would block every
build without any action to take. A full report with all package types and severities is still
written and archived for triage.

**The scanner gets no Docker socket.** The image is exported with `docker save` and scanned as a
file (`--input`). Mounting `/var/run/docker.sock` into a third-party scanner image would make it
root-equivalent on the host. The tar (about 350 MB) is deleted on every exit path.

**One database per build.** The fs stage updates the Trivy database. The image stage reuses it
(`--skip-db-update`), so both gates of a build judge against the same vulnerability data. Cache:
`$HOME/.cache/trivy` (Jenkins: `/var/jenkins_home/.cache/trivy`, about 1.9 GB).

Exit codes, as for the other gates: `0` pass, `1` gate failed, `2` scanner or input error
(fail closed). A crash in the Python gate also exits 2, so it can never look like a pass.

## Triage of the 146 dependency findings

| Category | Count | C / H / M / L | Examples | Verdict |
|---|---|---|---|---|
| TRANSITIVE: pulled in by another package | 85 | 7 / 42 / 30 / 6 | `tar@6.2.1` (25 CVEs), `undici@5.29.0` (16), `lodash@2.4.2`, `handlebars@4.7.9` (via `hbs`) | Real; fixed by upgrading the parent package |
| FRONTEND: browser bundle or build tooling | 27 | 1 / 7 / 15 / 4 | `vite@8.3.0` (7, incl. CRITICAL RCE in the dev server), `domutils`, `ws` | Lower runtime risk: Angular compiles to static files, and build tools like Vite don't ship. Still a risk on the build machine. |
| INTENTIONAL: Juice Shop challenge libraries | 23 | 2 / 6 / 15 / 0 | `sanitize-html@1.4.2` (12), `jsonwebtoken@0.1.0` / `0.4.0` (10), `express-jwt@0.1.3` | Vulnerable on purpose (see below) |
| DIRECT: pinned in Juice Shop's `package.json` | 11 | 1 / 4 / 6 / 0 | `marsdb@0.6.11` (CRITICAL, no fix), `js-yaml@3.15.0`, `multer`, `morgan` | Real; upgrade candidates |
| NEEDS-REVIEW: findings in an unknown lock file | 0 | | | Never accepted automatically |

142 of 146 findings have a fixed version available.

**Confirmed intentional.** `routes/verify.ts:252–263` defines Juice Shop's "Known Vulnerable
Component" challenge. It is solved when a user reports `sanitize-html 1.4.2` or
`express-jwt 0.1.3`, and both are pinned exactly in `package.json`. `jsonwebtoken` is the JWT
library behind the JWT challenges (`routes/passkey.ts:52` relies on `jsonwebtoken@0.4.0`
behaviour).

**CRITICAL findings (backend and image)**

| Package | CVE | Fixed in | Note |
|---|---|---|---|
| `jsonwebtoken@0.1.0` | CVE-2015-9235 (verification bypass) | 4.2.2 | Intentional (via `express-jwt 0.1.3`) |
| `crypto-js@3.3.0` | CVE-2023-46233, CVE-2026-71851 | 4.2.0 | Weak PBKDF2 and insufficient entropy |
| `handlebars@4.7.9` | CVE-2026-106445, CVE-2026-106446 (JS injection) | 4.7.10 | Patch-level upgrade; candidate for the Day 8–9 fix |
| `lodash@2.4.2` | CVE-2019-10744 (prototype pollution) | 4.17.12 | Very old version |
| `proxy-addr@2.0.7` | CVE-2026-90711 (IP spoofing) | 2.0.8 | Patch upgrade, via Express |
| `tar@6.2.1` | CVE-2026-59873 (gzip bomb DoS) | 7.5.19 | Major upgrade, transitive |
| `marsdb@0.6.11` | GHSA-5mrr-rgp6-x4gr (command injection) | **none** | Unmaintained: only fixable by replacing it |

## Image: why distroless matters

| Image | Base | OS findings | HIGH | Fixable HIGH/CRITICAL | Image gate |
|---|---|---|---|---|---|
| `juice-shop:ci-9` / `ci-master-10` (what we ship) | `gcr.io/distroless/nodejs24-debian13` | 42 (29 M, 12 L, 1 H) | 1 (`libc6`, CVE-2026-146838) | **0** (39 "affected", 3 "fix_deferred") | pass |
| `node:24` (Juice Shop's build stage only) | full Debian 12 | many | ≥ 10 | **10** (`libexpat1`, CVE-2026-113351) | **fail** |

The multi-stage Dockerfile builds in `node:24` and ships only the result on distroless (no shell,
no package manager, user 65532). The build image's OS vulnerabilities never reach production.

## Evidence

**Jenkins, multibranch master #10** (commit `c44c7ed58`): `Finished: SUCCESS`.
```
[trivy fs] 146 findings: 146 accepted, 0 blocking, 0 warnings, 0 info; ... 0 new/changed packages
Successfully tagged juice-shop:ci-master-10
[trivy] image: no fixable HIGH/CRITICAL OS vulnerabilities
```
fs stage 47 s (including the first database download), image stage 18 s.

**Jenkins, `test-trivy-gate` #1** (commit `e8314a4b8`): `Finished: FAILURE`. The branch added a
vulnerable dependency the way a developer would:
`npm install --package-lock-only --ignore-scripts minimist@0.0.8` (1 line in `package.json`;
1 version change and 5 nested copies of `minimist@1.2.8` in the lock file, nothing else).
```
[trivy fs] 148 findings: 146 accepted, 1 blocking, 0 warnings, 1 info; ... 1 new/changed packages
  BLOCK: CRITICAL CVE-2021-44906 minimist@0.0.8 (package-lock.json; new/changed package; fix 1.2.6, 0.2.4)
  INFO: MEDIUM CVE-2020-7598 minimist@0.0.8 (package-lock.json; new/changed package; fix 0.2.1, 1.2.3)
[trivy] RESULT: gate FAILED
Stage "Build image" skipped due to earlier failure(s)
```
The gate took about 1 second. No image was built.

**Local script tests** (`trivy-scan.sh`, real Trivy runs):

| Test | Exit |
|---|---|
| fs on the repo | 0 |
| image `juice-shop:ci-9` | 0 |
| fs with `minimist 0.0.8` added (throwaway copy) | 1 |
| image `node:24` | 1 |
| baseline missing / image missing / no arguments | 2 / 2 / 2 |

**Gate logic tests** (`trivy_baseline.py check`, **synthetic** reports):

| Case | Exit |
|---|---|
| new package with HIGH | 1 |
| new package with MEDIUM | 0 (INFO) |
| new HIGH CVE in an existing package | 0 (WARNING) |
| new CRITICAL with a fix in an existing package | 1 |
| new CRITICAL without a fix in an existing package | 0 (WARNING) |
| existing package downgraded (`handlebars` 4.7.9 → 4.7.8) | 1 |
| new lock file with a CRITICAL | 1 |
| fixed package (its CVEs disappear) | 0 (note: rebuild the baseline) |
| report without `--list-all-pkgs` / broken JSON / missing file | 2 / 2 / 2 |
| a lock file from the baseline missing from the report | 2 |

The last case was a gap found while testing: if Trivy failed to read a lock file, its findings
would have vanished and the gate would have passed. It now fails closed.

## Lessons learned

1. **New branches need branch indexing.** The Jenkinsfile's `pollSCM` only checks branches
   Jenkins already knows. `test/trivy-gate` was pushed, but no build ran until a branch scan.
   Fix: a periodic multibranch scan every 5 minutes (cheap with the plain Git branch source).
2. **Check the lock-file diff before blaming the gate.** npm rewrote 57 lines for a one-line
   dependency change (hoisting: the top-level `minimist` became 0.0.8, and five packages got
   their own nested `minimist@1.2.8`). The gate compares name@version, so only one package
   counted as new.
3. **`--ignore-scripts`.** Even in a test, install-time scripts of an untrusted package were not run.

## Known limitations

- **Branch gates are advisory** (as with Semgrep): a branch can edit `trivy-baseline.json` or the
  Jenkinsfile itself. Changes to the baseline must be reviewed on the way to master; in a team,
  add branch protection and code owners for `devsecops/config/`.
- **Newly published CVEs in existing packages only warn** (except fixable CRITICAL). They stay
  green until someone re-triages. The warnings are in the build log and the archived report,
  but nobody is notified.
- **Frontend findings are accepted as a whole category.** A new frontend package with HIGH still
  fails, but a newly published CVE in a bundled browser library only warns.
- **Known CVEs only.** A malicious package without a published advisory (or a zero-day) passes.
  SCA isn't malware detection.
- **Unfixable OS CVEs don't block.** `libc6` CVE-2026-146838 (HIGH) stays until Debian ships a
  fix. The image gate starts blocking as soon as a fix exists and we haven't rebuilt.
- **Dev dependencies are not scanned** (Trivy's default). They don't ship, but they run on the
  build machine.
- **Database size.** About 1.9 GB per cache (one for Jenkins, one for manual scans).

## Re-baselining (after reviewing warnings, an upgrade, or an upstream sync)

```bash
# 1. scan with the pinned image; --list-all-pkgs is required
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/src" -w /src -v "$HOME/.cache/trivy:/cache" \
  aquasec/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb \
  fs --cache-dir /cache --scanners vuln --list-all-pkgs --format json --output devsecops/reports/trivy-fs-baseline.json .
# 2. rebuild the baseline (exit 1 = something needs a human)
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/src" -w /src --entrypoint python3 \
  semgrep/semgrep:1.189.0@sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40 \
  -I -B devsecops/scripts/trivy_baseline.py build devsecops/reports/trivy-fs-baseline.json devsecops/config/trivy-baseline.json
# 3. review the diff of trivy-baseline.json, then commit it
```
