# SAST with Semgrep: triage and gate

> **Real results**: everything below comes from scans of this fork and Jenkins builds between
> 2026-12-22 and 2026-12-24 (Semgrep 1.189.0, ruleset `p/default`). Nothing is illustrative.
> Code excerpts are quoted from the repository.

## How the gate works

| Piece | File |
|---|---|
| Scan script (CI and local) | `devsecops/scripts/semgrep-scan.sh` |
| Reviewed inventory (84 accepted findings) | `devsecops/config/semgrep-inventory.json` |
| Inventory tool (`build` / `check`) | `devsecops/scripts/semgrep_inventory.py` |
| Scan scope | `.semgrepignore` (repo root) |
| Gate regression tests | `devsecops/scripts/test-semgrep-gate.sh` (9 cases) |
| Jenkins stage | `Jenkinsfile` → `SAST (Semgrep)`, after Gitleaks, **before** `docker build` |

Semgrep runs as a pinned image (`semgrep/semgrep:1.189.0@sha256:2408c330…`) with `--metrics=off`.

**Feature branches**: one incremental scan, `--baseline-commit $(git merge-base origin/master HEAD)`.
Only findings the branch introduces compared with master fail the build. The branch's own
earlier green builds are **not** trusted (see "Baseline poisoning" below). If `origin/master`
can't be fetched or there is no merge-base, the gate fails closed (exit 2).

**master**: two scans.
1. Incremental since the last green build (fast feedback).
2. Full scan of the whole tree, compared with the reviewed inventory. Any finding not in the
   inventory fails the build. Per-rule timeout is 30 s on this scan (see "Timeouts").

Result: exit 1 = new findings (red build, no image), exit 2 = scanner or setup error (red, fail closed).

**Accepting one reviewed finding in new code**:
`// nosemgrep: <full.rule.id> -- <reason>` on the line. Tested: the reason text doesn't break parsing.

### Why an inventory and not just `--baseline-commit`?

Semgrep OSS reports no stable fingerprint (`"fingerprint": "requires login"`), so the inventory
builds its own ID per finding: `sha256(rule | path | whitespace-normalized matched code)[:16]`.
- Line numbers are left out, so editing code above a finding doesn't make it "new".
- A rename or move changes the ID on purpose: a moved finding must be reviewed again.
- Findings are counted (multiset): a second copy of a known vulnerable pattern is still new.
- Our own pipeline code (`devsecops/`, `Jenkinsfile`, `.semgrepignore`) is never accepted
  automatically. `build` exits 1 if anything lands in `NEEDS-REVIEW`.

### Scan scope (`.semgrepignore`)

A root `.semgrepignore` **replaces** Semgrep's built-in defaults, which skip `test/` and `tests/`.
We found that the hard way (see the red-gate test below), so test code is now scanned.

| Excluded | Why |
|---|---|
| `node_modules/`, `build/`, `dist/`, `.angular/`, `coverage/`, `vendor/`, `*.min.js` | Dependencies and generated code (dependencies are Trivy's job) |
| `data/static/codefixes/` | Challenge answer snippets shown in the UI, never executed |
| `test/files/` | Malicious parser fixtures (YAML bomb, XXE): 18 files, 0 findings, 124 s of scan time |
| `devsecops/reports/` | Our own scan output |

Semgrep only scans **git-tracked** files.

## Triage of the 84 findings (full scan, master)

| Category | Count | Severity | Verdict | Action |
|---|---|---|---|---|
| Application code (`routes/`, `lib/`, `server.ts`, `data/`, `views/`, `frontend/src/`) | 28 | 5 ERROR, 22 WARNING, 1 INFO | Mostly **true positives**, planted on purpose: Juice Shop is a training target | Accept (inventory); one fix + retest planned for Day 8–9 |
| Test code (`test/`, `*.spec.ts`) | 33 | 31 ERROR, 2 WARNING | True by pattern (test JWTs and passwords), not shipped | Accept |
| Upstream GitHub Actions (`.github/`) | 15 | 8 ERROR, 7 WARNING | Real CI-hardening issues (7 mutable action tags, 7 `run:` shell injection, 1 `curl \| sh`) in upstream's CI, which this pipeline doesn't run | Accept |
| Terraform for the "vulnerable infrastructure" challenges | 8 | 8 WARNING | Intentional misconfiguration (public subnets, unencrypted logs, old TLS) | Accept |
| **Needs review** | **0** | | | |

Application findings by rule: `express-check-directory-listing` 5, `express-res-sendfile` 4,
`detect-non-literal-regexp` 3, `express-sequelize-injection` 2, `hardcoded-hmac-key` 2,
`eval-detected` 2, and one each of `hardcoded-jwt-secret`, `code-string-concat`,
`remote-property-injection`, `express-open-redirect`, `path-join-resolve-traversal`,
`prototype-pollution-loop`, `unknown-value-with-script-tag`, `template-explicit-unescape`,
`unsafe-formatstring`, `detected-generic-secret`.

## Manually validated findings

Each was confirmed by reading the code and tracing the input to the sink.

| # | Finding | Location | Source → sink | Verdict |
|---|---|---|---|---|
| 1 | SQL injection (`express-sequelize-injection`) | `routes/login.ts:34` | `req.body.email` interpolated into a raw `SELECT … WHERE email = '${…}'` | **True positive** (login bypass as admin) |
| 2 | SQL injection (`express-sequelize-injection`) | `routes/search.ts:23` | `req.query.q` (`criteria`) interpolated into `LIKE '%${criteria}%'` | **True positive** (UNION-based data extraction) |
| 3 | Code injection (`eval-detected`, `code-string-concat`) | `routes/userProfile.ts:65` | The user's own username, when it matches `#{…}`, goes into `eval(code)` | **True positive** (server-side code execution) |
| 4 | Hardcoded signing key (`hardcoded-jwt-secret`) | `lib/insecurity.ts:54` | `jwt.sign(user, privateKey, …)`; `privateKey` is an RSA private key string literal at line 21 | **True positive** (anyone with the source can forge tokens) |

Finding 4 is a good example of tools complementing each other: Gitleaks' git-history mode missed
this key after the file's `.js` → `.ts` rename (see [gitleaks-triage.md](gitleaks-triage.md)),
but Semgrep, which scans the current tree, caught its use.

## Evidence: the gate blocks new vulnerable code

**Local red-gate test** (throwaway clone, 2026-12-22): a PHP SQL injection plus a TS
`eval(req.query.x)` route gave exit 1 with 4 new findings, while the existing findings stayed
suppressed. Adding `nosemgrep` with the full rule IDs gave exit 0.

**Jenkins, multibranch `test-semgrep-gate` #8** (2026-12-24, commit `dac3e533e`):
```
[semgrep] branch 'test/semgrep-gate': incremental against merge-base with master 4d4e7a63b..HEAD
Ran 85 rules on 1 file: 1 finding.
[semgrep] RESULT: gate FAILED
Stage "Build image" skipped due to earlier failure(s)
Finished: FAILURE
```
Finding: `php.lang.security.injection.tainted-sql-string` at `devsecops/gate-test/test_xss.php:4`:
```php
$comment = $_POST['comment'];
$query = "INSERT INTO comments (content) VALUES ('$comment')";
```
No image was built. The archived `semgrep-new.json` contains exactly this one finding.

**Regression tests** (`test-semgrep-gate.sh`, local, 9/9 pass in about 22 min):

| Case | Expected exit |
|---|---|
| feature: change only in an ignored directory | 0 |
| feature: poisoned rename (hide in ignored dir, then rename out) | 1 |
| feature: vulnerable file under `test/` (now scanned) | 1 |
| feature: clean change | 0 |
| feature: no `origin` remote (fail closed) | 2 |
| feature: no merge-base (orphan branch, fail closed) | 2 |
| master: clean change (old job, `GIT_BRANCH`) | 0 |
| master: poisoned rename (incremental misses it, inventory catches it) | 1 |
| master: inventory file missing (fail closed) | 2 |

## Lessons learned

1. **Baseline poisoning.** The first version compared each branch with its own last green build.
   `test/semgrep-gate` build #3 passed a vulnerable file: it was first committed under `tests/`
   (ignored by default, so the build was green and became the new baseline), then renamed out
   (`R100`). `--baseline-commit` follows renames, so the finding counted as "already existing".
   Fix: branches compare with the merge-base on master, and master has a full scan against a
   reviewed inventory where a move changes the finding's ID.
2. **Branch gates are advisory.** In a multibranch job each branch builds with **its own**
   `Jenkinsfile` and scripts. Builds #5 and #6 of the test branch still ran the old 51-line
   script (from before the hardening), found 0 files to scan, and passed. Whoever controls a
   branch can weaken its gate. Enforcement has to happen where code lands: the master full scan
   is the backstop; in a team, add branch protection with required checks and load the pipeline
   from a trusted source (for example a Jenkins shared library).
3. **Check what you're testing.** Build #7 passed because merging master into the test branch
   was a fast-forward that brought along the revert of the test file. The gate was right: there
   was nothing vulnerable left. The file was re-added in a new commit, and build #8 went red.
4. **A red build needs a reason.** Test-branch build #4 was red because of a DNS outage
   (`UnknownHostException: api.github.com`) before checkout, not because of Semgrep.
   Switching the branch source from "GitHub" (anonymous API, 60 calls/hour) to plain "Git"
   removed that dependency.

## Timeouts (coverage gaps that appear without failing the scan)

Semgrep's default per-rule timeout is 5 s per file. After 3 rule timeouts on a file
(`--timeout-threshold`), the rest of the file is skipped. The scan still exits successfully.

| Run | Per-rule timeout | Findings | Files with timeouts |
|---|---|---|---|
| `Juice_shop` #12 (idle machine) | 5 s | 84 / 84 | — |
| Multibranch master #6 | 5 s | **78 / 84** | 10, incl. `server.ts`, `routes/verify.ts` |
| Multibranch master #7 | 5 s | 84 / 84 | 21, incl. `server.ts`, `lib/utils.ts`, `routes/metrics.ts` |
| Local check of `c779bb221` | 30 s | 84 / 84 | **1** (`frontend/src/assets/private/three.js`) |

Wall-clock timeouts depend on machine load, so the same code gave different results. A
vulnerability added to `server.ts` could have been missed under load (a false negative). Changes:
- `--timeout 30` on the master full scan (`SEMGREP_FULL_TIMEOUT` to override), commit `c779bb221`;
- the inventory check prints `WARNING: rule timeouts on N files` and names application files;
- Jenkins uses 1 executor, so two full scans never compete for CPU.

## Known limitations

- **Rule drift.** `p/default` is pulled from the Semgrep registry at scan time, so new or changed
  rules can add findings without any code change. That shows up as new findings on master, and
  they need a review plus an inventory rebuild. A pinned local copy of the rules would make
  scans reproducible, at the cost of updating it by hand.
- **Ignored paths are blind spots.** Anything in `.semgrepignore` is never scanned. The file sits at
  the repo root (outside `devsecops/`) because Semgrep only reads it there, and changes to it are
  themselves categorized `NEEDS-REVIEW`.
- **Vendored `three.js` is skipped.** It still hits 3 rule timeouts at 30 s and is skipped. It's a
  third-party library, so it's covered better by SCA (Trivy) than by SAST.
- **Inventory categories are path-based.** A new finding in `routes/` would still fail the gate
  (it isn't in the inventory), but `build` would suggest `INTENTIONAL-APP` for it. A person must
  review every rebuild.
- **Full scan duration.** About 2–4 min alone, about 8 min in Jenkins under load. It runs only on master.
- **Some files are parsed only partially.** Semgrep reports `PartialParsing` for some GitHub
  workflow YAML and Angular HTML templates, so rules may not see every line there.

## Re-baselining (after a rule update or an upstream sync)

```bash
# 1. full scan with the pinned image (same flags as CI)
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/src" -w /src \
  semgrep/semgrep:1.189.0@sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40 \
  semgrep scan --config p/default --metrics=off --timeout 30 --json --output devsecops/reports/semgrep-full.json
# 2. rebuild the inventory (exit 1 = something needs a human)
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/src" -w /src --entrypoint python3 \
  semgrep/semgrep:1.189.0@sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40 \
  -I devsecops/scripts/semgrep_inventory.py build devsecops/reports/semgrep-full.json devsecops/config/semgrep-inventory.json
# 3. review the diff of semgrep-inventory.json, then commit it
```
