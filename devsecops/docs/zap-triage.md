# DAST with OWASP ZAP: triage and gate

> **Real results**: everything below comes from scans of this fork on 2026-12-29 (ZAP 2.17.1).
> Cases marked **synthetic** use edited copies of a real report to test the gate logic.

## How the gate works

| Piece | File |
|---|---|
| Scan script (CI and local) | `devsecops/scripts/zap-scan.sh IMAGE` |
| ZAP image (base pinned by digest, rule add-ons baked in) | `devsecops/zap/Dockerfile` |
| Scan plan (Automation Framework) | `devsecops/config/zap-plan.yaml` |
| Reviewed baseline (19 rules) | `devsecops/config/zap-baseline.json` |
| Gate logic (`build` / `check`) | `devsecops/scripts/zap_baseline.py` |
| Jenkins stage | `DAST (ZAP)`, after `Image scan (Trivy)` |

The script starts the freshly built image on a private `--internal` Docker network (no internet,
nothing published on the host), scans it, and removes containers and network on exit.

The scan is **passive**: a `requestor` job visits 10 fixed URLs (one of them a login attempt with
dummy values), then the spider (1 min) and AJAX spider (3 min) explore.

| Alert | Matched by | Result if not in the baseline |
|---|---|---|
| High | rule **and URL path** | fail |
| Medium | rule | fail |
| Low / Informational | rule | warning |
| A required URL was not visited, or no report for the app | | exit 2 (fail closed) |

High alerts include the path so that a second instance elsewhere can't hide behind an accepted one.
Medium and below use the rule only, because URLs such as socket.io session ids change every run.

## Triage (scan plan, 19 alerts: 1 High, 4 Medium, 8 Low, 6 Informational)

| Risk | Rule | Finding | Verdict |
|---|---|---|---|
| High | 10028 | Off-site redirect `/redirect?to=` | **True positive**, bypass confirmed by hand |
| Medium | 10038 | No Content-Security-Policy | True positive |
| Medium | 10098 | `Access-Control-Allow-Origin: *` | True positive |
| Medium | 10020 | No anti-clickjacking header on `/socket.io` | True positive, minor |
| Medium | 3 | Session ID in URL | **False positive**: socket.io transport `sid`, not a login |
| Low | 90022 | Error pages with stack traces (`/rest`, `/rest/admin`) | True positive (checked by hand) |
| Low | 10110 | `bypassSecurityTrustHtml` in the Angular bundle | XSS sink, review later |
| Low | 2 | Private IPs in `/rest/admin/application-configuration` | Developer OAuth config, minor; the endpoint needs no login |
| Low | 10096 | Unix timestamps | False positive |
| Low | 90004, 10063, 10021 | Missing hardening headers | True, hardening |
| Info | 10024, 10049, 10109, 10111 | Informational | No action |

### Open redirect (High), validated

```
/redirect?to=https://evil.example/                                            -> 406
/redirect?to=https://evil.example/?x=https://github.com/juice-shop/juice-shop -> 302 to evil.example
```
Cause: `lib/insecurity.ts:136` uses `url.includes(allowedUrl)`, so an allowed URL anywhere in the
string is enough. Semgrep also flags `routes/redirect.ts:18`: SAST finds the code, DAST and a
manual request show it is exploitable. Candidate for the fix and retest.

### Found by following what the scanner saw
- `/ftp` shows a directory listing, and `robots.txt` points to it (`Disallow: /ftp`).
- `/ftp/eastere.gg` returns 403 with a stack trace (server paths, Express `^4.22.1`).

The first passive scan reported neither.

## Choosing the scan setup

| Scan | Alerts | Open redirect | Note |
|---|---|---|---|
| Baseline, traditional spider | 8 | not found | 15 URLs in alerts, no API endpoint |
| Baseline + AJAX spider | 18 | found | browser contacted about 15 external sites |
| Same, internal network | 12 | found | only the app; rule add-ons could not download |
| Internal network, add-ons baked in | 12 rule types | **missed (PASS)** | the spider did not reach `/redirect` |
| **Scan plan (fixed URLs)** | **19** | **found** | used in the pipeline |

## Lessons learned
1. **A PASS only covers the pages ZAP visited.** The same rule passed on one run because the
   crawler skipped the vulnerable URL. Critical URLs are now requested explicitly.
2. **Keep the scan in scope.** The headless browser followed links to GitHub, X and Google. An
   internal-only network prevents that.
3. **Pinning the image did not pin the rules.** `zap-baseline.py` downloaded add-ons at start-up.
   They are now installed when the image is built.

## Evidence
**Jenkins, master #15** (`74e8a83b8`): `Finished: SUCCESS`, 4 min 39 s with a cached image.
```
[zap] 20 alerts, all 10 required URLs visited: 0 blocking, 1 warnings
```
The warning is `10112` (session response identified, informational), not seen in the first run.

**Jenkins, `test-zap-gate` #1** (`f3b9437eb`): `Finished: FAILURE`, earlier stages green.
```
[zap] 20 alerts, all 10 required URLs visited: 1 blocking, 1 warnings
  BLOCK: risk=3 [10028] Off-site Redirect (/redirect)
[zap] RESULT: gate FAILED
```
The branch removed rule 10028 from the baseline, so the real redirect counted as new. This proves
the gate blocks a real finding in CI. It does **not** prove ZAP would catch a newly written bug.

**Gate logic (synthetic reports):** new High 1; known High on a new path 1; new Medium 1; new Low 0
(warning); report without the app 2; required URL not visited 2; image missing 2.

## Known limitations
- **Passive only.** No attack payloads, so SQL injection and most XSS are not tested.
- **The redirect bypass was found by hand.** ZAP flagged the redirect on the URL we gave it.
- **Coverage varies.** The AJAX spider reported 367 URLs in one Jenkins run and 53 in a local run.
  The URL check covers only the 10 fixed URLs.
- **No authenticated scan.** Pages behind login are not tested.
- **A new Medium can appear by chance** (a page reached for the first time) and needs review.
- **Branch gates are advisory:** a branch can edit its own baseline (as the red test did).
- **The add-ons are fixed until the ZAP image is rebuilt**, and a rebuild may change results.
- **Runtime** varied from about 2 to 8 minutes.

## Re-baselining
```bash
devsecops/scripts/zap-scan.sh juice-shop:ci-master-<n>
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/src" -w /src --entrypoint python3 \
  semgrep/semgrep:1.189.0@sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40 \
  -I -B devsecops/scripts/zap_baseline.py build devsecops/config/zap-baseline.json devsecops/reports/zap-ci.json
# review the diff, then commit. New rules without a note in zap_baseline.py make build exit 1.
```
