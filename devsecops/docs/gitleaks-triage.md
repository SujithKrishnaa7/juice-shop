# Secret scanning with Gitleaks: triage and gate

> **Real results**: everything below comes from scans of this fork on 2026-12-21
> (Gitleaks v8.30.1, 21,407 commits). Nothing is illustrative.

## How the gate works

| Piece | File |
|---|---|
| Scan script (CI and local) | `devsecops/scripts/gitleaks-scan.sh` |
| Reviewed baseline (fingerprints) | `devsecops/config/.gitleaksignore` |
| Baseline generator | `devsecops/scripts/gitleaks-baseline.py` |
| Jenkins stage | `Jenkinsfile` → `Secrets scan (Gitleaks)`, runs **before** `docker build` |

1. **One-time full-history audit**: 223 findings, each triaged into a category (below).
2. **Baseline**: every reviewed finding's fingerprint `commit:file:rule:line` goes into
   `.gitleaksignore`. Commits are immutable, so fingerprints are stable.
3. **CI scans only new commits** (`GIT_PREVIOUS_SUCCESSFUL_COMMIT..HEAD`): about 3 s instead of
   about 3 min. With no previous green build it falls back to a full-history scan, still
   gated by the baseline.
4. **Gate**: any finding not in the baseline means exit 1, the build goes red, and the image is never built.
5. **`--redact`**: reports and logs never repeat the secret itself.

**Why not a path allowlist (e.g. ignore `test/**`)?** It would also hide a *real* key
someone pastes into a test later. Fingerprints suppress exactly the reviewed findings and nothing else.

## Triage of the 223 history findings

| Category | Count | Verdict | Action |
|---|---|---|---|
| Test fixtures (`test/`, `cypress/`, `*.spec.ts`) | 192 | True positive by pattern, but test-only tokens/passwords | Accept (baseline) |
| Intentional challenge secrets (`data/`, `lib/insecurity`, `routes/login`, `terraform/`, old `server.js`/`.travis.yml`) | 24 | **True positive**, planted on purpose by Juice Shop | Accept (baseline); one is remediated later (Day 8–9) |
| Passkey provider AAGUIDs (`passkey-providers.ts`) | 3 | **False positive**: public authenticator model IDs | Accept (baseline) |
| Ethereum contract address (`faucet.component.ts`) | 1 | **False positive**: a public on-chain address | Accept (baseline) |

By rule: 164 `generic-api-key`, 53 `jwt`, 6 `private-key`. 223 findings give 220 unique fingerprints.
None were committed by this project; all predate the fork.

## Manually validated findings

**1. RSA private key, `lib/insecurity.ts:21`: TRUE POSITIVE (critical in a real app)**
- The PEM key is a string literal and is used in `jwt.sign(user, privateKey, { algorithm: 'RS256' })`
  (line 54) and as an HMAC key (line 150).
- Impact: anyone who can read the source can mint valid admin JWTs.
- Real-world fix: rotate the key, load it from a secret store / env var, purge it from history.

**2. Seeded user passwords, `data/static/users.yml`: TRUE POSITIVE (intentional)**
- Credentials for demo accounts. Several are challenge solutions, so they're accepted here.

**3. Passkey AAGUIDs, `frontend/src/app/manage-passkeys/passkey-providers.ts`: FALSE POSITIVE**
- Lines like `'fbfc3007-…': 'Apple Passwords'` map public authenticator IDs to names.
  High entropy matched `generic-api-key`, but they aren't credentials.

**4. Terraform RSA key, `terraform/networking.tf`: TRUE POSITIVE (intentional)**
- Commit message: *"Add 'Login Cloud Admin' challenge based on RSA key leak"*. A planted leak.

## Scanner limitation found: history mode misses renamed files

Git-mode scanning only looks at **added lines in diffs**. The live key in `lib/insecurity.ts` was
reported only under its *old* name `lib/insecurity.js` (2017). The rename to `.ts` added no new lines,
so history scans never flag the `.ts` file. A directory scan (`gitleaks dir lib/insecurity.ts`)
**does** find it.

Takeaway: incremental history scanning answers *"did this change add a secret?"*, not
*"what secrets ship in the product today?"*. The second question needs a tree scan.

## Gate verification

| Test | Result |
|---|---|
| Incremental scan of this project's own commits | 3 commits, 0 leaks, exit 0 |
| Throwaway clone + commit with a randomly generated fake `ghp_…` token | 1 leak (`github-pat`, secret shown as `REDACTED`), **exit 1** |
| Full history (21,407 commits) with baseline applied | 21,407 commits in 2m6s, 0 leaks, exit 0 (all 223 suppressed by baseline) |

## Re-baselining (e.g. after merging upstream)

Upstream commits bring new test fixtures, which will (correctly) fail the gate. To re-baseline:

```bash
docker run --rm -v "$PWD:/repo:ro" -v "$PWD/devsecops/reports:/out" --user "$(id -u):$(id -g)" \
  zricethezav/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f \
  git /repo --redact --report-format json --report-path /out/gitleaks-history.json --exit-code 0
python3 devsecops/scripts/gitleaks-baseline.py devsecops/reports/gitleaks-history.json \
  > devsecops/config/.gitleaksignore    # exits 1 if anything needs manual review
git diff devsecops/config/.gitleaksignore   # review every added fingerprint before committing
```
