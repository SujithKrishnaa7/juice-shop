# Case study: open redirect in OWASP Juice Shop (CWE-601)

Found by scanning, confirmed by hand, fixed, and retested. All results below are real, from a local
lab on 2026-12-30. Juice Shop is intentionally vulnerable; this flaw is one of its training
challenges.

## Summary

| | |
|---|---|
| Weakness | CWE-601, URL redirection to an untrusted site |
| Endpoint | `GET /redirect?to=<url>`, no login needed |
| Root cause | Allowlist checked with a substring match |
| Fix | Exact match (`lib/insecurity.ts`, commit `59354f903`, merged in `c52f961ab`) |
| Result | Exploit link: `302` before, `406` after. All 8 allowed links still `302` |

## 1. Detection

- **ZAP (DAST)** reported rule 10028, Off-site Redirect, rated High, on `/redirect`.
- **Semgrep (SAST)** reported `express-open-redirect` at `routes/redirect.ts:18`.

Neither report showed the bypass. A plain external link was rejected, so the alert could have looked
like a false positive. Reading `isRedirectAllowed` showed how to get past the check.

## 2. Exploitation

The "attacker site" was a harmless static page on `127.0.0.1:9000` that collects nothing.

```
/redirect?to=http://127.0.0.1:9000/                                             -> 406 (blocked)
/redirect?to=http://127.0.0.1:9000/?x=https://github.com/juice-shop/juice-shop  -> 302 to the attacker page
```

Adding an allowed URL as a meaningless query parameter was enough.

## 3. Impact

An attacker can send a link that **starts with the shop's own address** and lands on a site they
control. A user who checks the domain before clicking sees the real one.

Realistic uses:
- Phishing: a copy of the login page saying "your session expired".
- Getting past link filters that trust the shop's domain.

Limits of what was shown: the redirect alone steals no data and runs no code in the shop. The victim
still has to click the link and then trust the page they land on. No credential theft was performed.

## 4. Root cause

Before:

```ts
export const isRedirectAllowed = (url: string) => {
  let allowed = false
  for (const allowedUrl of redirectAllowlist) {
    allowed = allowed || url.includes(allowedUrl)
  }
  return allowed
}
```

`url.includes(allowedUrl)` asks "does the allowed URL appear **anywhere** in this string?". The
question that matters is "**is** this destination an allowed URL?".

## 5. Fix

After:

```ts
export const isRedirectAllowed = (url: string) => {
  return redirectAllowlist.has(url)
}
```

The allowlist is a small, fixed set of complete URLs, so exact matching is enough.

Alternatives considered:

| Option | Why not |
|---|---|
| `url.startsWith(allowedUrl)` | Accepts anything appended to an allowed URL, and is unsafe for an entry that is only a host name |
| Parse the URL and compare host names | Would allow any page on `github.com`, far wider than needed |
| Redirect by ID (`?to=1`) instead of by URL | Strongest design, but changes every link in the frontend |

Trade-off: a link with extra path or query text (for example `.../juice-shop/issues`) is now
rejected. New destinations must be added to the allowlist in full.

## 6. Retest

Same requests against the rebuilt image:

| Request | Before (`ci-master-17`) | After (`fix-redirect`) |
|---|---|---|
| Bypass link | `302` to attacker | `406` |
| Bypass link with trailing `/` | `302` (checked in the browser) | `406` |
| Plain external link | `406` | `406` |
| Allowed GitHub link | `302` | `302` |
| All 8 allowlisted links | not tested as a set | 8 of 8 `302` |

## 7. Pipeline

The fix was built on branch `fix/open-redirect`, and Jenkins ran every gate on it: Gitleaks,
Semgrep, Trivy (dependencies and image) and ZAP. Build #1 passed. It was then merged into `master`,
and `master` build #19 passed with the full Semgrep scan.

The same build printed 9 warnings for `tar@6.2.1` (MEDIUM and LOW CVEs that were not in the
reviewed baseline). The fix did not touch `tar`: the vulnerability database had changed. The gate
policy warns, rather than fails, on new non-critical CVEs in an existing package, so an unrelated
security fix was not blocked. They still need triage.

## 8. Limitations and lessons

- **A green pipeline did not prove the fix.** The gates compare against a baseline that accepts this
  alert, and they also passed while the bypass existed. The before and after requests are the proof.
- **Both scanners still report it after the fix** (`master` build #19). ZAP rule 10028 is still High
  on `/redirect?to=https://github.com/juice-shop/juice-shop`, an allowed link. Semgrep still reports
  `express-open-redirect` at `routes/redirect.ts:18`, because `res.redirect` still takes a user
  value. Neither rule can tell that the allowlist is now exact. Both remain accepted in the
  baselines, which also means the gates would not catch this bug if it came back. A regression
  test in the pipeline would.
- **The unit test was updated but not run.** The pipeline has no test stage.
- **Some end-to-end tests still use the bypass** (`test/cypress/e2e/redirect.spec.ts`,
  `deluxe.spec.ts`). They were not run and are expected to fail.
- **The training challenge can no longer be solved.** That is expected for a fix, but it is why this
  change would not be sent to the upstream project.

## Interview summary

> ZAP and Semgrep flagged a redirect. A simple external link was blocked, so I read the code and
> found a substring check. Putting an allowed URL in the query string bypassed it. I replaced it
> with an exact match, showed the same request going from 302 to 406, and confirmed all eight
> legitimate links still worked.
