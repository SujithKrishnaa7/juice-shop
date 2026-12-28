#!/usr/bin/env python3
"""Reviewed Trivy dependency baseline and gate (option B) for the `trivy fs` stage.

The CVE database changes daily, so "any finding not in the baseline fails" would turn builds
red without a code change. The gate therefore separates two cases:

  new or changed package (name@version not in the baseline for that lock file)
      HIGH/CRITICAL finding  -> FAIL (whoever adds the dependency owns its risk)
      MEDIUM/LOW/UNKNOWN     -> listed only
  package already in the baseline, finding not yet accepted (newly published CVE = DB drift)
      CRITICAL with a fix    -> FAIL (too serious to wait for the next re-triage)
      anything else          -> WARNING (re-triage, then rebuild the baseline)

The report must come from `trivy fs --scanners vuln --list-all-pkgs --format json`:
the package list is what tells a changed dependency apart from a new CVE.

  build REPORT BASELINE   write the baseline from a reviewed report
  check REPORT BASELINE   gate a report against the baseline

Exit: 0 pass, 1 gate failed, 2 error (bad input; fail closed).
Standard library only: runs inside the pinned Semgrep image (Jenkins has no python3).
"""
import json
import os
import sys
from collections import Counter

BLOCK_NEW_PKG = {"HIGH", "CRITICAL"}

# Juice Shop challenge libraries, confirmed in routes/verify.ts (knownVulnerableComponentChallenge)
# and pinned exactly in package.json. jsonwebtoken is the JWT library behind the JWT challenges.
INTENTIONAL = {"express-jwt", "sanitize-html", "jsonwebtoken"}
# Only these lock files are known; findings in any other one (e.g. something we add under
# devsecops/) are never accepted automatically.
KNOWN_TARGETS = {"package-lock.json": "backend (ships in the image)",
                 "frontend/package-lock.json": "frontend (compiled to static files; build tools don't ship)"}
NEEDS_REVIEW = "NEEDS-REVIEW"


def load(report_path):
    with open(report_path) as fh:
        report = json.load(fh)
    results = report.get("Results") or []
    if not results:
        raise ValueError(f"{report_path}: no Results (wrong scan or empty repo?)")
    packages, findings = {}, []
    for r in results:
        target = r["Target"]
        if "Packages" not in r:
            raise ValueError(f"{report_path}: target {target} has no package list; "
                             "scan with --list-all-pkgs")
        packages[target] = {f"{p['Name']}@{p['Version']}" for p in r["Packages"]}
        for v in r.get("Vulnerabilities") or []:
            findings.append({"target": target, "id": v["VulnerabilityID"], "pkg": v["PkgName"],
                             "version": v["InstalledVersion"], "severity": v.get("Severity", "UNKNOWN"),
                             "fixed": v.get("FixedVersion", ""), "title": (v.get("Title") or "")[:80]})
    return report, packages, findings


def key(f):
    return (f["target"], f["id"], f["pkg"], f["version"])


def direct_deps(target):
    manifest = os.path.join(os.path.dirname(target), "package.json")
    try:
        with open(manifest) as fh:
            pj = json.load(fh)
    except OSError:
        return set()
    return set(pj.get("dependencies", {})) | set(pj.get("devDependencies", {}))


def category(f, direct):
    if f["target"] not in KNOWN_TARGETS:
        return NEEDS_REVIEW
    if f["target"].startswith("frontend/"):
        return "FRONTEND: browser bundle or build tooling, not part of the server runtime"
    if f["pkg"] in INTENTIONAL:
        return "INTENTIONAL: Juice Shop challenge library (known-vulnerable on purpose)"
    if f["pkg"] in direct:
        return "DIRECT: pinned by upstream Juice Shop in package.json; upgrade candidate"
    return "TRANSITIVE: pulled in by another package; fixed by upgrading its parent"


def build(report_path, baseline_path):
    report, packages, findings = load(report_path)
    direct = {t: direct_deps(t) for t in packages}
    entries = {}
    for f in findings:  # one entry per (lock file, CVE, package, version)
        entries.setdefault(key(f), dict(f, category=category(f, direct[f["target"]])))
    accepted = sorted(entries.values(), key=lambda e: (e["category"], e["target"], e["pkg"], e["id"]))
    counts = Counter(e["category"] for e in accepted)
    with open(baseline_path, "w") as fh:
        json.dump({"trivy_version": report.get("Trivy", {}).get("Version"),
                   "scanned_at": report.get("CreatedAt"),
                   "note": "Reviewed dependency risk accepted on master (option B gate, see trivy_baseline.py).",
                   "counts": dict(sorted(counts.items())),
                   "severity_counts": dict(Counter(e["severity"] for e in accepted)),
                   "accepted": accepted,
                   "packages": {t: sorted(p) for t, p in sorted(packages.items())}}, fh, indent=1)
        fh.write("\n")
    print(f"[trivy baseline] wrote {len(accepted)} accepted findings and "
          f"{sum(len(p) for p in packages.values())} packages to {baseline_path}")
    for label, n in sorted(counts.items()):
        print(f"  {n:4d}  {label}")
    review = [e for e in accepted if e["category"] == NEEDS_REVIEW]
    for e in review:
        print(f"  NEEDS REVIEW: {e['severity']} {e['id']} {e['pkg']}@{e['version']} ({e['target']})",
              file=sys.stderr)
    return 1 if review else 0


def check(report_path, baseline_path):
    _, packages, findings = load(report_path)
    with open(baseline_path) as fh:
        base = json.load(fh)
    accepted = {key(e) for e in base["accepted"]}
    known_pkgs = {t: set(p) for t, p in base["packages"].items()}
    missing = sorted(set(known_pkgs) - set(packages))
    if missing:  # a lock file Trivy didn't read would otherwise pass silently
        raise ValueError(f"lock file(s) in the baseline but not in the report: {', '.join(missing)} "
                         "(if removed on purpose, rebuild the baseline)")

    fail, warn, info, seen = [], [], [], set()
    for f in findings:
        k = key(f)
        if k in seen:
            continue
        seen.add(k)
        if k in accepted:
            continue
        pkg_known = f"{f['pkg']}@{f['version']}" in known_pkgs.get(f["target"], set())
        if not pkg_known:
            (fail if f["severity"] in BLOCK_NEW_PKG else info).append(("new/changed package", f))
        elif f["severity"] == "CRITICAL" and f["fixed"]:
            fail.append(("new CVE, CRITICAL with fix", f))
        else:
            warn.append(("new CVE in existing package", f))

    gone = len(accepted - seen)
    added = {t: p - known_pkgs.get(t, set()) for t, p in packages.items()}
    print(f"[trivy fs] {len(seen)} findings: {len(seen & accepted)} accepted, {len(fail)} blocking, "
          f"{len(warn)} warnings, {len(info)} info; {gone} accepted findings no longer present; "
          f"{sum(len(a) for a in added.values())} new/changed packages")

    def show(label, items, stream=sys.stdout):
        for why, f in items:
            fix = f"fix {f['fixed']}" if f["fixed"] else "no fix"
            print(f"  {label}: {f['severity']} {f['id']} {f['pkg']}@{f['version']} "
                  f"({f['target']}; {why}; {fix}) {f['title']}", file=stream)

    show("BLOCK", fail)
    show("WARNING", warn)
    show("INFO", info)
    if warn:
        print("  (warnings: re-triage, then rebuild the baseline with `build`)")
    if gone:
        print("  (accepted findings no longer present: fixed or removed; rebuild the baseline to prune them)")
    return 1 if fail else 0


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[1] not in ("build", "check"):
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    try:
        sys.exit({"build": build, "check": check}[sys.argv[1]](sys.argv[2], sys.argv[3]))
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"[trivy] ERROR: {exc}", file=sys.stderr)  # crash must not look like a gate result
        sys.exit(2)
