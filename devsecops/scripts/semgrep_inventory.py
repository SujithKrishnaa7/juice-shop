#!/usr/bin/env python3
"""Reviewed Semgrep finding inventory for the master full-scope check.

Semgrep OSS gives no stable fingerprint ("requires login"), so each finding gets an ID:
    sha256(rule_id | path | whitespace-normalized matched code)[:16]
Line numbers are left out on purpose: editing unrelated code above a finding does not change it.
A rename or move DOES change it, on purpose (a moved finding must be reviewed again).
Identical findings are counted (multiset), so a second copy of a known pattern is still new.

Standard library only: it runs inside the pinned Semgrep image (Jenkins has no python3).

  build REPORT INVENTORY   triage a full-scan report into an inventory (exit 1 if anything needs review)
  check REPORT INVENTORY   compare a full-scan report with the inventory (exit 1 on unknown findings)

Paths in REPORT are relative to the current directory (the repo root).
"""
import hashlib
import json
import re
import sys
from collections import Counter

# Triage rules for `build`. Ordered, first match wins. Our own pipeline code is never accepted
# automatically: a finding there must be fixed or reviewed by a person.
NEEDS_REVIEW = "NEEDS-REVIEW"
CATEGORIES = [
    (NEEDS_REVIEW, re.compile(r"^(devsecops/|Jenkinsfile$|\.semgrepignore$)")),
    ("TEST-CODE: test suites and fixtures (not shipped)",
     re.compile(r"^(test|cypress)/|\.spec\.ts$|\.test\.ts$")),
    ("UPSTREAM-CI: upstream GitHub Actions workflows (not this pipeline)",
     re.compile(r"^\.github/")),
    ("INTENTIONAL-IAC: Terraform for the 'vulnerable infrastructure' challenges",
     re.compile(r"^(infrastructure/)?terraform/")),
    ("INTENTIONAL-APP: Juice Shop application code, intentionally vulnerable training target",
     re.compile(r"^(routes|lib|models|data|views|server\.ts|app\.ts|frontend/src)(/|$)")),
]


def finding_id(result, cache):
    path = result["path"]
    if path not in cache:
        with open(path, "rb") as fh:
            cache[path] = fh.read()
    code = cache[path][result["start"]["offset"]:result["end"]["offset"]].decode("utf-8", "replace")
    norm = " ".join(code.split())
    return hashlib.sha256(f"{result['check_id']}|{path}|{norm}".encode()).hexdigest()[:16]


def load_results(report_path):
    with open(report_path) as fh:
        report = json.load(fh)
    cache = {}
    return report, [(finding_id(r, cache), r) for r in report["results"]]


APP_CODE = re.compile(r"^(routes|lib|models|server\.ts|app\.ts)(/|$)")


def warn_timeouts(report):
    """Semgrep skips a rule on a file when it hits its per-rule timeout. Findings there can be
    missed silently (seen under load in Jenkins), so make the lost coverage visible."""
    timed_out = sorted({e.get("path") for e in report.get("errors", []) if e.get("type") == "Timeout"})
    if not timed_out:
        return
    app = [p for p in timed_out if p and APP_CODE.search(p)]
    print(f"  WARNING: rule timeouts on {len(timed_out)} files: coverage incomplete there "
          f"(run with one executor / an idle machine)")
    if app:
        print(f"  WARNING: timeouts in application code: {', '.join(app)}")


def category(path):
    return next((label for label, rx in CATEGORIES if rx.search(path)), NEEDS_REVIEW)


def build(report_path, inventory_path):
    report, results = load_results(report_path)
    entries = sorted(
        ({"id": fid, "rule": r["check_id"], "path": r["path"], "line": r["start"]["line"],
          "severity": r["extra"]["severity"], "category": category(r["path"])}
         for fid, r in results),
        key=lambda e: (e["category"], e["path"], e["line"], e["rule"]))
    review = [e for e in entries if e["category"] == NEEDS_REVIEW]
    with open(inventory_path, "w") as fh:
        json.dump({"semgrep_version": report.get("version"),
                   "note": "Reviewed findings accepted on master. 'line' is informational only.",
                   "counts": dict(Counter(e["category"] for e in entries)),
                   "findings": entries}, fh, indent=1)
        fh.write("\n")
    print(f"[inventory] wrote {len(entries)} findings to {inventory_path}")
    for label, n in sorted(Counter(e["category"] for e in entries).items()):
        print(f"  {n:4d}  {label}")
    for e in review:
        print(f"  NEEDS REVIEW: {e['rule'].split('.')[-1]} {e['path']}:{e['line']}", file=sys.stderr)
    return 1 if review else 0


def check(report_path, inventory_path):
    report, results = load_results(report_path)
    with open(inventory_path) as fh:
        known = Counter(e["id"] for e in json.load(fh)["findings"])
    seen = Counter()
    new = []
    for fid, r in results:
        seen[fid] += 1
        if seen[fid] > known.get(fid, 0):
            new.append(r)
    fixed = sum((known - seen).values())
    print(f"[semgrep full] {len(results)} findings, {len(results) - len(new)} in reviewed inventory, "
          f"{len(new)} NOT in inventory, {fixed} inventory entries no longer found")
    for r in new:
        print(f"  NEW: {r['extra']['severity']} {r['check_id'].split('.')[-1]} {r['path']}:{r['start']['line']}")
    if fixed:
        print("  (fixed or moved findings: regenerate the inventory to prune them)")
    warn_timeouts(report)
    return 1 if new else 0


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[1] not in ("build", "check"):
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    sys.exit({"build": build, "check": check}[sys.argv[1]](sys.argv[2], sys.argv[3]))
