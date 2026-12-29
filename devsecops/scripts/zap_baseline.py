#!/usr/bin/env python3
"""Reviewed ZAP alert baseline and DAST gate.

  High (and above)   matched by (rule, URL path): a second instance elsewhere is still new -> FAIL
  Medium             matched by rule only (URLs such as socket.io ids change every run)  -> FAIL
  Low/Informational  not in the baseline                                                -> WARNING

  build BASELINE REPORT [REPORT...]   baseline = union of reviewed reports (exit 1: unreviewed rule)
  check REPORT URLS BASELINE          gate a report

Exit: 0 pass, 1 gate failed, 2 error (scan incomplete or bad input; fail closed).
Standard library only: runs inside the pinned Semgrep image (Jenkins has no python3).
"""
import json
import sys
from urllib.parse import urlsplit

TARGET = "http://juice-shop-dast:3000"
# Must appear in the visited-URL list, else the scan proves nothing (see zap-plan.yaml).
REQUIRED = ["/", "/main.js", "/robots.txt", "/ftp", "/ftp/eastere.gg", "/redirect",
            "/rest/admin/application-configuration", "/rest/products/search",
            "/rest/user/security-question", "/rest/user/login"]
# Review notes by ZAP plugin id. A Low+ rule without a note is never accepted automatically.
NOTES = {
    "10028": "TRUE POSITIVE: open redirect, allowlist bypass confirmed by hand (lib/insecurity.ts)",
    "10038": "TRUE POSITIVE: no Content-Security-Policy",
    "10098": "TRUE POSITIVE: Access-Control-Allow-Origin: *",
    "10020": "TRUE POSITIVE (minor): no anti-clickjacking header on /socket.io",
    "3": "FALSE POSITIVE: socket.io transport sid, not a login session",
    "90022": "TRUE POSITIVE: /rest and /rest/admin return 500 with stack trace",
    "90004": "HARDENING: cross-origin isolation headers missing",
    "10110": "REVIEW LATER: bypassSecurityTrustHtml in the Angular bundle (XSS sink)",
    "10063": "HARDENING: no Permissions-Policy on /socket.io",
    "2": "MINOR: developer OAuth redirect IPs in unauthenticated app configuration",
    "10096": "FALSE POSITIVE: numbers that look like timestamps",
    "10021": "HARDENING: no X-Content-Type-Options on /socket.io",
}


def path_of(uri):
    return urlsplit(uri).path or "/"


def load_alerts(report_path):
    with open(report_path) as fh:
        report = json.load(fh)
    sites = [s for s in report.get("site", []) if s.get("@name") == TARGET]
    if not sites:
        raise ValueError(f"{report_path}: no results for {TARGET}")
    return [{"ref": a.get("alertRef") or a["pluginid"], "rule": a["pluginid"], "name": a["alert"],
             "risk": int(a["riskcode"]), "paths": sorted({path_of(i["uri"]) for i in a["instances"]})}
            for s in sites for a in s["alerts"]]


def build(baseline_path, report_paths):
    rules, high = {}, set()
    for report in report_paths:
        for a in load_alerts(report):
            old = rules.get(a["ref"])
            if old is None or a["risk"] > old["risk"]:
                note = NOTES.get(a["rule"], "INFORMATIONAL" if a["risk"] == 0 else "NEEDS-REVIEW")
                rules[a["ref"]] = {"ref": a["ref"], "name": a["name"], "risk": a["risk"], "note": note}
            if a["risk"] >= 3:
                high.update((a["ref"], p) for p in a["paths"])
    accepted = sorted(rules.values(), key=lambda r: (-r["risk"], r["ref"]))
    with open(baseline_path, "w") as fh:
        json.dump({"note": "Reviewed DAST alerts (see zap_baseline.py). risk: 3 High, 2 Medium, 1 Low, 0 Info.",
                   "rules": accepted, "high_paths": [list(h) for h in sorted(high)]}, fh, indent=1)
        fh.write("\n")
    print(f"[zap baseline] wrote {len(accepted)} rules, {len(high)} High rule+path pairs to {baseline_path}")
    review = [r for r in accepted if r["note"] == "NEEDS-REVIEW"]
    for r in review:
        print(f"  NEEDS REVIEW: [{r['ref']}] risk={r['risk']} {r['name']}", file=sys.stderr)
    return 1 if review else 0


def check(report_path, urls_path, baseline_path):
    alerts = load_alerts(report_path)
    with open(urls_path) as fh:
        visited = {path_of(u.strip()) for u in fh if u.strip().startswith(TARGET)}
    missing = [p for p in REQUIRED if p not in visited]
    if missing:
        raise ValueError(f"scan incomplete, required URLs not visited: {', '.join(missing)}")
    with open(baseline_path) as fh:
        base = json.load(fh)
    known = {r["ref"]: r["risk"] for r in base["rules"]}
    high = {tuple(h) for h in base["high_paths"]}

    fail, warn, seen = [], [], set()
    for a in alerts:
        seen.add(a["ref"])
        if a["risk"] >= 3:
            fail += [(a, p) for p in a["paths"] if (a["ref"], p) not in high]
        elif a["risk"] == 2:
            if known.get(a["ref"], -1) < 2:
                fail.append((a, a["paths"][0]))
        elif a["ref"] not in known:
            warn.append((a, a["paths"][0]))

    gone = sorted(set(known) - seen)
    print(f"[zap] {len(alerts)} alerts, all {len(REQUIRED)} required URLs visited: {len(fail)} blocking, "
          f"{len(warn)} warnings, {len(gone)} baseline rules not seen this run")
    for label, items in (("BLOCK", fail), ("WARNING", warn)):
        for a, p in items:
            print(f"  {label}: risk={a['risk']} [{a['ref']}] {a['name']} ({p})")
    return 1 if fail else 0


if __name__ == "__main__":
    args = sys.argv[1:]
    try:
        if len(args) >= 3 and args[0] == "build":
            sys.exit(build(args[1], args[2:]))
        if len(args) == 4 and args[0] == "check":
            sys.exit(check(*args[1:]))
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"[zap] ERROR: {exc}", file=sys.stderr)
        sys.exit(2)
