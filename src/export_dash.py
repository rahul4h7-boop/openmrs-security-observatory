"""Export the analysis as small JSON tables ({rows, meta}) for the web report.
Usage:  python src/export_dash.py   (after sca.py and analyze.py)
"""
import json, os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "data", "dash")
os.makedirs(OUT, exist_ok=True)
s = json.load(open(os.path.join(ROOT, "data", "summary.json")))
CODE = open(os.path.abspath(__file__)).read()
META = [{"label": "export_dash.py", "value": CODE, "type": "code", "lang": "python"},
        {"label": "Input", "value": "data/summary.json (from src/sca.py + src/analyze.py; OSV.dev, GitHub, OpenSSF Scorecard; snapshot 2026-12-15)"}]

def save(name, rows):
    json.dump({"rows": rows, "meta": META}, open(os.path.join(OUT, name + ".json"), "w"), indent=1)

sev = s["shipped_severity"]
save("headline", [dict(
    repos_active=s["repos_active"], repos_java=s["repos_java"], repos_scorecard=s["repos_scorecard"],
    deps_declared=s["deps_declared"], deps_resolved=s["deps_resolved"], coverage_pct=s["coverage_pct"],
    unique_dep_versions=s["unique_dep_versions"],
    shipped_findings=s["shipped_findings"], shipped_unique_vulns=s["shipped_unique_vulns"],
    critical=sev.get("CRITICAL", 0), high=sev.get("HIGH", 0), moderate=sev.get("MODERATE", 0), low=sev.get("LOW", 0),
    shipped_with_fix=s["shipped_with_fix"], fix_pct=round(100 * s["shipped_with_fix"] / s["shipped_findings"], 1),
    repos_with_crit_high=s["repos_with_shipped_crit_high"],
    distro_modules=s["distro_modules_scanned"], distro_with_crit_high=s["distro_with_crit_high"],
    direct_advisories=len(s["direct_advisories"]))])

save("hygiene", [
    dict(practice="Has a SECURITY.md policy", repos=s["security_md"], of=s["repos_active"], pct=round(100 * s["security_md"] / s["repos_active"], 1)),
    dict(practice="Automated dependency updates (Dependabot / Renovate)", repos=s["dependency_bot"], of=s["repos_active"], pct=round(100 * s["dependency_bot"] / s["repos_active"], 1)),
    dict(practice="In OpenSSF public Scorecard dataset", repos=s["repos_scorecard"], of=s["repos_active"], pct=round(100 * s["repos_scorecard"] / s["repos_active"], 1)),
    dict(practice="No commit in over 2 years", repos=s["stale_2y"], of=s["repos_active"], pct=round(100 * s["stale_2y"] / s["repos_active"], 1)),
])
save("top_libs", s["top_libs"])
keep = ["repo", "critical", "high", "moderate", "low", "packages_with_fix", "last_push", "security_md", "dependency_bot", "priority"]
save("distro", [{k: t[k] for k in keep} for t in s["distro"]])
save("priority", [{k: t[k] for k in keep + ["in_reference_distro"]} for t in s["top_repos"]])
save("advisories", [dict(id=a["id"], cve=a["cve"], published=a["published"], summary=a["summary"], packages=", ".join(a["packages"])) for a in s["direct_advisories"]])
print(sorted(os.listdir(OUT)))
