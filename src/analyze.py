"""Turn the SCA findings into an ecosystem security summary and a
maintainer-facing remediation priority list.

Usage:  python src/analyze.py      (after src/sca.py)
Writes: data/summary.json, reports/priority_list.csv, reports/findings.md
"""
import csv, json, os, re
from collections import Counter, defaultdict
from datetime import date

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
D = lambda *p: os.path.join(ROOT, *p)
TODAY = date(2026, 12, 15)          # snapshot date of the data pull
SHIPPED = {"compile", "runtime"}     # scopes packaged into a module's .omod
SEV_W = {"CRITICAL": 10, "HIGH": 5, "MODERATE": 2, "LOW": 1, "UNKNOWN": 1}

repos = {r["name"]: r for r in json.load(open(D("data", "active.json")))}
inv = json.load(open(D("data", "inventory.json")))
rows = list(csv.DictReader(open(D("data", "vulnerable_dependencies.csv"))))
raw = set(os.listdir(D("data", "raw")))

# modules in the OpenMRS 3 reference distribution
distro = set()
for line in open(D("data", "distro.properties")):
    m = re.match(r"omod\.([A-Za-z0-9._-]+?)=", line)
    if m and not m.group(1).endswith(("groupId", "type")):
        distro.add("openmrs-module-" + m.group(1))
distro.add("openmrs-core")

def has(repo, *files):
    return any(f"{repo}__{f}" in raw for f in files)

def age_days(iso):
    return (TODAY - date.fromisoformat(iso[:10])).days

third = [r for r in rows if not r["package"].startswith("org.openmrs")]
shipped = [r for r in third if r["scope"] in SHIPPED]

per = defaultdict(lambda: Counter())
fixable = defaultdict(set)
for r in shipped:
    per[r["repo"]][r["severity"]] += 1
    if r["fixed_in"]:
        fixable[r["repo"]].add(r["package"])

table = []
for name, meta in repos.items():
    c = per.get(name, Counter())
    stale = age_days(meta["pushed"]) > 730
    score = sum(SEV_W[s] * n for s, n in c.items())
    table.append(dict(
        repo=name, in_reference_distro=name in distro, has_pom=name in inv,
        last_push=meta["pushed"][:10], stale_2y=stale,
        security_md=has(name, "SECURITY.md"),
        dependency_bot=has(name, ".github_dependabot.yml", ".github_dependabot.yaml", "renovate.json", ".github_renovate.json"),
        critical=c["CRITICAL"], high=c["HIGH"], moderate=c["MODERATE"], low=c["LOW"],
        packages_with_fix=len(fixable[name]),
        priority=round(score * (2 if name in distro else 1) * (0.5 if stale else 1), 1)))
table.sort(key=lambda t: -t["priority"])
with open(D("reports", "priority_list.csv"), "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(table[0].keys())); w.writeheader(); w.writerows(table)

java = [t for t in table if t["has_pom"]]
vuln_repos = [t for t in java if t["critical"] + t["high"] > 0]
lib = Counter(r["package"] for r in shipped)
lib_repos = defaultdict(set)
for r in shipped:
    lib_repos[r["package"]].add(r["repo"])
top_libs = [dict(package=p, findings=n, repos=len(lib_repos[p])) for p, n in lib.most_common(12)]

def rate(group):
    g = [t for t in group]
    return round(100 * sum(1 for t in g if t["critical"] + t["high"] > 0) / max(1, len(g)), 1), len(g)

active_rate, n_active = rate(t for t in java if not t["stale_2y"])
stale_rate, n_stale = rate(t for t in java if t["stale_2y"])
bot_rate, n_bot = rate(t for t in java if t["dependency_bot"])
nobot_rate, n_nobot = rate(t for t in java if not t["dependency_bot"])
distro_tbl = [t for t in table if t["in_reference_distro"] and t["has_pom"]]

direct = json.load(open(D("data", "direct_advisories.json"))) if os.path.exists(D("data", "direct_advisories.json")) else json.load(open(D("data", "openmrs_direct_advisories.json")))
direct_list = [dict(id=d["id"], cve=next((a for a in d.get("aliases", []) if a.startswith("CVE-")), ""),
                    published=d.get("published", "")[:10], summary=d.get("summary", ""),
                    severity=(d.get("database_specific") or {}).get("severity", ""),
                    packages=sorted({a["package"]["name"] for a in d["affected"] if "openmrs" in a["package"]["name"]}))
               for d in direct]

summary = dict(
    snapshot=str(TODAY),
    repos_active=len(repos), repos_java=len(java),
    repos_scorecard=len([f for f in os.listdir(D("data", "scorecard")) if f.endswith(".json")]),
    security_md=sum(t["security_md"] for t in table), dependency_bot=sum(t["dependency_bot"] for t in table),
    stale_2y=sum(t["stale_2y"] for t in table),
    unique_dep_versions=len({(d["g"], d["a"], d["v"]) for x in inv.values() for d in x["deps"] if d["v"]}),
    shipped_findings=len(shipped), shipped_unique_vulns=len({r["vuln"] for r in shipped}),
    shipped_severity=dict(Counter(r["severity"] for r in shipped)),
    shipped_with_fix=sum(1 for r in shipped if r["fixed_in"]),
    repos_with_shipped_crit_high=len(vuln_repos),
    distro_modules_scanned=len(distro_tbl),
    distro_with_crit_high=sum(1 for t in distro_tbl if t["critical"] + t["high"] > 0),
    rate_active=active_rate, n_active=n_active, rate_stale=stale_rate, n_stale=n_stale,
    rate_bot=bot_rate, n_bot=n_bot, rate_nobot=nobot_rate, n_nobot=n_nobot,
    top_libs=top_libs, top_repos=table[:15], distro=sorted(distro_tbl, key=lambda t: -t["priority"]),
    direct_advisories=direct_list)
json.dump(summary, open(D("data", "summary.json"), "w"), indent=1)
print(json.dumps({k: v for k, v in summary.items() if not isinstance(v, list)}, indent=1))
for t in summary["distro"][:12]:
    print(t["repo"], t["critical"], t["high"], t["moderate"], t["packages_with_fix"], t["priority"])
