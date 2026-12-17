"""Writing-sample analysis: does severity alone rank OpenMRS dependency risk well?
Compares CVSS-label ranking with exploit evidence (EPSS, CISA KEV) and deployment
context, and measures how long fixable exposures have stayed open.
Usage: python src/fetch_epss.py; python src/exposure.py  -> reports/exposure.json"""
import csv, json, os, re, statistics as st
from collections import Counter, defaultdict
from datetime import date
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
D = lambda *p: os.path.join(ROOT, *p)
TODAY = date(2026, 12, 15)
SEV_W = {"CRITICAL": 10, "HIGH": 5, "MODERATE": 2, "LOW": 1, "UNKNOWN": 1}
rows = [r for r in csv.DictReader(open(D("data", "vulnerable_dependencies.csv")))
        if r["scope"] in ("compile", "runtime") and not r["package"].startswith("org.openmrs")]
epss = json.load(open(D("data", "ext", "epss.json")))
kev = {v["cveID"] for v in json.load(open(D("data", "ext", "kev.json")))["vulnerabilities"]}
prio = {t["repo"]: t for t in csv.DictReader(open(D("reports", "priority_list.csv")))}

def cves(r): return [c for c in r["cve"].split(";") if c.startswith("CVE-")]
def e(r): return max([epss[c]["epss"] for c in cves(r) if c in epss] or [None], key=lambda x: -1 if x is None else x)
def inkev(r): return any(c in kev for c in cves(r))
def age(r): return (TODAY - date.fromisoformat(r["published"][:10])).days

out = {"n_findings": len(rows)}
# 1. exposure window for findings whose fix already exists
fx = [r for r in rows if r["fixed_in"] and r["published"]]
out["fixable"] = len(fx)
out["age_days_median_by_sev"] = {s: st.median([age(r) for r in fx if r["severity"] == s]) for s in ("CRITICAL", "HIGH", "MODERATE")}
out["age_median_all"] = st.median(age(r) for r in fx)
out["pct_fixable_older_1y"] = round(100 * sum(age(r) > 365 for r in fx) / len(fx), 1)
out["pct_fixable_older_3y"] = round(100 * sum(age(r) > 3 * 365 for r in fx) / len(fx), 1)
# 2. severity vs exploit evidence
ev = [r for r in rows if e(r) is not None]
out["with_epss"] = len(ev)
out["kev_findings"] = sum(inkev(r) for r in rows)
out["kev_list"] = sorted({(r["package"], ";".join(cves(r)), r["severity"]) for r in rows if inkev(r)})
out["kev_repos"] = sorted({r["repo"] for r in rows if inkev(r)})
ch = [r for r in ev if r["severity"] in ("CRITICAL", "HIGH")]
lo = [r for r in ev if r["severity"] in ("MODERATE", "LOW")]
out["crit_high_n"] = len(ch)
out["crit_high_epss_lt_1pct"] = round(100 * sum(e(r) < 0.01 for r in ch) / len(ch), 1)
out["mod_low_n"] = len(lo)
out["mod_low_epss_ge_10pct"] = sum(e(r) >= 0.10 for r in lo)
out["epss_ge_10pct_total"] = sum(e(r) >= 0.10 for r in ev)
out["epss_ge_10pct_crit_high"] = sum(e(r) >= 0.10 for r in ch)
out["epss_median_by_sev"] = {s: round(st.median([e(r) for r in ev if r["severity"] == s]), 4) for s in ("CRITICAL", "HIGH", "MODERATE")}
# 3. repo ranking: severity-only vs context-aware
def score_sev(repo): return sum(SEV_W[r["severity"]] for r in rows if r["repo"] == repo)
def score_ctx(repo):
    t = prio[repo]; s = 0.0
    for r in rows:
        if r["repo"] != repo: continue
        p = 1.0 if inkev(r) else (e(r) if e(r) is not None else 0.001)
        s += SEV_W[r["severity"]] * (0.1 + p)            # severity tempered by exploit likelihood
    s *= 2 if t["in_reference_distro"] == "True" else 1     # deployed in OpenMRS 3 reference build
    s *= 0.5 if t["stale_2y"] == "True" else 1
    return s
repos = sorted({r["repo"] for r in rows})
A = sorted(repos, key=lambda x: -score_sev(x)); B = sorted(repos, key=lambda x: -score_ctx(x))
def tau(a, b):
    ra = {x: i for i, x in enumerate(a)}; rb = {x: i for i, x in enumerate(b)}; c = d = 0
    for i in range(len(a)):
        for j in range(i + 1, len(a)):
            s = (ra[a[i]] - ra[a[j]]) * (rb[a[i]] - rb[a[j]]); c += s > 0; d += s < 0
    return round((c - d) / (c + d), 3)
out["n_repos_ranked"] = len(repos)
out["kendall_tau"] = tau(A, B)
out["top10_overlap"] = len(set(A[:10]) & set(B[:10]))
out["top10_sev"] = A[:10]; out["top10_ctx"] = B[:10]
out["new_in_ctx_top10"] = [x for x in B[:10] if x not in A[:10]]
# 4. fewest upgrades: library upgrades that clear exploit-evidenced findings (KEV or EPSS>=10%)
hot = [r for r in rows if inkev(r) or (e(r) or 0) >= 0.10]
lib = Counter(r["package"] for r in hot); cum = 0; steps = []
for p, n in lib.most_common():
    cum += n; steps.append((p, n, round(100 * cum / len(hot), 1)))
out["hot_findings"] = len(hot); out["hot_repos"] = len({r["repo"] for r in hot})
out["hot_upgrade_curve"] = steps[:8]; out["hot_libs_total"] = len(lib)
json.dump(out, open(D("reports", "exposure.json"), "w"), indent=1)
print(json.dumps(out, indent=1))
