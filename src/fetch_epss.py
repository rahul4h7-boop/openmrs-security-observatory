"""Fetch EPSS scores (FIRST.org) for every CVE in the findings.
Writes data/ext/epss.json. KEV catalog: data/ext/kev.json (CISA feed)."""
import csv, json, os, urllib.request
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
rows = csv.DictReader(open(os.path.join(ROOT, "data", "vulnerable_dependencies.csv")))
cves = sorted({c for r in rows for c in r["cve"].split(";") if c.startswith("CVE-")})
out = {}
for i in range(0, len(cves), 80):
    url = "https://api.first.org/data/v1/epss?limit=100&cve=" + ",".join(cves[i:i+80])
    for d in json.load(urllib.request.urlopen(url, timeout=60))["data"]:
        out[d["cve"]] = dict(epss=float(d["epss"]), pct=float(d["percentile"]), date=d["date"])
json.dump(out, open(os.path.join(ROOT, "data", "ext", "epss.json"), "w"), indent=1)
print(len(cves), "CVEs,", len(out), "with EPSS")
