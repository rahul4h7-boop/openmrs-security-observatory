"""Download the raw inputs for the scan into data/ (GitHub + OpenSSF Scorecard).

Usage:  python src/fetch.py
Then:   python src/sca.py && python src/analyze.py && python src/export_dash.py

A copy of the inputs used for the 2026-12-15 snapshot is in data/raw.zip;
sca.py unpacks it automatically if data/raw/ is missing.
Unauthenticated GitHub API calls are limited to 60/hour; this script needs ~5.
"""
import json, os, urllib.request
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "data")
RAW = os.path.join(DATA, "raw")
FILES = ["pom.xml", "api/pom.xml", "omod/pom.xml", "SECURITY.md",
         ".github/dependabot.yml", ".github/dependabot.yaml", "renovate.json", ".github/renovate.json"]


def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "openmrs-security-observatory"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read()


def main():
    os.makedirs(RAW, exist_ok=True)
    os.makedirs(os.path.join(DATA, "scorecard"), exist_ok=True)
    repos, page = [], 1
    while True:
        batch = json.loads(get(f"https://api.github.com/orgs/openmrs/repos?per_page=100&page={page}&type=public"))
        if not batch:
            break
        repos += batch
        page += 1
    active = [dict(name=r["name"], branch=r["default_branch"], pushed=r["pushed_at"], created=r["created_at"],
                   stars=r["stargazers_count"], lang=r["language"], topics=r.get("topics", []))
              for r in repos if not r["archived"] and not r["fork"]]
    json.dump(active, open(os.path.join(DATA, "active.json"), "w"))
    print("active repositories:", len(active))

    def pull(job):
        name, branch, path = job
        try:
            body = get(f"https://raw.githubusercontent.com/openmrs/{name}/{branch}/{path}")
        except Exception:
            return
        open(os.path.join(RAW, f"{name}__{path.replace('/', '_')}"), "wb").write(body)

    def scorecard(name):
        try:
            body = get(f"https://api.securityscorecards.dev/projects/github.com/openmrs/{name}")
            open(os.path.join(DATA, "scorecard", f"{name}.json"), "wb").write(body)
        except Exception:
            pass

    with ThreadPoolExecutor(16) as ex:
        list(ex.map(pull, [(a["name"], a["branch"], f) for a in active for f in FILES]))
        list(ex.map(scorecard, [a["name"] for a in active]))
    open(os.path.join(DATA, "distro.properties"), "wb").write(
        get("https://raw.githubusercontent.com/openmrs/openmrs-distro-referenceapplication/main/distro/distro.properties"))
    print("raw files:", len(os.listdir(RAW)), "| scorecards:", len(os.listdir(os.path.join(DATA, "scorecard"))))


if __name__ == "__main__":
    main()
