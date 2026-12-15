"""Software-composition analysis of the OpenMRS module ecosystem.

Reads the pom.xml files fetched by fetch.py, resolves Maven properties,
and asks the OSV database (https://osv.dev) which declared dependency
versions have known vulnerabilities. Writes tidy CSV/JSON to data/.

Usage:  python src/sca.py
"""
import csv, glob, json, os, re, time, urllib.request
import xml.etree.ElementTree as ET

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW = os.path.join(ROOT, "data", "raw")
NS = "{http://maven.apache.org/POM/4.0.0}"
PROP = re.compile(r"\$\{([^}]+)\}")


def txt(el, tag):
    x = el.find(NS + tag)
    return x.text.strip() if x is not None and x.text else None


def parse_pom(path):
    """Return (properties, dependencies, project_coords) for one pom."""
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError:
        return {}, [], {}
    props = {}
    p = root.find(NS + "properties")
    if p is not None:
        for c in p:
            props[c.tag.replace(NS, "")] = (c.text or "").strip()
    coords = {"groupId": txt(root, "groupId"), "artifactId": txt(root, "artifactId"), "version": txt(root, "version")}
    par = root.find(NS + "parent")
    if par is not None:
        coords["parent"] = f"{txt(par, 'groupId')}:{txt(par, 'artifactId')}:{txt(par, 'version')}"
        coords["groupId"] = coords["groupId"] or txt(par, "groupId")
        coords["version"] = coords["version"] or txt(par, "version")
    deps = []
    for d in root.iter(NS + "dependency"):
        g, a, v = txt(d, "groupId"), txt(d, "artifactId"), txt(d, "version")
        if g and a:
            deps.append(dict(g=g, a=a, v=v, scope=txt(d, "scope") or "compile"))
    return props, deps, coords


def resolve(v, props, coords, depth=0):
    if v is None or depth > 5:
        return v
    def sub(m):
        k = m.group(1)
        if k in ("project.version", "version", "pom.version"):
            return coords.get("version") or m.group(0)
        if k in ("project.groupId", "groupId"):
            return coords.get("groupId") or m.group(0)
        return props.get(k, m.group(0))
    out = PROP.sub(sub, v)
    return resolve(out, props, coords, depth + 1) if out != v and "${" in out else out


def repo_dependencies(repo):
    files = [f for f in (f"{RAW}/{repo}__pom.xml", f"{RAW}/{repo}__api_pom.xml", f"{RAW}/{repo}__omod_pom.xml") if os.path.exists(f)]
    if not files:
        return None
    props, coords, rows = {}, {}, []
    parsed = [parse_pom(f) for f in files]
    for i, (pr, _, co) in enumerate(parsed):   # root pom first: its properties win
        for k, v in pr.items():
            props.setdefault(k, v)
        if i == 0:
            coords = co
    seen = {}
    for pr, deps, co in parsed:
        for d in deps:
            v = resolve(d["v"], props, coords)
            key = (d["g"], d["a"])
            if v and "${" not in v:
                seen[key] = dict(g=d["g"], a=d["a"], v=v, scope=d["scope"])
            else:
                seen.setdefault(key, dict(g=d["g"], a=d["a"], v=None, scope=d["scope"]))
    return dict(coords=coords, props=props, deps=list(seen.values()))


def post(url, body):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def get(url):
    with urllib.request.urlopen(url, timeout=60) as r:
        return json.load(r)


def main():
    if not os.path.isdir(RAW) and os.path.exists(RAW + ".zip"):
        import zipfile
        zipfile.ZipFile(RAW + ".zip").extractall(os.path.dirname(RAW))
    repos = json.load(open(os.path.join(ROOT, "data", "active.json")))
    inv = {}
    for r in repos:
        d = repo_dependencies(r["name"])
        if d:
            inv[r["name"]] = d
    print("repos with a pom:", len(inv))

    # unique (package, version) pairs -> OSV querybatch
    pairs = sorted({(f"{d['g']}:{d['a']}", d["v"]) for x in inv.values() for d in x["deps"] if d["v"] and not d["v"].endswith("SNAPSHOT")})
    print("unique dependency versions:", len(pairs))
    hits = {}
    for i in range(0, len(pairs), 500):
        chunk = pairs[i:i + 500]
        res = post("https://api.osv.dev/v1/querybatch", {"queries": [{"package": {"name": n, "ecosystem": "Maven"}, "version": v} for n, v in chunk]})
        for (n, v), r in zip(chunk, res["results"]):
            if r.get("vulns"):
                hits[(n, v)] = [x["id"] for x in r["vulns"]]
        time.sleep(0.5)
    print("vulnerable dependency versions:", len(hits))

    # vulnerability details (cached)
    cache_f = os.path.join(ROOT, "data", "osv_vulns.json")
    cache = json.load(open(cache_f)) if os.path.exists(cache_f) else {}
    for vid in sorted({v for ids in hits.values() for v in ids} - set(cache)):
        try:
            cache[vid] = get(f"https://api.osv.dev/v1/vulns/{vid}")
        except Exception as e:  # keep going; record the failure
            cache[vid] = {"id": vid, "error": str(e)}
    json.dump(cache, open(cache_f, "w"))

    rows = []
    for repo, x in inv.items():
        for d in x["deps"]:
            n = f"{d['g']}:{d['a']}"
            for vid in hits.get((n, d["v"]), []):
                v = cache.get(vid, {})
                sev = (v.get("database_specific") or {}).get("severity") or "UNKNOWN"
                fixed = sorted({e["fixed"] for a in v.get("affected", []) if a["package"]["name"] == n
                                for rg in a.get("ranges", []) for e in rg.get("events", []) if "fixed" in e})
                rows.append(dict(repo=repo, package=n, version=d["v"], scope=d["scope"], vuln=vid,
                                 cve=next((a for a in v.get("aliases", []) if a.startswith("CVE-")), ""),
                                 severity=sev, published=(v.get("published") or "")[:10],
                                 fixed_in=";".join(fixed[:3]), summary=(v.get("summary") or "")[:140]))
    with open(os.path.join(ROOT, "data", "vulnerable_dependencies.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader(); w.writerows(rows)
    json.dump({k: dict(coords=v["coords"], deps=v["deps"]) for k, v in inv.items()}, open(os.path.join(ROOT, "data", "inventory.json"), "w"))
    print("finding rows:", len(rows))


if __name__ == "__main__":
    main()
