# OpenMRS Security Observatory

An ecosystem-wide look at dependency security in **OpenMRS**, the open-source electronic medical record platform.

**Author:** Rahul Reddy Putta · **Data snapshot:** 15 December 2026

## Question

Which OpenMRS modules ship libraries with known vulnerabilities? Which fixes would remove the most risk for real implementations? Which security practices are in place across the community?

## Key findings (snapshot)

| | |
|---|---|
| Active repositories scanned | 329 (236 Maven/Java) |
| Findings in libraries bundled into modules (compile/runtime) | **447** across 213 distinct advisories |
| Critical / High | 41 / 214, in 54 repositories |
| Findings with a patched version already available | **89.9%** |
| OpenMRS 3 reference-distribution modules bundling a Critical or High library | **8 of 30** (e.g., Thymeleaf in `fhir2`, Apache Tika in `attachments`, Quartz in `reporting`) |
| Repos with automated dependency updates (Dependabot/Renovate) | 10 of 329 (3%) |
| Repos in the OpenSSF public Scorecard dataset | 8 of 329 |
| Repos with a `SECURITY.md` | 110 of 329 |

Most of the risk is not new bugs. It is old dependencies that have known fixes but nothing to prompt an upgrade. A few libraries (`jackson-databind`, `mysql-connector-java`, `xstream`, `spring-security-core`) account for much of it, so coordinated upgrades would clear risk across many modules at once.

## Method

1. **Repositories:** all public, non-archived, non-fork repos in `github.com/openmrs`. From each default branch, read the root, `api/` and `omod/` `pom.xml`, plus `SECURITY.md` and any Dependabot/Renovate config.
2. **Dependency resolution:** resolve Maven `${properties}` within each repo. 84.3% of declared dependencies resolve to a concrete version.
3. **Vulnerability matching:** check every unique `group:artifact@version` against [OSV.dev](https://osv.dev) (GitHub Advisory Database + NVD) with `querybatch`, then fetch each advisory's severity and fixed versions.
4. **Bundled scope:** headline figures count only `compile`/`runtime` dependencies, because those are packaged into the `.omod`.
5. **Priority score:** severity-weighted findings (Critical 10, High 5, Moderate 2, Low 1). The score is ×2 for modules in the OpenMRS 3 reference distribution and ×0.5 for repos with no commit in two years.

## Limitations

- Declared versions can be overridden at build time.
- Transitive dependencies are not included yet.
- A vulnerable library does not prove a module is exploitable.
- `openmrs-core` manages versions through Maven BOMs, so this method does not assess it. (Core already uses Dependabot.)
- Confirm findings before filing issues.

## Reproduce

```bash
python src/fetch.py      # optional: re-download inputs (otherwise data/raw.zip is used)
python src/sca.py        # parse poms, query OSV  -> data/vulnerable_dependencies.csv
python src/analyze.py    # summary + priority list -> data/summary.json, reports/priority_list.csv
python src/export_dash.py
```

These scripts use only the Python standard library. The snapshot's raw inputs (poms and configs from each repository) are in `data/raw.zip`; `sca.py` unpacks it automatically. `distro.properties` comes from `openmrs-distro-referenceapplication`.

The full ranked list of repositories is in [`reports/priority_list.csv`](reports/priority_list.csv); every finding (repository, library, version, advisory, CVE, severity, fixed version) is in [`data/vulnerable_dependencies.csv`](data/vulnerable_dependencies.csv).

## Extension: severity vs. exploit evidence and time-to-fix

`src/exposure.py` adds two outside sources to the bundled findings: [FIRST EPSS](https://www.first.org/epss/) exploit-probability scores and the [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog (version 2026.12.17). It also adds deployment context.

| | |
|---|---|
| Median age of the advisory behind a fixable finding | 998 days (Critical 1,670, High 1,002) |
| Fixable findings older than 1 year / 3 years | 60.9% / 48.8% |
| Critical/High findings with EPSS < 1% | 32.9% (84 of 255) |
| Moderate/Low findings with EPSS ≥ 10% | 9 |
| Findings in CISA KEV | 2 (XStream CVE-2021-39144, Solr CVE-2019-0193), both labelled High |
| Severity-only vs. context-aware repo ranking | Kendall tau 0.68, top-10 overlap 6 of 10 |
| Library upgrades needed to clear 70% of exploit-evidenced findings | 8 |

The advisory publication date stands in for when a fix became available. The context weights are a starting point and have not been validated.

```bash
python src/fetch_epss.py   # EPSS scores -> data/ext/epss.json (KEV feed saved in data/ext/kev.json)
python src/exposure.py     # -> reports/exposure.json
```

## Next steps

- Run the scan weekly as a GitHub Action. Have it open one issue per module with the exact upgrade (library, current version, fixed version).
- Resolve the full dependency tree per module (Maven dependency resolution), including BOM-managed versions.
- Weight modules by real deployments (reference app, Bahmni, PIH, KenyaEMR). Track time-to-fix after each advisory as a community-health metric.
- Roll out template Dependabot and OpenSSF Scorecard workflows across modules.
