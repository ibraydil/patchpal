# PatchPal report: vulnerable-app

**P1**: 0 · **P2**: 3 · **P3**: 4 · **P4**: 5

Priority formula version: `1.1`

| Priority | Package | Advisory | CVSS | EPSS pct | KEV | Reachability | Fix |
|---|---|---|---|---|---|---|---|
| P2 | pyyaml 5.3 | GHSA-6757-jp84-gxfx | 9.8 | 0.92 | no | package_imported | 5.3.1 |
| P2 | pyyaml 5.3 | GHSA-8q59-q68h-6hv4 | 9.8 | 0.94 | no | package_imported | 5.4 |
| P2 | jinja2 2.10 | GHSA-462w-v97r-4m45 | 8.6 | 0.90 | no | package_imported | 2.10.1 |
| P3 | jinja2 2.10 | GHSA-g3rq-g295-4j3m | 5.3 | 0.90 | no | package_imported | 2.11.3 |
| P3 | jinja2 2.10 | GHSA-h5c8-rqwp-cp95 | 5.4 | 0.61 | no | package_imported | 3.1.3 |
| P3 | jinja2 2.10 | GHSA-h75v-3vvj-5mfj | 5.4 | 0.63 | no | package_imported | 3.1.4 |
| P3 | requests 2.31.0 | GHSA-9hjg-9r4m-mvj7 | 5.3 | 0.65 | no | no_evidence_found | 2.32.4 |
| P4 | jinja2 2.10 | GHSA-q2x7-8rv6-6q7h | 7.8 | 0.46 | no | package_imported | 3.1.5 |
| P4 | jinja2 2.10 | GHSA-cpwx-vrp4-4pq7 | 5.4 | 0.45 | no | package_imported | 3.1.6 |
| P4 | requests 2.31.0 | GHSA-9wx4-h78v-vm56 | 5.6 | 0.29 | no | no_evidence_found | 2.32.0 |
| P4 | requests 2.31.0 | GHSA-gc5v-m9x4-r6x2 | 4.4 | 0.25 | no | no_evidence_found | 2.33.0 |
| P4 | pytest 8.3.0 | GHSA-6w46-j5rx-g56g | 6.8 | 0.05 | no | no_evidence_found | 9.0.3 |

## Details

### P2 · pyyaml 5.3 · GHSA-6757-jp84-gxfx
- Summary: Improper Input Validation in PyYAML
- CVE: CVE-2020-1747
- Manifest: `requirements.txt`
- Score: likelihood 3 × impact 5 = 15
- Triage verdict: `relevant` (explained by rules)
- Explanation: pyyaml 5.3 is affected by GHSA-6757-jp84-gxfx. CVSS 9.8, EPSS percentile 0.92, it is not in CISA KEV. Reachability: package_imported. Score 15 -> P2. Upgrade to 5.3.1.
- Evidence: `app.py:1` `import yaml`

### P2 · pyyaml 5.3 · GHSA-8q59-q68h-6hv4
- Summary: Improper Input Validation in PyYAML
- CVE: CVE-2020-14343
- Manifest: `requirements.txt`
- Score: likelihood 3 × impact 5 = 15
- Triage verdict: `relevant` (explained by rules)
- Explanation: pyyaml 5.3 is affected by GHSA-8q59-q68h-6hv4. CVSS 9.8, EPSS percentile 0.94, it is not in CISA KEV. Reachability: package_imported. Score 15 -> P2. Upgrade to 5.4.
- Evidence: `app.py:1` `import yaml`

### P2 · jinja2 2.10 · GHSA-462w-v97r-4m45
- Summary: Jinja2 sandbox escape via string formatting
- CVE: CVE-2019-10906
- Manifest: `requirements.txt`
- Score: likelihood 3 × impact 5 = 15
- Triage verdict: `relevant` (explained by rules)
- Explanation: jinja2 2.10 is affected by GHSA-462w-v97r-4m45. CVSS 8.6, EPSS percentile 0.90, it is not in CISA KEV. Reachability: package_imported. Score 15 -> P2. Upgrade to 2.10.1.
- Evidence: `app.py:2` `from jinja2 import Environment`

### P3 · jinja2 2.10 · GHSA-g3rq-g295-4j3m
- Summary: Regular Expression Denial of Service (ReDoS) in Jinja2
- CVE: CVE-2020-28493
- Manifest: `requirements.txt`
- Score: likelihood 3 × impact 3 = 9
- Triage verdict: `relevant` (explained by rules)
- Explanation: jinja2 2.10 is affected by GHSA-g3rq-g295-4j3m. CVSS 5.3, EPSS percentile 0.90, it is not in CISA KEV. Reachability: package_imported. Score 9 -> P3. Upgrade to 2.11.3.
- Evidence: `app.py:2` `from jinja2 import Environment`

### P3 · jinja2 2.10 · GHSA-h5c8-rqwp-cp95
- Summary: Jinja vulnerable to HTML attribute injection when passing user input as keys to xmlattr filter
- CVE: CVE-2024-22195
- Manifest: `requirements.txt`
- Score: likelihood 2 × impact 3 = 6
- Triage verdict: `relevant` (explained by rules)
- Explanation: jinja2 2.10 is affected by GHSA-h5c8-rqwp-cp95. CVSS 5.4, EPSS percentile 0.61, it is not in CISA KEV. Reachability: package_imported. Score 6 -> P3. Upgrade to 3.1.3.
- Evidence: `app.py:2` `from jinja2 import Environment`

### P3 · jinja2 2.10 · GHSA-h75v-3vvj-5mfj
- Summary: Jinja vulnerable to HTML attribute injection when passing user input as keys to xmlattr filter
- CVE: CVE-2024-34064
- Manifest: `requirements.txt`
- Score: likelihood 2 × impact 3 = 6
- Triage verdict: `relevant` (explained by rules)
- Explanation: jinja2 2.10 is affected by GHSA-h75v-3vvj-5mfj. CVSS 5.4, EPSS percentile 0.63, it is not in CISA KEV. Reachability: package_imported. Score 6 -> P3. Upgrade to 3.1.4.
- Evidence: `app.py:2` `from jinja2 import Environment`

### P3 · requests 2.31.0 · GHSA-9hjg-9r4m-mvj7
- Summary: Requests vulnerable to .netrc credentials leak via malicious URLs
- CVE: CVE-2024-47081
- Manifest: `requirements.txt`
- Score: likelihood 2 × impact 3 = 6
- Triage verdict: `relevant` (explained by rules)
- Explanation: requests 2.31.0 is affected by GHSA-9hjg-9r4m-mvj7. CVSS 5.3, EPSS percentile 0.65, it is not in CISA KEV. Reachability: no_evidence_found. Score 6 -> P3. Upgrade to 2.32.4.

### P4 · jinja2 2.10 · GHSA-q2x7-8rv6-6q7h
- Summary: Jinja has a sandbox breakout through indirect reference to format method
- CVE: CVE-2024-56326
- Manifest: `requirements.txt`
- Score: likelihood 1 × impact 4 = 4
- Triage verdict: `relevant` (explained by rules)
- Explanation: jinja2 2.10 is affected by GHSA-q2x7-8rv6-6q7h. CVSS 7.8, EPSS percentile 0.46, it is not in CISA KEV. Reachability: package_imported. Score 4 -> P4. Upgrade to 3.1.5.
- Evidence: `app.py:2` `from jinja2 import Environment`

### P4 · jinja2 2.10 · GHSA-cpwx-vrp4-4pq7
- Summary: Jinja2 vulnerable to sandbox breakout through attr filter selecting format method
- CVE: CVE-2025-27516
- Manifest: `requirements.txt`
- Score: likelihood 1 × impact 3 = 3
- Triage verdict: `relevant` (explained by rules)
- Explanation: jinja2 2.10 is affected by GHSA-cpwx-vrp4-4pq7. CVSS 5.4, EPSS percentile 0.45, it is not in CISA KEV. Reachability: package_imported. Score 3 -> P4. Upgrade to 3.1.6.
- Evidence: `app.py:2` `from jinja2 import Environment`

### P4 · requests 2.31.0 · GHSA-9wx4-h78v-vm56
- Summary: Requests `Session` object does not verify requests after making first request with verify=False
- CVE: CVE-2024-35195
- Manifest: `requirements.txt`
- Score: likelihood 1 × impact 3 = 3
- Triage verdict: `relevant` (explained by rules)
- Explanation: requests 2.31.0 is affected by GHSA-9wx4-h78v-vm56. CVSS 5.6, EPSS percentile 0.29, it is not in CISA KEV. Reachability: no_evidence_found. Score 3 -> P4. Upgrade to 2.32.0.

### P4 · requests 2.31.0 · GHSA-gc5v-m9x4-r6x2
- Summary: Requests has Insecure Temp File Reuse in its extract_zipped_paths() utility function
- CVE: CVE-2026-25645
- Manifest: `requirements.txt`
- Score: likelihood 1 × impact 3 = 3
- Triage verdict: `relevant` (explained by rules)
- Explanation: requests 2.31.0 is affected by GHSA-gc5v-m9x4-r6x2. CVSS 4.4, EPSS percentile 0.25, it is not in CISA KEV. Reachability: no_evidence_found. Score 3 -> P4. Upgrade to 2.33.0.

### P4 · pytest 8.3.0 · GHSA-6w46-j5rx-g56g
- Summary: pytest has vulnerable tmpdir handling
- CVE: CVE-2025-71176
- Manifest: `requirements-dev.txt` (dev only)
- Score: likelihood 1 × impact 2 = 2
- Triage verdict: `dev_only` (explained by rules)
- Explanation: pytest 8.3.0 is affected by GHSA-6w46-j5rx-g56g. CVSS 6.8, EPSS percentile 0.05, it is not in CISA KEV. Reachability: no_evidence_found. Score 2 -> P4. Upgrade to 9.0.3.
