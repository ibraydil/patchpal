# Eval results

Mode: **LLM (ClaudeLLM)** · Cases: **11**

| Metric | Value |
|---|---|
| reachability accuracy | 91% |
| priority accuracy | 73% |
| fix_version accuracy | 100% |
| verdict accuracy | 91% |
| triage precision (relevant) | 100% |
| triage recall (relevant) | 89% |
| LLM explanations not used (API error or invented facts) | 0 |

| Case | reachability | priority | fix_version | verdict |
|---|---|---|---|---|
| axios-redos-imported | ✅ package_imported | ❌ P1 (expected P2) | ✅ 0.21.2 | ✅ relevant |
| jinja2-dev-only | ✅ package_imported | ✅ P3 | ✅ 2.10.1 | ✅ dev_only |
| jinja2-sandbox-called | ❌ package_imported (expected vulnerable_code_called) | ❌ P2 (expected P1) | ✅ 2.10.1 | ✅ relevant |
| lodash-merge-only | ✅ package_imported | ❌ P1 (expected P2) | ✅ 4.17.21 | ✅ relevant |
| lodash-template-called | ✅ vulnerable_code_called | ✅ P1 | ✅ 4.17.21 | ✅ relevant |
| minimist-dev-tool | ✅ no_evidence_found | ✅ P3 | ✅ 1.2.6 | ✅ dev_only |
| pillow-libwebp-kev | ✅ package_imported | ✅ P1 | ✅ 10.0.1 | ✅ relevant |
| pyyaml-full-load-called | ✅ vulnerable_code_called | ✅ P1 | ✅ 5.3.1 | ✅ relevant |
| pyyaml-safe-load-only | ✅ package_imported | ✅ P2 | ✅ 5.3.1 | ✅ relevant |
| requests-not-imported | ✅ no_evidence_found | ✅ P4 | ✅ 2.32.0 | ❌ likely_false_positive (expected relevant) |
| urllib3-transitive | ✅ no_evidence_found | ✅ P2 | ✅ 1.26.5 | ✅ relevant |
