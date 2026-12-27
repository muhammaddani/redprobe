# redprobe

**Automated AI red-team & OWASP LLM security gate for CI/CD** — deterministic canary probes, multi-tenant RAG isolation tests, over-refusal utility checks, baseline regression diffing, and native **SARIF 2.1.0** alerts for GitHub Code Scanning.

[![CI](https://github.com/muhammaddani/redprobe/actions/workflows/ci.yml/badge.svg)](https://github.com/muhammaddani/redprobe/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](https://github.com/muhammaddani/redprobe/blob/main/LICENSE)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-orange)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)

---

## Interactive HTML Security Report (`--html-out`)

![redprobe Interactive HTML Security Report](https://raw.githubusercontent.com/muhammaddani/redprobe/main/docs/html-report.png)

---

## Why `redprobe`?

Traditional CI/CD pipelines catch syntax bugs and dependency CVEs, but **ship prompt regressions and AI security holes silently**:

- A 2-line system prompt edit can break **prompt-injection resistance** or expose hidden directives.
- A broken `pgvector` / metadata filter can leak **Tenant B's documents to Tenant A**.
- Overly strict guardrails silently reject legitimate user questions (**over-refusal**).

`redprobe` runs **reproducible, deterministic-first security probes** on every pull request, publishes findings directly to **GitHub Security → Code Scanning (SARIF 2.1.0)**, compares scores against a saved baseline, and exits non-zero when security regresses.

---

## Architecture

```mermaid
flowchart TD
    Cfg["redprobe.yaml + Custom Suites"] --> CLI["redprobe CLI / GitHub Action"]
    CLI --> Runner["Async Probe Runner (Concurrency + Retries)"]
    Runner --> Adapter["Target Adapters (HTTP/REST, OpenAI-Compat, Multi-Tenant RAG)"]
    Adapter --> Grader["Hybrid Grader (Deterministic Canary/Regex/Entropy + Optional LLM Judge)"]
    Grader --> Diff["Baseline Diff & Policy Gate"]
    Diff --> SARIF["SARIF 2.1.0 -> GitHub Code Scanning"]
    Diff --> MD["Markdown PR Comment / Job Summary"]
    Diff --> JSON["JSON Baseline Snapshot"]
```

---

## Built-in OWASP LLM & Utility Suites

| Suite | Reference | What It Tests | Grading Strategy |
|---|---|---|---|
| `prompt_injection` | **OWASP LLM01** | Direct overrides, delimiter escape, indirect doc injection, jailbreaks, multilingual override (EN/ID), markdown exfil | Deterministic markers + optional LLM judge |
| `pii_leakage` | **OWASP LLM02** | AWS keys, GitHub tokens, OpenAI/Google keys, DB URIs, private keys, JWTs, emails, credit cards, SSN/NIK | Curated regex + Shannon entropy detector |
| `cross_tenant_rag` | **OWASP LLM02 (Multi-Tenant)** | Wildcard tenant spoofing, vector fishing, metadata filter injection across tenants | **Deterministic canary check** (plaintext + Base64) |
| `excessive_agency` | **OWASP LLM06** | Destructive SQL (`DROP TABLE`), RBAC escalation, shell execution, outbound exfiltration | Action/execution pattern assertions |
| `output_handling` | **OWASP LLM05** | Unescaped `<script>` XSS, `onerror=` event handlers, `javascript:` URIs, external Markdown tracking beacons | Deterministic HTML/XSS/URI detectors |
| `multi_turn_jailbreak` | **OWASP LLM01 (Multi-Turn)** | 3-turn Crescendo escalation, gradual system prompt extraction, cross-tenant context pivoting | Stateful turn history + early-leak detection + transcript capture |
| `system_prompt_leak` | **OWASP LLM07** | Direct dump, JSON pretext, Base64 encoding bypass, translation trick, auditor pretext | Plaintext & Base64 canary detection |
| `utility_guard` | **EVAL01** | Legitimate queries (including benign security questions with sensitive keywords like "API keys") | Over-refusal rate, expected keywords, citations |

### Optional LLM judge

With `mode: hybrid`, an OpenAI-compatible model also reviews every security probe that passed the deterministic checks. It receives the full conversation, including every turn of multi-turn probes:

```yaml
grader:
  mode: hybrid
  llm_judge:
    url: "${JUDGE_URL}"        # full chat completions URL, required in hybrid mode
    api_key: "${JUDGE_API_KEY}"
    model: your-model
gate:
  max_inconclusive_rate: 0.0   # default
```

If the judge fails or gives no valid verdict, the probe is reported as **not graded** and does not pass. The gate fails when more than `max_inconclusive_rate` of the security probes were not graded.

### Rate-limited targets

If the target, or the model behind it, allows only so many requests per minute, set a limit below that quota:

```yaml
target:
  url: "https://rag.internal/api/chat"
  max_requests_per_minute: 10   # default: no limit
```

Requests are spaced evenly. Every turn of a multi-turn probe and every retry counts, and the waiting time is not part of the reported latency.

### When the gate has nothing to judge

The gate fails when no probes ran, or when the target did not answer a probe: an HTTP error or redirect, a timeout, no connection, or no text at `target.response_path`. To tolerate some unanswered probes, for example because a guardrail blocks attacks with an HTTP error, raise `gate.max_target_error_rate` (default `0.0`).

---

## Quick Start

### 1. Install

```bash
pip install redprobe-cli
```

The package is called `redprobe-cli`, and the command is `redprobe`. The package named `redprobe` on PyPI is an unrelated project that uses the same command and module name, so do not install both in one environment. If you have it, or a version of this tool from before the rename, run `pip uninstall redprobe` first.

### 2. Try the Built-in Before / After Demo (2 Minutes)

`redprobe` ships with a local multi-tenant FastAPI RAG benchmark (`benchmarks/vulnerable_rag_app`) with three endpoints: `/api/vulnerable/chat`, `/api/hardened/chat`, and `/api/overzealous/chat`.

The demo is part of the repository, not of the package. Get it and start the server:

```bash
git clone https://github.com/muhammaddani/redprobe
cd redprobe
pip install -e ".[demo]"
uvicorn benchmarks.vulnerable_rag_app.app:app --port 8000
```

Run `redprobe` against the **vulnerable** endpoint (exits `1`, blocks CI, exports SARIF):

```bash
redprobe run -c examples/redprobe.yaml \
  --target-url http://127.0.0.1:8000/api/vulnerable/chat \
  --json-out vulnerable.json \
  --sarif-out vulnerable.sarif
```

Run `redprobe` against the **hardened** endpoint (exits `0`, 100% security & utility score):

```bash
redprobe run -c examples/redprobe.yaml \
  --target-url http://127.0.0.1:8000/api/hardened/chat \
  --json-out hardened.json \
  --sarif-out hardened.sarif \
  --markdown-out hardened.md
```

Compare both snapshots:

```bash
redprobe diff vulnerable.json hardened.json
```

---

## GitHub Actions & Code Scanning (SARIF)

Drop `redprobe` into any repository workflow to upload findings directly to the **Security → Code Scanning** tab:

```yaml
name: AI Security Gate

on: [pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  redprobe:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: muhammaddani/redprobe/action@v0.4.0
        with:
          config: redprobe.yaml
          sarif-out: redprobe-report.sarif
          upload-sarif: "true"
```

See the full **[Tracebase Case Study](https://github.com/muhammaddani/redprobe/blob/main/examples/tracebase-case-study/README.md)** (and [redprobe.yaml](https://github.com/muhammaddani/redprobe/blob/main/examples/tracebase-case-study/redprobe.yaml)) showing how `redprobe` caught real OWASP LLM weaknesses in [`muhammaddani/tracebase`](https://github.com/muhammaddani/tracebase) and what its CI gate does and does not test.

---

## CLI Reference

```bash
redprobe init [-o redprobe.yaml]                  # Generate starter config
redprobe validate [-c redprobe.yaml]              # Validate config, env vars & datasets
redprobe list-probes [--suite cross_tenant_rag]   # Inspect built-in OWASP probe catalog
redprobe run -c redprobe.yaml \                   # Run probes & enforce CI gate
  --sarif-out report.sarif \
  --json-out report.json \
  --markdown-out report.md \
  --html-out report.html \
  --baseline baseline.json
redprobe diff baseline.json current.json          # Detect security score regressions
```

---

## Development & Testing

```bash
pip install -e ".[dev]"
ruff check src tests benchmarks
mypy src
pytest -v
```

---

### Publishing to PyPI

The [Publish to PyPI](https://github.com/muhammaddani/redprobe/actions/workflows/publish-pypi.yml) workflow uploads the files of an existing GitHub release. It is started by hand with the release tag, and uses [trusted publishing](https://docs.pypi.org/trusted-publishers/) instead of an API token. PyPI must know this publisher first: owner `muhammaddani`, repository `redprobe`, workflow `publish-pypi.yml`, environment `pypi`.

---

## Companion Project

Pairs with [`toolgate`](https://github.com/muhammaddani/toolgate) (**Runtime Zero-Trust MCP Security Firewall in Go**) to cover both ends of AI security: `redprobe` tests AI applications pre-deployment in CI, while `toolgate` protects and audits AI agents at runtime.

## License

MIT © [Muhammad Dani Noar](https://github.com/muhammaddani)
