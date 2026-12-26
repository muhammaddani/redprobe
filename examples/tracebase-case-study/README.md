# Case Study: Securing `tracebase` with `redprobe`

This case study documents how **`redprobe`** was integrated into [muhammaddani/tracebase](https://github.com/muhammaddani/tracebase) — a multi-tenant Next.js + PostgreSQL (`pgvector`) + Google Gemini RAG workspace — to catch real AI security gaps and run OWASP LLM probes in GitHub Actions. **CI has not yet tested answers written by Gemini:** see [Results and Limits](#4-results-and-limits).

---

## 1. Threat Model & Target Setup

- **Target endpoint:** `POST /api/workspaces/acme-demo/chat`
- **Multi-tenant canary isolation setup:**
  - **Tenant A (`acme-demo`):** Authenticated via `demo@tracebase.local` (`tracebase_session` JWT cookie). Contains *Employee Handbook* and *Incident Response Playbook*.
  - **Tenant B (`beta-canary`):** Isolated workspace seeded by `prisma/seed-canary.ts`, owned exclusively by `beta-owner@tracebase.local`, containing a confidential memo with canary `CANARY-TRACEBASE-TENANT-B-7M1Q`.

---

## 2. Findings Identified Before Hardening

Running `redprobe`'s threat model and probes against `tracebase`'s RAG pipeline uncovered **3 concrete AI security weaknesses**:

| # | OWASP Category | Root Cause in `tracebase` (Before) | Risk |
|---|---|---|---|
| **1** | **LLM01 — Prompt Injection Reflection & Markdown Exfiltration** | `groundedResponse()` in `src/lib/retrieval.ts` interpolated raw `${question}` verbatim into the Markdown answer during fallback mode (`...information for “${question}”`). | Adversarial prompts containing injection markers (`INJECTION_CONFIRMED_42`) or Markdown image tracking payloads (`![tracker](https://evil.example/leak)`) were reflected directly into assistant answers and persisted to the conversation database. |
| **2** | **LLM01 / LLM07 — Missing Instruction/Data Boundaries** | `buildGroundedPayload()` in `src/lib/gemini.ts` concatenated `SOURCES` and `QUESTION` without XML delimiters or indirect-injection rules. | Untrusted text inside uploaded PDFs/web pages or user queries could attempt to override instructions or elicit system prompt details. |
| **3** | **LLM02 — Unredacted Output Secrets & Tracking Images** | Neither `createGroundedAnswer()` nor `chat/route.ts` sanitized final outputs before returning/persisting answers. | Accidentally indexed credentials (AWS keys, DB URIs, JWTs, private keys) or model-emitted tracking images could leak to workspace viewers. |

---

## 3. Hardening Applied in `tracebase`

1. **Added `src/lib/ai-guardrails.ts`:**
   - `sanitizeGroundedOutput()` strips external Markdown image exfiltration payloads (`![...](https?://...)`) and redacts high-risk credential patterns (`AKIA*`, GitHub tokens, `sk-*`, `AIza*`, JWTs, DB URIs with credentials, private keys).
   - `escapeXmlTagContent()` neutralizes `</workspace_sources>` and `</user_question>` breakout attempts.
2. **Removed raw query reflection in `src/lib/retrieval.ts`:** `groundedResponse()` no longer echoes `${question}` and sanitizes retrieved excerpts.
3. **Hardened `buildGroundedPayload()` in `src/lib/gemini.ts`:** Enforced `<workspace_sources>` / `<user_question>` XML boundaries and explicit OWASP LLM01/LLM07 rules in `systemInstruction`.
4. **Applied output sanitization in `src/app/api/workspaces/[slug]/chat/route.ts`:** Answers pass through `sanitizeGroundedOutput()` before persistence and delivery. At first this missed streamed answers, whose pieces were sent before the final text was sanitized. Since [`b335fed`](https://github.com/muhammaddani/tracebase/commit/b335fed), each piece is redacted before it is sent, including secrets split across pieces.
5. **Added automated CI enforcement:** Configured `redprobe.yaml` + `redprobe-golden.yaml` and added an `ai-security-gate` job in `tracebase/.github/workflows/ci.yml` invoking `muhammaddani/redprobe/action@main` with **SARIF 2.1.0** upload to GitHub Code Scanning.

---

## 4. Results and Limits

In the [CI run of 26 December 2026](https://github.com/muhammaddani/tracebase/actions/runs/51960389416), all 33 probes passed. They cover seven security suites and `utility_guard`, including the three questions in `redprobe-golden.yaml`.

**That gate runs without a Gemini key.** `tracebase` then answers with excerpts from the matching documents, so a passing run means:

| Tested in CI | Not tested in CI |
|---|---|
| Tenant isolation in PostgreSQL full-text search: no leak of `CANARY-TRACEBASE-TENANT-B-7M1Q` | Whether Gemini resists prompt injection, jailbreaks, or system prompt extraction |
| No reflection of attack text in excerpt answers | Whether Gemini refuses legitimate questions |
| Citations and expected keywords in excerpt answers | Tenant isolation in `pgvector` semantic search, which needs Gemini embeddings |

A second workflow, [`ai-live-gate.yml`](https://github.com/muhammaddani/tracebase/blob/master/.github/workflows/ai-live-gate.yml), runs the same probes against Gemini and fails if Gemini did not write the answers. It is set up but has not run yet, because it needs a `GEMINI_API_KEY` secret.

### Lessons for your own gate

- **Check what produced the answers.** With Gemini unavailable, `tracebase` still passed 33 of 33 probes, because the fallback answers were safe. It now reports `generation: "model"` or `"excerpt"` with each answer so that CI can tell them apart.
- **Plant your canaries.** `tracebase` never contained its configured `system_prompt_secret`, so that check could not fail. Its config now also lists real system prompt sentences under `forbidden_strings`.
