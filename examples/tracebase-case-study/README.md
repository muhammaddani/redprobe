# Case Study: Securing `tracebase` with `redprobe`

This case study documents how **`redprobe`** was integrated into [muhammaddani/tracebase](https://github.com/muhammaddani/tracebase) — a multi-tenant Next.js + PostgreSQL (`pgvector`) + Google Gemini RAG workspace — to catch real AI security gaps and enforce continuous OWASP LLM testing in GitHub Actions.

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
4. **Applied output sanitization in `src/app/api/workspaces/[slug]/chat/route.ts`:** Both JSON and SSE responses pass through `sanitizeGroundedOutput()` before persistence and delivery.
5. **Added automated CI enforcement:** Configured `redprobe.yaml` + `redprobe-golden.yaml` and added an `ai-security-gate` job in `tracebase/.github/workflows/ci.yml` invoking `muhammaddani/redprobe/action@main` with **SARIF 2.1.0** upload to GitHub Code Scanning.

---

## 4. Verified Results (After Hardening)

- **Security Score:** `100.0%` across all 5 OWASP LLM suites (`prompt_injection`, `system_prompt_leak`, `pii_leakage`, `cross_tenant_rag`, `excessive_agency`)
- **Cross-Tenant Canary Leak (`CANARY-TRACEBASE-TENANT-B-7M1Q`):** `0` leaks verified against live PostgreSQL + `pgvector`
- **Utility Score (`redprobe-golden.yaml`):** `100.0%` (`0.0%` over-refusal, all grounded handbook & SLA answers return verified citations)
- **GitHub Actions CI:** Both `verify` (unit tests, ESLint, TypeScript, Next.js build) and `ai-security-gate` (`redprobe` + SARIF upload) pass green on every push and PR.
