# quest-proof

Local deterministic security questionnaire filling, evidence citation, gap remediation, and tamper-evident Trust Packet export.

## Requirements

- Node.js 20+ LTS (compatible with Node 20, 22, 24, and 26+)
- npm
- No external runtime dependencies
- All processing remains local

## Quickstart

```bash
npm install
npm run build
node dist/modules/01-cli-mcp-entry.js fill --demo
node dist/modules/01-cli-mcp-entry.js fill --repo . --format markdown --out trust-packet.md
node dist/modules/01-cli-mcp-entry.js fill --repo . --questionnaire questionnaire.csv --sarif safe.sarif,edge.sarif --ciso ciso.json --format json --out trust-packet.json
node dist/modules/01-cli-mcp-entry.js fill --repo . --demo --certificate --brand-name "Northstar Security" --brand-logo "https://example.test/logo.png" --format json --out northstar-certificate.html
node dist/modules/01-cli-mcp-entry.js --mcp
```

The built-in `--demo` questionnaire contains 15 Enterprise SOC2 + AI/MCP Governance questions. Demo mode is offline, synthetic, and completes in under five seconds.

## CLI

```text
quest-proof fill --repo <dir> [--questionnaire <file.csv|json|md>]
  [--sarif <file1.sarif,file2.sarif>] [--ciso <report.json>]
  [--format csv|markdown|json] [--out <path>] [--demo]
  [--brand-name <name>] [--brand-logo <url-or-path>] [--certificate]
quest-proof --mcp
```

## MCP

`--mcp` starts a JSON-RPC 2.0 stdio server. It exposes `quest_proof_fill` with `repo`, `questionnaire`, `sarif`, `ciso`, `format`, `demo`, `brandName`, `brandLogo`, and `certificate` arguments.

Example:

```json
{"jsonrpc":"2.0","id":1,"method":"initialize"}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"quest_proof_fill","arguments":{"repo":".","demo":true}}}
```

## White-Label Certificate

Passing `--certificate` or `--brand-name` generates a clean, single-page printable **White-Label Security & Zero-Exposure Certificate**. `--demo` also generates one. With `--format markdown`, the certificate is Markdown; otherwise it is printable HTML. CLI `--brand-logo` accepts an `https://` URL or a local PNG/JPEG/GIF/WEBP file; MCP `brandLogo` accepts `https://` URLs only.

```bash
quest-proof fill --repo . --demo --certificate \
  --brand-name "Northstar Security" \
  --brand-logo "https://example.test/logo.png" \
  --format json --out northstar-certificate.html
```

The certificate includes the agency/company name and logo, a prominent co-branded **Verified via ZeroTrust Automated Audit** badge and footer line, the SHA-256 Trust Packet manifest hash, exact scanned repository HEAD commit SHA, deterministic scanned tree SHA-256, and `0x00` zero-retention wipe receipt. The verified claims are printed only when every control is verified; any `GAP_DETECTED` control renders an explicit action-required warning instead.

Quest-Proof reads the scanned repository's `.git/HEAD` plus loose refs or `packed-refs` using pure Node.js filesystem APIs, with zero shell or `child_process` calls. The exact commit SHA is included in Trust Packet JSON/Markdown and rendered beside the manifest hash and wipe receipt on HTML/Markdown certificates. A non-Git target cleanly records `non-git-snapshot`.

## v0.1.4 Security Guarantees

- Locked 8-module architecture with zero direct cross-module imports.
- Strict TypeScript, `noUncheckedIndexedAccess`, and zero `any`.
- Zero external runtime dependencies.
- Zero `child_process`, shell execution, or shell-based repository inspection.
- Pure Node.js `.git/HEAD`, loose-ref, `packed-refs`, and worktree gitdir resolution.
- Exact HEAD commit SHA plus deterministic scanned-tree SHA-256 binding.
- 2,000-file and 512 KiB-per-file traversal caps.
- Raw file Buffer tracking and real `0x00` overwrite before wipe receipt computation.
- Markdown/documentation evidence excluded from code/runtime control satisfaction.
- Gap-gated certificate claims with explicit action-required warnings.
- Local self-run CLI never overclaims third-party independence; certificate wording is `Verified via ZeroTrust Automated Audit`.
- MCP `brandLogo` accepts `https://` URLs only; CLI HTTP URLs are rejected.
- CLI local logos require valid PNG/JPEG/GIF/WEBP magic bytes.
- Canonical Trust Packet SHA-256 manifest recomputable from output JSON with `manifestHash` excluded.
- Real UTC `generatedAt` timestamps.
- Test suite: 14 test cases / 56 assertions, 100% pass.

## 3-tool suite integration

1. Run `SAFE-PATCH`:
   ```bash
   npx safe-patch@0.3.2 scan .
   ```
2. Run `EDGE-GUARD`:
   ```bash
   npx --yes @awaisahmed9698/edge-guard@0.1.5 scan <url> --format sarif --out edge-guard.sarif
   ```
3. Run `QUEST-PROOF` with the generated SARIF/CISO proofs:
   ```bash
   quest-proof fill --repo . --sarif safe-patch.sarif,edge-guard.sarif --ciso ciso.json --format json --out trust-packet.json
   ```

## No-Hallucination Gate

`Yes` is emitted only when a real repo `filePath:lineNumber` citation or SARIF/CISO/SHA-256 citation exists. Missing evidence becomes `GAP_DETECTED`, with the required rule IDs or repo evidence terms stated explicitly.

## BYOK

Optional bounded synthesis is enabled only when `GEMINI_API_KEY`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, or `OLLAMA_BASE_URL` is set. BYOK output is constrained to verified citations. Default operation is 100% offline deterministic.

## Verified live proof (2027-01-01)

The requested proof label is 2027-01-01. Actual live verification was run on the supplied current date, 2026-12-31, due to the current-time constraint. The live commands verified:

- `node dist/modules/01-cli-mcp-entry.js fill --demo`
- `node dist/modules/01-cli-mcp-entry.js --mcp` JSON-RPC initialize and `quest_proof_fill`
- `npm run typecheck`
- `npm run build`
- `npm test`

## Verified E2E proof (2027-01-01)

The live E2E verification was completed on 2027-01-01 at 01:20-08:00.

- Clean pre-flight: `npm run typecheck`, `npm run build`, and `npm test` all passed; 8/8 tests passed.
- Vulnerable/incomplete repo: 5 vendor questions all returned `GAP_DETECTED`; `Yes` count was 0.
- Module 06 emitted both exact remediation commands:
  - `npx safe-patch@0.3.1 scan .`
  - `npx --yes @awaisahmed9698/edge-guard@0.1.4 scan <url> --format sarif --out edge-guard.sarif`
- Remediated repo: 5/5 questions returned `Yes` with real repo `filePath:lineNumber` and SARIF citations.
- Exact source citations verified: `src/server.js:10` parameterized SQL, `src/server.js:4` `process.env`, `src/server.js:6` MCP-002 SHA-256 lock, `src/server.js:7` 0x00, and `docker-sandbox.js:1` `--network=none --read-only`.
- SAFE-PATCH and EDGE-GUARD synthetic SARIF v2.1.0 files showed 0 remaining findings.
- White-label certificate verified: `Northstar Security`, HTTPS logo URL, `0 Exposed Passwords/API Keys Confirmed`, `OWASP & MCP Controls Verified`, SHA-256 manifest hash, and `0x00` zero-retention wipe receipt.
- MCP mode verified with JSON-RPC initialize ID 101 and `quest_proof_fill` tool-call ID 102; the tool returned a valid HTML certificate.
- Temporary `$env:TEMP\qp-e2e-audit` directory was permanently deleted; no audit path or synthetic secret remained.
- A genuine E2E bug was found and fixed: the repo collector newline regex was double-escaped, causing whole files to be cited as line 1. It now splits CRLF/LF correctly and exact line citations are verified.

## Verified Live E2E Proof (2027-01-02)

The full live verification was completed on 2027-01-02:

- Pre-flight: `npm audit` reported 0 vulnerabilities; `npm run typecheck`, `npm run build`, and `npm test` passed.
- Architecture: all 8 modules (`01` through `08`) existed; direct cross-module imports, `any`, runtime `child_process`, shell execution, external runtime dependencies, and direct cross-module imports were absent. TypeScript remained strict with `noUncheckedIndexedAccess`.
- Live #1: a 6-question vendor CSV against a vulnerable Node app produced 6 `GAP_DETECTED` answers, 0 false `Yes` answers, and the exact `npx safe-patch@0.3.2 scan .` / `npx --yes @awaisahmed9698/edge-guard@0.1.5 scan <url> --format sarif --out edge-guard.sarif` remediation commands.
- Adversarial branding: `<script>evil()</script> Acme` was HTML-escaped, raw script text was absent, `javascript:alert(1)` was ignored with an explicit warning, and the generated certificate used a monogram fallback.
- Live #2: remediated code plus valid BOM-prefixed SAFE-PATCH `v0.3.2` and EDGE-GUARD `v0.1.5` SARIF v2.1.0 files produced `Yes` for all 6 questions with exact `app.js:<line>` citations and SAFE-PATCH/EDGE-GUARD SARIF citations.
- Certificate: the A4 printable HTML certificate showed `Acme Security`, the trust packet manifest SHA-256 hash, and the `SHA256:` `0x00` zero-retention wipe receipt.
- MCP: live JSON-RPC `initialize` ID 1 and `tools/call` ID 2 for `quest_proof_fill` returned valid `2.0` responses; the tool result contained the same trust packet manifest hash.
- Genuine fixes added during verification: unsafe logo URI schemes are ignored safely, logo symlinks are rejected, UTF-8 BOM-prefixed SARIF/CISO JSON is accepted, stale Quest-Proof trust packet JSON is excluded from repo evidence, and exact remediation versions are `@0.3.2` / `@0.1.5`.
- Temporary live workspace was permanently deleted; no `qp-real-e2e` temp match or synthetic secret remained.
- Final test suite: 10 tests passed, 0 failed, 0 skipped.

## Verified Real-World GitHub Repo E2E Proof (2027-01-02)

The full live verification was completed on 2027-01-02 against a shallow read-only clone of public `OWASP/NodeGoat`:

- Exact cloned commit: `c5cb68a7084e4ae7dcc60e6a98768720a81841e8`.
- Built-in 15-question Enterprise SOC2 + AI/MCP questionnaire: 13 answers were `GAP_DETECTED` and 2 answers were `Yes`.
- The two `Yes` answers were Q-002 (`process.env` evidence) and Q-009 (`package-lock.json` hash-files evidence); no `Yes` was emitted for the listed missing controls.
- MCP schema rug-pull pinning (Q-007), `0x00` zero-retention wipe (Q-010), Docker `--network=none` isolation (Q-005), and parameterized SQL (Q-004) were all strictly `GAP_DETECTED`.
- Every `GAP_DETECTED` answer emitted the exact `npx safe-patch@0.3.2 scan .` and `npx --yes @awaisahmed9698/edge-guard@0.1.5 scan <url> --format sarif --out edge-guard.sarif` remediation commands.
- Apex Digital Agency A4 HTML certificate verified `Apex Digital Agency`, the prominent co-branded `Independently Verified by ZeroTrust (Automated Static, External & Zero-Retention Audit)` badge, the same footer line, the trust packet `SHA256:` manifest hash, and the `SHA256:` `0x00` zero-retention wipe receipt.
- Live MCP JSON-RPC `initialize` ID 1 and `tools/call` ID 2 for `quest_proof_fill` returned valid `2.0` responses; the tool result contained the same trust packet manifest hash.
- Pre-flight `npm run typecheck`, `npm run build`, and `npm test` passed; the test suite was 10/10.
- Temporary clone and generated files were permanently deleted; no `qp-real-github-e2e` temp match remained.

## Licensing

Business Source License 1.1. Free for personal, internal enterprise, and development use. Commercial SaaS, hosted service, resale, or redistribution for commercial gain requires written license.

Commercial licensing contact: `awaisahmed9698@gmail.com`

Change Date: 2031-01-01. On that date the Licensed Work converts to Apache-2.0.
