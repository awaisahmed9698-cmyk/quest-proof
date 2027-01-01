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

Passing `--certificate` or `--brand-name` generates a clean, single-page printable **White-Label Security & Zero-Exposure Certificate**. `--demo` also generates one. With `--format markdown`, the certificate is Markdown; otherwise it is printable HTML. `--brand-logo` accepts an HTTP(S) URL or a local image path.

```bash
quest-proof fill --repo . --demo --certificate \
  --brand-name "Northstar Security" \
  --brand-logo "https://example.test/logo.png" \
  --format json --out northstar-certificate.html
```

The certificate includes the agency/company name and logo, `0 Exposed Passwords/API Keys Confirmed`, `OWASP & MCP Controls Verified`, the SHA-256 Trust Packet manifest hash, and the `0x00` zero-retention wipe receipt.

## 3-tool suite integration

1. Run `SAFE-PATCH`:
   ```bash
   npx safe-patch@0.3.1 scan .
   ```
2. Run `EDGE-GUARD`:
   ```bash
   npx --yes @awaisahmed9698/edge-guard@0.1.4 scan <url> --format sarif --out edge-guard.sarif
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

## Licensing

Business Source License 1.1. Free for personal, internal enterprise, and development use. Commercial SaaS, hosted service, resale, or redistribution for commercial gain requires written license.

Commercial licensing contact: `awaisahmed9698@gmail.com`

Change Date: 2031-01-01. On that date the Licensed Work converts to Apache-2.0.
