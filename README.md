# mcp-guard

**The open-source security and cost control plane for MCP servers.**

AI agents now consume dozens of MCP servers, skills, and plugins — most of them installed with a copy-pasted config and never reviewed. Industry scans keep finding the same story: a large share of public MCP servers ship with no authentication, plaintext transport, hardcoded secrets, and auto-executed packages straight from the registry. mcp-guard exists to make that visible and fixable.

## What it does

- **`mcpguard scan`** — statically audit an MCP client config (`mcpServers` JSON) for authentication gaps, insecure transport, hardcoded secrets, risky commands, and npm supply-chain risk. Findings are severity-ranked, secrets are redacted in output, and `--fail-on` gates CI.
- **`mcpguard gateway`** — a transparent enforcement proxy for one MCP server: every `tools/call` is checked against a JSON policy (per-tool allow/deny/approval, argument patterns, enums, max lengths) before it reaches the server. Denied calls get a JSON-RPC error and are never forwarded; every decision lands in a JSONL audit log with redacted arguments, latency, and result size. Session budgets (`maxCalls`, `maxResultBytes`, `maxSessionMs`) trip a circuit breaker against runaway agents, and tool output is screened for prompt-injection tells — in text blocks and `structuredContent` alike (flagged on the audit record). Fail-closed: a crashed server ends the session.
- **`mcpguard probe`** — enumerate a server's real tool surface: spawns it, runs `initialize` + `tools/list`, and prints the tools (names, descriptions, input schemas) as JSON. Know what you're about to write a policy for.
- **Roadmap** — the v0.1/v0.2 roadmap (gateway, budgets, injection screening, probing, policy learning, Claude Code skill) is complete. See [issues](https://github.com/dhruv1220/mcp-guard/issues) for what's next.

## Quickstart

```bash
npm install -g mcp-guard
mcpguard scan --config ~/.claude.json
# or point at any config file with an "mcpServers" block
mcpguard scan --config ./mcp.json --format json --fail-on high
```

For CI code scanning, emit SARIF 2.1.0 and upload it:

```bash
mcpguard scan --config ./mcp.json --format sarif --fail-on high > results.sarif
# then upload results.sarif with your SARIF uploader (e.g. github/codeql-action/upload-sarif)
```

Each SARIF result points at the offending field inside its server's entry
when the finding identifies one — a hardcoded secret anchors on its
`env.<KEY>` line, a plaintext URL on its `url` line — so code scanning
anchors the finding on the exact line to fix instead of the whole server
entry. Findings with no identifiable field point at the server's entry
(key line through the entry's closing brace), and entries that can't be
located fall back to the file with no region. Only key names and
line/column numbers are used for regions, never values.

## Gateway (v0.2)

Wrap any stdio MCP server with a policy:

```bash
mcpguard gateway --policy ./policy.json --server filesystem -- npx -y @modelcontextprotocol/server-filesystem /safe
```

`examples/policy.json`:

```json
{
  "version": 1,
  "defaultAction": "deny",
  "auditLog": "./mcpguard-audit.jsonl",
  "logArgs": true,
  "servers": {
    "filesystem": {
      "tools": {
        "read_file": { "action": "allow", "args": { "path": { "pattern": "^/safe/" } } },
        "delete_file": "deny"
      }
    }
  }
}
```

Rules: a tool entry is `"allow" | "deny" | "approval"` or `{ action, args, redactArgs }`.
`args` constrains each named argument (`pattern`, `enum`, `maxLength`, `required`).
Deny always wins; unknown tools fall back to the server's `defaultAction`, then the
root `defaultAction`. `"approval"` denies in non-interactive use. Argument
constraints apply to approval-gated tools too: a call whose args violate the
rule is denied outright and never reaches the operator. Secret-looking
argument values are redacted in the audit log automatically.

### Session budgets

Add a `budgets` block to cap what one session may consume. When a cap trips, the
circuit breaks and every further `tools/call` is denied:

```json
{ "budgets": { "maxCalls": 200, "maxResultBytes": 1048576, "maxSessionMs": 3600000 } }
```

Budgets measure what the proxy can observe honestly — forwarded call count, total
tool-result bytes, wall time. Token/cost estimation is out of scope for v1.

### Output screening

Tool results are scanned for prompt-injection tells (`ignore previous
instructions`, `reveal the system prompt`, `you are now …`, etc.). Screening is
flag-only — matches are recorded as `injectionFlags` on the audit record, never
used to block, since detection is heuristic. Disable with
`"screenOutput": false` in the policy.

## Claude Code skill

Teach Claude Code to audit and harden your MCP setup for you:

```bash
mcpguard install-skill            # user-level: ~/.claude/skills/mcp-guard
mcpguard install-skill --project  # project-level: .claude/skills/mcp-guard (commit it)
```

Once installed, Claude Code will offer to `scan` your MCP configs when you add
a server, `probe` unfamiliar servers before you trust them, and walk you
through the harden loop: `init-policy` → `gateway` → `learn`. Re-run with
`--force` to refresh the skill after upgrading mcp-guard.

## Probing a server's tool surface

```bash
mcpguard probe -- node my-server.mjs
```

Spawns the server, runs `initialize` + `tools/list`, and prints the real tool
surface as JSON — know what you're about to write a policy for. Fails fast on
spawn errors; `--timeout <ms>` bounds the whole probe (default 15000).

Turn a probe straight into a starter policy (deny-by-default, every discovered
tool set to `approval` so nothing runs until you allowlist it):

```bash
mcpguard init-policy --server filesystem -- npx -y @modelcontextprotocol/server-filesystem /safe > policy.json
```

## Interactive approval + learning a tightened policy

The starter policy sets every tool to `"approval"`. Run the gateway with
`--interactive` and the operator is prompted on the controlling terminal
(never the JSON-RPC stream) before each risky call — `y` once, `a` always
this session, `n` deny, `x` never. Anything else (timeout, EOF, no
terminal) fails closed:

```bash
mcpguard gateway --policy ./policy.json --server filesystem --interactive -- \
  npx -y @modelcontextprotocol/server-filesystem /safe
```

Every decision is recorded in the audit log. Review what the gateway did
before tightening — totals, denials by reason, most-denied tools, and
injection-screen flags (arguments are never printed):

```bash
mcpguard audit --audit ./mcpguard-audit.jsonl --server filesystem
mcpguard audit --audit ./mcpguard-audit.jsonl --format json
```

Afterwards, freeze what you observed into a tight deny-by-default policy — allowed tools become
`allow`, only-ever-denied tools become `deny`, unobserved tools stay
covered by the default:

```bash
mcpguard learn --audit ./mcpguard-audit.jsonl --server filesystem > tight-policy.json
```

Review the learned policy before deploying: it reflects what happened,
not what should happen.

## Checks (v0.1)

| Check ID | Severity | What it flags |
|---|---|---|
| `no-auth` | high | Remote (HTTP/SSE) server with no `Authorization` or API-key header or token |
| `plaintext-http` | high | Remote URL over `http://` instead of `https://` |
| `wildcard-bind` | medium | Server URL bound to a wildcard address (`0.0.0.0` or `[::]`, exposed to the local network) |
| `url-credentials` | high | Credentials embedded in the server URL's userinfo (redacted in all output) |
| `url-query-credentials` | high | Credentials in the server URL's query string (`?api_key=…`, redacted in all output) |
| `hardcoded-secret` | high | API keys / tokens committed in `env`, headers, or stdio `args` (redacted in output) |
| `risky-stdio-command` | critical–medium | `curl … \| sh`, `sudo`, encoded PowerShell, unpinned `npx -y` auto-install (only an exact `x.y.z` counts as pinned), inline code (`node -e`, `python -c`, `bash -c`, `powershell -Command`) |
| `npm-supply-chain` | medium | `npx`/`uvx` package missing from npm, published < 90 days ago, or deprecated |

## Development

```bash
npm install
npm run typecheck && npm run build && npm test
```

See [CONTRIBUTING.md](CONTRIBUTING.md). Zero runtime dependencies by design.

## License

MIT — see [LICENSE](LICENSE).
