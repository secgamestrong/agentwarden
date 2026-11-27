# AgentWarden

AgentWarden is a small TypeScript reference service that makes policy decisions for agent tool calls. It validates arguments against per-tool JSON Schemas, denies by default, supports a short-lived human approval step, binds an approval to the exact call and argument hash, and appends decision metadata to a local JSONL audit file.

This first public implementation is an authorization gate, not a tool execution proxy. It never invokes an agent tool or forwards a request to one. The integrating application must call the tool only after receiving an allow decision. The approval queue is in-memory and is cleared on restart; there is no Slack, SIEM, MCP, or OpenAI protocol adapter yet.

## Requirements

- Node.js 20 or newer
- npm

## Run locally

    cp .env.example .env
    npm install
    npm run build
    npm start

The service binds to 127.0.0.1:8787 by default. Before starting, replace the placeholder AGENTWARDEN_ADMIN_TOKEN in .env with a unique random value at least 32 characters long. On PowerShell, use Copy-Item .env.example .env. Never commit a real token.

## Authorize a tool call

    curl -sS http://127.0.0.1:8787/v1/tools/search_docs/authorize \
      -H 'content-type: application/json' \
      -d '{"callId":"demo-1","arguments":{"query":"retention policy"}}'

The result is a decision document. AgentWarden does not run search_docs.

## Approval flow

1. Submit a tool call whose policy decision is approve. The response contains an approvalId.
2. A trusted reviewer posts an approve or deny decision to /v1/approvals/{approvalId}/decision with the x-warden-admin-token header.
3. The caller resubmits the same tool name, callId, arguments, and approvalId. The authorization is one-time and expires according to the policy.

The approval map is process memory only. Use a durable queue and authenticated reviewer identity before adapting this reference service for production.

## Policy

policy.example.json shows a default-deny policy with one allow rule, one approval rule, and one deny rule. Schemas are compiled at startup with Ajv. Unknown tool names are denied and audited.

## Deployment boundaries

- Keep the service on loopback unless you configure TLS at a trusted reverse proxy and set AGENTWARDEN_API_TOKEN.
- Bind no public interface without network controls and an API token. Approval decisions also require the separate AGENTWARDEN_ADMIN_TOKEN.
- The JSONL audit log excludes raw arguments and stores a SHA-256 argument digest, tool name, call ID, outcome, and optional reviewer.
- The digest is not anonymization; avoid predictable or sensitive arguments if the log is shared.
- A policy decision is not proof that the downstream tool is safe. The integrating application remains responsible for enforcement.

No license is included. Public visibility does not grant permission to reuse or redistribute this code.
