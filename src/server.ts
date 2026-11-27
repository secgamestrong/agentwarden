import "dotenv/config";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { randomUUID, timingSafeEqual } from "node:crypto";
import { isIP } from "node:net";
import { argumentsDigest, appendAudit } from "./audit.js";
import { loadPolicy, type Decision } from "./policy.js";

const maxBodyBytes = 1024 * 1024;
const host = process.env.WARDEN_HOST ?? "127.0.0.1";
const port = Number(process.env.WARDEN_PORT ?? "8787");
const policyPath = process.env.WARDEN_POLICY ?? "./policy.example.json";
const auditPath = process.env.WARDEN_AUDIT ?? "./agentwarden-audit.jsonl";
const apiToken = process.env.AGENTWARDEN_API_TOKEN ?? "";
const adminToken = process.env.AGENTWARDEN_ADMIN_TOKEN ?? "";

interface Approval {
  id: string;
  tool: string;
  callId: string;
  argumentsSha256: string;
  expiresAt: number;
  decision: "pending" | "approved" | "denied";
  reviewer?: string;
  reason?: string;
}

class RequestError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
  }
}

function loopback(value: string): boolean {
  return value === "localhost" || value === "::1" || (isIP(value) === 4 && value.startsWith("127."));
}

function constantTimeEqual(expected: string, actual: string): boolean {
  const left = Buffer.from(expected);
  const right = Buffer.from(actual);
  return left.length === right.length && timingSafeEqual(left, right);
}

function bearer(request: IncomingMessage): string {
  const value = request.headers.authorization ?? "";
  return value.startsWith("Bearer ") ? value.slice(7) : "";
}

function send(response: ServerResponse, status: number, body: unknown): void {
  const serialized = JSON.stringify(body);
  response.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(serialized),
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
  });
  response.end(serialized);
}

async function readJson(request: IncomingMessage): Promise<unknown> {
  const parts: Buffer[] = [];
  let length = 0;
  for await (const chunk of request) {
    const part = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    length += part.length;
    if (length > maxBodyBytes) throw new RequestError(413, "request body exceeds 1 MiB");
    parts.push(part);
  }
  let decoded: unknown;
  try {
    decoded = JSON.parse(Buffer.concat(parts).toString("utf8")) as unknown;
  } catch {
    throw new RequestError(400, "request body is not valid JSON");
  }
  if (decoded === null || typeof decoded !== "object" || Array.isArray(decoded)) {
    throw new RequestError(400, "request body must be a JSON object");
  }
  return decoded;
}

function record(value: unknown): Record<string, unknown> | undefined {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? value as Record<string, unknown> : undefined;
}

async function main(): Promise<void> {
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("WARDEN_PORT must be 1 through 65535");
  if (apiToken.length > 0 && apiToken.length < 32) throw new Error("AGENTWARDEN_API_TOKEN must be at least 32 characters");
  if (adminToken.length < 32 || adminToken.includes("replace-with")) {
    throw new Error("set AGENTWARDEN_ADMIN_TOKEN to a unique value of at least 32 characters");
  }
  if (!loopback(host) && apiToken.length < 32) {
    throw new Error("non-loopback bind requires AGENTWARDEN_API_TOKEN");
  }

  const policy = await loadPolicy(policyPath);
  const approvals = new Map<string, Approval>();
  const server = createServer((request, response) => {
    void handle(request, response, policy, approvals).catch((error: unknown) => {
      if (error instanceof RequestError) {
        send(response, error.status, { error: error.message });
        return;
      }
      console.error("request failed:", error instanceof Error ? error.message : "unknown error");
      send(response, 500, { error: "internal server error" });
    });
  });
  server.on("error", (error) => {
    console.error("AgentWarden server error:", error.message);
    process.exitCode = 1;
  });
  server.listen(port, host, () => {
    console.log("AgentWarden authorizer listening on http://" + host + ":" + port);
    console.log("loaded " + Object.keys(policy.document.tools).length + " tool policies");
  });
}

async function handle(
  request: IncomingMessage,
  response: ServerResponse,
  policy: Awaited<ReturnType<typeof loadPolicy>>,
  approvals: Map<string, Approval>,
): Promise<void> {
  const url = new URL(request.url ?? "/", "http://localhost");
  if (request.method === "GET" && url.pathname === "/healthz") {
    send(response, 200, { status: "ok" });
    return;
  }
  if (apiToken && !constantTimeEqual(apiToken, bearer(request))) {
    send(response, 401, { error: "unauthorized" });
    return;
  }

  const toolMatch = /^\/v1\/tools\/([A-Za-z0-9_.-]{1,128})\/authorize$/.exec(url.pathname);
  if (request.method === "POST" && toolMatch) {
    await authorize(toolMatch[1]!, request, response, policy, approvals);
    return;
  }
  const approvalMatch = /^\/v1\/approvals\/([0-9a-f-]{36})\/decision$/.exec(url.pathname);
  if (request.method === "POST" && approvalMatch) {
    if (!constantTimeEqual(adminToken, request.headers["x-warden-admin-token"]?.toString() ?? "")) {
      send(response, 403, { error: "administrator authorization required" });
      return;
    }
    await decide(approvalMatch[1]!, request, response, approvals);
    return;
  }
  send(response, 404, { error: "route not found" });
}

async function authorize(
  name: string,
  request: IncomingMessage,
  response: ServerResponse,
  loaded: Awaited<ReturnType<typeof loadPolicy>>,
  approvals: Map<string, Approval>,
): Promise<void> {
  const body = record(await readJson(request));
  const callId = body?.callId;
  const args = body?.arguments;
  const approvalId = body?.approvalId;
  if (typeof callId !== "string" || !/^[A-Za-z0-9_.:-]{1,128}$/.test(callId)) {
    send(response, 400, { error: "callId must be 1-128 safe characters" });
    return;
  }
  if (record(args) === undefined) {
    send(response, 400, { error: "arguments must be a JSON object" });
    return;
  }
  const digest = argumentsDigest(args);
  const tool = loaded.document.tools[name];
  const validator = loaded.validators.get(name);
  if (!tool || !validator) {
    await appendAudit(auditPath, { at: new Date().toISOString(), callId, tool: name, decision: "deny",
      reason: "unknown tool", argumentsSha256: digest });
    send(response, 403, { decision: "deny", reason: "unknown tool" });
    return;
  }
  if (!validator(args)) {
    await appendAudit(auditPath, { at: new Date().toISOString(), callId, tool: name, decision: "deny",
      reason: "arguments failed schema validation", argumentsSha256: digest });
    send(response, 422, {
      decision: "deny",
      reason: "arguments failed schema validation",
      errors: validator.errors?.map((error) => ({ path: error.instancePath, keyword: error.keyword })),
    });
    return;
  }

  for (const [id, approval] of approvals) {
    if (approval.expiresAt <= Date.now()) approvals.delete(id);
  }
  const configured: Decision = tool.decision ?? loaded.document.defaultDecision;
  if (configured === "deny") {
    await appendAudit(auditPath, { at: new Date().toISOString(), callId, tool: name, decision: "deny",
      reason: "blocked by policy", argumentsSha256: digest });
    send(response, 403, { decision: "deny", reason: "blocked by policy" });
    return;
  }
  if (configured === "allow") {
    await appendAudit(auditPath, { at: new Date().toISOString(), callId, tool: name, decision: "allow",
      reason: "allowed by policy", argumentsSha256: digest });
    send(response, 200, { decision: "allow", callId, tool: name });
    return;
  }

  if (typeof approvalId === "string") {
    const approved = approvals.get(approvalId);
    if (!approved || approved.expiresAt <= Date.now() || approved.decision !== "approved" ||
        approved.tool !== name || approved.callId !== callId || approved.argumentsSha256 !== digest) {
      send(response, 403, { decision: "deny", reason: "approval is missing, expired, denied, or does not match this call" });
      return;
    }
    approvals.delete(approvalId);
    await appendAudit(auditPath, { at: new Date().toISOString(), callId, tool: name, decision: "allow",
      reason: "approved one-time authorization", argumentsSha256: digest, approvalId,
      ...(approved.reviewer ? { reviewer: approved.reviewer } : {}) });
    send(response, 200, { decision: "allow", callId, tool: name, approvalId });
    return;
  }

  const existing = [...approvals.values()].find((item) =>
    item.tool === name && item.callId === callId && item.argumentsSha256 === digest && item.decision === "pending");
  if (existing) {
    send(response, 202, {
      decision: "approve",
      approvalId: existing.id,
      expiresAt: new Date(existing.expiresAt).toISOString(),
    });
    return;
  }
  if (approvals.size >= 10000) {
    send(response, 503, { error: "approval capacity reached" });
    return;
  }
  const id = randomUUID();
  const pending: Approval = {
    id, tool: name, callId, argumentsSha256: digest,
    expiresAt: Date.now() + loaded.document.approvalTtlSeconds * 1000,
    decision: "pending",
  };
  approvals.set(id, pending);
    await appendAudit(auditPath, { at: new Date().toISOString(), callId, tool: name, decision: "approve",
      reason: "awaiting human approval", argumentsSha256: digest, approvalId: id });
  send(response, 202, { decision: "approve", approvalId: id, expiresAt: new Date(pending.expiresAt).toISOString() });
}

async function decide(
  id: string,
  request: IncomingMessage,
  response: ServerResponse,
  approvals: Map<string, Approval>,
): Promise<void> {
  const approval = approvals.get(id);
  if (!approval || approval.expiresAt <= Date.now() || approval.decision !== "pending") {
    send(response, 404, { error: "pending approval not found or expired" });
    return;
  }
  const body = record(await readJson(request));
  const decision = body?.decision;
  const reviewer = body?.reviewer;
  const reason = body?.reason;
  if (decision !== "approve" && decision !== "deny") {
    send(response, 400, { error: "decision must be approve or deny" });
    return;
  }
  if (typeof reviewer !== "string" || reviewer.trim().length < 1 || reviewer.length > 128) {
    send(response, 400, { error: "reviewer must be 1-128 characters" });
    return;
  }
  if (reason !== undefined && (typeof reason !== "string" || reason.length > 500)) {
    send(response, 400, { error: "reason must be at most 500 characters" });
    return;
  }
  approval.decision = decision === "approve" ? "approved" : "denied";
  approval.reviewer = reviewer.trim();
  approval.reason = typeof reason === "string" ? reason : "";
  await appendAudit(auditPath, {
    at: new Date().toISOString(), callId: approval.callId, tool: approval.tool,
    decision: approval.decision === "approved" ? "allow" : "deny",
    reason: approval.reason || ("approval " + approval.decision), argumentsSha256: approval.argumentsSha256,
    approvalId: id, ...(approval.reviewer ? { reviewer: approval.reviewer } : {}),
  });
  send(response, 200, { approvalId: id, decision: approval.decision, expiresAt: new Date(approval.expiresAt).toISOString() });
}

void main().catch((error: unknown) => {
  console.error("AgentWarden startup failed: " + (error instanceof Error ? error.message : "unknown error"));
  process.exitCode = 1;
});
