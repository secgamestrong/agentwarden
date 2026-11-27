import { createHash } from "node:crypto";
import { mkdir, open } from "node:fs/promises";
import { dirname } from "node:path";

export interface AuditEvent {
  at: string;
  callId: string;
  tool: string;
  decision: "allow" | "approve" | "deny";
  reason: string;
  argumentsSha256: string;
  approvalId?: string;
  reviewer?: string;
}

function canonical(value: unknown, depth = 0): string {
  if (depth > 64) throw new Error("arguments exceed the canonicalization depth limit");
  if (Array.isArray(value)) return "[" + value.map((item) => canonical(item, depth + 1)).join(",") + "]";
  if (value !== null && typeof value === "object") {
    const record = value as Record<string, unknown>;
    return "{" + Object.keys(record).sort()
      .map((key) => JSON.stringify(key) + ":" + canonical(record[key], depth + 1)).join(",") + "}";
  }
  const encoded = JSON.stringify(value);
  if (encoded === undefined) throw new Error("arguments contain a value that cannot be serialized");
  return encoded;
}

export function argumentsDigest(value: unknown): string {
  return createHash("sha256").update(canonical(value)).digest("hex");
}

export async function appendAudit(path: string, event: AuditEvent): Promise<void> {
  await mkdir(dirname(path), { recursive: true });
  const file = await open(path, "a", 0o600);
  try {
    await file.appendFile(JSON.stringify(event) + "\n", "utf8");
  } finally {
    await file.close();
  }
}
