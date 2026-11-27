import Ajv, { type AnySchema, type ValidateFunction } from "ajv";
import addFormats from "ajv-formats";
import { readFile } from "node:fs/promises";

export type Decision = "allow" | "approve" | "deny";

export interface ToolPolicy {
  description?: string;
  decision?: Decision;
  schema: AnySchema;
}

export interface WardenPolicy {
  version: 1;
  defaultDecision: Decision;
  approvalTtlSeconds: number;
  tools: Record<string, ToolPolicy>;
}

export interface LoadedPolicy {
  document: WardenPolicy;
  validators: Map<string, ValidateFunction>;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isDecision(value: unknown): value is Decision {
  return value === "allow" || value === "approve" || value === "deny";
}

export async function loadPolicy(path: string): Promise<LoadedPolicy> {
  let source: string;
  try {
    source = await readFile(path, "utf8");
  } catch (error) {
    throw new Error("could not read policy file " + path + ": " + (error as Error).message);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(source);
  } catch (error) {
    throw new Error("policy is not valid JSON: " + (error as Error).message);
  }
  if (!isRecord(parsed)) throw new Error("policy must be a JSON object");
  if (parsed.version !== 1) throw new Error("policy version must be 1");
  if (!isDecision(parsed.defaultDecision)) throw new Error("defaultDecision must be allow, approve, or deny");
  if (typeof parsed.approvalTtlSeconds !== "number" || !Number.isInteger(parsed.approvalTtlSeconds) ||
      parsed.approvalTtlSeconds < 30 || parsed.approvalTtlSeconds > 86400) {
    throw new Error("approvalTtlSeconds must be an integer from 30 to 86400");
  }
  if (!isRecord(parsed.tools)) throw new Error("tools must be an object");

  const ajv = new Ajv({ allErrors: true, strict: true });
  addFormats(ajv);
  const tools: Record<string, ToolPolicy> = {};
  const validators = new Map<string, ValidateFunction>();
  for (const [name, candidate] of Object.entries(parsed.tools)) {
    if (!/^[A-Za-z0-9_.-]{1,128}$/.test(name)) throw new Error("invalid tool name: " + name);
    if (!isRecord(candidate) || (candidate.decision !== undefined && !isDecision(candidate.decision)) ||
        !isRecord(candidate.schema)) {
      throw new Error("tool " + name + " must define an optional decision and a JSON Schema object");
    }
    if (candidate.description !== undefined && typeof candidate.description !== "string") {
      throw new Error("tool " + name + " description must be a string");
    }
    let validate: ValidateFunction;
    try {
      validate = ajv.compile(candidate.schema as AnySchema);
    } catch (error) {
      throw new Error("invalid schema for " + name + ": " + (error as Error).message);
    }
    tools[name] = {
      ...(isDecision(candidate.decision) ? { decision: candidate.decision } : {}),
      schema: candidate.schema as AnySchema,
      ...(typeof candidate.description === "string" ? { description: candidate.description } : {}),
    };
    validators.set(name, validate);
  }
  return {
    document: {
      version: 1,
      defaultDecision: parsed.defaultDecision,
      approvalTtlSeconds: parsed.approvalTtlSeconds,
      tools,
    },
    validators,
  };
}
