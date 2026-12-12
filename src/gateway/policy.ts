import { readFileSync } from "node:fs";
import type { BudgetLimits } from "./budgets.js";

/**
 * Policy engine for the mcp-guard gateway.
 *
 * A policy decides, per MCP server and tool, whether a `tools/call`
 * is allowed — and constrains the arguments it may carry.
 *
 * Policy file (JSON):
 * {
 *   "version": 1,
 *   "defaultAction": "deny",
 *   "auditLog": "./mcpguard-audit.jsonl",
 *   "logArgs": true,
 *   "servers": {
 *     "files": {
 *       "defaultAction": "deny",
 *       "tools": {
 *         "read_file": {
 *           "action": "allow",
 *           "args": { "path": { "pattern": "^/safe/" } },
 *           "redactArgs": ["token"]
 *         },
 *         "delete_file": "deny",
 *         "*": "deny"
 *       }
 *     }
 *   }
 * }
 */

export type PolicyAction = "allow" | "deny" | "approval";

export interface ArgConstraint {
  /** Regex the stringified value must match. */
  pattern?: string;
  /** Allowed values. */
  enum?: Array<string | number | boolean>;
  /** Max length of the stringified value. */
  maxLength?: number;
  /** Fail when the argument is missing. */
  required?: boolean;
}

export interface ToolRule {
  action: PolicyAction;
  args?: Record<string, ArgConstraint>;
  /** Argument names to redact in the audit log. */
  redactArgs?: string[];
}

export type ToolPolicyEntry = ToolRule | PolicyAction;

export interface ServerPolicy {
  /** Fallback for tools not listed; defaults to the root defaultAction. */
  defaultAction?: PolicyAction;
  tools?: Record<string, ToolPolicyEntry>;
}

export interface GatewayPolicy {
  version: 1;
  defaultAction: PolicyAction;
  /** Where the JSONL audit log goes. Default: ./mcpguard-audit.jsonl */
  auditLog?: string;
  /** Include (redacted) arguments in the audit log. Default: true. */
  logArgs?: boolean;
  /** Screen tool output for prompt-injection tells (flag-only). Default: true. */
  screenOutput?: boolean;
  /** Session budgets: maxCalls, maxResultBytes, maxSessionMs. */
  budgets?: BudgetLimits;
  servers?: Record<string, ServerPolicy>;
}

export interface Decision {
  action: "allow" | "deny";
  reason: string;
  redactArgs: string[];
  /**
   * True when the rule wanted interactive operator approval. The action is
   * still "deny" (fail-closed); the gateway may prompt the operator instead
   * when running with --interactive.
   */
  approvalRequired?: boolean;
}

export class PolicyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PolicyError";
  }
}

const ACTIONS: PolicyAction[] = ["allow", "deny", "approval"];

function assertAction(value: unknown, where: string): asserts value is PolicyAction {
  if (typeof value !== "string" || !ACTIONS.includes(value as PolicyAction)) {
    throw new PolicyError(`${where}: action must be one of ${ACTIONS.join(", ")}`);
  }
}

/** Load and minimally validate a policy file. Throws PolicyError. */
export function loadPolicy(path: string): GatewayPolicy {
  let raw: string;
  try {
    raw = readFileSync(path, "utf-8");
  } catch {
    throw new PolicyError(`cannot read policy file: ${path}`);
  }
  let data: unknown;
  try {
    data = JSON.parse(raw);
  } catch {
    throw new PolicyError(`policy file is not valid JSON: ${path}`);
  }
  if (typeof data !== "object" || data === null) {
    throw new PolicyError(`policy file must contain a JSON object: ${path}`);
  }
  const p = data as Record<string, unknown>;
  if (p["version"] !== 1) throw new PolicyError(`unsupported policy version (want 1): ${path}`);
  assertAction(p["defaultAction"], "defaultAction");
  if (p["screenOutput"] !== undefined && typeof p["screenOutput"] !== "boolean") {
    throw new PolicyError(`screenOutput must be a boolean: ${path}`);
  }
  if (p["budgets"] !== undefined) {
    const b = p["budgets"];
    if (typeof b !== "object" || b === null) {
      throw new PolicyError(`budgets must be an object: ${path}`);
    }
    for (const [key, value] of Object.entries(b as Record<string, unknown>)) {
      if (!["maxCalls", "maxResultBytes", "maxSessionMs"].includes(key)) {
        throw new PolicyError(`budgets: unknown budget "${key}": ${path}`);
      }
      if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
        throw new PolicyError(`budgets: "${key}" must be a positive number: ${path}`);
      }
    }
  }
  if (p["servers"] !== undefined) validateServers(p["servers"], path);
  return data as GatewayPolicy;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Validate every action named under `servers` at load time. An
 * unrecognised action must never reach decide(): a typo'd per-server
 * default ("block" for "deny") previously fell through decide()'s
 * deny/approval checks and ALLOWED every unlisted tool — the policy
 * failed open exactly where the operator meant to close it. A typo'd
 * tool action likewise only surfaced as a throw mid-call. Reject the
 * whole file up front, naming the offending server/tool.
 */
function validateServers(servers: unknown, path: string): void {
  if (!isRecord(servers)) {
    throw new PolicyError(`servers must be an object: ${path}`);
  }
  for (const [serverName, server] of Object.entries(servers)) {
    if (!isRecord(server)) {
      throw new PolicyError(`servers.${serverName} must be an object: ${path}`);
    }
    if (server["defaultAction"] !== undefined) {
      assertAction(server["defaultAction"], `servers.${serverName}.defaultAction`);
    }
    if (server["tools"] === undefined) continue;
    if (!isRecord(server["tools"])) {
      throw new PolicyError(`servers.${serverName}.tools must be an object: ${path}`);
    }
    for (const [toolName, entry] of Object.entries(server["tools"])) {
      const where = `servers.${serverName}.tools.${toolName}`;
      if (typeof entry === "string") {
        assertAction(entry, where);
      } else if (isRecord(entry)) {
        assertAction(entry["action"], `${where}.action`);
      } else {
        throw new PolicyError(
          `${where}: tool entry must be an action or a rule object: ${path}`
        );
      }
    }
  }
}

function normalizeEntry(entry: ToolPolicyEntry | undefined): ToolRule | undefined {
  if (entry === undefined) return undefined;
  if (typeof entry === "string") {
    assertAction(entry, "tool entry");
    return { action: entry };
  }
  if (!isRecord(entry)) {
    throw new PolicyError("tool entry must be an action or a rule object");
  }
  assertAction(entry.action, "tool entry");
  return entry;
}

function checkArgs(
  rule: ToolRule,
  args: Record<string, unknown>
): { ok: true } | { ok: false; reason: string } {
  if (!rule.args) return { ok: true };
  for (const [name, c] of Object.entries(rule.args)) {
    const value = args[name];
    if (value === undefined || value === null) {
      if (c.required) return { ok: false, reason: `argument "${name}" is required` };
      continue;
    }
    const str = typeof value === "string" ? value : JSON.stringify(value);
    if (c.pattern !== undefined) {
      let re: RegExp;
      try {
        re = new RegExp(c.pattern);
      } catch {
        return { ok: false, reason: `invalid pattern for argument "${name}"` };
      }
      if (!re.test(str)) {
        return { ok: false, reason: `argument "${name}" violates allowed pattern` };
      }
    }
    if (c.enum !== undefined && !c.enum.some((v) => v === value)) {
      return { ok: false, reason: `argument "${name}" is not an allowed value` };
    }
    if (c.maxLength !== undefined && str.length > c.maxLength) {
      return {
        ok: false,
        reason: `argument "${name}" exceeds max length ${c.maxLength}`,
      };
    }
  }
  return { ok: true };
}

/**
 * Decide whether `tool` may be called on `server` with `args`.
 * Deny always wins; unknown tools fall back to defaultAction.
 */
export function decide(
  policy: GatewayPolicy,
  server: string,
  tool: string,
  args: unknown
): Decision {
  const serverPolicy = policy.servers?.[server];
  // Presence, not nullishness: an explicit null/malformed entry is a
  // broken rule to fail closed on below, not an absent entry that
  // falls back to the wildcard or the default.
  const tools = serverPolicy?.tools;
  const entry =
    tools && tool in tools ? tools[tool] : tools && "*" in tools ? tools["*"] : undefined;
  // Fail closed on a malformed rule: loadPolicy rejects these up
  // front, but a programmatically built policy must not throw (or
  // worse, allow) when the gateway asks about a call.
  let rule: ToolRule | undefined;
  try {
    rule = normalizeEntry(entry);
  } catch {
    return {
      action: "deny",
      reason: `tool "${tool}" has an invalid policy entry (denied)`,
      redactArgs: [],
    };
  }
  const action: PolicyAction =
    rule?.action ?? serverPolicy?.defaultAction ?? policy.defaultAction;

  // Only an explicit "allow" allows. Any other value — a typo'd
  // default that slipped past validation, a future action this build
  // does not know — denies, never falls through to allow.
  if (action !== "allow" && action !== "approval") {
    return {
      action: "deny",
      reason:
        action === "deny"
          ? `tool "${tool}" is denied by policy`
          : `tool "${tool}" has an unrecognised policy action (denied)`,
      redactArgs: rule?.redactArgs ?? [],
    };
  }
  // Argument constraints apply to approval-gated tools too: a call that
  // violates its own rule's constraints is denied outright and never
  // reaches the operator — approval authorizes the call, it does not
  // waive the policy's constraints on it.
  const argMap =
    typeof args === "object" && args !== null ? (args as Record<string, unknown>) : {};
  const checked = rule ? checkArgs(rule, argMap) : { ok: true as const };
  if (!checked.ok) {
    return { action: "deny", reason: checked.reason, redactArgs: rule?.redactArgs ?? [] };
  }
  if (action === "approval") {
    return {
      action: "deny",
      reason: `tool "${tool}" requires approval (non-interactive gateway denies)`,
      redactArgs: rule?.redactArgs ?? [],
      approvalRequired: true,
    };
  }
  return { action: "allow", reason: "allowed by policy", redactArgs: rule?.redactArgs ?? [] };
}
