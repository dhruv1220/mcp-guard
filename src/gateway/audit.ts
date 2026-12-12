import { appendFileSync } from "node:fs";
import { redactUrlsInText } from "../scanner/checks.js";

/**
 * Append-only JSONL audit log for the gateway.
 * Every `tools/call` the proxy sees is recorded with its policy
 * decision; argument values are redacted (explicit redactArgs plus
 * anything that looks like a secret).
 */

export interface AuditRecord {
  ts: string;
  server: string;
  tool: string;
  decision: "allow" | "deny";
  reason: string;
  /** Redacted arguments (omitted when logArgs is false). */
  args?: Record<string, unknown>;
  /** Round-trip time in ms for allowed calls. */
  durationMs?: number;
  /** Byte size of the tool result for allowed calls. */
  resultBytes?: number;
  /** Injection patterns flagged in the tool result (screening is flag-only). */
  injectionFlags?: string[];
  /** Budget trip notice when this call's result tripped the circuit. */
  budgetTrip?: string;
}

// Keep in parity with the scanner's SECRET_PATTERNS: anything
// `mcpguard scan` flags in a config must also be redacted when it
// shows up in a tool call, or the audit log becomes the leak.
const SECRET_VALUE = new RegExp(
  [
    // Stripe keys use underscores (sk_live_…); a hyphenated pattern
    // here previously matched nothing Stripe actually issues.
    "[rs]k_(live|test)_[A-Za-z0-9]{16,}",
    "whsec_[A-Za-z0-9]{16,}",
    "sk-(ant|proj)-[A-Za-z0-9-_]{16,}",
    "sk-[A-Za-z0-9]{32,}",
    "xox[baprs]-[A-Za-z0-9-]{8,}",
    "(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}",
    "github_pat_[A-Za-z0-9_]{20,}",
    "AKIA[0-9A-Z]{16}",
    "AIza[0-9A-Za-z_-]{16,}",
    "npm_[A-Za-z0-9]{36}",
    "eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}",
    "-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----",
    "(api[_-]?key|secret|token|password)\\s*[:=]\\s*\\S{8,}",
  ].join("|"),
  // Case-insensitive: the key-name heuristic ("api_key", "SECRET", ...) needs it.
  "i"
);

/** Argument names that almost always hold secrets, regardless of value. */
const SENSITIVE_KEY = /(api[_-]?key|secret|token|passwd|password|pwd|credential|auth)/i;

function looksSecret(value: string): boolean {
  return SECRET_VALUE.test(value);
}

/**
 * Redact one argument value. Arrays map element-wise so they stay
 * arrays in the log — the old code fed them through the object path,
 * which collapsed `["a", "b"]` into `{"0": "a", "1": "b"}`.
 */
function redactValue(value: unknown, redactKeys: string[]): unknown {
  if (typeof value === "string") {
    if (looksSecret(value)) return "[redacted]";
    // A plain string can still carry credentials inside a URL
    // (userinfo or a sensitive query param). Redact those in place;
    // clean URLs and plain text pass through byte-identical. This is
    // the same redactor the approval prompt displays, so the operator
    // never sees a credential on the terminal either.
    return redactUrlsInText(value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => {
      try {
        return redactValue(item, redactKeys);
      } catch {
        return "[unserializable]";
      }
    });
  }
  if (value !== null && typeof value === "object") {
    try {
      return redactArgsForLog(value as Record<string, unknown>, redactKeys);
    } catch {
      return "[unserializable]";
    }
  }
  return value;
}

/** Redact sensitive argument values; never throws. */
export function redactArgsForLog(
  args: Record<string, unknown>,
  redactKeys: string[]
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(args)) {
    if (redactKeys.includes(k) || SENSITIVE_KEY.test(k)) {
      out[k] = "[redacted]";
    } else {
      out[k] = redactValue(v, redactKeys);
    }
  }
  return out;
}

export interface Auditor {
  log(record: Omit<AuditRecord, "ts">): void;
}

export function createAuditor(logPath: string, logArgs: boolean): Auditor {
  return {
    log(record) {
      const full: AuditRecord = { ts: new Date().toISOString(), ...record };
      if (!logArgs) delete full.args;
      try {
        appendFileSync(logPath, JSON.stringify(full) + "\n");
      } catch {
        // Audit logging must never break the proxied session.
      }
    },
  };
}
