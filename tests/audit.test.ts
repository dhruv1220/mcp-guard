import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createAuditor, redactArgsForLog } from "../src/gateway/audit.js";

function tmpLog(): string {
  return join(tmpdir(), `mcpguard-audit-${Date.now()}-${Math.random().toString(36).slice(2)}.jsonl`);
}

describe("redactArgsForLog", () => {
  it("redacts explicitly listed keys", () => {
    expect(redactArgsForLog({ token: "abc", path: "/safe/a" }, ["token"])).toEqual({
      token: "[redacted]",
      path: "/safe/a",
    });
  });

  it("redacts values that look like secrets", () => {
    const out = redactArgsForLog(
      { key: "sk_live_abcdefghijklmnop", normal: "hello" },
      []
    );
    expect(out.key).toBe("[redacted]");
    expect(out.normal).toBe("hello");
  });

  it("redacts a PGP private key passed as an argument", () => {
    const out = redactArgsForLog(
      { key: "-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQdGBFZxyz", other: "hello" },
      []
    );
    expect(out.key).toBe("[redacted]");
    expect(out.other).toBe("hello");
  });

  it("redacts issuer-shaped secrets under innocuous keys", () => {
    // Real Stripe keys use underscores (sk_live_…), not hyphens; the
    // same shapes the scanner flags must never reach the audit log.
    const secrets = [
      "sk_live_" + "b".repeat(24),
      "whsec_" + "c".repeat(24),
      "sk-ant-" + "a".repeat(32),
      "sk-" + "a".repeat(48),
      "github_pat_" + "d".repeat(24),
      "npm_" + "e".repeat(36),
      "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
    ];
    for (const secret of secrets) {
      const out = redactArgsForLog({ value: secret, normal: "hello" }, []);
      expect(out.value, secret.slice(0, 12)).toBe("[redacted]");
      expect(out.normal).toBe("hello");
    }
  });

  it("redacts nested secrets", () => {
    const out = redactArgsForLog({ nested: { password: "hunter2-hunter2" } }, []);
    expect(out.nested).toEqual({ password: "[redacted]" });
  });

  it("keeps arrays as arrays, redacting secrets inside them", () => {
    // Real Stripe keys use underscores (sk_live_…), not hyphens —
    // the hyphenated form matches no secret pattern and (correctly)
    // passes through unchanged.
    const out = redactArgsForLog(
      { items: ["alpha", "beta"], keys: ["sk_live_abcdefghijklmnop", "hello"] },
      []
    );
    expect(out.items).toEqual(["alpha", "beta"]);
    expect(out.keys).toEqual(["[redacted]", "hello"]);
  });

  it("keeps arrays nested inside objects intact", () => {
    const out = redactArgsForLog(
      { nested: { tags: ["a", "b"], deep: [{ password: "hunter2-hunter2" }] } },
      []
    );
    expect(out).toEqual({
      nested: { tags: ["a", "b"], deep: [{ password: "[redacted]" }] },
    });
  });

  it("redacts credentialed URLs inside string values", () => {
    const out = redactArgsForLog(
      { url: "https://admin:s3cret@internal/mcp", other: "https://example.com/x" },
      []
    );
    expect(out.url).toBe("https://•••@internal/mcp");
    expect(out.other).toBe("https://example.com/x");
    expect(JSON.stringify(out)).not.toContain("s3cret");
  });

  it("redacts credential query params inside string values", () => {
    // Short trailing token: does not trip the whole-value secret
    // heuristic, so the surgical query-param redaction is what fires.
    const out = redactArgsForLog(
      { url: "https://example.com/mcp?mode=fast&api_key=abc123" },
      []
    );
    expect(out.url).toBe("https://example.com/mcp?mode=fast&api_key=•••");
    expect(JSON.stringify(out)).not.toContain("abc123");
  });

  it("redacts the whole value when a query token is long", () => {
    // The whole-value secret heuristic fires first for long tokens, so
    // the URL is redacted wholesale rather than surgically — still no
    // credential in the output, just less context.
    const out = redactArgsForLog(
      { url: "https://example.com/mcp?api_key=sk-ant-abc123456" },
      []
    );
    expect(out.url).toBe("[redacted]");
    expect(JSON.stringify(out)).not.toContain("sk-ant-abc123456");
  });

  it("redacts credentialed URLs nested in objects", () => {
    const out = redactArgsForLog(
      { opts: { endpoint: "https://user:token123@host/i" } },
      []
    );
    expect(out.opts).toEqual({ endpoint: "https://•••@host/i" });
  });

  it("leaves ordinary values alone", () => {
    const args = { path: "/safe/notes.txt", limit: 10, flag: true };
    expect(redactArgsForLog(args, [])).toEqual(args);
  });
});

describe("createAuditor", () => {
  it("appends JSONL records with a timestamp", () => {
    const path = tmpLog();
    const auditor = createAuditor(path, true);
    auditor.log({
      server: "files",
      tool: "read_file",
      decision: "allow",
      reason: "allowed by policy",
      durationMs: 12,
      resultBytes: 42,
    });
    const [line] = readFileSync(path, "utf-8").trim().split("\n");
    const rec = JSON.parse(line!);
    expect(rec.server).toBe("files");
    expect(rec.tool).toBe("read_file");
    expect(rec.decision).toBe("allow");
    expect(rec.durationMs).toBe(12);
    expect(typeof rec.ts).toBe("string");
  });

  it("omits args when logArgs is false", () => {
    const path = tmpLog();
    const auditor = createAuditor(path, false);
    auditor.log({
      server: "files",
      tool: "read_file",
      decision: "allow",
      reason: "allowed by policy",
      args: { path: "/safe/a" },
    });
    const rec = JSON.parse(readFileSync(path, "utf-8").trim());
    expect(rec.args).toBeUndefined();
  });
});
