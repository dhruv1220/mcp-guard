import { readFileSync } from "node:fs";
import type { McpServerDef, Transport } from "./scanner/types.js";

export class ConfigError extends Error {}

/**
 * Load an MCP client config file and normalize every server entry.
 *
 * Supports the common `mcpServers` shapes (Claude Desktop, Cursor,
 * Claude Code JSON export):
 *
 *   { "mcpServers": { "name": { "command": ..., "args": [...], "env": {...} } } }
 *   { "mcpServers": { "name": { "url": "https://...", "headers": {...} } } }
 *
 * A bare `{ "name": {...} }` map is also accepted.
 */
export function loadConfig(path: string): McpServerDef[] {
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(path, "utf-8"));
  } catch (err) {
    throw new ConfigError(
      `could not read config at ${path}: ${(err as Error).message}`
    );
  }
  if (typeof raw !== "object" || raw === null) {
    throw new ConfigError(`config at ${path} is not a JSON object`);
  }
  const obj = raw as Record<string, unknown>;
  const serversBlock =
    obj["mcpServers"] && typeof obj["mcpServers"] === "object"
      ? (obj["mcpServers"] as Record<string, unknown>)
      : obj;

  const servers: McpServerDef[] = [];
  for (const [name, def] of Object.entries(serversBlock)) {
    if (typeof def !== "object" || def === null) continue;
    servers.push(normalizeServer(name, def as Record<string, unknown>));
  }
  if (servers.length === 0) {
    throw new ConfigError(`no MCP server entries found in ${path}`);
  }
  return servers;
}

/** String-valued record (`env`/`headers`) from raw config, {} when absent. */
function stringRecord(value: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  if (value && typeof value === "object" && !Array.isArray(value)) {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = String(v);
    }
  }
  return out;
}

function normalizeServer(name: string, raw: Record<string, unknown>): McpServerDef {
  const explicit = typeof raw["type"] === "string" ? raw["type"] : undefined;
  // Carry env AND headers on both transports. Clients accept either
  // block on either shape (env on a remote entry, headers on a stdio
  // entry), and the hardcoded-secret check scans both — dropping the
  // "wrong transport" block here made those secrets invisible to the
  // scanner, a blind spot in exactly the file being audited.
  const env = stringRecord(raw["env"]);
  const headers = stringRecord(raw["headers"]);

  if (typeof raw["url"] === "string" || explicit === "http" || explicit === "sse" || explicit === "streamable") {
    const url = typeof raw["url"] === "string" ? raw["url"] : "";
    let transport: Transport = "http";
    if (explicit === "sse" || explicit === "http" || explicit === "streamable") {
      transport = explicit;
    } else if (/\/sse(\?|$)/i.test(url)) {
      transport = "sse";
    } else if (/\/mcp(\?|$)/i.test(url)) {
      transport = "streamable";
    }
    return { name, transport, url, headers, env };
  }

  return {
    name,
    transport: "stdio",
    command: typeof raw["command"] === "string" ? raw["command"] : "",
    args: Array.isArray(raw["args"]) ? raw["args"].map(String) : [],
    env,
    headers,
  };
}
