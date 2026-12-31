import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { afterEach, describe, expect, it } from "vitest";
import { noCache } from "../src/intel/cache.js";
import { replayFetchJson } from "../src/intel/http.js";
import { createServer } from "../src/mcp/server.js";

const deps = { fetchJson: replayFetchJson("fixtures"), now: new Date("2026-12-28T12:00:00Z"), cache: noCache };
let close: (() => Promise<void>) | undefined;

async function connect() {
  const server = createServer(deps);
  const client = new Client({ name: "test", version: "0.0.0" });
  const [a, b] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(a), client.connect(b)]);
  close = async () => {
    await client.close();
    await server.close();
  };
  return client;
}

const text = (r: Awaited<ReturnType<Client["callTool"]>>) => (r.content as { type: string; text: string }[])[0]?.text ?? "";

afterEach(async () => {
  await close?.();
  close = undefined;
});

describe("MCP server", () => {
  it("lists both tools with install guidance", async () => {
    const { tools } = await (await connect()).listTools();
    expect(tools.map((t) => t.name).sort()).toEqual(["check_install_plan", "check_package", "scan_project"]);
    for (const t of tools.filter((x) => x.name !== "scan_project")) expect(t.description).toContain("Do not install if verdict is block");
  });

  it("check_package blocks the poisoned demo and explains why", async () => {
    const r = await (await connect()).callTool({ name: "check_package", arguments: { name: "safehop-demo-axioslike" } });
    expect(text(r)).toMatch(/^BLOCK/);
    expect(text(r)).toContain("provenance-dropped");
  });

  it("check_package accepts a separate version", async () => {
    const r = await (await connect()).callTool({ name: "check_package", arguments: { name: "left-pad", version: "1.3.0" } });
    expect(text(r)).toContain('"version": "1.3.0"');
  });

  it("check_install_plan reports the worst verdict first", async () => {
    const r = await (await connect()).callTool({ name: "check_install_plan", arguments: { packages: ["safehop-demo-clean", "safehop-demo-axioslike"] } });
    expect(text(r)).toMatch(/^BLOCK {2}2 packages/);
  });

  it("answers unknown, not an error, when no version matches", async () => {
    const r = await (await connect()).callTool({ name: "check_package", arguments: { name: "left-pad", version: "99.0.0" } });
    expect(r.isError).toBeFalsy();
    expect(text(r)).toMatch(/^UNKNOWN/);
  });

  it("rejects oversized input", async () => {
    const client = await connect();
    const big = await client.callTool({ name: "check_install_plan", arguments: { packages: Array.from({ length: 51 }, (_, i) => `p${i}`) } });
    expect(big.isError).toBe(true);
    const long = await client.callTool({ name: "check_package", arguments: { name: "a".repeat(300) } });
    expect(long.isError).toBe(true);
  });

  it("scan_project returns a summary line and JSON", async () => {
    const r = await (await connect()).callTool({ name: "scan_project", arguments: { path: "test/projects/small" } });
    const [first, ...rest] = text(r).split("\n");
    expect(first).toBe("2 THAT MATTER  3 packages, 7 advisories: flatmap-stream@0.1.1 (malware), lodash@4.17.20 (high)");
    expect(JSON.parse(rest.join("\n")).findings).toHaveLength(2);
  });

  it("scan_project marks a finding the project does not use", async () => {
    const dir = mkdtempSync(join(tmpdir(), "safehop-mcp-reach-"));
    try {
      writeFileSync(join(dir, "package-lock.json"), readFileSync("test/projects/small/package-lock.json"));
      writeFileSync(join(dir, "index.js"), 'require("left-pad");\n');
      const r = await (await connect()).callTool({ name: "scan_project", arguments: { path: dir } });
      expect(text(r).split("\n")[0]).toContain("lodash@4.17.20 (high, not used)");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("scan_project answers UNKNOWN for a path that is not a directory", async () => {
    const client = await connect();
    const file = await client.callTool({ name: "scan_project", arguments: { path: "package.json" } });
    expect(text(file)).toMatch(/^UNKNOWN  package\.json is not a directory/);
    const two = await client.callTool({ name: "scan_project", arguments: { path: "test/projects/two-locks" } });
    expect(text(two)).toMatch(/^UNKNOWN  found package-lock\.json and pnpm-lock\.yaml/);
  });
});
