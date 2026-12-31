import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { statSync } from "node:fs";
import { checkSpec } from "../fixsafety/check.js";
import { clean } from "../fixsafety/signals.js";
import { summaryLine, toJson } from "../report/format.js";
import { scanSummaryLine, scanToJson } from "../report/scan-format.js";
import { scanProject, type ScanDeps } from "../scan/scan.js";
import type { CheckResult } from "../types.js";
import { VERSION as SAFEHOP_VERSION } from "../version.js";

const GUIDANCE = "Call before installing any npm package. Do not install if verdict is block; ask the user if warn or unknown.";
/** npm caps package names at 214 characters; versions and ranges get the same room. */
const NAME = z.string().min(1).max(214);
const VERSION = z.string().min(1).max(214);
const MAX_PACKAGES = 50;

function report(results: CheckResult[]) {
  return { content: [{ type: "text" as const, text: `${summaryLine(results)}\n${toJson(results)}` }] };
}

export function createServer(deps: ScanDeps): McpServer {
  const server = new McpServer({ name: "safehop", version: SAFEHOP_VERSION });

  server.registerTool(
    "check_package",
    {
      title: "Check an npm package before installing",
      description: `${GUIDANCE} Checks one package (optionally a version or range) for malware, advisories, and account-takeover signs such as dropped provenance, a new publisher or a new install script.`,
      inputSchema: { name: NAME, version: VERSION.optional() },
      annotations: { readOnlyHint: true, openWorldHint: true },
    },
    async ({ name, version }) => report([await checkSpec(version ? `${name}@${version}` : name, deps)]),
  );

  server.registerTool(
    "check_install_plan",
    {
      title: "Check every package an install would add",
      description: `${GUIDANCE} Checks a list of package specs such as "axios@1.7.2"; the first line gives the worst verdict.`,
      inputSchema: { packages: z.array(NAME).min(1).max(MAX_PACKAGES) },
      annotations: { readOnlyHint: true, openWorldHint: true },
    },
    async ({ packages }) => report(await Promise.all(packages.map((p) => checkSpec(p, deps)))),
  );

  server.registerTool(
    "scan_project",
    {
      title: "Rank the vulnerabilities that matter in a project",
      description:
        "Reads the project's package-lock.json or pnpm-lock.yaml, looks up every package in OSV, and returns the top 3 findings (plus every malware and exploited one) with a fix version and whether that fix is safe to install. The first line summarises.",
      inputSchema: { path: z.string().min(1).max(4096) },
      annotations: { readOnlyHint: true, openWorldHint: true },
    },
    async ({ path }) => {
      const unknown = (message: string) => ({ content: [{ type: "text" as const, text: `UNKNOWN  ${clean(message)}` }] });
      let isDir = false;
      try {
        isDir = statSync(path).isDirectory();
      } catch {
        // missing or unreadable: reported below
      }
      if (!isDir) return unknown(`${path} is not a directory`);
      try {
        const r = await scanProject(path, deps);
        return { content: [{ type: "text" as const, text: `${scanSummaryLine(r)}\n${scanToJson(r)}` }] };
      } catch (e) {
        return unknown(e instanceof Error ? e.message : String(e));
      }
    },
  );

  return server;
}
