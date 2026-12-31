import { readFileSync, writeFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { checkPackage, UsageError } from "./fixsafety/check.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { hookFailure, runClaudeHook } from "./hook/claude.js";
import { createServer } from "./mcp/server.js";
import { defaultCacheDir, diskCache, noCache } from "./intel/cache.js";
import { realFetchJson, replayFetchJson } from "./intel/http.js";
import { LockfileError } from "./lockfile/types.js";
import { scanToJson, scanToTerminal } from "./report/scan-format.js";
import { scanToSarif } from "./report/sarif.js";
import { scanExitCode, scanProject, type ScanDeps } from "./scan/scan.js";
import { toJson, toTerminal, worstVerdict } from "./report/format.js";

export interface Io {
  out: (s: string) => void;
  err: (s: string) => void;
  readStdin?: () => Promise<string>;
}

type Env = Record<string, string | undefined>;

const USAGE = `usage:
  safehop check <package[@version]>... [--json] [--strict]
  safehop scan [dir] [--lockfile <path>] [--json] [--sarif <file>] [--all] [--strict]
  safehop hook claude      (Claude Code PreToolUse hook, reads JSON on stdin)
  safehop mcp              (MCP server on stdio)
exit codes:
  check: 0 ok/warn, 1 block (or warn with --strict), 2 unknown or usage error
  scan:  0 no malware or exploited finding, 1 malware/KEV finding (or any finding with --strict), 2 could not scan
`;

export function depsFromEnv(env: Env): ScanDeps {
  const now = env.SAFEHOP_NOW ? new Date(env.SAFEHOP_NOW) : new Date();
  if (Number.isNaN(now.getTime())) throw new UsageError("SAFEHOP_NOW is not a valid date");
  return {
    fetchJson: env.SAFEHOP_FIXTURES ? replayFetchJson(env.SAFEHOP_FIXTURES) : realFetchJson,
    now,
    cache: env.SAFEHOP_FIXTURES ? noCache : diskCache(defaultCacheDir(env), () => new Date()),
  };
}

async function readProcessStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks).toString("utf8");
}

const stdio: Io = { out: (s) => process.stdout.write(s), err: (s) => process.stderr.write(s), readStdin: readProcessStdin };

export async function main(argv: string[], env: Env, io: Io = stdio): Promise<number> {
  try {
    const [command, ...rest] = argv;
    if (command === "check") return await check(rest, env, io);
    if (command === "scan") return await scan(rest, env, io);
    if (command === "mcp" && rest.length === 0) {
      const server = createServer(depsFromEnv(env));
      const closed = new Promise<void>((resolve) => {
        server.server.onclose = resolve;
      });
      await server.connect(new StdioServerTransport());
      await closed;
      return 0;
    }
    if (command === "hook" && rest[0] === "claude" && rest.length === 1) {
      let result;
      try {
        result = await runClaudeHook(await (io.readStdin ?? readProcessStdin)(), depsFromEnv(env));
      } catch (err) {
        result = hookFailure(err);
      }
      io.out(result.stdout);
      return result.exitCode;
    }
    io.err(USAGE);
    return 2;
  } catch (e) {
    if (!(e instanceof UsageError)) throw e;
    io.err(`safehop: ${e.message}\n`);
    return 2;
  }
}

async function scan(args: string[], env: Env, io: Io): Promise<number> {
  const { values, positionals } = parseArgs({
    args,
    allowPositionals: true,
    options: { lockfile: { type: "string" }, json: { type: "boolean" }, sarif: { type: "string" }, all: { type: "boolean" }, strict: { type: "boolean" } },
  });
  if (positionals.length > 1) {
    io.err(USAGE);
    return 2;
  }
  const deps = depsFromEnv(env);
  let result;
  try {
    result = await scanProject(positionals[0] ?? ".", deps, { lockfile: values.lockfile, all: values.all });
  } catch (e) {
    if (!(e instanceof Error)) throw e;
    io.err(`safehop: ${e instanceof LockfileError ? e.message : `scan failed: ${e.message}`}\n`);
    return 2;
  }
  const color = !env.NO_COLOR && process.stdout.isTTY === true && io === stdio;
  io.out(values.json ? scanToJson(result) : scanToTerminal(result, color));
  if (values.sarif !== undefined) {
    try {
      writeFileSync(values.sarif, scanToSarif(result, readFileSync(result.lockfile.file, "utf8"), process.cwd()));
    } catch (e) {
      io.err(`safehop: cannot write ${values.sarif}: ${e instanceof Error ? e.message : String(e)}\n`);
      return 2;
    }
  }
  return scanExitCode(result, values.strict === true);
}

async function check(args: string[], env: Env, io: Io): Promise<number> {
  const { values, positionals } = parseArgs({
    args,
    allowPositionals: true,
    options: { json: { type: "boolean" }, strict: { type: "boolean" } },
  });
  if (positionals.length === 0) {
    io.err(USAGE);
    return 2;
  }
  const deps = depsFromEnv(env);
  const results = [];
  for (const spec of positionals) results.push(await checkPackage(spec, deps));

  const color = !env.NO_COLOR && process.stdout.isTTY === true && io === stdio;
  io.out(values.json ? toJson(results) : toTerminal(results, color));

  const worst = worstVerdict(results);
  if (worst === "unknown") return 2;
  if (worst === "block" || (worst === "warn" && values.strict)) return 1;
  return 0;
}
