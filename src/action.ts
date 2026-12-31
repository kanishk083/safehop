import { randomUUID } from "node:crypto";
import { appendFileSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { depsFromEnv } from "./cli.js";
import { annotationLines } from "./report/annotations.js";
import { scanToMarkdown } from "./report/markdown.js";
import { scanToSarif } from "./report/sarif.js";
import { scanToTerminal } from "./report/scan-format.js";
import { scanExitCode, scanProject } from "./scan/scan.js";

type Env = Record<string, string | undefined>;
interface ActionIo {
  out: (s: string) => void;
  err: (s: string) => void;
}

/** GitHub's multi-line output syntax, so no value can start another output. */
function setOutputs(env: Env, token: string, outputs: Record<string, string>): void {
  if (!env.GITHUB_OUTPUT) return;
  const delimiter = `safehop_${token}`;
  appendFileSync(env.GITHUB_OUTPUT, Object.entries(outputs).map(([k, v]) => `${k}<<${delimiter}\n${v}\n${delimiter}\n`).join(""));
}

/** The GitHub Action: scan once, then log, annotate, summarise, write SARIF and set outputs. */
export async function runAction(env: Env, io: ActionIo, token: string = randomUUID()): Promise<number> {
  const sarifFile = env.INPUT_SARIF_FILE || "safehop.sarif";
  let result;
  try {
    result = await scanProject(env.INPUT_PATH || ".", depsFromEnv(env), { lockfile: env.INPUT_LOCKFILE || undefined });
  } catch (e) {
    io.err(`safehop: ${e instanceof Error ? e.message : String(e)}\n`);
    setOutputs(env, token, { "exit-code": "2", findings: "0", "sarif-file": "" });
    return 2;
  }
  const code = scanExitCode(result, env.INPUT_STRICT === "true");
  // Nothing scanned can be read as a workflow command while commands are stopped.
  io.out(`::stop-commands::${token}\n${scanToTerminal(result, false)}::${token}::\n`);
  try {
    const lockText = readFileSync(result.lockfile.file, "utf8");
    for (const line of annotationLines(result, lockText, process.cwd())) io.out(`${line}\n`);
    writeFileSync(sarifFile, scanToSarif(result, lockText, process.cwd()));
    if (env.GITHUB_STEP_SUMMARY) appendFileSync(env.GITHUB_STEP_SUMMARY, scanToMarkdown(result));
  } catch (e) {
    io.err(`safehop: cannot write the results: ${e instanceof Error ? e.message : String(e)}\n`);
    setOutputs(env, token, { "exit-code": "2", findings: String(result.summary.shown), "sarif-file": "" });
    return 2;
  }
  setOutputs(env, token, { "exit-code": String(code), findings: String(result.summary.shown), "sarif-file": sarifFile });
  return code;
}

const entry = process.argv[1];
if (entry && import.meta.url === pathToFileURL(realpathSync(entry)).href) {
  process.exitCode = await runAction(process.env, { out: (s) => process.stdout.write(s), err: (s) => process.stderr.write(s) });
}
