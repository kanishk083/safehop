import { checkSpec, type CheckDeps } from "../fixsafety/check.js";
import { clean } from "../fixsafety/signals.js";
import { label } from "../report/format.js";
import { homedir } from "node:os";
import { parseCommand, type ParsedCommand } from "./command.js";
import { applyNpmrc } from "./npmrc.js";
import type { Shell } from "./shell/types.js";

/** Tools whose input.command is a shell command line, and the shell that reads it. */
const SHELL_TOOLS: Record<string, Shell> = { Bash: "bash", PowerShell: "powershell" };
/** Well under Claude Code's 60s hook timeout: a hook that times out lets the command run. */
export const HOOK_DEADLINE_MS = 25_000;
/** Same limit as the MCP check_install_plan tool. */
export const MAX_HOOK_SPECS = 50;

type Decision = "deny" | "ask";
export interface HookResult {
  stdout: string;
  exitCode: number;
}
export interface HookOptions {
  deadlineMs?: number;
  /** The PowerShell executable used to parse PowerShell tool commands. */
  powershellExe?: string;
  /** Override only for tests; production reads the current user's .npmrc. */
  homeDir?: string;
  /** Override only for tests; production checks inherited npm registry settings. */
  env?: NodeJS.ProcessEnv;
}

function output(decision: Decision, reason: string): string {
  return JSON.stringify({
    hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: decision, permissionDecisionReason: reason },
  }) + "\n";
}

const ask = (reason: string): HookResult => ({ stdout: output("ask", `Safehop: ${reason}`), exitCode: 0 });
const names = (specs: string[]) => specs.slice(0, 10).map(clean).join(", ") + (specs.length > 10 ? ` and ${specs.length - 10} more` : "");

/** The answer when Safehop itself fails: ask the human, never stay silent. */
export function hookFailure(err: unknown): HookResult {
  return ask(`could not check this command (${clean(err instanceof Error ? err.message : String(err))})`);
}

/**
 * Claude Code PreToolUse hook. Block -> deny, warn or unknown -> ask the human.
 * All ok -> no output, so the user's normal permission rules still apply.
 * Any failure or timeout -> ask, because a crashed or slow hook would let the command run.
 */
export async function runClaudeHook(stdin: string, deps: CheckDeps, opts: HookOptions = {}): Promise<HookResult> {
  try {
    return await decide(stdin, deps, opts.deadlineMs ?? HOOK_DEADLINE_MS, opts.powershellExe, opts.homeDir ?? homedir(), opts.env ?? (opts.homeDir === undefined ? process.env : {}));
  } catch (err) {
    return hookFailure(err);
  }
}

async function decide(stdin: string, deps: CheckDeps, deadlineMs: number, powershellExe?: string, homeDir?: string, env?: NodeJS.ProcessEnv): Promise<HookResult> {
  let command: unknown;
  let cwd: unknown;
  let shell: Shell | undefined;
  try {
    const input = JSON.parse(stdin) as { tool_name?: unknown; cwd?: unknown; tool_input?: { command?: unknown } };
    if (typeof input.tool_name !== "string" || !Object.hasOwn(SHELL_TOOLS, input.tool_name)) return { stdout: "", exitCode: 0 };
    shell = SHELL_TOOLS[input.tool_name];
    command = input.tool_input?.command;
    cwd = input.cwd;
  } catch {
    return ask("could not read the hook input, so it could not check this command.");
  }
  if (typeof command !== "string" || !shell) return { stdout: "", exitCode: 0 };

  // Parsing and checking share one deadline, so a slow parser still ends in an ask.
  let timer: NodeJS.Timeout | undefined;
  const deadline = new Promise<"timeout">((resolve) => {
    timer = setTimeout(() => resolve("timeout"), deadlineMs);
  });
  try {
    const parsed = await Promise.race([parseCommand(command, shell, powershellExe ? { powershellExe } : {}), deadline]);
    if (parsed === "timeout") return ask(`timed out after ${deadlineMs / 1000}s reading this command`);
    if (parsed.specs.length > 0 && cwd !== undefined && (typeof cwd !== "string" || !cwd)) {
      return ask("could not identify the project directory; packages were not checked");
    }
    const configured = applyNpmrc(parsed, typeof cwd === "string" ? cwd : process.cwd(), homeDir ?? homedir(), env ?? process.env);
    return await check(configured, deps, deadlineMs, deadline);
  } finally {
    clearTimeout(timer);
  }
}

async function check({ specs, concerns }: ParsedCommand, deps: CheckDeps, deadlineMs: number, deadline: Promise<"timeout">): Promise<HookResult> {
  if (specs.length === 0 && concerns.length === 0) return { stdout: "", exitCode: 0 };
  if (specs.length > MAX_HOOK_SPECS) {
    return ask([`this command names too many packages to check (${specs.length}, limit ${MAX_HOOK_SPECS})`, ...concerns].join("\n"));
  }

  const results = await Promise.race([Promise.all(specs.map((s) => checkSpec(s, deps))), deadline]);
  if (results === "timeout") {
    return ask([`timed out after ${deadlineMs / 1000}s checking ${names(specs)}`, ...concerns].join("\n"));
  }

  const flagged = results.filter((r) => r.verdict !== "ok");
  if (flagged.length === 0 && concerns.length === 0) return { stdout: "", exitCode: 0 };

  const decision: Decision = flagged.some((r) => r.verdict === "block") ? "deny" : "ask";
  const lines = [
    ...flagged.map((r) => `${label(r)} ${r.verdict.toUpperCase()}: ${r.signals.map((s) => s.message).join("; ")}`),
    ...concerns,
  ];
  return { stdout: output(decision, `Safehop: ${lines.join("\n")}`), exitCode: 0 };
}
