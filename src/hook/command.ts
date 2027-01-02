import { analyzeScript } from "./analyze.js";
import { parseBash } from "./shell/bash.js";
import { parsePowerShell } from "./shell/powershell.js";
import type { Shell, ShellScript } from "./shell/types.js";

/** What a shell command would install, and every reason Safehop could not fully read it (the hook asks on those). */
export interface ParsedCommand {
  specs: string[];
  concerns: string[];
  /** A cd or package-manager directory selector makes the hook input cwd unreliable for .npmrc. */
  mayChangeCwd?: true;
  /** Registry/config override on the command can make public lookup incorrect or disclose a name. */
  mayUseOtherRegistry?: true;
  /** A bare install can still consume a whole-registry override from .npmrc. */
  bareInstall?: true;
}

/** Longer commands are not parsed at all, so parsing can never outlast the hook's deadline. */
export const MAX_COMMAND_CHARS = 100_000;
/**
 * Shells split words only at space, tab and newline (CRLF is normalized first). Any other whitespace, a lone
 * carriage return or an invisible character could make a reader see different words than the shell runs.
 */
const UNUSUAL_SPACE = /[^\S \t\n]|[\x00-\x08\x0e-\x1f\x7f-\x9f᠎​-‍⁠]/;

export async function parseCommand(cmd: string, shell: Shell, opts: { powershellExe?: string } = {}): Promise<ParsedCommand> {
  if (cmd.length > MAX_COMMAND_CHARS) {
    return { specs: [], concerns: [`the command is too long to check (${cmd.length} characters)`] };
  }
  const reparse = (code: string, sh: Shell): Promise<ShellScript> =>
    sh === "bash" ? parseBash(code) : parsePowerShell(code, opts.powershellExe === undefined ? {} : { exe: opts.powershellExe });
  const out = await analyzeScript(await reparse(cmd, shell), shell, reparse);
  const concerns = [...out.concerns];
  if (UNUSUAL_SPACE.test(cmd.replace(/\r\n/g, "\n"))) {
    concerns.push("contains unusual whitespace or control characters, which shells and Safehop may split differently");
  }
  return {
    specs: [...new Set(out.specs)], concerns: [...new Set(concerns)],
    ...(out.mayChangeCwd ? { mayChangeCwd: true as const } : {}),
    ...(out.mayUseOtherRegistry ? { mayUseOtherRegistry: true as const } : {}),
    ...(out.bareInstall ? { bareInstall: true as const } : {}),
  };
}
