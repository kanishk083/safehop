import { clean } from "../fixsafety/signals.js";
import type { ParsedCommand } from "./command.js";
import type { Assign, Shell, ShellScript, SimpleCommand, Word } from "./shell/types.js";

/**
 * What a parsed command would install. The shell adapters decide what each word is; this reads only
 * literal words, and fails closed: anything that could run a package manager in a way it cannot account
 * for goes into `concerns`, and the hook asks the human about those.
 */

/** Code found inside a command (`bash -c '...'`, `eval`, `iex`, a heredoc) to parse and check in turn. */
interface Job {
  code: string;
  shell: Shell;
}
interface Out extends ParsedCommand {
  nested: Job[];
}
const DIRECTORY_COMMANDS = new Set(["cd", "chdir", "pushd", "set-location", "sl"]);
const DIRECTORY_FLAGS = new Set(["--prefix", "--cwd", "--dir", "-C", "--workspace", "-w", "--filter", "-F", "--workspace-dir", "--lockfile-dir"]);

const PMS = new Set(["npm", "pnpm", "yarn", "bun", "npx", "pnpx", "bunx"]);
const RUNNERS = new Set(["npx", "pnpx", "bunx"]);
const WRAPPERS = new Set([
  "sudo", "doas", "env", "command", "builtin", "exec", "nohup", "nice", "eval", "xargs",
  "sh", "bash", "zsh", "dash", "ksh", "fish", "cmd", "pwsh", "powershell", "call", "start",
]);
/** Commands that only print text, so a package manager word in their arguments installs nothing. */
const TEXT_ONLY = new Set(["echo", "printf", "grep", "rg", "findstr", "cat", "type", "write-output", "write-host", "select-string", "man", "which", "where", "help"]);
/** git subcommands that cannot run commands from their arguments. */
const GIT_TEXT_ONLY = new Set(["commit", "log", "show", "diff", "status", "add", "tag", "branch", "checkout", "switch", "stash", "blame", "restore", "reset", "mv", "rm"]);
const RESERVED = new Set(["if", "then", "do", "else", "elif", "while", "until", "!", "{", "}"]);
const ENV_SETTERS = new Set(["export", "declare", "typeset", "local", "readonly", "set"]);

const NPM_INSTALL = new Set([
  "i", "install", "add", "in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal", "isntall",
  "install-test", "it", "update", "up", "upgrade", "udpate", "link", "ln",
]);
const INSTALL: Record<string, Set<string>> = {
  npm: NPM_INSTALL,
  pnpm: new Set(["add", "install", "i", "update", "up", "upgrade", "link", "ln"]),
  yarn: new Set(["add", "upgrade", "up"]),
  bun: new Set(["add", "a", "install", "i", "update"]),
};
const CREATE: Record<string, Set<string>> = {
  npm: new Set(["init", "create", "innit"]),
  pnpm: new Set(["create"]),
  yarn: new Set(["create"]),
  bun: new Set(["create", "c"]),
};
/** Subcommands that run scripts or inspect state; pnpm, yarn and bun run any other word as a script or bin. */
const KNOWN_SUBCOMMANDS = new Set([
  "run", "run-script", "rum", "urn", "test", "t", "tst", "start", "stop", "restart", "ls", "list", "la", "ll",
  "why", "explain", "audit", "outdated", "view", "info", "show", "v", "search", "s", "se", "find", "help",
  "version", "pack", "publish", "login", "logout", "whoami", "cache", "ci", "clean-install", "ic",
  "install-clean", "isntall-clean", "cit", "clean-install-test", "sit", "install-ci-test", "prune", "dedupe", "ddp", "rebuild", "rb", "doctor",
  "fund", "root", "bin", "prefix", "docs", "home", "repo", "bugs", "uninstall", "remove", "rm", "r", "un",
  "unlink", "completion", "owner", "access", "team", "token", "profile", "ping", "hook", "org", "star",
  "stars", "unstar", "deprecate", "dist-tag", "get", "edit", "explore", "query", "sbom", "shrinkwrap", "diff",
  "pkg", "licenses", "store", "env", "patch", "patch-commit", "import", "workspaces", "node",
  "adduser", "add-user", "unpublish", "help-search", "set-script", "issues", "author",
]);
/** Interpreters that run text piped or fed into them. */
const INTERPRETERS = new Set([
  "sh", "bash", "zsh", "dash", "ksh", "fish", "pwsh", "powershell", "cmd", "iex", "invoke-expression",
  "node", "python", "python3", "perl", "ruby", "deno", "bun", "php", "lua", "busybox", "source", ".",
]);
/** Prefixes that pass a pipe through to the command after them. */
const PASS_THROUGH = new Set(["sudo", "doas", "env", "command", "builtin", "exec", "nohup", "nice", "time", "stdbuf", "timeout"]);
/** Interpreters whose first argument is a script to run: a substitution there is code Safehop cannot see. */
const SCRIPT_RUNNERS = new Set(["source", "."]);
/** Expressions that turn text into code or start a process (PowerShell and .NET). */
const CODE_API = /scriptblock\]?::create|::start\s*\(|invokescript|invokecommand|newscriptblock|addscript|\.invoke\s*\(|invoke-command|start-process|invoke-expression|\biex\b|setenvironmentvariable/i;
/** PowerShell cmdlets (and their aliases) that can write an item on the env: drive. */
const ITEM_WRITERS = new Set([
  "set-item", "si", "new-item", "ni", "set-content", "sc", "add-content", "ac", "copy-item", "cpi", "copy", "cp",
  "move-item", "mi", "move", "mv", "rename-item", "rni", "ren", "set-itemproperty", "sp", "new-itemproperty",
]);
/** Shells whose `-c` code and stdin scripts are read as bash. */
const SHELLS = new Set(["sh", "bash", "zsh", "dash", "ksh"]);
const POWERSHELLS = new Set(["pwsh", "powershell"]);

/**
 * Flags whose value is the next token, per package manager. Only flags the manager really defines with a
 * value: a flag listed for the wrong manager would swallow a package name. Short flags differ too: pnpm -w
 * is the boolean --workspace-root, yarn -C is --caret.
 */
const NPM_VALUE_FLAGS = ["--prefix", "--cache", "--tag", "--omit", "--include", "--loglevel", "--install-strategy", "--before", "--location", "-w", "--workspace", "-C"];
const PNPM_VALUE_FLAGS = ["--dir", "-C", "--filter", "-F", "--store-dir", "--virtual-store-dir", "--lockfile-dir", "--modules-dir", "--reporter", "--loglevel", "--cache-dir", "--workspace-dir"];
const YARN_VALUE_FLAGS = ["--cwd", "--modules-folder", "--network-timeout", "--network-concurrency", "--cache-folder", "--global-folder", "--link-folder", "--mutex"];
const BUN_VALUE_FLAGS = ["--cwd", "--cache-dir", "--backend", "--omit", "--filter"];
const PM_VALUE_FLAGS: Record<string, Set<string>> = {
  npm: new Set(NPM_VALUE_FLAGS),
  npx: new Set(NPM_VALUE_FLAGS),
  pnpm: new Set(PNPM_VALUE_FLAGS),
  pnpx: new Set(PNPM_VALUE_FLAGS),
  yarn: new Set(YARN_VALUE_FLAGS),
  bun: new Set(BUN_VALUE_FLAGS),
  bunx: new Set(BUN_VALUE_FLAGS),
};
/** Flags that load another config file, which can redirect installs. */
const CONFIG_FLAGS = new Set(["--userconfig", "--globalconfig", "--use-yarnrc", "--npmrc", "--config"]);
/** npm settings (as npm_config_* variables or `npm config set`) that cannot change what gets installed or run. */
const SAFE_NPM_SETTINGS = /^(loglevel|progress|fund|audit|yes|color|update[-_]notifier|prefer[-_]offline|prefer[-_]online|offline|cache|ignore[-_]scripts|save|save[-_]exact|save[-_]prefix|legacy[-_]peer[-_]deps|strict[-_]peer[-_]deps|engine[-_]strict|fetch[-_]retries|fetch[-_]timeout|maxsockets|unicode|jobs|init[-_]author[-_]name|init[-_]license|sign[-_]git[-_]tag|git[-_]tag[-_]version|package[-_]lock|fund)$/i;
const NPM_CONFIG_VAR = /(?:^|:)npm_config_(.+)$/i;
const PM_BOOLEAN_FLAGS: Record<string, Set<string>> = { yarn: new Set(["-C"]) };
const BOOLEAN_FLAGS = new Set([
  "--save", "--save-dev", "--save-exact", "--save-optional", "--save-peer", "--save-prod", "--save-bundle",
  "--global", "--force", "--yes", "--ignore-scripts", "--legacy-peer-deps", "--strict-peer-deps", "--dry-run",
  "--production", "--prod", "--dev", "--optional", "--exact", "--peer", "--frozen-lockfile", "--prefer-offline",
  "--offline", "--audit", "--fund", "--quiet", "--silent", "--verbose", "--workspace-root", "--recursive",
  "--ignore-workspace-root-check", "--package-lock-only", "--foreground-scripts", "--install-links", "--latest",
  "--tilde", "--caret", "--json", "--parseable", "--long", "--color", "--progress", "--include-workspace-root",
  "--ws", "--workspaces", "-s", "-d", "-l", "-r", "-T",
]);
const SHORT_BOOLEANS = /^-[DSEOPBgyfWwaARtvi]+$/;
const OFFICIAL_REGISTRY = "https://registry.npmjs.org";
const CONFIG_VAR = /\b(npm_config_|yarn_|bun_config_|corepack_)[^\s=]*(registry|userconfig|globalconfig)[^\s=]*/i;
const CONFIG_FILE = /\.npmrc|\.yarnrc|bunfig\.toml/i;
const CONFIG_FILE_CONCERN = "touches package-manager config (.npmrc, .yarnrc or bunfig.toml), which can redirect installs";
const ASSIGNMENT = /^[A-Za-z_][A-Za-z0-9_]*=/;
/** Nested code (`bash -c "bash -c '...'"`) is followed this many levels, then the hook asks. */
const MAX_DEPTH = 3;

const tool = (t: string) => (t.split(/[\\/]/).pop() ?? t).toLowerCase().replace(/\.(cmd|exe|ps1|bat)$/, "");
const bareName = (spec: string) => (spec.startsWith("@") ? spec : (spec.split("@")[0] ?? spec));
const isPmOrWrapper = (t: string) => PMS.has(tool(bareName(t))) || WRAPPERS.has(tool(bareName(t)));
const official = (url: string) => url.replace(/\/+$/, "") === OFFICIAL_REGISTRY;
/** Whitespace words with every quote removed, for reading text that is not yet parsed. */
const words = (s: string) => s.trim().split(/\s+/).filter(Boolean).map((t) => t.replace(/['"]/g, "")).filter(Boolean);
/** A package manager name as a word, even glued to other characters (`!npm`, `="npm`), but not inside a path. */
const PM_WORD = /(?:^|[^\w.\-/\\])(?:npm|pnpm|yarn|bun|npx|pnpx|bunx)(?:\.cmd|\.exe)?(?=$|[\s"'`;|&)])/i;
const mentionsPm = (s: string) => words(s).some((t) => PMS.has(tool(t))) || PM_WORD.test(s);
const addSpecs = (out: Out, specs: string[]) => {
  for (const s of specs) out.specs.push(s);
};
const text = (w: Word) => (w.kind === "literal" ? w.value : w.text);
const lit = (w: Word | undefined) => (w?.kind === "literal" ? w.value : undefined);
const variable = (t: string) => `runs a command named by a variable (${clean(t)}), so Safehop cannot see which program it is`;
const unseenCode = (what: string, t: string) => `runs ${what} code Safehop cannot see (${clean(t)})`;

export async function analyzeScript(
  script: ShellScript,
  shell: Shell,
  reparse: (code: string, shell: Shell) => Promise<ShellScript>,
  depth = 0,
): Promise<ParsedCommand> {
  const out: Out = { specs: [], concerns: [...script.concerns], nested: [] };
  for (const pipeline of script.pipelines) {
    pipelineConcerns(pipeline, out);
    for (const c of pipeline) analyzeCommand(c, shell, out);
  }
  for (const job of out.nested) {
    if (depth >= MAX_DEPTH) {
      out.concerns.push("nests shell commands too deeply to check");
      continue;
    }
    const r = await analyzeScript(await reparse(job.code, job.shell), job.shell, reparse, depth + 1);
    out.specs.push(...r.specs);
    out.concerns.push(...r.concerns);
    if (r.mayChangeCwd) out.mayChangeCwd = true;
    if (r.mayUseOtherRegistry) out.mayUseOtherRegistry = true;
    if (r.bareInstall) out.bareInstall = true;
  }
  return {
    specs: [...new Set(out.specs)], concerns: [...new Set(out.concerns)],
    ...(out.mayChangeCwd ? { mayChangeCwd: true as const } : {}),
    ...(out.mayUseOtherRegistry ? { mayUseOtherRegistry: true as const } : {}),
    ...(out.bareInstall ? { bareInstall: true as const } : {}),
  };
}

/** The interpreter a pipeline stage or heredoc feeds: its first word after assignments, flags and pass-through prefixes. */
function interpreter(c: SimpleCommand): string | undefined {
  let passed = false;
  for (const [i, w] of c.words.entries()) {
    const v = lit(w);
    if (v === undefined) return undefined;
    if (PASS_THROUGH.has(tool(v))) passed = true;
    if (ASSIGNMENT.test(v) || v.startsWith("-") || /^\d+$/.test(v) || PASS_THROUGH.has(tool(v))) continue;
    // A prefix's options can take values (`sudo -u root bash`), so any interpreter word after it counts.
    if (passed) {
      const found = c.words.slice(i).map(lit).find((x) => x !== undefined && INTERPRETERS.has(tool(x)));
      if (found !== undefined) return tool(found);
    }
    return tool(v);
  }
  return undefined;
}

/** Rule 4: text that mentions a package manager, piped into a shell or interpreter. */
function pipelineConcerns(pipeline: SimpleCommand[], out: Out): void {
  let mentioned = false;
  for (const [i, c] of pipeline.entries()) {
    const head = i > 0 && !c.expression ? interpreter(c) : undefined;
    if (mentioned && head !== undefined && INTERPRETERS.has(head)) {
      out.concerns.push(`pipes text that mentions a package manager into ${clean(head)}, a shell or interpreter`);
    }
    // xargs turns piped text into a command's arguments, or into the command itself.
    if (mentioned && i > 0 && c.words.some((w) => tool(lit(w) ?? "") === "xargs")) {
      out.concerns.push("pipes text that mentions a package manager into xargs, which can run it as a command");
    }
    const stage = [...c.words.map(text), ...c.redirects.flatMap((r) => (r.body ? [text(r.body)] : []))].join(" ");
    if (mentionsPm(stage)) mentioned = true;
    // Text written into `>(sh)` reaches that command as its input, just like a pipe.
    const outputSubst = [...c.words, ...c.redirects.flatMap((r) => (r.target ? [r.target] : []))].some((w) => w.kind === "dynamic" && w.text.startsWith(">("));
    if (mentioned && outputSubst) out.concerns.push("writes text that mentions a package manager into a process substitution, which can run it");
  }
}

function analyzeCommand(c: SimpleCommand, shell: Shell, out: Out): void {
  for (const a of c.assigns) assignConcern(a, out);
  const texts = c.words.map(text);
  // Rule 8: config files and registry variables, wherever they appear.
  if (texts.some((t) => CONFIG_FILE.test(t)) || c.redirects.some((r) => r.target && CONFIG_FILE.test(text(r.target)))) {
    out.concerns.push(CONFIG_FILE_CONCERN);
    out.mayUseOtherRegistry = true;
  }
  configVarConcern(texts, out);
  heredocs(c, out);
  codeConcerns(c, out);
  const head = c.words[0];
  if (c.expression || head === undefined) return;
  // Rule 1: a program named by a variable could be anything, a package manager included.
  if (head.kind === "dynamic") return void out.concerns.push(variable(head.text));
  const name = tool(head.value);
  if (DIRECTORY_COMMANDS.has(name)) out.mayChangeCwd = true;
  const wrapped = WRAPPERS.has(name) || PASS_THROUGH.has(name);
  if (wrapped) {
    // After a wrapper any dynamic word could be the program, except a visible `NAME=` value.
    const d = c.words.slice(1).find((w) => w.kind === "dynamic" && !ASSIGNMENT.test(w.text));
    if (d) out.concerns.push(variable(text(d)));
    for (const w of c.words.slice(1)) {
      const v = lit(w);
      if (v !== undefined && ASSIGNMENT.test(v)) assignConcern({ name: v.slice(0, v.indexOf("=")), value: { kind: "literal", value: v.slice(v.indexOf("=") + 1) } }, out);
    }
  }
  // Rule 2: a package manager given an argument only known at run time.
  const pmInvolved = PMS.has(name) || (wrapped && c.words.some((w) => PMS.has(tool(lit(w) ?? ""))));
  if (pmInvolved && c.words.some((w) => w.kind === "dynamic")) {
    out.concerns.push(`"${clean(texts.join(" "))}" uses shell expansion, so Safehop cannot see what it installs`);
  }
  const skip = embedded(c, shell, out);
  const tokens = c.words.flatMap((w, i) => (w.kind === "literal" && !skip.has(i) ? [w.value] : []));
  parseSegment(tokens, out, false);
}

/**
 * Dynamic text Safehop cannot follow: code-creating expressions, substitutions fed to an interpreter, and
 * expansions or attached parameter values that mention a package manager.
 */
function codeConcerns(c: SimpleCommand, out: Out): void {
  const dyn = [...c.words, ...c.assigns.map((a) => a.value)].filter((w): w is Extract<Word, { kind: "dynamic" }> => w.kind === "dynamic");
  const api = dyn.find((w) => CODE_API.test(w.text));
  if (api) out.concerns.push(`"${clean(api.text)}" can run code Safehop cannot see`);
  const first = tool(lit(c.words[0]) ?? "");
  // Environment variables set through the env: drive can point a later install at another registry, or set
  // npm_config_call; the variable name is often only known at run time.
  if (ITEM_WRITERS.has(first) && c.words.slice(1).some((w) => /(^|[\s'"(\\/:])env:/i.test(text(w).replace(/`/g, "")) || /^env:/i.test(text(w).replace(/`/g, "")))) {
    out.concerns.push(`${clean(first)} writes to the env: drive, which can change where a later install comes from`);
  }
  const textOnly = TEXT_ONLY.has(first) || (first === "git" && GIT_TEXT_ONLY.has(lit(c.words[1]) ?? ""));
  // A whole-word command substitution is parsed and checked on its own; any other expansion is opaque.
  const mention = dyn.find((w) => !/^(\$\([\s\S]*\)|`[\s\S]*`)$/.test(w.text) && mentionsPm(w.text.replace(/`/g, "")));
  if (mention && !textOnly) out.concerns.push(`"${clean(mention.text)}" mentions a package manager inside an expansion Safehop cannot read`);
  const head = interpreter(c);
  if (head === undefined || !INTERPRETERS.has(head)) return;
  const input = c.redirects.find((r) => /^<[>&]?$/.test(r.op) && r.target?.kind === "dynamic");
  if (input) out.concerns.push(`feeds ${clean(head)} input Safehop cannot read (${clean(text(input.target as Word))})`);
  if (SCRIPT_RUNNERS.has(head) || SHELLS.has(head) || POWERSHELLS.has(head) || head === "fish") {
    const script = c.words.find((w, i) => i > 0 && w.kind === "dynamic" && /^[<>]\(/.test(w.text));
    if (script) out.concerns.push(`runs ${clean(head)} on a process substitution, code Safehop cannot see (${clean(text(script))})`);
    if (SCRIPT_RUNNERS.has(head) && !script) {
      const d = c.words.find((w) => w.kind === "dynamic");
      if (d) out.concerns.push(variable(text(d)));
    }
  }
  if (!SHELLS.has(head) && !POWERSHELLS.has(head) && !SCRIPT_RUNNERS.has(head)) {
    const script = c.words.find((w, i) => i > 0 && w.kind === "dynamic" && /^<\(/.test(w.text) && mentionsPm(w.text));
    if (script) out.concerns.push(`runs ${clean(head)} on a process substitution that mentions a package manager`);
  }
}

/** npm reads any npm_config_* variable as a setting: package and call change what npm exec runs. */
function npmConfigConcern(name: string, value: Word, out: Out): void {
  const m = NPM_CONFIG_VAR.exec(name);
  if (!m) return;
  const key = (m[1] ?? "").toLowerCase();
  if (key === "package" || key === "p") {
    if (value.kind === "literal") addSpecs(out, value.value.split(/[\s,]+/).filter(Boolean));
    else out.concerns.push(`sets ${clean(name)} to a value only known at run time, which npm exec would install`);
  } else if (key === "call") {
    if (value.kind === "literal") {
      out.nested.push({ code: value.value, shell: "bash" });
      out.concerns.push(`sets ${clean(name)}, a shell command npm exec runs`);
    } else out.concerns.push(`sets ${clean(name)} to a command only known at run time, which npm exec runs`);
  } else if (!SAFE_NPM_SETTINGS.test(key) && !/registry|userconfig|globalconfig/i.test(key)) {
    out.concerns.push(`sets ${clean(name)}, an npm setting Safehop does not check`);
  }
}

/** Rule 3: an assignment that could name a package manager or point installs at another registry. */
function assignConcern(a: Assign, out: Out): void {
  npmConfigConcern(a.name, a.value, out);
  if (a.value.kind === "literal") {
    if (mentionsPm(a.value.value)) out.concerns.push(`assigns ${clean(a.name)} a value that names a package manager, which a later command could run`);
    envConcern(`${a.name}=${a.value.value}`, out);
  } else if (CONFIG_VAR.test(a.name)) {
    out.concerns.push(`sets ${clean(a.name)} to a value only known at run time, which can point installs away from ${OFFICIAL_REGISTRY}`);
    out.mayUseOtherRegistry = true;
  }
}

function configVarConcern(texts: string[], out: Out): void {
  const m = texts.map((t) => CONFIG_VAR.exec(t)).find((x) => x !== null);
  if (!m) return;
  const urls = texts.join(" ").match(/https?:\/\/[^\s"';]+/g) ?? [];
  if (/config/i.test(m[2] ?? "") || urls.length === 0 || urls.some((u) => !official(u))) {
    out.concerns.push(`sets ${clean(m[0])}, which can point installs away from ${OFFICIAL_REGISTRY}`);
    out.mayUseOtherRegistry = true;
  }
}

/** Rule 5: heredoc and here-string bodies fed to a shell or interpreter. */
function heredocs(c: SimpleCommand, out: Out): void {
  const head = interpreter(c);
  if (head === undefined || !INTERPRETERS.has(head)) return;
  for (const r of c.redirects) {
    if (!r.body) continue;
    if (r.body.kind === "dynamic") out.concerns.push(`feeds ${clean(head)} a here-document Safehop cannot read`);
    else if (SHELLS.has(head)) out.nested.push({ code: r.body.value, shell: "bash" });
    else if (POWERSHELLS.has(head)) out.nested.push({ code: r.body.value, shell: "powershell" });
    else if (mentionsPm(r.body.value)) out.concerns.push(`feeds text that mentions a package manager to ${clean(head)}, a shell or interpreter`);
  }
}

/**
 * Rules 6 and 7: code embedded in a command's arguments, queued to be parsed with its own shell. Returns
 * the word indices consumed as code, which are not read as package-manager arguments.
 */
function embedded(c: SimpleCommand, shell: Shell, out: Out): Set<number> {
  const skip = new Set<number>();
  const w = c.words;
  const first = tool(lit(w[0]) ?? "");
  if (TEXT_ONLY.has(first) || first === "git") return skip;
  const viaXargs = (i: number) => w.slice(0, i).some((x) => tool(lit(x) ?? "") === "xargs");
  const queue = (i: number, code: string, sh: Shell) => {
    out.nested.push({ code, shell: sh });
    if (viaXargs(i) && mentionsPm(code)) out.concerns.push(`${clean(tool(lit(w[i]) ?? ""))} is fed by xargs, so Safehop cannot see the packages it reads from stdin`);
  };
  // `builtin alias`, `command -p trap`: skip those prefixes and their flags first.
  let s = 0;
  while (s < w.length && (lit(w[s]) === "builtin" || lit(w[s]) === "command")) {
    s++;
    while (lit(w[s])?.startsWith("-")) s++;
  }
  const prog = tool(lit(w[s]) ?? "");
  if (shell === "bash" && (prog === "trap" || prog === "alias")) {
    for (let k = s + 1; k < w.length; k++) {
      const x = w[k] as Word;
      const v = lit(x);
      if (v === undefined) {
        out.concerns.push(unseenCode(`a ${prog}`, x.kind === "dynamic" ? x.text : ""));
        return skip;
      }
      if (prog === "trap" && (v === "--" || /^-[lp]$/.test(v))) continue;
      if (prog === "alias" && !v.includes("=")) continue;
      if (prog === "alias") out.concerns.push(`defines the alias ${clean(v.slice(0, v.indexOf("=")))}, so Safehop cannot see what later commands run`);
      out.nested.push({ code: prog === "alias" ? v.slice(v.indexOf("=") + 1) : v, shell: "bash" });
      skip.add(k);
      if (prog === "trap") return skip;
    }
    return skip;
  }
  // xargs hands its input to the command after it: a shell, eval or wrapper can turn that into any command.
  const xi = w.findIndex((x) => tool(lit(x) ?? "") === "xargs");
  if (xi >= 0) {
    const runner = w.slice(xi + 1).map((x) => tool(lit(x) ?? "")).find((t) => WRAPPERS.has(t) || PASS_THROUGH.has(t) || INTERPRETERS.has(t) || t === "eval");
    if (runner) out.concerns.push(`xargs hands its input to ${clean(runner)}, which can run it as a command`);
  }
  for (let i = 0; i < w.length; i++) {
    const v = lit(w[i]);
    if (v === undefined) continue;
    const t = tool(v);
    if (SHELLS.has(t)) {
      // Options as bash reads them; -c makes the first argument after them the code.
      let k = i + 1;
      let hasC = false;
      for (; k < w.length; k++) {
        const o = lit(w[k]);
        if (o === undefined) break;
        if (o === "--") {
          k++;
          break;
        }
        if (/^--(rcfile|init-file)$/.test(o)) k++;
        else if (/^[-+][^-]/.test(o)) {
          // Each o or O in a cluster (`-euo pipefail`) takes the next word as its value.
          k += (o.match(/[oO]/g) ?? []).length;
          if (o.startsWith("-")) hasC ||= o.includes("c");
        }
        else if (!o.startsWith("--") && !o.startsWith("+")) break;
      }
      if (!hasC || w[k] === undefined) return skip;
      const code = w[k] as Word;
      if (code.kind === "dynamic") out.concerns.push(unseenCode("shell", code.text));
      else queue(i, code.value, "bash");
      skip.add(k);
      return skip;
    }
    if (POWERSHELLS.has(t)) {
      let k = i + 1;
      for (; k < w.length; k++) {
        const o = lit(w[k]);
        if (o === undefined) break;
        if (/^[-/](e|ec|en\w*)$/i.test(o)) return void out.concerns.push(`runs an encoded PowerShell command, which Safehop cannot read`), skip;
        if (/^[-/](f|fi|fil|file)$/i.test(o)) return skip;
        if (/^[-/](c|co|com|comm|comma|comman|command)$/i.test(o)) {
          k++;
          break;
        }
        if (!o.startsWith("-") && !o.startsWith("/")) break;
      }
      const code = w.slice(k);
      if (code.length === 0) return skip;
      const dyn = code.find((x) => x.kind === "dynamic");
      if (dyn) out.concerns.push(unseenCode("PowerShell", text(dyn)));
      else {
        const joined = code.map(text).join(" ");
        queue(i, joined, "powershell");
        // Read without PowerShell too, so the packages are known even where its parser is missing.
        parseSegment(words(joined), out, false);
      }
      for (let j = k; j < w.length; j++) skip.add(j);
      return skip;
    }
    if (t === "eval") {
      const code = w.slice(i + 1);
      const dyn = code.find((x) => x.kind === "dynamic");
      if (dyn) out.concerns.push(unseenCode("shell", text(dyn)));
      else if (code.length) queue(i, code.map(text).join(" "), "bash");
      for (let j = i + 1; j < w.length; j++) skip.add(j);
      return skip;
    }
    if (t === "iex" || t === "invoke-expression") {
      let k = i + 1;
      if (/^-c(o(m(m(a(n(d)?)?)?)?)?)?:?$/i.test(lit(w[k]) ?? "")) k++;
      const code = w[k];
      if (code === undefined) return skip;
      if (code.kind === "dynamic") out.concerns.push(unseenCode("PowerShell", code.text));
      else queue(i, code.value, "powershell");
      skip.add(k);
      return skip;
    }
    if (t === "cmd") {
      // Redirects count too: bash reads `^>& npm` as a redirect, cmd.exe as an escaped `>` and a command.
      const rest = [...w.slice(i + 1).map(text), ...c.redirects.map((r) => `${r.op} ${r.target ? text(r.target) : ""}`)].join(" ");
      if (mentionsPm(rest.replace(/[\^"']/g, ""))) out.concerns.push("runs cmd.exe, whose syntax Safehop does not parse");
      return skip;
    }
  }
  return skip;
}

function parseSegment(tokens: string[], out: Out, viaXargs: boolean): void {
  let i = 0;
  while (i < tokens.length && RESERVED.has(tokens[i] as string)) i++;
  for (; i < tokens.length && ASSIGNMENT.test(tokens[i] as string); i++) envConcern(tokens[i] as string, out);
  const head = tokens[i];
  if (head === undefined) return;
  const name = tool(head);
  const rest = tokens.slice(i + 1);

  if (ENV_SETTERS.has(name)) return rest.filter((t) => ASSIGNMENT.test(t)).forEach((t) => envConcern(t, out));
  if (name === "setx") {
    if (mentionsPm(rest[1] ?? "")) out.concerns.push(`assigns ${clean(rest[0] ?? "")} a value that names a package manager, which a later command could run`);
    return envConcern(`${rest[0] ?? ""}=${rest[1] ?? ""}`, out);
  }
  if (PMS.has(name)) return parsePm(name, rest, out, viaXargs);
  if (WRAPPERS.has(name)) {
    const at = rest.findIndex((t) => PMS.has(tool(t)));
    if (at < 0) {
      // Package-manager text handed to a wrapper as one argument that no rule above parsed (`fish -c '...'`).
      if (rest.some((t) => mentionsPm(t))) out.concerns.push(`hands a package-manager command to ${clean(name)} in a form Safehop cannot follow`);
      return;
    }
    for (const t of rest.slice(0, at)) if (ASSIGNMENT.test(t)) envConcern(t, out);
    const xargs = viaXargs || name === "xargs" || rest.slice(0, at).some((t) => tool(t) === "xargs");
    return parseSegment(rest.slice(at), out, xargs);
  }
  if (TEXT_ONLY.has(name)) return;
  if (name === "git") {
    if (GIT_TEXT_ONLY.has(rest[0] ?? "")) return;
    if (/npm|pnpm|yarn|npx|bunx|\bbun\b/i.test(rest.join(" "))) {
      out.concerns.push(`"${clean(tokens.slice(i).join(" "))}" may run a package manager through git`);
    }
    return;
  }
  const pmAt = tokens.findIndex((t, k) => k > i && PMS.has(tool(t)));
  if ((pmAt > 0 && pmAt < tokens.length - 1) || PM_WORD.test(rest.join(" "))) {
    out.concerns.push(`"${clean(tokens.slice(i).join(" "))}" runs a package manager in a way Safehop cannot parse`);
  }
}

function envConcern(assignment: string, out: Out): void {
  const eq = assignment.indexOf("=");
  const key = assignment.slice(0, eq);
  const value = assignment.slice(eq + 1);
  npmConfigConcern(key, { kind: "literal", value }, out);
  if (!CONFIG_VAR.test(key)) return;
  if (/registry/i.test(key) && official(value)) return;
  out.concerns.push(`${clean(key)} points the install at "${clean(value)}", not ${OFFICIAL_REGISTRY}`);
  out.mayUseOtherRegistry = true;
}

interface FlagStep {
  consumed: number;
  possible?: string;
}

/** Handles one flag at tokens[i]; returns how many tokens it used. */
function flagStep(pm: string, tokens: string[], i: number, out: Out, beforeSub: boolean): FlagStep {
  const t = tokens[i] as string;
  const next = tokens[i + 1];
  if (t === "--") return { consumed: 1 };
  const eq = t.indexOf("=");
  const flag = eq > 0 ? t.slice(0, eq) : t;
  if (DIRECTORY_FLAGS.has(flag)) out.mayChangeCwd = true;
  if (flag === "--registry" || /^--@[^:]+:registry$/.test(flag) || CONFIG_FLAGS.has(flag)) {
    const value = eq > 0 ? t.slice(eq + 1) : (next ?? "");
    if (!(flag === "--registry" || flag.endsWith(":registry")) || !official(value)) {
      out.concerns.push(`${clean(flag)} points the install at "${clean(value)}", not ${OFFICIAL_REGISTRY}`);
      out.mayUseOtherRegistry = true;
    }
    return { consumed: eq > 0 ? 1 : 2 };
  }
  if (flag === "-c" || flag === "--call") {
    out.concerns.push(`${clean(flag)} runs a shell command string Safehop cannot fully see`);
    // The string runs in a shell, so it is checked like `sh -c`.
    const code = eq > 0 ? t.slice(eq + 1) : next;
    if (code !== undefined) out.nested.push({ code, shell: "bash" });
    return { consumed: eq > 0 || next === undefined ? 1 : 2 };
  }
  const takesValue = PM_VALUE_FLAGS[pm]?.has(flag) === true;
  const known = takesValue || BOOLEAN_FLAGS.has(flag) || PM_BOOLEAN_FLAGS[pm]?.has(flag) === true || flag.startsWith("--no-") || SHORT_BOOLEANS.test(flag);
  if (eq > 0) {
    if (!known) out.concerns.push(`unrecognised flag ${clean(flag)}`);
    return { consumed: 1 };
  }
  if (takesValue) return { consumed: 2 };
  if (known) return { consumed: 1 };
  if (next === undefined || next.startsWith("-") || beforeSub) {
    if (beforeSub) out.concerns.push(`unrecognised flag ${clean(t)}`);
    return { consumed: 1 };
  }
  out.concerns.push(`unrecognised flag ${clean(t)}: checked "${clean(next)}" as a possible package`);
  return { consumed: 2, possible: next };
}

function parsePm(pm: string, rest: string[], out: Out, viaXargs: boolean): void {
  if (viaXargs) out.concerns.push(`${pm} is fed by xargs, so Safehop cannot see the packages it reads from stdin`);
  if (RUNNERS.has(pm)) return runner(pm, rest, out, false, []);

  const named: string[] = [];
  let i = 0;
  while (i < rest.length && (rest[i] as string).startsWith("-")) {
    const t = rest[i] as string;
    if (t === "--package") {
      if (rest[i + 1] !== undefined) named.push(rest[i + 1] as string);
      i += 2;
    } else if (t.startsWith("--package=") || t.startsWith("-p=")) {
      named.push(t.slice(t.indexOf("=") + 1));
      i++;
    } else {
      i += flagStep(pm, rest, i, out, true).consumed;
    }
  }
  let sub = rest[i];
  let args = rest.slice(i + 1);
  if (pm === "yarn" && sub === "global") [sub, args] = [args[0], args.slice(1)];
  else if (pm === "yarn" && sub === "workspace") [sub, args] = [args[1], args.slice(2)];
  if (sub === undefined) {
    if (pm === "yarn") out.bareInstall = true;
    return;
  }
  const runs = (pm === "npm" && (sub === "exec" || sub === "x")) || ((pm === "pnpm" || pm === "yarn") && sub === "dlx") || (pm === "bun" && sub === "x");
  if (named.length && !runs) {
    out.concerns.push(`--package given to ${pm} ${clean(sub)}, where Safehop does not know its effect`);
    addSpecs(out, named);
  }
  if (pm === "yarn" && sub === "workspaces" && args[0] === "foreach") return parsePm(pm, args.slice(1), out, false);

  if ((pm === "npm" && (sub === "config" || sub === "c")) || (pm !== "npm" && sub === "config") || (pm === "npm" && sub === "set")) {
    const setArgs = sub === "set" ? ["set", ...args] : args;
    if (setArgs.includes("set") && setArgs.some((t) => /registry|userconfig|globalconfig/i.test(t))) {
      out.concerns.push(`${pm} config changes the package registry settings`);
      out.mayUseOtherRegistry = true;
    } else if (pm === "npm" && setArgs.includes("set")) {
      // `npm config set key value` or `key=value`: the same settings as npm_config_* variables.
      const kv = setArgs.slice(setArgs.indexOf("set") + 1).filter((t) => !t.startsWith("-"));
      const [key = "", inline] = (kv[0] ?? "").split("=", 2);
      npmConfigConcern(`npm_config_${key.replace(/-/g, "_")}`, { kind: "literal", value: inline ?? kv[1] ?? "" }, out);
    }
    return;
  }
  if (INSTALL[pm]?.has(sub)) {
    const packages = positionals(pm, args, out);
    if (packages.length === 0) out.bareInstall = true;
    return addSpecs(out, packages);
  }
  if (pm === "npm" && new Set(["ci", "clean-install", "ic", "install-clean", "cit"]).has(sub)) {
    out.bareInstall = true;
    return;
  }
  if (pm === "npm" && (sub === "exec" || sub === "x")) return runner(pm, args, out, true, named);
  if (((pm === "pnpm" || pm === "yarn") && sub === "dlx") || (pm === "bun" && sub === "x")) return runner(pm, args, out, false, named);
  if ((pm === "pnpm" || pm === "yarn") && sub === "exec") return parseSegment(args, out, false);
  if (CREATE[pm]?.has(sub)) {
    // Words after `--` are the initializer's own arguments (`npm create vite app -- --template react`).
    const end = args.indexOf("--");
    let [initializer] = positionals(pm, end < 0 ? args : args.slice(0, end), out);
    if (initializer === undefined && end >= 0) initializer = args[end + 1];
    if (initializer !== undefined) out.specs.push(createPackage(initializer));
    return;
  }
  if (isPmOrWrapper(sub)) return parseSegment([sub, ...args], out, false);
  if (sub === "pkg" && args.includes("set") && args.some((t) => /dependencies|overrides|resolutions/i.test(t))) {
    out.concerns.push(`${pm} pkg set edits dependencies or overrides, and Safehop does not check what a later bare install reads from package.json`);
  }
  if (!KNOWN_SUBCOMMANDS.has(sub) && args.some((t) => !t.startsWith("-"))) {
    out.concerns.push(`${pm} ${clean(sub)} is not a subcommand Safehop knows; ${pm} may run it as a script or binary`);
  }
  if (mentionsPm(args.join(" "))) {
    out.concerns.push(`${pm} ${clean(sub)} is handed a package-manager command Safehop cannot follow`);
  }
}

function positionals(pm: string, tokens: string[], out: Out): string[] {
  const specs: string[] = [];
  for (let i = 0; i < tokens.length; ) {
    const t = tokens[i] as string;
    if (t.startsWith("-")) {
      const step = flagStep(pm, tokens, i, out, false);
      if (step.possible !== undefined) specs.push(step.possible);
      i += step.consumed;
    } else {
      specs.push(t);
      i++;
    }
  }
  return specs;
}

/**
 * npx-style runners take -p/--package, else the first positional (the rest are its arguments).
 * `npm exec` parses its own flags anywhere before `--`, so it keeps scanning for -p. When the command
 * run is itself a package manager or wrapper (`npx npm i x`), its arguments are parsed too.
 */
function runner(pm: string, tokens: string[], out: Out, npmExec: boolean, preNamed: string[]): void {
  const named = [...preNamed];
  let first: number | undefined;
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i] as string;
    if (t === "--") {
      if (first === undefined && tokens[i + 1] !== undefined) first = i + 1;
      break;
    }
    if (t === "-p" || t === "--package") {
      const v = tokens[++i];
      if (v !== undefined) named.push(v);
    } else if (t.startsWith("--package=") || t.startsWith("-p=")) {
      named.push(t.slice(t.indexOf("=") + 1));
    } else if (t.startsWith("-")) {
      i += flagStep(pm, tokens, i, out, true).consumed - 1;
    } else if (first === undefined) {
      first = i;
      if (!npmExec) break;
    }
  }
  const command = first === undefined ? undefined : (tokens[first] as string);
  addSpecs(out, named.length ? named : command === undefined ? [] : [command]);
  if (command !== undefined && isPmOrWrapper(command)) {
    parseSegment([bareName(command), ...tokens.slice((first as number) + 1)], out, false);
  } else if (command !== undefined && mentionsPm(tokens.slice((first as number) + 1).join(" "))) {
    out.concerns.push(`${clean(command)} is handed a package-manager command Safehop cannot follow`);
  }
}

/** `npm init foo` runs create-foo; `@scope` runs @scope/create; `@scope/foo` runs @scope/create-foo. */
function createPackage(initializer: string): string {
  if (!initializer.startsWith("@")) return `create-${initializer}`;
  const at = initializer.indexOf("@", 1);
  const name = at > 0 ? initializer.slice(0, at) : initializer;
  const version = at > 0 ? initializer.slice(at) : "";
  const slash = name.indexOf("/");
  return slash < 0 ? `${name}/create${version}` : `${name.slice(0, slash)}/create-${name.slice(slash + 1)}${version}`;
}
