import { readFileSync, statSync } from "node:fs";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { parseSpec } from "../spec.js";
import type { ParsedCommand } from "./command.js";

const MAX_CONFIG_BYTES = 1_000_000;
const PUBLIC_REGISTRY = /^https:\/\/registry\.npmjs\.org\/?$/i;

/** Read only registry selectors. Auth entries and registry URLs never enter reasons or requests. */
function selectors(file: string): Map<string, string> {
  let text: string;
  try {
    const stat = statSync(file);
    if (!stat.isFile() || stat.size > MAX_CONFIG_BYTES) throw new Error("unsafe .npmrc");
    text = readFileSync(file, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return new Map();
    throw new Error("could not read .npmrc registry settings");
  }
  const found = new Map<string, string>();
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith(";")) continue;
    const equals = trimmed.indexOf("=");
    if (equals < 0) continue;
    const key = trimmed.slice(0, equals).trim().toLowerCase();
    if (key === "registry" || /^@[^/:\s]+:registry$/.test(key)) {
      found.set(key, trimmed.slice(equals + 1).trim());
    }
  }
  return found;
}

/** Project settings override user settings. Unknown or private origins are never queried on npm/OSV. */
export function applyNpmrc(parsed: ParsedCommand, cwd: string, homeDir: string, env: NodeJS.ProcessEnv): ParsedCommand {
  if (parsed.specs.length === 0 && !parsed.bareInstall) return parsed;
  if (parsed.mayUseOtherRegistry) {
    return { specs: [], concerns: [...parsed.concerns, "command may change registry settings; packages were not checked"] };
  }
  if (parsed.mayChangeCwd) {
    return { specs: [], concerns: [...parsed.concerns, "command may select another project directory; .npmrc could not be checked"] };
  }
  let selected: Map<string, string>;
  try {
    const inherited = new Map(Object.entries(env).map(([key, value]) => [key.toLowerCase(), value]));
    const globalConfig = inherited.get("npm_config_globalconfig");
    const userConfig = inherited.get("npm_config_userconfig") ?? join(homeDir, ".npmrc");
    if ((globalConfig && !isAbsolute(globalConfig)) || !isAbsolute(userConfig)) {
      throw new Error("ambiguous npm config path");
    }
    selected = globalConfig ? selectors(globalConfig) : new Map();
    for (const [key, value] of selectors(userConfig)) selected.set(key, value);
    const ancestors: string[] = [];
    for (let dir = resolve(cwd); ; dir = dirname(dir)) {
      ancestors.push(dir);
      if (dir === dirname(dir)) break;
    }
    for (const dir of ancestors.reverse()) {
      for (const [key, value] of selectors(join(dir, ".npmrc"))) selected.set(key, value);
    }
    for (const [key, value] of inherited) {
      const configKey = key.replace(/^npm_config_/, "");
      if (key.startsWith("npm_config_") && value !== undefined &&
          (configKey === "registry" || /^@[^/:\s]+:registry$/.test(configKey))) selected.set(configKey, value);
    }
  } catch {
    return { specs: [], concerns: [...parsed.concerns, "could not read .npmrc registry settings; packages were not checked"] };
  }

  if (selected.has("registry") && !PUBLIC_REGISTRY.test(selected.get("registry")!)) {
    return { specs: [], concerns: [...parsed.concerns, "project or user .npmrc overrides the public registry; packages were not checked"] };
  }

  const specs: string[] = [];
  const concerns = [...parsed.concerns];
  for (const raw of parsed.specs) {
    const spec = parseSpec(raw);
    const scope = spec.kind === "registry" && spec.name.startsWith("@") ? spec.name.slice(0, spec.name.indexOf("/")) : undefined;
    const registry = scope && selected.get(`${scope.toLowerCase()}:registry`);
    if (registry !== undefined && !PUBLIC_REGISTRY.test(registry)) {
      concerns.push(`${scope}: private registry: not checked; ask before installing`);
    } else {
      specs.push(raw);
    }
  }
  return { specs, concerns };
}
