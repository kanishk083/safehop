import { builtinModules } from "node:module";
import { isNpmName } from "../lockfile/types.js";

const BUILTINS = new Set(builtinModules);

/** The npm package an import specifier names, or null for relative paths, built-ins, URLs, aliases and invalid names. */
export function packageOfSpecifier(spec: string): string | null {
  if (spec === "" || /^[./#~]/.test(spec) || spec.includes(":") || spec.includes("\\")) return null;
  const parts = spec.split("/");
  const name = spec.startsWith("@") ? parts.slice(0, 2).join("/") : (parts[0] as string);
  if (spec.startsWith("@") && parts.length < 2) return null;
  if (BUILTINS.has(name)) return null;
  return isNpmName(name) ? name : null;
}
