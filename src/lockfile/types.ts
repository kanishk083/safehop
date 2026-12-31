import semver from "semver";

/** A direct dependency of one importer ("." for the root, else its directory relative to the lockfile). */
export interface Root {
  importer: string;
  name: string;
}

export interface ImporterDep {
  name: string;
  /** Command names the package installs, when the lockfile records them (npm does, pnpm does not). */
  bins: string[];
  hasBin: boolean;
}

/** One package.json the lockfile covers, with all of its direct dependencies. */
export interface LockImporter {
  path: string;
  deps: ImporterDep[];
}

export interface InstalledPackage {
  name: string;
  version: string;
  /** Listed in some importer's package.json. */
  direct: boolean;
  /** Every path from an importer goes through a devDependency. */
  devOnly: boolean;
  /** Shortest path length from an importer; direct = 1. */
  depth: number;
  /** One shortest path of package names, ending with this package. */
  path: string[];
  /** Every direct dependency, per importer, whose dependency tree contains this package (itself when direct). */
  roots: Root[];
}

export interface SkippedPackage {
  name: string;
  reason: string;
}

export interface LockfileResult {
  kind: "npm" | "pnpm";
  file: string;
  lockfileVersion: string;
  packages: InstalledPackage[];
  skipped: SkippedPackage[];
  importers: LockImporter[];
}

export class LockfileError extends Error {}

export function isRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

export function isStringMap(value: unknown): value is Record<string, string> {
  return isRecord(value) && Object.values(value).every((v) => typeof v === "string");
}

export const MAX_LOCKFILE_BYTES = 50 * 1024 * 1024;

const NPM_NAME = /^(?:@[A-Za-z0-9\-*~][A-Za-z0-9\-*._~]*\/)?[A-Za-z0-9\-~][A-Za-z0-9\-._~]*$/;

/** A syntactically valid npm package name. */
export const isNpmName = (name: string) => name.length <= 214 && NPM_NAME.test(name);

/** Only names and versions that are safe to send to OSV and show in a terminal. */
export function isScannable(name: string, version: string): boolean {
  return isNpmName(name) && semver.valid(version) !== null;
}

export const stripBom = (text: string) => (text.charCodeAt(0) === 0xfeff ? text.slice(1) : text);

/** Merges copies of the same name@version: direct if any is, dev-only only if all are, shortest path wins. */
export function dedupe(found: InstalledPackage[]): InstalledPackage[] {
  const byId = new Map<string, InstalledPackage>();
  for (const p of found) {
    const id = `${p.name}@${p.version}`;
    const seen = byId.get(id);
    if (!seen) {
      byId.set(id, { ...p });
      continue;
    }
    const best = p.depth < seen.depth ? { depth: p.depth, path: p.path } : { depth: seen.depth, path: seen.path };
    const roots = [...seen.roots];
    for (const r of p.roots) if (!roots.some((x) => x.importer === r.importer && x.name === r.name)) roots.push(r);
    byId.set(id, { ...seen, ...best, direct: seen.direct || p.direct, devOnly: seen.devOnly && p.devOnly, roots });
  }
  return [...byId.values()];
}

/** Adds a root to the list kept for a key, once. */
export function addRoot(map: Map<string, Root[]>, key: string, root: Root): void {
  const list = map.get(key);
  if (!list) map.set(key, [root]);
  else if (!list.some((r) => r.importer === root.importer && r.name === root.name)) list.push(root);
}

/** Adds a skip once per name and reason. */
export function addSkip(skipped: SkippedPackage[], name: string, reason: string): void {
  if (!skipped.some((s) => s.name === name && s.reason === reason)) skipped.push({ name, reason });
}
