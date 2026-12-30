import semver from "semver";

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

/** Only names and versions that are safe to send to OSV and show in a terminal. */
export function isScannable(name: string, version: string): boolean {
  return name.length <= 214 && NPM_NAME.test(name) && semver.valid(version) !== null;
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
    byId.set(id, { ...seen, ...best, direct: seen.direct || p.direct, devOnly: seen.devOnly && p.devOnly });
  }
  return [...byId.values()];
}

/** Adds a skip once per name and reason. */
export function addSkip(skipped: SkippedPackage[], name: string, reason: string): void {
  if (!skipped.some((s) => s.name === name && s.reason === reason)) skipped.push({ name, reason });
}
