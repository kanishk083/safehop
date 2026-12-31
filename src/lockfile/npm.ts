import { clean } from "../fixsafety/signals.js";
import {
  addRoot,
  addSkip,
  dedupe,
  isRecord,
  isScannable,
  isStringMap,
  LockfileError,
  stripBom,
  type InstalledPackage,
  type LockfileResult,
  type LockImporter,
  type Root,
  type SkippedPackage,
} from "./types.js";

interface NpmEntry {
  name?: string;
  version?: string;
  resolved?: string;
  link?: boolean;
  dev?: boolean;
  bin?: string | Record<string, string>;
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
  peerDependencies?: Record<string, string>;
}

const NM = "node_modules/";
const PUBLIC_REGISTRY = "registry.npmjs.org";

function isEntry(value: unknown): value is NpmEntry {
  return isRecord(value)
    && ["name", "version", "resolved"].every((k) => value[k] === undefined || typeof value[k] === "string")
    && ["link", "dev"].every((k) => value[k] === undefined || typeof value[k] === "boolean")
    && ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]
      .every((k) => value[k] === undefined || isStringMap(value[k]));
}

const isImporter = (key: string) => key === "" || !key.split("/").includes("node_modules");
const lastName = (key: string) => {
  const i = key.lastIndexOf(NM);
  return i === -1 ? key : key.slice(i + NM.length);
};
/** The next location Node would search after `loc` (`null` once past the root). */
function parentLocation(loc: string): string | null {
  if (loc === "") return null;
  const i = loc.lastIndexOf(`/${NM}`);
  if (i !== -1) return loc.slice(0, i);
  return "";
}

/** Why a lockfile entry is not sent to OSV, or null if it is a public registry package. */
function skipReason(entry: NpmEntry): string | null {
  if (entry.link) return "workspace link";
  const r = entry.resolved;
  if (r === undefined) return "registry unknown";
  if (r.startsWith("git") || r.startsWith("github:")) return "git";
  if (r.startsWith("file:")) return "local";
  try {
    const url = new URL(r);
    if (url.protocol !== "https:" && url.protocol !== "http:") return "git";
    if (url.hostname !== PUBLIC_REGISTRY) return "private registry";
  } catch {
    return "local";
  }
  return null;
}

export function parseNpmLock(text: string, file: string): LockfileResult {
  const label = clean(file);
  let data: unknown;
  try {
    data = JSON.parse(stripBom(text)) as typeof data;
  } catch {
    throw new LockfileError(`${label} is not valid JSON`);
  }
  if (!isRecord(data)) throw new LockfileError(`${label} is damaged: expected an object`);
  if (data.lockfileVersion !== undefined && typeof data.lockfileVersion !== "number" && typeof data.lockfileVersion !== "string") {
    throw new LockfileError(`${label} is damaged: "lockfileVersion" must be a number or string`);
  }
  if (data.lockfileVersion !== 2 && data.lockfileVersion !== 3) {
    if (data.lockfileVersion === 1 || data.lockfileVersion === undefined) {
      throw new LockfileError(`${label} lockfileVersion 1 is not supported: run npm install with npm 7 or newer to upgrade it`);
    }
    throw new LockfileError(`${label} lockfileVersion ${clean(String(data.lockfileVersion))} is not supported`);
  }
  if (!isRecord(data.packages)) throw new LockfileError(`${label} is damaged: has no usable "packages" section`);
  const skipped: SkippedPackage[] = [];
  const entries: Record<string, NpmEntry> = Object.create(null);
  for (const [key, value] of Object.entries(data.packages)) {
    if (isEntry(value)) entries[key] = value;
    else addSkip(skipped, lastName(key) || "(root)", "invalid entry");
  }
  const reached = new Map<string, { depth: number; path: string[] }>();
  const queue: { loc: string; depth: number; path: string[] }[] = [];

  const resolve = (from: string, dep: string): string | null => {
    for (let loc: string | null = from; loc !== null; loc = parentLocation(loc)) {
      const key = loc === "" ? `${NM}${dep}` : `${loc}/${NM}${dep}`;
      if (key in entries) return key;
    }
    return null;
  };
  const nameOf = (key: string) => entries[key]?.name ?? lastName(key);

  const visit = (from: string, deps: Record<string, string> | undefined, depth: number, path: string[]) => {
    for (const dep of Object.keys(deps ?? {})) {
      const key = resolve(from, dep);
      if (key === null || reached.has(key) || isImporter(key)) continue;
      const next = { depth: depth + 1, path: [...path, nameOf(key)] };
      reached.set(key, next);
      if (!entries[key]?.link) queue.push({ loc: key, ...next });
    }
  };

  for (const key of Object.keys(entries).filter(isImporter)) {
    const e = entries[key] ?? {};
    for (const deps of [e.dependencies, e.devDependencies, e.optionalDependencies, e.peerDependencies]) visit(key, deps, 0, []);
  }
  for (let i = 0; i < queue.length; i++) {
    const { loc, depth, path } = queue[i] as (typeof queue)[number];
    const e = entries[loc] ?? {};
    for (const deps of [e.dependencies, e.optionalDependencies, e.peerDependencies]) visit(loc, deps, depth, path);
  }

  const importerKeys = Object.keys(entries).filter(isImporter);
  const importers: LockImporter[] = [];
  const rootsByKey = new Map<string, Root[]>();
  for (const imp of importerKeys) {
    const e = entries[imp] ?? {};
    const importer = imp === "" ? "." : imp;
    const names = [...new Set([e.dependencies, e.devDependencies, e.optionalDependencies, e.peerDependencies].flatMap((d) => Object.keys(d ?? {})))];
    const deps = names.map((name) => {
      const key = resolve(imp, name);
      const bin = key === null ? undefined : entries[key]?.bin;
      const bins = typeof bin === "string" ? [name.replace(/^@[^/]+\//, "")] : Object.keys(bin ?? {});
      return { name, bins, hasBin: bins.length > 0 };
    });
    importers.push({ path: importer, deps });
    for (const name of names) {
      const start = resolve(imp, name);
      if (start === null || isImporter(start)) continue;
      const seen = new Set([start]);
      const stack = [start];
      for (let key = stack.pop(); key !== undefined; key = stack.pop()) {
        addRoot(rootsByKey, key, { importer, name });
        const entry = entries[key] ?? {};
        if (entry.link) continue;
        for (const d of [entry.dependencies, entry.optionalDependencies, entry.peerDependencies].flatMap((m) => Object.keys(m ?? {}))) {
          const next = resolve(key, d);
          if (next === null || isImporter(next) || seen.has(next)) continue;
          seen.add(next);
          stack.push(next);
        }
      }
    }
  }

  const found: InstalledPackage[] = [];
  for (const [key, entry] of Object.entries(entries)) {
    if (isImporter(key)) continue;
    const name = nameOf(key);
    const reason = skipReason(entry);
    if (reason) {
      addSkip(skipped, name, reason);
      continue;
    }
    const version = entry.version ?? "";
    if (!isScannable(name, version)) {
      addSkip(skipped, name, "invalid name or version");
      continue;
    }
    const where = reached.get(key);
    const path = where?.path ?? key.split(NM).filter(Boolean).map((s) => s.replace(/\/$/, ""));
    const depth = where?.depth ?? path.length;
    const roots = rootsByKey.get(key) ?? [];
    found.push({ name, version, direct: depth === 1 && where !== undefined, devOnly: entry.dev === true, depth, path, roots });
  }
  return { kind: "npm", file, lockfileVersion: String(data.lockfileVersion), packages: dedupe(found), skipped, importers };
}
