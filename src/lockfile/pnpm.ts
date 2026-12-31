import { parseAllDocuments } from "yaml";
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

type DepMap = Record<string, string | { version?: string }>;
interface Importer {
  dependencies?: DepMap;
  devDependencies?: DepMap;
  optionalDependencies?: DepMap;
}
interface Node {
  dependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
  resolution?: { type?: string; tarball?: string; directory?: string };
  hasBin?: boolean;
}
interface Doc {
  lockfileVersion?: unknown;
  importers?: Record<string, Importer>;
  packages?: Record<string, Node>;
  snapshots?: Record<string, Node>;
  dependencies?: DepMap;
  devDependencies?: DepMap;
  optionalDependencies?: DepMap;
}

/** Removes trailing "(…)" groups (peers, patch hashes), which can nest. */
function stripGroups(key: string): string {
  let end = key.length;
  while (end > 0 && key[end - 1] === ")") {
    let depth = 0;
    let i = end - 1;
    for (; i >= 0; i--) {
      if (key[i] === ")") depth++;
      else if (key[i] === "(" && --depth === 0) break;
    }
    if (i < 0) break;
    end = i;
  }
  return key.slice(0, end);
}

/** "name@version" → parts; the separator is the first "@" after a scope's leading "@". */
function splitId(id: string): { name: string; version: string } {
  const at = id.indexOf("@", 1);
  return at === -1 ? { name: id, version: "" } : { name: id.slice(0, at), version: id.slice(at + 1) };
}

const versionOf = (v: DepMap[string]) => (typeof v === "string" ? v : (v?.version ?? ""));

function isImporter(value: unknown): value is Importer {
  return isRecord(value) && ["dependencies", "devDependencies", "optionalDependencies"].every((k) => {
    const deps = value[k];
    return deps === undefined || (isRecord(deps) && Object.values(deps).every((v) =>
      typeof v === "string" || (isRecord(v) && (v.version === undefined || typeof v.version === "string")),
    ));
  });
}

function isNode(value: unknown): value is Node {
  if (!isRecord(value)) return false;
  if (!["dependencies", "optionalDependencies"].every((k) => value[k] === undefined || isStringMap(value[k]))) return false;
  const res = value.resolution;
  return res === undefined || (isRecord(res) && ["type", "tarball", "directory"]
    .every((k) => res[k] === undefined || typeof res[k] === "string"));
}

export function parsePnpmLock(text: string, file: string): LockfileResult {
  const label = clean(file);
  const docs = parseAllDocuments(stripBom(text));
  const list = Array.isArray(docs) ? docs : [docs];
  if (list.some((d) => d.errors.length > 0) || list.length === 0) throw new LockfileError(`${label} is not valid YAML`);
  let raw: unknown;
  try {
    raw = list[list.length - 1]?.toJS({ maxAliasCount: 100 });
  } catch {
    throw new LockfileError(`${label} is damaged: cannot read YAML document`);
  }
  if (!isRecord(raw)) throw new LockfileError(`${label} is damaged: expected an object`);
  if (raw.lockfileVersion !== undefined && typeof raw.lockfileVersion !== "number" && typeof raw.lockfileVersion !== "string") {
    throw new LockfileError(`${label} is damaged: "lockfileVersion" must be a number or string`);
  }
  for (const key of ["importers", "packages", "snapshots"]) {
    if (raw[key] !== undefined && !isRecord(raw[key])) throw new LockfileError(`${label} is damaged: "${key}" must be a map`);
  }
  const doc = raw as Doc;

  const v = String(doc.lockfileVersion ?? "");
  const v6 = /^6\./.test(v);
  if (!v6 && !/^9\./.test(v)) throw new LockfileError(`${label} lockfileVersion ${clean(v) || "(missing)"} is not supported`);

  const skipped: SkippedPackage[] = [];
  const invalidNodes = new Set<string>();
  const readNodes = (values: Record<string, unknown>): Record<string, Node> => Object.fromEntries(
    Object.entries(values).filter(([key, value]) => {
      if (isNode(value)) return true;
      invalidNodes.add(key);
      addSkip(skipped, splitId(stripGroups(key.replace(/^\//, ""))).name, "invalid entry");
      return false;
    }),
  ) as Record<string, Node>;
  const packages = readNodes(doc.packages ?? {});
  const nodes = v6 ? packages : readNodes(doc.snapshots ?? {});
  const importerValues: Record<string, unknown> = doc.importers ?? {
    ".": { dependencies: doc.dependencies, devDependencies: doc.devDependencies, optionalDependencies: doc.optionalDependencies },
  };
  const importers = Object.fromEntries(Object.entries(importerValues).filter(([key, value]) => {
    if (isImporter(value)) return true;
    addSkip(skipped, key, "invalid entry");
    return false;
  })) as Record<string, Importer>;
  const nodeKey = (id: string) => (v6 ? `/${id}` : id);

  /** The graph node a reference points to, or null when it is not a registry package (recorded in skipped). */
  const target = (dep: string, ref: string): string | null => {
    if (/^\d/.test(ref)) return nodeKey(`${dep}@${ref}`);
    if (ref.startsWith("link:")) addSkip(skipped, dep, "workspace link");
    else if (ref.startsWith("file:")) addSkip(skipped, dep, "local");
    else if (/^(https?:|git)/.test(ref)) addSkip(skipped, dep, "git or tarball");
    else return nodeKey(ref.replace(/^\//, ""));
    return null;
  };

  const reached = new Map<string, { depth: number; path: string[]; prod: boolean }>();
  const walk = (roots: { key: string }[], prod: boolean) => {
    const queue: { key: string; depth: number; path: string[] }[] = [];
    const enqueue = (key: string, depth: number, path: string[]) => {
      if (invalidNodes.has(key) || invalidNodes.has(nodeKey(stripGroups(key.replace(/^\//, ""))))) return;
      const seen = reached.get(key);
      const name = splitId(stripGroups(key.replace(/^\//, ""))).name;
      if (seen && (seen.prod || !prod)) return;
      const next = { depth, path: [...path, name] };
      reached.set(key, seen ? { ...seen, prod: true } : { ...next, prod });
      queue.push({ key, ...next });
    };
    for (const r of roots) enqueue(r.key, 1, []);
    for (let i = 0; i < queue.length; i++) {
      const { key, depth, path } = queue[i] as (typeof queue)[number];
      const n = nodes[key] ?? {};
      for (const deps of [n.dependencies, n.optionalDependencies]) {
        for (const [dep, ref] of Object.entries(deps ?? {})) {
          const t = target(dep, String(ref));
          if (t !== null) enqueue(t, depth + 1, path);
        }
      }
    }
  };

  const roots = (pick: (i: Importer) => (DepMap | undefined)[]) =>
    Object.values(importers).flatMap((imp) =>
      pick(imp).flatMap((deps) =>
        Object.entries(deps ?? {}).flatMap(([dep, val]) => {
          const t = target(dep, versionOf(val));
          return t === null ? [] : [{ key: t }];
        }),
      ),
    );
  const directKeys = new Set([...roots((i) => [i.dependencies, i.optionalDependencies, i.devDependencies])].map((r) => r.key));
  walk(roots((i) => [i.dependencies, i.optionalDependencies]), true);
  walk(roots((i) => [i.devDependencies]), false);

  const lockImporters: LockImporter[] = [];
  const rootsByKey = new Map<string, Root[]>();
  for (const [importer, imp] of Object.entries(importers)) {
    const deps: LockImporter["deps"] = [];
    for (const map of [imp.dependencies, imp.devDependencies, imp.optionalDependencies]) {
      for (const [name, val] of Object.entries(map ?? {})) {
        if (deps.some((d) => d.name === name)) continue;
        const start = target(name, versionOf(val));
        const hasBin = start !== null && packages[nodeKey(stripGroups(start.replace(/^\//, "")))]?.hasBin === true;
        deps.push({ name, bins: [], hasBin });
        if (start === null) continue;
        const seen = new Set([start]);
        const stack = [start];
        for (let key = stack.pop(); key !== undefined; key = stack.pop()) {
          addRoot(rootsByKey, key, { importer, name });
          const n = nodes[key] ?? {};
          for (const [dep, ref] of [n.dependencies, n.optionalDependencies].flatMap((m) => Object.entries(m ?? {}))) {
            const next = target(dep, String(ref));
            if (next === null || seen.has(next)) continue;
            seen.add(next);
            stack.push(next);
          }
        }
      }
    }
    lockImporters.push({ path: importer, deps });
  }

  const found: InstalledPackage[] = [];
  for (const [key, where] of reached) {
    const id = stripGroups(key.replace(/^\//, ""));
    const { name, version } = splitId(id);
    const res = packages[nodeKey(id)]?.resolution;
    if (res?.type === "directory") {
      addSkip(skipped, name, "local");
      continue;
    }
    if (res?.type || res?.tarball) {
      addSkip(skipped, name, "git or tarball");
      continue;
    }
    if (!isScannable(name, version)) {
      addSkip(skipped, name, "invalid name or version");
      continue;
    }
    const roots = rootsByKey.get(key) ?? [];
    found.push({ name, version, direct: directKeys.has(key), devOnly: !where.prod, depth: where.depth, path: where.path, roots });
  }
  return { kind: "pnpm", file, lockfileVersion: v, packages: dedupe(found), skipped, importers: lockImporters };
}
