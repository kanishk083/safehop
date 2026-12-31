import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { LockImporter } from "../lockfile/types.js";
import { readImports, SOURCE_EXTENSIONS } from "./imports.js";
import { packageOfSpecifier } from "./specifier.js";

export type Evidence =
  | { kind: "import"; file: string; line: number }
  | { kind: "jsx"; file: string }
  | { kind: "script"; script: string | null }
  | { kind: "config"; file: string };

export type Usage =
  | { status: "done"; files: number; used: Map<string, Map<string, Evidence>> }
  | { status: "unknown"; files: number; reason: string };

export const MAX_SOURCE_FILES = 20_000;
export const MAX_PARSE_BYTES = 1024 * 1024;

const UNREADABLE = /\.(vue|svelte|astro)$/;
const TYPES_ONLY = /\.d\.[mc]?ts$/;
const CONFIG_FILE = /(^[^.].*\.config\.[^.]+$)|(^\.[^.]+rc$)|(^\.[^.]+rc\.(js|cjs|mjs|json|yaml|yml)$)/;
const PLUGIN_PREFIXES = ["eslint-plugin-", "eslint-config-", "@babel/plugin-", "@babel/preset-", "babel-plugin-", "babel-preset-", "prettier-plugin-", "postcss-"];
const NOT_CONFIG_FIELDS = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "scripts"];
const QUOTED = /"([^"\\\n]*)"|'([^'\\\n]*)'|`([^`\\\n]*)`/g;
const utf8 = new TextDecoder("utf-8", { fatal: true });

class Unknown extends Error {}

const normalize = (p: string): string => {
  const s = p.replace(/\\/g, "/").replace(/^\.\/+/, "").replace(/\/+$/, "");
  return s === "" ? "." : s;
};
const inside = (file: string, importer: string): boolean => importer === "." || file.startsWith(`${importer}/`);
const unscoped = (name: string): string => name.slice(name.indexOf("/") + 1);

function quotedStrings(text: string): { value: string; index: number }[] {
  const out: { value: string; index: number }[] = [];
  for (const m of text.matchAll(QUOTED)) out.push({ value: m[1] ?? m[2] ?? m[3] ?? "", index: m.index });
  return out;
}

/** Line numbers for ascending indexes, counted in one pass over the text. */
function lineCounter(text: string): (index: number) => number {
  let pos = 0;
  let line = 1;
  return (index) => {
    for (; pos < index; pos++) if (text.charCodeAt(pos) === 10) line++;
    return line;
  };
}

/** A require(), require.resolve() or import() whose argument is not a plain string. */
const COMPUTED_REQUIRE = /\b(?:require(?:\s*\??\.\s*resolve)?(?:\s*\?\.)?|import)\s*\(\s*(?![\s"'`)])/;

function readJson(path: string): Record<string, unknown> | null {
  try {
    const v: unknown = JSON.parse(readFileSync(path, "utf8").replace(/^\uFEFF/, ""));
    return typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

/** Which packages a project's own source, npm scripts and config files use, per importer. Reads files only. */
export function findUsage(root: string, importers: LockImporter[]): Usage {
  const byPath = new Map<string, LockImporter>();
  for (const imp of importers) {
    const path = normalize(imp.path);
    if (path === ".." || path.startsWith("../") || path.startsWith("/")) continue;
    byPath.set(path, imp);
  }
  if (!byPath.has(".")) byPath.set(".", { path: ".", deps: [] });
  // Deepest first, so the first importer containing a file owns it.
  const paths = [...byPath.keys()].sort((a, b) => b.length - a.length);
  const owner = (file: string): string => paths.find((p) => inside(file, p)) ?? ".";
  /** The importer itself, then every importer above it: Node resolves a package by walking up. */
  const chain = (importer: string): string[] => paths.filter((p) => p === importer || (importer !== "." && inside(importer, p)));

  const used = new Map<string, Map<string, Evidence>>();
  const record = (importer: string, name: string, evidence: Evidence): void => {
    let m = used.get(importer);
    if (!m) used.set(importer, (m = new Map()));
    if (!m.has(name)) m.set(name, evidence);
  };
  /** Credit a use to the nearest importer, from `from` up, that declares a matching dependency. */
  const credit = (from: string, matches: (dep: LockImporter["deps"][number]) => boolean, evidence: Evidence): void => {
    for (const p of chain(from)) {
      const deps = byPath.get(p)?.deps.filter(matches) ?? [];
      for (const d of deps) record(p, d.name, evidence);
      if (deps.length > 0) return;
    }
  };

  const jsxSource = (importer: string): string => {
    for (const p of chain(importer)) {
      const text = (() => {
        try {
          return readFileSync(join(root, p, "tsconfig.json"), "utf8");
        } catch {
          return null;
        }
      })();
      const m = text && /"jsxImportSource"\s*:\s*"([^"]+)"/.exec(text);
      if (m?.[1]) return m[1];
    }
    return "react";
  };

  /** For files Babel can't read: every quoted package name counts, and a computed require makes it unknown. */
  const searchText = (text: string, file: string, importer: string): void => {
    const lineAt = lineCounter(text);
    const computed = COMPUTED_REQUIRE.exec(text);
    if (computed) throw new Unknown(`dynamic require or import at ${file}:${lineCounter(text)(computed.index)}`);
    for (const s of quotedStrings(text)) {
      const name = packageOfSpecifier(s.value);
      if (name) credit(importer, (d) => d.name === name, { kind: "import", file, line: lineAt(s.index) });
    }
  };

  const configFiles: string[] = [];
  let files = 0;

  const readSource = (full: string, rel: string): void => {
    files++;
    if (files > MAX_SOURCE_FILES) throw new Unknown(`more than ${MAX_SOURCE_FILES} source files`);
    const importer = owner(rel);
    const buf = readFileSync(full);
    let text: string | null = null;
    if (buf.length <= MAX_PARSE_BYTES) {
      try {
        text = utf8.decode(buf);
      } catch {
        text = null;
      }
    }
    if (text === null) return searchText(buf.toString("latin1"), rel, importer);
    const scan = readImports(text, rel);
    if (scan.failed) return searchText(text, rel, importer);
    if (scan.dynamic !== null) throw new Unknown(`dynamic require or import at ${rel}:${scan.dynamic}`);
    for (const i of scan.imports) credit(importer, (d) => d.name === i.name, { kind: "import", file: rel, line: i.line });
    if (scan.jsx) {
      const source = jsxSource(importer);
      credit(importer, (d) => d.name === source, { kind: "jsx", file: rel });
    }
  };

  const walk = (dir: string, rel: string): void => {
    const entries = readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const e of entries) {
      if (e.isSymbolicLink()) continue;
      const childRel = rel === "" ? e.name : `${rel}/${e.name}`;
      const full = join(dir, e.name);
      if (e.isDirectory()) {
        if (e.name === "node_modules" || e.name.startsWith(".")) continue;
        walk(full, childRel);
      } else if (e.isFile()) {
        if (UNREADABLE.test(e.name)) throw new Unknown(`${childRel} is a .vue/.svelte/.astro file Safehop cannot read yet`);
        if (CONFIG_FILE.test(e.name)) configFiles.push(childRel);
        if (SOURCE_EXTENSIONS.some((x) => e.name.endsWith(x)) && !TYPES_ONLY.test(e.name)) readSource(full, childRel);
      }
    }
  };

  // Dot-directories are skipped, but dot-files at any level (.eslintrc.json) are config.
  try {
    walk(root, "");
    if (files === 0) return { status: "unknown", files, reason: "no source files found" };

    for (const [path, imp] of byPath) {
      const pkg = readJson(join(root, path, "package.json"));
      if (!pkg) continue;
      const scripts = typeof pkg.scripts === "object" && pkg.scripts !== null ? (pkg.scripts as Record<string, unknown>) : {};
      for (const [script, body] of Object.entries(scripts)) {
        if (typeof body !== "string") continue;
        for (const raw of body.split(/[\s&;()|]+/)) {
          const word = raw.replace(/^["']|["']$/g, "");
          if (word === "" || /^[A-Za-z_][A-Za-z0-9_]*=/.test(word)) continue;
          // `--require=ts-node/register` names a package after the `=`; `-r dotenv/config` as its own word.
          const value = word.startsWith("-") && word.includes("=") ? word.slice(word.indexOf("=") + 1) : word;
          const pkgName = packageOfSpecifier(value);
          credit(path, (d) => d.bins.includes(word) || d.name === word || unscoped(d.name) === word || d.name === pkgName, { kind: "script", script });
        }
      }
      if (Object.keys(scripts).length > 0) {
        for (const d of imp.deps) if (d.hasBin && d.bins.length === 0) record(path, d.name, { kind: "script", script: null });
      }
      const config = { ...pkg };
      for (const f of NOT_CONFIG_FIELDS) delete config[f];
      configStrings(JSON.stringify(config), path === "." ? "package.json" : `${path}/package.json`, path);
    }
    for (const rel of configFiles) configStrings(readFileSync(join(root, rel), "utf8"), rel, owner(rel));
  } catch (err) {
    if (err instanceof Unknown) return { status: "unknown", files, reason: err.message };
    return { status: "unknown", files, reason: `could not read the project: ${err instanceof Error ? err.message : String(err)}` };
  }
  return { status: "done", files, used };

  function configStrings(text: string, file: string, importer: string): void {
    const values = new Set(quotedStrings(text).map((s) => s.value));
    for (const v of values) {
      const spec = packageOfSpecifier(v);
      credit(
        importer,
        (d) => d.name === v || d.name === spec || PLUGIN_PREFIXES.some((p) => d.name.startsWith(p) && d.name.slice(p.length) === v),
        { kind: "config", file },
      );
    }
  }
}
