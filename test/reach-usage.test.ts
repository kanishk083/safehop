import { mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, expect, it } from "vitest";
import type { LockImporter } from "../src/lockfile/types.js";
import { findUsage, type Evidence, type Usage } from "../src/reach/usage.js";

function project(files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), "safehop-reach-"));
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), text);
  }
  return dir;
}
const imp = (path: string, ...names: string[]): LockImporter => ({ path, deps: names.map((name) => ({ name, bins: [], hasBin: false })) });
const usedIn = (u: Usage, importer = "."): Map<string, Evidence> => (u.status === "done" ? (u.used.get(importer) ?? new Map()) : new Map());

describe("findUsage", () => {
  it("records an import with file and line", () => {
    const u = findUsage(project({ "src/a.ts": '\nimport x from "lodash";' }), [imp(".", "lodash", "qs")]);
    expect(u).toMatchObject({ status: "done", files: 1 });
    expect(usedIn(u).get("lodash")).toEqual({ kind: "import", file: "src/a.ts", line: 2 });
    expect(usedIn(u).has("qs")).toBe(false);
  });

  it("skips node_modules, dot directories and nested importers", () => {
    const u = findUsage(
      project({ "node_modules/x/i.js": 'require("qs")', ".next/i.js": 'require("qs")', "packages/w/i.js": 'require("qs")', "i.js": "" }),
      [imp(".", "qs"), imp("packages/w", "qs")],
    );
    expect(usedIn(u).has("qs")).toBe(false);
    expect(usedIn(u, "packages/w").get("qs")).toEqual({ kind: "import", file: "packages/w/i.js", line: 1 });
  });

  it("counts JSX as a use of react, or of jsxImportSource", () => {
    const a = findUsage(project({ "a.tsx": "export const A = () => <b/>;" }), [imp(".", "react")]);
    expect(usedIn(a).get("react")).toEqual({ kind: "jsx", file: "a.tsx" });
    const b = findUsage(
      project({ "a.tsx": "export const A = () => <b/>;", "tsconfig.json": '{"compilerOptions":{"jsxImportSource":"preact"}}' }),
      [imp(".", "react", "preact")],
    );
    expect([...usedIn(b).keys()]).toEqual(["preact"]);
  });

  it("counts a bin, name or unscoped name in an npm script", () => {
    const u = findUsage(project({ "package.json": '{"scripts":{"build":"next build && npx tsc","x":"cross-env A=1 @s/tool"}}', "i.js": "" }), [
      {
        path: ".",
        deps: [
          { name: "next", bins: ["next"], hasBin: true },
          { name: "typescript", bins: ["tsc"], hasBin: true },
          { name: "@s/tool", bins: [], hasBin: false },
          { name: "qs", bins: [], hasBin: false },
        ],
      },
    ]);
    expect(usedIn(u).get("next")).toEqual({ kind: "script", script: "build" });
    expect(usedIn(u).get("typescript")).toEqual({ kind: "script", script: "build" });
    expect(usedIn(u).get("@s/tool")).toEqual({ kind: "script", script: "x" });
    expect(usedIn(u).has("qs")).toBe(false);
  });

  it("counts every hasBin dependency without bin names when any script exists (pnpm)", () => {
    const u = findUsage(project({ "package.json": '{"scripts":{"t":"vitest"}}', "i.js": "" }), [{ path: ".", deps: [{ name: "json5", bins: [], hasBin: true }] }]);
    expect(usedIn(u).get("json5")).toEqual({ kind: "script", script: null });
    const none = findUsage(project({ "package.json": "{}", "i.js": "" }), [{ path: ".", deps: [{ name: "json5", bins: [], hasBin: true }] }]);
    expect(usedIn(none).has("json5")).toBe(false);
  });

  it("counts names in config files, with plugin prefixes removed", () => {
    const u = findUsage(
      project({
        "postcss.config.js": 'module.exports = { plugins: ["tailwindcss", "autoprefixer"] }',
        ".eslintrc.json": '{"plugins":["react"]}',
        "package.json": '{"prettier":"prettier-plugin-x","dependencies":{"qs":"1"}}',
        "i.js": "",
      }),
      [imp(".", "tailwindcss", "autoprefixer", "eslint-plugin-react", "prettier-plugin-x", "qs")],
    );
    expect([...usedIn(u).keys()].sort()).toEqual(["autoprefixer", "eslint-plugin-react", "prettier-plugin-x", "tailwindcss"]);
    expect(usedIn(u).get("tailwindcss")).toEqual({ kind: "config", file: "postcss.config.js" });
    expect(usedIn(u).get("eslint-plugin-react")).toEqual({ kind: "config", file: ".eslintrc.json" });
  });

  it.each([
    [{ "README.md": "x" }, /^no source files found$/],
    [{ "a.vue": "<script>import 'qs'</script>", "i.js": "" }, /a\.vue is a \.vue\/\.svelte\/\.astro file/],
    [{ "i.js": "\nrequire(name)" }, /^dynamic require or import at i\.js:2$/],
  ])("is unknown for the whole project: %j", (files, reason) => {
    const u = findUsage(project(files), [imp(".", "qs")]);
    expect(u.status).toBe("unknown");
    expect(u.status === "unknown" && u.reason).toMatch(reason);
  });

  it("a binary .js file falls back to the string search", () => {
    const dir = project({ "ok.js": "" });
    writeFileSync(join(dir, "bin.js"), Buffer.concat([Buffer.from([0xff, 0xfe, 0x00, 0x01]), Buffer.from('\n"qs"')]));
    expect(usedIn(findUsage(dir, [imp(".", "qs")])).get("qs")).toEqual({ kind: "import", file: "bin.js", line: 2 });
  });

  it("a file that does not parse falls back to the string search", () => {
    const u = findUsage(project({ "a.js": 'import { from\nconst x = require("qs/sub")' }), [imp(".", "qs")]);
    expect(usedIn(u).get("qs")).toEqual({ kind: "import", file: "a.js", line: 2 });
  });

  it("does not follow symbolic links", () => {
    const outside = project({ "evil.js": 'require("qs")' });
    const dir = project({ "i.js": "" });
    try {
      symlinkSync(outside, join(dir, "linked"), "junction");
    } catch {
      return;
    }
    expect(usedIn(findUsage(dir, [imp(".", "qs")])).has("qs")).toBe(false);
  });

  it("evidence paths use forward slashes", () => {
    const u = findUsage(project({ "src/deep/a.js": 'require("qs")' }), [imp(".", "qs")]);
    expect(usedIn(u).get("qs")).toEqual({ kind: "import", file: "src/deep/a.js", line: 1 });
  });

  it("handles 2,000 files in under 15 s, even beside the PowerShell tests", () => {
    const body = Array.from({ length: 20 }, (_, i) => (i < 3 ? `import x${i} from "p${i}";` : `export const v${i} = ${i} * 2;`)).join("\n");
    const files: Record<string, string> = {};
    for (let i = 0; i < 2000; i++) files[`src/d${i % 40}/f${i}.ts`] = body;
    const dir = project(files);
    const t = performance.now();
    const u = findUsage(dir, [imp(".", "p0", "p1", "p2")]);
    expect(performance.now() - t).toBeLessThan(15_000);
    expect(u).toMatchObject({ status: "done", files: 2000 });
  }, 60_000);

  it("credits an import in a workspace to the ancestor that declares the dependency (hoisting)", () => {
    const u = findUsage(project({ "packages/w/i.js": 'require("lodash")', "i.js": "" }), [imp(".", "lodash"), imp("packages/w", "qs")]);
    expect(usedIn(u).get("lodash")).toEqual({ kind: "import", file: "packages/w/i.js", line: 1 });
  });

  it("ignores .d.ts files, which never run", () => {
    const u = findUsage(project({ "types.d.ts": 'import x from "qs";', "i.js": "" }), [imp(".", "qs")]);
    expect(u).toMatchObject({ status: "done", files: 1 });
    expect(usedIn(u).has("qs")).toBe(false);
  });

  it("searches a 3 MB file of quoted strings in under 5 s", () => {
    const big = '"abc";\n'.repeat(450_000) + 'require("lodash");\n';
    const t = Date.now();
    const u = findUsage(project({ "bundle.js": big }), [imp(".", "lodash", "abc")]);
    expect(Date.now() - t).toBeLessThan(5000);
    expect(usedIn(u).get("lodash")).toEqual({ kind: "import", file: "bundle.js", line: 450_001 });
  });

  it("is unknown when a file that does not parse has a computed require", () => {
    const u = findUsage(project({ "a.js": "// @flow\nfunction f(x: number): string { return require(name); }" }), [imp(".", "qs")]);
    expect(u).toMatchObject({ status: "unknown" });
    expect(u.status === "unknown" && u.reason).toMatch(/a\.js/);
  });

  it.each(["require?.(name)", "require?.resolve(name)", "require ?. resolve (name)", "module.require(name)"])(
    "is unknown when a file that does not parse has a computed %s",
    (call) => {
      const u = findUsage(project({ "a.js": `// @flow\nfunction f(x: number): string { return ${call}; }` }), [imp(".", "qs")]);
      expect(u).toMatchObject({ status: "unknown" });
    },
  );

  it("counts a package named by a script's -r, --require=, --loader or --import option", () => {
    const u = findUsage(
      project({
        "package.json": '{"scripts":{"a":"node -r dotenv/config x.js","b":"mocha --require=ts-node/register","c":"node --import tsx/esm y.ts"}}',
        "i.js": "",
      }),
      [imp(".", "dotenv", "ts-node", "tsx", "qs")],
    );
    expect(usedIn(u).get("dotenv")).toEqual({ kind: "script", script: "a" });
    expect(usedIn(u).get("ts-node")).toEqual({ kind: "script", script: "b" });
    expect(usedIn(u).get("tsx")).toEqual({ kind: "script", script: "c" });
    expect(usedIn(u).has("qs")).toBe(false);
  });
});
