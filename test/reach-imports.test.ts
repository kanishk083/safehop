import { describe, expect, it } from "vitest";
import { readImports } from "../src/reach/imports.js";
import { packageOfSpecifier } from "../src/reach/specifier.js";

describe("packageOfSpecifier", () => {
  it.each([
    ["lodash", "lodash"],
    ["lodash/fp", "lodash"],
    ["@scope/pkg/x", "@scope/pkg"],
    ["@scope/pkg", "@scope/pkg"],
    ["./a", null],
    ["../a", null],
    ["/abs", null],
    ["C:\\abs", null],
    ["node:fs", null],
    ["fs", null],
    ["fs/promises", null],
    ["https://x.dev/a.js", null],
    ["@/components", null],
    ["~/x", null],
    ["#internal", null],
    ["", null],
  ])("packageOfSpecifier(%j) is %j", (s, want) => expect(packageOfSpecifier(s)).toBe(want));
});

describe("readImports", () => {
  it("finds every runtime import form with its line", () => {
    const code = [
      'import a from "a";',
      'export { b } from "b";',
      'const c = require("c");',
      'require.resolve("d");',
      'await import("e");',
      "import f = require('f');",
      'import.meta.resolve("g");',
      "const h = require(`h`);",
      'export * from "i";',
      'import "j";',
    ].join("\n");
    expect(readImports(code, "x.ts").imports).toEqual(["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"].map((name, i) => ({ name, line: i + 1 })));
  });

  it("ignores type-only imports", () => {
    expect(readImports('import type { X } from "t";\nexport type { Y } from "u";\nimport { type Z } from "v";', "x.ts").imports).toEqual([
      { name: "v", line: 3 },
    ]);
  });

  it("ignores relative and built-in imports", () => {
    expect(readImports('import "./a";\nimport "node:fs";\nrequire("path");', "x.js").imports).toEqual([]);
  });

  it("records the first non-string require or import", () => {
    const r = readImports("const x = 1;\nrequire(name);\nimport(`./${y}`);", "x.js");
    expect(r.dynamic).toBe(2);
    expect(readImports('require("a")', "x.js").dynamic).toBeNull();
  });

  it("does not miss optional require calls when deciding reachability", () => {
    expect(readImports('require?.("lodash");\nrequire?.resolve("qs");\nmodule.require("debug");', "x.js").imports)
      .toEqual([{ name: "lodash", line: 1 }, { name: "qs", line: 2 }, { name: "debug", line: 3 }]);
    expect(readImports("require?.(name)", "x.js").dynamic).toBe(1);
    expect(readImports("module.require(name)", "x.js").dynamic).toBe(1);
  });

  it("notices JSX", () => {
    expect(readImports("export const A = () => <div/>;", "a.tsx").jsx).toBe(true);
    expect(readImports("export const A = () => <div/>;", "a.js").jsx).toBe(true);
    expect(readImports("export const A = 1;", "a.tsx").jsx).toBe(false);
  });

  it("reads a file with BOM, CRLF and a shebang", () => {
    expect(readImports('\uFEFF#!/usr/bin/env node\r\nconst a = require("a");\r\n', "bin.js").imports).toEqual([{ name: "a", line: 2 }]);
  });

  it("reports a file it cannot parse as failed instead of throwing", () => {
    expect(readImports("import { from", "x.js").failed).toBe(true);
  });

  it("parses TypeScript generics in .ts without JSX confusion", () => {
    expect(readImports('const v = <T,>(x: T) => x;\nconst w = <string>v;\nimport "a";', "x.ts").imports).toEqual([{ name: "a", line: 3 }]);
  });

  it("reads deeply nested code without overflowing the stack", () => {
    const code = `${"[".repeat(5000)}require("a")${"]".repeat(5000)}`;
    const r = readImports(code, "x.js");
    // Babel itself may run out of stack here; then the file is reported as failed and the caller searches it as text.
    expect(r.failed || r.imports.length === 1).toBe(true);
  });
});
