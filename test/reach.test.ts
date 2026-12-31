import { describe, expect, it } from "vitest";
import type { InstalledPackage } from "../src/lockfile/types.js";
import { reachOf } from "../src/reach/reach.js";
import type { Usage } from "../src/reach/usage.js";

const pkg = (roots: InstalledPackage["roots"]): InstalledPackage => ({ name: "qs", version: "6.5.2", direct: false, devOnly: false, depth: 2, path: ["express", "qs"], roots });
const done = (used: Record<string, string[]>): Usage => ({
  status: "done",
  files: 3,
  used: new Map(Object.entries(used).map(([imp, names]) => [imp, new Map(names.map((n) => [n, { kind: "import" as const, file: "src/a.js", line: 4 }]))])),
});

describe("reachOf", () => {
  it("is unknown with the project's reason when usage is unknown", () => {
    expect(reachOf(pkg([{ importer: ".", name: "express" }]), { status: "unknown", files: 0, reason: "no source files found" })).toEqual({
      status: "unknown",
      reason: "no source files found",
    });
  });

  it("is unknown when no route leads to the package", () => {
    expect(reachOf(pkg([]), done({ ".": ["express"] }))).toEqual({ status: "unknown", reason: "no route from the project to this package" });
  });

  it("is used via the first root its importer uses", () => {
    const p = pkg([
      { importer: ".", name: "body-parser" },
      { importer: ".", name: "express" },
    ]);
    expect(reachOf(p, done({ ".": ["express"] }))).toEqual({ status: "used", via: "express", evidence: { kind: "import", file: "src/a.js", line: 4 } });
  });

  it("is not used when no root is used in its own importer", () => {
    expect(reachOf(pkg([{ importer: "packages/w", name: "express" }]), done({ ".": ["express"] }))).toEqual({ status: "not-used" });
  });
});
