import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { parseNpmLock } from "../src/lockfile/npm.js";
import type { LockfileResult } from "../src/lockfile/types.js";

const read = (f: string) => readFileSync(`test/lockfiles/npm/${f}`, "utf8");
const pkg = (r: LockfileResult, id: string) => r.packages.find((p) => `${p.name}@${p.version}` === id);
const reg = (name: string, version: string) => `https://registry.npmjs.org/${name}/-/${name}-${version}.tgz`;
const lock = (packages: Record<string, unknown>, lockfileVersion: unknown = 3) =>
  JSON.stringify({ name: "x", lockfileVersion, requires: true, packages });

describe("parseNpmLock", () => {
  it("reads a real npm 10 lockfile", () => {
    const r = parseNpmLock(read("real-v3.json"), "package-lock.json");
    expect(r.kind).toBe("npm");
    expect(r.lockfileVersion).toBe("3");
    expect(r.file).toBe("package-lock.json");
    expect(pkg(r, "debug@4.3.4")).toMatchObject({ direct: true, devOnly: false, depth: 1, path: ["debug"] });
    expect(pkg(r, "ms@2.1.2")).toMatchObject({ direct: false, devOnly: false, depth: 2, path: ["debug", "ms"] });
    expect(pkg(r, "ms@2.0.0")).toMatchObject({ direct: true, depth: 1 });
    expect(pkg(r, "minimist@1.2.5")).toMatchObject({ devOnly: true, direct: true });
    expect(r.packages).toHaveLength(4);
    expect(r.skipped).toEqual([]);
  });

  it("resolves nested node_modules before hoisted copies", () => {
    const r = parseNpmLock(
      lock({
        "": { dependencies: { a: "1.0.0", b: "1.0.0" } },
        "node_modules/a": { version: "1.0.0", resolved: reg("a", "1.0.0"), dependencies: { b: "2.0.0" } },
        "node_modules/a/node_modules/b": { version: "2.0.0", resolved: reg("b", "2.0.0") },
        "node_modules/b": { version: "1.0.0", resolved: reg("b", "1.0.0") },
      }),
      "package-lock.json",
    );
    expect(pkg(r, "b@2.0.0")).toMatchObject({ direct: false, depth: 2, path: ["a", "b"] });
    expect(pkg(r, "b@1.0.0")).toMatchObject({ direct: true, depth: 1, path: ["b"] });
  });

  it("follows a dependency of a nested package up to the root copy", () => {
    const r = parseNpmLock(
      lock({
        "": { dependencies: { a: "1.0.0" } },
        "node_modules/a": { version: "1.0.0", resolved: reg("a", "1.0.0"), dependencies: { b: "2.0.0" } },
        "node_modules/a/node_modules/b": { version: "2.0.0", resolved: reg("b", "2.0.0"), dependencies: { c: "1.0.0" } },
        "node_modules/c": { version: "1.0.0", resolved: reg("c", "1.0.0") },
      }),
      "package-lock.json",
    );
    expect(pkg(r, "c@1.0.0")).toMatchObject({ depth: 3, path: ["a", "b", "c"] });
  });

  it("treats workspace folders as importers and skips their links", () => {
    const r = parseNpmLock(
      lock({
        "": { workspaces: ["packages/*"], dependencies: { left: "1.0.0" } },
        "packages/app": { name: "app", version: "0.0.1", dependencies: { right: "1.0.0" } },
        "node_modules/app": { resolved: "packages/app", link: true },
        "node_modules/left": { version: "1.0.0", resolved: reg("left", "1.0.0") },
        "node_modules/right": { version: "1.0.0", resolved: reg("right", "1.0.0") },
      }),
      "package-lock.json",
    );
    expect(pkg(r, "right@1.0.0")).toMatchObject({ direct: true, depth: 1 });
    expect(pkg(r, "left@1.0.0")).toMatchObject({ direct: true });
    expect(r.packages.find((p) => p.name === "app")).toBeUndefined();
    expect(r.skipped).toContainEqual({ name: "app", reason: "workspace link" });
  });

  it("skips git, local and private-registry packages", () => {
    const r = parseNpmLock(
      lock({
        "": { dependencies: { g: "x", l: "x", p: "x", ok: "1.0.0" } },
        "node_modules/g": { version: "1.0.0", resolved: "git+ssh://git@github.com/u/g.git#abc123" },
        "node_modules/l": { version: "1.0.0", resolved: "file:../l" },
        "node_modules/p": { version: "1.0.0", resolved: "https://npm.example.com/p/-/p-1.0.0.tgz" },
        "node_modules/ok": { version: "1.0.0", resolved: reg("ok", "1.0.0") },
      }),
      "package-lock.json",
    );
    expect(r.packages.map((p) => p.name)).toEqual(["ok"]);
    expect(r.skipped).toEqual(
      expect.arrayContaining([
        { name: "g", reason: "git" },
        { name: "l", reason: "local" },
        { name: "p", reason: "private registry" },
      ]),
    );
  });

  it("skips bundled packages whose registry cannot be established", () => {
    const r = parseNpmLock(
      lock({
        "": { dependencies: { a: "1.0.0" } },
        "node_modules/a": { version: "1.0.0", resolved: reg("a", "1.0.0"), bundleDependencies: ["b"], dependencies: { b: "1.0.0" } },
        "node_modules/a/node_modules/b": { version: "1.0.0", inBundle: true },
      }),
      "package-lock.json",
    );
    expect(pkg(r, "b@1.0.0")).toBeUndefined();
    expect(r.skipped).toContainEqual({ name: "b", reason: "registry unknown" });
  });

  it("skips unresolved packages while keeping packages with a public registry URL", () => {
    const r = parseNpmLock(
      lock({
        "": { dependencies: { "@corp/secret-thing": "1.0.0", public: "1.0.0" } },
        "node_modules/@corp/secret-thing": { version: "1.0.0" },
        "node_modules/public": { version: "1.0.0", resolved: reg("public", "1.0.0") },
      }),
      "package-lock.json",
    );
    expect(r.packages.map((p) => p.name)).toEqual(["public"]);
    expect(r.skipped).toContainEqual({ name: "@corp/secret-thing", reason: "registry unknown" });
  });

  it("skips names and versions that cannot be sent to OSV", () => {
    const r = parseNpmLock(
      lock({
        "": { dependencies: { "\u001b[31mevil": "1.0.0", x: "1.0.0", y: "latest" } },
        "node_modules/\u001b[31mevil": { version: "1.0.0", resolved: reg("evil", "1.0.0") },
        "node_modules/x": { name: "../x", version: "1.0.0", resolved: reg("x", "1.0.0") },
        "node_modules/y": { version: "latest", resolved: reg("y", "1.0.0") },
      }),
      "package-lock.json",
    );
    expect(r.packages).toEqual([]);
    expect(r.skipped).toHaveLength(3);
    for (const s of r.skipped) expect(s.reason).toBe("invalid name or version");
  });

  it("keeps the best copy when a package appears twice", () => {
    const r = parseNpmLock(
      lock({
        "": { dependencies: { a: "1.0.0", d: "1.0.0" }, devDependencies: { t: "1.0.0" } },
        "node_modules/t": { version: "1.0.0", resolved: reg("t", "1.0.0"), dev: true, dependencies: { b: "1.0.0" } },
        "node_modules/t/node_modules/b": { version: "1.0.0", resolved: reg("b", "1.0.0"), dev: true },
        "node_modules/a": { version: "1.0.0", resolved: reg("a", "1.0.0"), dependencies: { c: "1.0.0" } },
        "node_modules/c": { version: "1.0.0", resolved: reg("c", "1.0.0"), dependencies: { b: "1.0.0" } },
        "node_modules/c/node_modules/b": { version: "1.0.0", resolved: reg("b", "1.0.0") },
        "node_modules/d": { version: "1.0.0", resolved: reg("d", "1.0.0") },
      }),
      "package-lock.json",
    );
    const b = r.packages.filter((p) => p.name === "b");
    expect(b).toHaveLength(1);
    expect(b[0]).toMatchObject({ devOnly: false, depth: 2, path: ["t", "b"] });
  });

  it("rejects lockfileVersion 1 with an upgrade hint", () => {
    expect(() => parseNpmLock(JSON.stringify({ lockfileVersion: 1, dependencies: {} }), "package-lock.json")).toThrow(
      /lockfileVersion 1 is not supported/,
    );
  });

  it("rejects invalid JSON", () => {
    expect(() => parseNpmLock("{nope", "package-lock.json")).toThrow(/not valid JSON/);
  });

  it("parses a BOM + CRLF lockfile like a clean one", () => {
    const clean = read("real-v3.json");
    const messy = "﻿" + clean.replace(/\n/g, "\r\n");
    expect(parseNpmLock(messy, "package-lock.json")).toEqual(parseNpmLock(clean, "package-lock.json"));
  });

  it("walks a 5,000-package lockfile in under 2 s", () => {
    const packages: Record<string, unknown> = { "": { dependencies: { p0: "1.0.0" } } };
    for (let i = 0; i < 5000; i++) {
      const deps: Record<string, string> = {};
      if (i + 1 < 5000) deps[`p${i + 1}`] = "1.0.0";
      if (i * 2 + 2 < 5000) deps[`p${i * 2 + 2}`] = "1.0.0";
      packages[`node_modules/p${i}`] = { version: "1.0.0", resolved: reg(`p${i}`, "1.0.0"), dependencies: deps };
    }
    const t = performance.now();
    const r = parseNpmLock(lock(packages), "package-lock.json");
    expect(performance.now() - t).toBeLessThan(2000);
    expect(r.packages).toHaveLength(5000);
    expect(pkg(r, "p2@1.0.0")?.depth).toBe(2);
  });
});

describe("final review fixes", () => {
  it("strips terminal escapes from a hostile lockfileVersion in the error", () => {
    const text = JSON.stringify({ lockfileVersion: "\u001b]0;pwned\u0007\u001b[2J", packages: {} });
    let message = "";
    try {
      parseNpmLock(text, "package-lock.json");
    } catch (e) {
      message = (e as Error).message;
    }
    expect(message).toMatch(/is not supported/);
    expect(message).not.toMatch(/[\u0000-\u001f\u007f]/);
  });
});

describe("roots and importers", () => {
  const LOCK = lock({
    "": { name: "x", workspaces: ["packages/*"], dependencies: { a: "1.0.0" }, devDependencies: { c: "1.0.0" } },
    "packages/w": { name: "w", version: "1.0.0", dependencies: { b: "1.0.0" } },
    "node_modules/w": { resolved: "packages/w", link: true },
    "node_modules/a": { version: "1.0.0", resolved: reg("a", "1.0.0"), dependencies: { b: "1.0.0" }, bin: { "a-cli": "cli.js" } },
    "node_modules/b": { version: "1.0.0", resolved: reg("b", "1.0.0") },
    "node_modules/c": { version: "1.0.0", resolved: reg("c", "1.0.0"), dev: true, bin: "c.js" },
  });

  it("records every direct dependency that leads to a package", () => {
    const r = parseNpmLock(LOCK, "package-lock.json");
    const b = pkg(r, "b@1.0.0")!;
    expect(b.roots).toEqual(expect.arrayContaining([{ importer: ".", name: "a" }, { importer: "packages/w", name: "b" }]));
    expect(b.roots).toHaveLength(2);
    expect(pkg(r, "a@1.0.0")!.roots).toEqual([{ importer: ".", name: "a" }]);
  });

  it("lists each importer's direct dependencies with bin names", () => {
    const r = parseNpmLock(LOCK, "package-lock.json");
    expect(r.importers.find((i) => i.path === ".")!.deps).toEqual(
      expect.arrayContaining([
        { name: "a", bins: ["a-cli"], hasBin: true },
        { name: "c", bins: ["c"], hasBin: true },
      ]),
    );
    expect(r.importers.map((i) => i.path).sort()).toEqual([".", "packages/w"]);
    expect(r.importers.find((i) => i.path === "packages/w")!.deps).toEqual([{ name: "b", bins: [], hasBin: false }]);
  });
});

describe("damaged npm entries", () => {
  it("returns a long lockfile path unchanged", () => {
    const file = `${"nested/".repeat(20)}package-lock.json`;
    expect(parseNpmLock(lock({ "": {} }), file).file).toBe(file);
  });

  it("does not coerce an unusable version object", () => {
    expect(() => parseNpmLock(lock({}, { toString: null }), "package-lock.json"))
      .toThrow(/^package-lock.json is damaged:/);
  });
  it.each([null, [], 42, "bad", { version: "1.0.0", resolved: 42 }])("skips malformed entries: %j", (invalid) => {
    const r = parseNpmLock(lock({
      "": { dependencies: { bad: "1.0.0", good: "1.0.0" } },
      "node_modules/bad": invalid,
      "node_modules/good": { version: "1.0.0", resolved: "https://registry.npmjs.org/good/-/good-1.0.0.tgz" },
    }), "package-lock.json");
    expect(r.skipped).toContainEqual({ name: "bad", reason: "invalid entry" });
    expect(r.packages.map((p) => p.name)).toEqual(["good"]);
  });

  it.each([null, [], 42, "bad"])("names unusable containers: %j", (packages) => {
    expect(() => parseNpmLock(JSON.stringify({ lockfileVersion: 3, packages }), "package-lock.json"))
      .toThrow(/^package-lock.json is damaged:/);
  });

  it("names a non-object document without exposing terminal escapes", () => {
    expect(() => parseNpmLock("null", "bad\u001b[31m.json")).toThrow(/^bad\[31m.json is damaged:/);
  });
});
