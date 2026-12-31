import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { parsePnpmLock } from "../src/lockfile/pnpm.js";
import type { LockfileResult } from "../src/lockfile/types.js";

const read = (f: string) => readFileSync(`test/lockfiles/pnpm/${f}`, "utf8");
const pkg = (r: LockfileResult, id: string) => r.packages.find((p) => `${p.name}@${p.version}` === id);
const v9 = (body: string) => `lockfileVersion: '9.0'\n\n${body}`;

describe("parsePnpmLock: real lockfiles", () => {
  it.each(["v6.yaml", "v9.yaml", "v9-two-docs.yaml"])("reads %s", (f) => {
    const r = parsePnpmLock(read(f), "pnpm-lock.yaml");
    expect(r.kind).toBe("pnpm");
    expect(pkg(r, "debug@4.3.4")).toMatchObject({ direct: true, devOnly: false, depth: 1, path: ["debug"] });
    expect(pkg(r, "ms@2.1.2")).toMatchObject({ direct: false, depth: 2, path: ["debug", "ms"] });
    expect(pkg(r, "ms@2.0.0")).toMatchObject({ direct: true, depth: 1 });
    expect(pkg(r, "minimist@1.2.5")).toMatchObject({ devOnly: true, direct: true });
    expect(pkg(r, "react-dom@18.2.0")).toMatchObject({ direct: true });
    expect(pkg(r, "scheduler@0.23.2")).toMatchObject({ depth: 2, path: ["react-dom", "scheduler"] });
    expect(r.packages).toHaveLength(9);
    expect(r.skipped).toEqual([]);
  });

  it("reports the lockfile version", () => {
    expect(parsePnpmLock(read("v6.yaml"), "pnpm-lock.yaml").lockfileVersion).toBe("6.0");
    expect(parsePnpmLock(read("v9.yaml"), "pnpm-lock.yaml").lockfileVersion).toBe("9.0");
  });

  it("ignores the boot document's config dependencies", () => {
    const r = parsePnpmLock(read("v9-two-docs.yaml"), "pnpm-lock.yaml");
    expect(r.packages.some((p) => p.name === "pnpm" || p.name.startsWith("@pnpm/"))).toBe(false);
  });

  it("parses a BOM + CRLF lockfile like a clean one", () => {
    const clean = read("v9.yaml");
    const messy = "﻿" + clean.replace(/\n/g, "\r\n");
    expect(parsePnpmLock(messy, "pnpm-lock.yaml")).toEqual(parsePnpmLock(clean, "pnpm-lock.yaml"));
  });
});

describe("parsePnpmLock: rules", () => {
  it("strips nested peer and patch groups from snapshot keys", () => {
    const r = parsePnpmLock(
      v9(`importers:
  .:
    dependencies:
      '@x/a':
        specifier: 1.0.0
        version: 1.0.0(patch_hash=abc)(b@2.0.0(c@3.0.0))
packages:
  '@x/a@1.0.0':
    resolution: {integrity: sha512-x}
snapshots:
  '@x/a@1.0.0(patch_hash=abc)(b@2.0.0(c@3.0.0))': {}
`),
      "pnpm-lock.yaml",
    );
    expect(r.packages).toEqual([{ name: "@x/a", version: "1.0.0", direct: true, devOnly: false, depth: 1, path: ["@x/a"], roots: [{ importer: ".", name: "@x/a" }] }]);
  });

  it("skips link:, file: and tarball dependencies with reasons", () => {
    const r = parsePnpmLock(
      v9(`importers:
  .:
    dependencies:
      lib:
        specifier: workspace:*
        version: link:../lib
      vendored:
        specifier: file:vendor/v
        version: file:vendor/v
      remote:
        specifier: https://example.com/r.tgz
        version: https://example.com/r.tgz
      gh:
        specifier: github:u/gh
        version: gh@https://codeload.github.com/u/gh/tar.gz/abc
packages:
  vendored@file:vendor/v:
    resolution: {directory: vendor/v, type: directory}
    version: 1.0.0
  gh@https://codeload.github.com/u/gh/tar.gz/abc:
    resolution: {tarball: https://codeload.github.com/u/gh/tar.gz/abc}
    version: 1.0.0
snapshots:
  vendored@file:vendor/v: {}
  gh@https://codeload.github.com/u/gh/tar.gz/abc: {}
`),
      "pnpm-lock.yaml",
    );
    expect(r.packages).toEqual([]);
    expect(r.skipped).toEqual(
      expect.arrayContaining([
        { name: "lib", reason: "workspace link" },
        { name: "vendored", reason: "local" },
        { name: "remote", reason: "git or tarball" },
        { name: "gh", reason: "git or tarball" },
      ]),
    );
  });

  it("marks a package dev-only only when no prod path reaches it", () => {
    const r = parsePnpmLock(
      v9(`importers:
  .:
    dependencies:
      a:
        specifier: 1.0.0
        version: 1.0.0
    devDependencies:
      t:
        specifier: 1.0.0
        version: 1.0.0
  packages/web:
    devDependencies:
      u:
        specifier: 1.0.0
        version: 1.0.0
packages:
  a@1.0.0: {resolution: {integrity: sha512-a}}
  t@1.0.0: {resolution: {integrity: sha512-t}}
  u@1.0.0: {resolution: {integrity: sha512-u}}
  shared@1.0.0: {resolution: {integrity: sha512-s}}
  devonly@1.0.0: {resolution: {integrity: sha512-d}}
snapshots:
  a@1.0.0:
    dependencies:
      shared: 1.0.0
  t@1.0.0:
    dependencies:
      shared: 1.0.0
      devonly: 1.0.0
  u@1.0.0: {}
  shared@1.0.0: {}
  devonly@1.0.0: {}
`),
      "pnpm-lock.yaml",
    );
    expect(pkg(r, "shared@1.0.0")?.devOnly).toBe(false);
    expect(pkg(r, "devonly@1.0.0")).toMatchObject({ devOnly: true, depth: 2, path: ["t", "devonly"] });
    expect(pkg(r, "u@1.0.0")).toMatchObject({ devOnly: true, direct: true });
  });

  it("skips names and versions that cannot be sent to OSV", () => {
    const r = parsePnpmLock(
      v9(`importers:
  .:
    dependencies:
      "\\e[31mevil":
        specifier: 1.0.0
        version: 1.0.0
packages:
  "\\e[31mevil@1.0.0": {resolution: {integrity: sha512-e}}
snapshots:
  "\\e[31mevil@1.0.0": {}
`),
      "pnpm-lock.yaml",
    );
    expect(r.packages).toEqual([]);
    expect(r.skipped).toEqual([{ name: "\u001b[31mevil", reason: "invalid name or version" }]);
  });

  it("rejects an unsupported lockfileVersion", () => {
    expect(() => parsePnpmLock("lockfileVersion: '5.4'\n", "pnpm-lock.yaml")).toThrow(/lockfileVersion 5.4 is not supported/);
  });

  it("rejects invalid YAML", () => {
    expect(() => parsePnpmLock("lockfileVersion: '9.0'\nimporters: [\n", "pnpm-lock.yaml")).toThrow(/not valid YAML/);
  });
});

describe("final review fixes", () => {
  it("strips terminal escapes from a hostile lockfileVersion in the error", () => {
    let message = "";
    try {
      parsePnpmLock('lockfileVersion: "\\e]0;pwned\\a\\e[2J"\n', "pnpm-lock.yaml");
    } catch (e) {
      message = (e as Error).message;
    }
    expect(message).toMatch(/is not supported/);
    expect(message).not.toMatch(/[\u0000-\u001f\u007f]/);
  });
});

describe("roots and importers", () => {
  const LOCK = v9(`importers:
  .:
    dependencies:
      a: {specifier: 1.0.0, version: 1.0.0}
    devDependencies:
      c: {specifier: 1.0.0, version: 1.0.0}
  packages/w:
    dependencies:
      b: {specifier: 1.0.0, version: 1.0.0}
packages:
  a@1.0.0:
    resolution: {integrity: sha512-x}
    hasBin: true
  b@1.0.0:
    resolution: {integrity: sha512-y}
  c@1.0.0:
    resolution: {integrity: sha512-z}
snapshots:
  a@1.0.0:
    dependencies:
      b: 1.0.0
  b@1.0.0: {}
  c@1.0.0: {}
`);

  it("records every direct dependency that leads to a package", () => {
    const r = parsePnpmLock(LOCK, "pnpm-lock.yaml");
    const b = pkg(r, "b@1.0.0")!;
    expect(b.roots).toEqual(expect.arrayContaining([{ importer: ".", name: "a" }, { importer: "packages/w", name: "b" }]));
    expect(b.roots).toHaveLength(2);
    expect(pkg(r, "a@1.0.0")!.roots).toEqual([{ importer: ".", name: "a" }]);
  });

  it("lists each importer's direct dependencies with hasBin", () => {
    const r = parsePnpmLock(LOCK, "pnpm-lock.yaml");
    expect(r.importers.find((i) => i.path === ".")!.deps).toEqual(
      expect.arrayContaining([
        { name: "a", bins: [], hasBin: true },
        { name: "c", bins: [], hasBin: false },
      ]),
    );
    expect(r.importers.map((i) => i.path).sort()).toEqual([".", "packages/w"]);
  });
});

describe("damaged pnpm entries", () => {
  it("returns a long lockfile path unchanged", () => {
    const file = `${"nested/".repeat(20)}pnpm-lock.yaml`;
    expect(parsePnpmLock(read("v9.yaml"), file).file).toBe(file);
  });

  it("skips invalid v6 nodes while retaining valid root dependencies", () => {
    const r = parsePnpmLock("lockfileVersion: '6.0'\ndependencies:\n  bad: 1.0.0\n  good: 1.0.0\npackages:\n  /bad@1.0.0: null\n  /good@1.0.0: {}\n", "pnpm-lock.yaml");
    expect(r.skipped).toContainEqual({ name: "bad", reason: "invalid entry" });
    expect(r.packages.map((p) => p.name)).toEqual(["good"]);
  });
  it("does not coerce an unusable version object", () => {
    expect(() => parsePnpmLock("lockfileVersion: {toString: null}\n", "pnpm-lock.yaml"))
      .toThrow(/^pnpm-lock.yaml is damaged:/);
  });
  it.each(["null", "[]", "42", "bad", "{resolution: {tarball: 42}}", "{dependencies: []}"])("skips malformed snapshot/package entries: %s", (invalid) => {
    for (const section of ["snapshots", "packages"]) {
      const r = parsePnpmLock(v9(`importers:
  .:
    dependencies:
      bad: 1.0.0
      good: 1.0.0
packages:
  bad@1.0.0: ${section === "packages" ? invalid : "{}"}
  good@1.0.0: {}
snapshots:
  bad@1.0.0: ${section === "snapshots" ? invalid : "{}"}
  good@1.0.0: {}
`), "pnpm-lock.yaml");
      expect(r.skipped).toContainEqual({ name: "bad", reason: "invalid entry" });
      expect(r.packages.map((p) => p.name)).toEqual(["good"]);
    }
  });

  it.each(["null", "[]", "42", "bad", "!!set {bad: null}"])("names unusable map containers: %s", (invalid) => {
    for (const section of ["snapshots", "packages", "importers"]) {
      expect(() => parsePnpmLock(v9(`${section}: ${invalid}\n`), "pnpm-lock.yaml"))
        .toThrow(/^pnpm-lock.yaml is damaged:/);
    }
  });

  it("skips a malformed importer while scanning its valid neighbor", () => {
    const r = parsePnpmLock(v9(`importers:
  bad: null
  good:
    dependencies:
      good: 1.0.0
snapshots:
  good@1.0.0: {}
`), "pnpm-lock.yaml");
    expect(r.skipped).toContainEqual({ name: "bad", reason: "invalid entry" });
    expect(r.packages.map((p) => p.name)).toEqual(["good"]);
  });
});
