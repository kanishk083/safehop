import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import {
  asOf,
  evalVersion,
  formatReport,
  neededVersions,
  outcomeOf,
  rebuildAttack,
  runEval,
  trimTo,
  type AttackCase,
} from "../scripts/eval-lib.js";
import type { Packument, PackumentVersion } from "../src/types.js";

const v = (version: string, extra: Partial<PackumentVersion> = {}): PackumentVersion => ({
  name: "pkg",
  version,
  _npmUser: { name: "alice" },
  dist: { unpackedSize: 1000, attestations: { url: "x" } },
  ...extra,
});

function packument(): Packument {
  return {
    name: "pkg",
    "dist-tags": { latest: "1.2.0" },
    versions: { "1.0.0": v("1.0.0"), "1.1.0": v("1.1.0", { scripts: { test: "x" } }), "1.2.0": v("1.2.0") },
    time: {
      created: "2020-01-01T00:00:00.000Z",
      "1.0.0": "2020-01-01T00:00:00.000Z",
      "1.1.0": "2021-01-01T00:00:00.000Z",
      "1.1.1": "2021-06-01T00:00:00.000Z",
      "1.2.0": "2022-01-01T00:00:00.000Z",
    },
  };
}

const attack = (rebuild: AttackCase["rebuild"]): AttackCase => ({
  name: "pkg",
  version: "1.1.1",
  summary: "test",
  sources: ["https://example.test"],
  rebuild,
  expected: "blocked",
});

describe("rebuildAttack", () => {
  it("copies the real previous version and applies only the cited changes", () => {
    const p = rebuildAttack(packument(), attack({ scripts: { postinstall: "node x.js" }, dependencies: { evil: "1.0.0" }, publisher: "mallory" }));
    const t = p.versions["1.1.1"];
    expect(t?.version).toBe("1.1.1");
    expect(t?.scripts).toEqual({ test: "x", postinstall: "node x.js" });
    expect(t?.dependencies).toEqual({ evil: "1.0.0" });
    expect(t?._npmUser).toEqual({ name: "mallory" });
    expect(t?.dist?.attestations).toEqual({ url: "x" });
  });

  it("drops provenance only when a source says so", () => {
    expect(rebuildAttack(packument(), attack({ dropProvenance: true })).versions["1.1.1"]?.dist?.attestations).toBeUndefined();
  });

  it("refuses to overwrite a version that still exists on npm", () => {
    expect(() => rebuildAttack(packument(), { ...attack({}), version: "1.1.0" })).toThrow(/still exists/);
  });

  it("refuses a version npm has no publish time for", () => {
    expect(() => rebuildAttack(packument(), { ...attack({}), version: "1.1.5" })).toThrow(/no publish time/);
  });

  it("never rebuilds from a lower version published after the attack", () => {
    const p = packument();
    p.versions["1.1.0"] = v("1.1.0", { scripts: { test: "x" } });
    p.versions["1.0.9"] = v("1.0.9", { scripts: { later: "y" } });
    p.time["1.1.0"] = "2022-06-01T00:00:00.000Z";
    p.time["1.0.9"] = "2021-01-01T00:00:00.000Z";
    expect(rebuildAttack(p, attack({})).versions["1.1.1"]?.scripts).toEqual({ later: "y" });
  });

  it("uses the named base version when given", () => {
    expect(rebuildAttack(packument(), attack({ from: "1.0.0" })).versions["1.1.1"]?.scripts).toBeUndefined();
  });
});

describe("asOf", () => {
  it("hides everything published after publish time + 2 h and sets the clock there", () => {
    const { p, now } = asOf(rebuildAttack(packument(), attack({})), "1.1.1");
    expect(now.toISOString()).toBe("2021-06-01T02:00:00.000Z");
    expect(Object.keys(p.versions).sort()).toEqual(["1.0.0", "1.1.0", "1.1.1"]);
    expect(p.time["1.2.0"]).toBeUndefined();
    expect(p.time.created).toBe("2020-01-01T00:00:00.000Z");
  });
});

describe("neededVersions and trimTo", () => {
  const many = (): Packument => {
    const p: Packument = { name: "pkg", "dist-tags": {}, versions: {}, time: { created: "2020-01-01T00:00:00.000Z" } };
    for (let i = 0; i < 10; i++) {
      p.versions[`1.0.${i}`] = v(`1.0.${i}`, { _npmUser: { name: `u${i}` } });
      p.time[`1.0.${i}`] = new Date(Date.UTC(2020, 0, 1 + i * 10)).toISOString();
    }
    // 1.0.9 is the target; 1.0.8 is too recent to be the established baseline.
    p.time["1.0.8"] = new Date(Date.parse(p.time["1.0.9"] as string) - 3_600_000).toISOString();
    return p;
  };

  it("keeps the target, both baselines and each baseline's publisher lookback", () => {
    expect(neededVersions(many(), "1.0.9").sort()).toEqual(["1.0.3", "1.0.4", "1.0.5", "1.0.6", "1.0.7", "1.0.8", "1.0.9"]);
  });

  it("gives the same verdict and signals after trimming", async () => {
    const full = many();
    full.versions["1.0.9"] = v("1.0.9", { _npmUser: { name: "u1" }, scripts: { install: "x" } });
    const trimmed = trimTo(full, neededVersions(full, "1.0.9"));
    expect(Object.keys(trimmed.time).sort()).toEqual(["1.0.3", "1.0.4", "1.0.5", "1.0.6", "1.0.7", "1.0.8", "1.0.9", "created"]);
    expect(await evalVersion(trimmed, "1.0.9")).toEqual(await evalVersion(full, "1.0.9"));
  });
});

describe("evalVersion", () => {
  it("blocks a fresh version that adds an install script, with no OSV data", async () => {
    const r = await evalVersion(rebuildAttack(packument(), attack({ scripts: { preinstall: "node a.js" } })), "1.1.1");
    expect(r.verdict).toBe("block");
    expect(r.signals.map((s) => s.id).sort()).toEqual(["new-install-script", "young-version"]);
  });

  it("only asks about a fresh version with no takeover signal", async () => {
    const r = await evalVersion(rebuildAttack(packument(), attack({})), "1.1.1");
    expect(r.verdict).toBe("warn");
    expect(outcomeOf(r.verdict)).toBe("asked");
  });

  it("still evaluates when only prereleases came before", async () => {
    const p: Packument = {
      name: "pkg",
      "dist-tags": {},
      versions: { "1.0.0-alpha.1": v("1.0.0-alpha.1") },
      time: { created: "2020-01-01T00:00:00.000Z", "1.0.0-alpha.1": "2020-01-01T00:00:00.000Z", "1.0.0": "2020-02-01T00:00:00.000Z" },
    };
    const r = await evalVersion(rebuildAttack(p, { ...attack({}), version: "1.0.0" }), "1.0.0");
    expect(outcomeOf(r.verdict)).toBe("asked");
  });

  it("maps verdicts to outcomes", () => {
    expect([outcomeOf("block"), outcomeOf("warn"), outcomeOf("unknown"), outcomeOf("ok")]).toEqual(["blocked", "asked", "asked", "quiet"]);
  });
});

describe("runEval", () => {
  const dir = mkdtempSync(join(tmpdir(), "safehop-eval-"));
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  it("scores attacks and clean releases and names every miss and false block", async () => {
    mkdirSync(join(dir, "registry/attacks"), { recursive: true });
    mkdirSync(join(dir, "registry/clean"), { recursive: true });
    const scoped = { ...packument(), name: "@s/pkg" };
    writeFileSync(join(dir, "registry/attacks/@s__pkg.json"), JSON.stringify(scoped));
    writeFileSync(join(dir, "registry/clean/pkg.json"), JSON.stringify(packument()));
    const cases: AttackCase[] = [
      { ...attack({ scripts: { install: "x" } }), name: "@s/pkg" },
      { ...attack({}), name: "@s/pkg", version: "1.1.1", expected: "asked" },
    ];
    writeFileSync(join(dir, "attacks.json"), JSON.stringify({ cases: cases.slice(0, 1) }));
    writeFileSync(
      join(dir, "clean.json"),
      JSON.stringify({ rule: {}, releases: [{ name: "pkg", version: "1.1.0" }, { name: "pkg", version: "1.2.0" }], excluded: [] }),
    );
    const r = await runEval(dir);
    expect(r.attacks.map((a) => a.outcome)).toEqual(["blocked"]);
    expect(r.clean.map((c) => c.outcome)).toEqual(["asked", "asked"]);
    const text = formatReport(r);
    expect(text).toContain("Attacks blocked:          1/1");
    expect(text).toContain("Clean releases blocked:   0/2");
    expect(text).not.toContain(dir);
  });
});

describe("published score", () => {
  it("README shows exactly what npm run eval prints", async () => {
    const readme = readFileSync("README.md", "utf8");
    const block = readme.match(/<!-- eval:start -->\n```text\n([\s\S]*?)```\n<!-- eval:end -->/);
    expect(block, "README.md needs an eval block; run npm run eval -- --write-readme").not.toBeNull();
    expect(block?.[1]).toBe(formatReport(await runEval("evals")));
  }, 120_000);
});
