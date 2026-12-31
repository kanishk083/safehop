import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { noCache } from "../src/intel/cache.js";
import { replayFetchJson } from "../src/intel/http.js";
import type { Finding } from "../src/rank/score.js";
import { entryLine, scanToSarif } from "../src/report/sarif.js";
import { scanProject, type ScanResult } from "../src/scan/scan.js";
import { VERSION } from "../src/version.js";

const replayDeps = { fetchJson: replayFetchJson("fixtures"), now: new Date("2026-12-28T12:00:00Z"), cache: noCache };
const LOCK = "examples/vulnerable-app/package-lock.json";

const finding = (over: Partial<Finding>): Finding => ({
  name: "x",
  version: "1.0.0",
  direct: true,
  devOnly: false,
  depth: 1,
  path: ["x"],
  roots: [{ importer: ".", name: "x" }],
  advisories: [{ id: "GHSA-1", aliases: [], severity: "HIGH", fixed: "1.0.1" }],
  malware: false,
  kev: false,
  epss: null,
  severity: "HIGH",
  tier: "other",
  points: 3,
  fix: "1.0.1",
  noFix: false,
  rank: 1,
  shown: true,
  reach: { status: "not-used" },
  ...over,
});
const result = (findings: Finding[]): ScanResult => ({
  lockfile: { file: `${process.cwd()}/package-lock.json`, kind: "npm", lockfileVersion: "3" },
  summary: { packages: 10, advisories: findings.length, findings: findings.length, shown: findings.filter((f) => f.shown).length },
  findings,
  skipped: [],
  sources: [],
  notes: [],
  reach: { status: "done", files: 1 },
});
const sarif = (r: ScanResult, lock = "{}") => JSON.parse(scanToSarif(r, lock, process.cwd()));

describe("VERSION", () => {
  it("VERSION matches package.json", () => expect(VERSION).toBe(JSON.parse(readFileSync("package.json", "utf8")).version));
});

describe("entryLine", () => {
  it("finds the line of an npm entry for that version, and of a pnpm key with or without /", () => {
    expect(entryLine('{\n  "packages": {\n    "node_modules/qs": {\n      "version": "6.5.2"', "npm", "qs", "6.5.2")).toBe(3);
    expect(entryLine("packages:\n\n  qs@6.5.2:\n", "pnpm", "qs", "6.5.2")).toBe(3);
    expect(entryLine("packages:\n\n  /qs@6.5.2:\n", "pnpm", "qs", "6.5.2")).toBe(3);
    expect(entryLine("{}", "npm", "qs", "6.5.2")).toBe(1);
  });

  it("skips an npm entry for another version and finds the nested copy", () => {
    const text = ['{', '  "packages": {', '    "node_modules/qs": {', '      "version": "6.11.0"', "    },", '    "node_modules/a/node_modules/qs": {', '      "version": "6.5.2"', "    }"].join("\n");
    expect(entryLine(text, "npm", "qs", "6.5.2")).toBe(6);
  });

  it("finds a quoted scoped pnpm key with peer suffix, after the packages: line", () => {
    const text = ["importers:", "  .:", "    dependencies:", "      '@s/x': 1.0.0", "packages:", "  '@s/x@1.0.0(react@18.0.0)':", "    resolution: {}"].join("\n");
    expect(entryLine(text, "pnpm", "@s/x", "1.0.0")).toBe(6);
  });
});

describe("scanToSarif", () => {
  it("writes valid SARIF 2.1.0 for the vulnerable app", async () => {
    const r = await scanProject("examples/vulnerable-app", replayDeps, { lockfile: LOCK });
    const s = JSON.parse(scanToSarif(r, readFileSync(LOCK, "utf8"), process.cwd()));
    expect(s.version).toBe("2.1.0");
    expect(s.$schema).toBe("https://json.schemastore.org/sarif-2.1.0.json");
    const run = s.runs[0];
    expect(run.tool.driver).toMatchObject({ name: "safehop", version: VERSION, informationUri: "https://github.com/kanishk083/safehop" });
    expect(run.tool.driver.rules.map((x: { id: string }) => x.id)).toEqual([
      "safehop/malware",
      "safehop/exploited",
      "safehop/vulnerable-critical",
      "safehop/vulnerable-high",
      "safehop/vulnerable-moderate",
      "safehop/vulnerable-low",
    ]);
    expect(run.tool.driver.rules.map((x: { properties: Record<string, string> }) => x.properties["security-severity"])).toEqual(["10.0", "9.5", "9.0", "7.5", "5.0", "2.0"]);
    expect(run.results).toHaveLength(r.findings.length);
    const mal = run.results.find((x: { ruleId: string }) => x.ruleId === "safehop/malware");
    expect(mal.level).toBe("error");
    expect(mal.partialFingerprints).toEqual({ "safehop/v1": "flatmap-stream@0.1.1" });
    expect(mal.locations[0].physicalLocation.region.startLine).toBeGreaterThan(1);
    expect(run.results.find((x: { ruleId: string }) => x.ruleId === "safehop/exploited").message.text).toMatch(/^next@15\.2\.2: /);
  });

  it("uri is relative with forward slashes", async () => {
    const r = await scanProject("examples/vulnerable-app", replayDeps, { lockfile: LOCK });
    const loc = JSON.parse(scanToSarif(r, readFileSync(LOCK, "utf8"), process.cwd())).runs[0].results[0].locations[0].physicalLocation.artifactLocation;
    expect(loc).toEqual({ uri: "examples/vulnerable-app/package-lock.json", uriBaseId: "%SRCROOT%" });
  });

  it("levels: error for malware/KEV, warning for other shown, note for the rest", () => {
    const s = sarif(
      result([
        finding({ name: "m", malware: true, tier: "malware", fix: null }),
        finding({ name: "k", kev: true, tier: "kev", severity: "LOW" }),
        finding({ name: "s", severity: "CRITICAL" }),
        finding({ name: "h", shown: false, severity: "UNKNOWN" }),
      ]),
    );
    expect(s.runs[0].results.map((x: { ruleId: string; level: string }) => `${x.ruleId}:${x.level}`)).toEqual([
      "safehop/malware:error",
      "safehop/exploited:error",
      "safehop/vulnerable-critical:warning",
      "safehop/vulnerable-moderate:note",
    ]);
  });

  it("writes the fix, fix-check and reachability into the message and properties", () => {
    const s = sarif(
      result([
        finding({ name: "lodash", version: "4.17.20", epss: 0.2, tier: "epss", fixCheck: { verdict: "warn", reasons: [] }, reach: { status: "used", via: "lodash", evidence: { kind: "import", file: "src/index.ts", line: 3 } } } as Partial<Finding>),
        finding({ name: "n", fix: null, noFix: true }),
      ]),
    );
    const [a, b] = s.runs[0].results;
    expect(a.message.text).toBe("lodash@4.17.20: GHSA-1. fix 1.0.1 (fix-check WARN). used via lodash at src/index.ts:3");
    expect(a.properties).toEqual({ rank: 1, tier: "epss", reach: "used", epss: 0.2 });
    expect(b.message.text).toBe("n@1.0.0: GHSA-1. no fix yet. not used by your code");
  });

  it("message has no control characters from hostile advisory text", () => {
    const s = sarif(result([finding({ advisories: [{ id: "GHSA-\u001b[31mx\ny", aliases: [], severity: "HIGH", fixed: "1.0.1", summary: "a\u0007b" }] })]));
    expect(s.runs[0].results[0].message.text).not.toMatch(/[\u0000-\u001f\u007f]/);
  });
});
