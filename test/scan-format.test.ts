import { describe, expect, it } from "vitest";
import type { Finding } from "../src/rank/score.js";
import { scanSummaryLine, scanToJson, scanToTerminal } from "../src/report/scan-format.js";
import type { FixCheck, ScanResult } from "../src/scan/scan.js";

const finding = (over: Partial<Finding & { fixCheck?: FixCheck }>): Finding & { fixCheck?: FixCheck } => ({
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
  reach: { status: "used", via: "x", evidence: { kind: "import", file: "src/a.js", line: 1 } },
  ...over,
});

const adv = (n: number) => Array.from({ length: n }, (_, i) => ({ id: `GHSA-${i}`, aliases: [], severity: "HIGH" as const, fixed: null }));

const result: ScanResult = {
  lockfile: { file: "package-lock.json", kind: "npm", lockfileVersion: "3" },
  summary: { packages: 812, advisories: 14, findings: 5, shown: 3 },
  findings: [
    finding({ name: "flatmap-stream", version: "0.1.1", direct: false, depth: 2, path: ["event-stream", "flatmap-stream"], devOnly: true, malware: true, tier: "malware", severity: "UNKNOWN", fix: null, advisories: adv(3), rank: 1 }),
    finding({ name: "next", version: "15.2.2", kev: true, tier: "kev", severity: "CRITICAL", epss: 0.93, fix: "15.2.3", rank: 2, fixCheck: { verdict: "warn", reasons: ["next@15.2.3 was published 6 hours ago"] } }),
    finding({ name: "lodash", version: "4.17.20", direct: false, depth: 5, path: ["a", "b", "c", "d", "lodash"], tier: "epss", epss: 0.2061, fix: "4.17.21", rank: 3, advisories: adv(4), fixCheck: { verdict: "ok", reasons: [] } }),
    finding({ name: "minimist", version: "1.2.5", rank: 4, shown: false, noFix: true, fix: null }),
    finding({ name: "qs", version: "6.0.0", rank: 5, shown: false }),
  ],
  skipped: [
    { name: "@corp/a", reason: "private registry" },
    { name: "@corp/b", reason: "private registry" },
    { name: "app", reason: "workspace link" },
  ],
  sources: ["OSV.dev", "CISA KEV (CC0)", "EPSS scores from FIRST.org (https://www.first.org/epss)"],
  notes: ["KEV unavailable: exploited bugs may be ranked too low"],
  reach: { status: "done", files: 10 },
};

describe("scanToTerminal", () => {
  it("prints the header, ranked rows, detail lines and footer", () => {
    expect(scanToTerminal(result, false)).toBe(
      [
        "safehop scan: package-lock.json, 812 packages, 14 advisories, 3 that matter",
        "",
        "1  MALWARE   flatmap-stream@0.1.1  via event-stream  remove it",
        "   dev-only, 2 more advisories",
        "2  KEV       next@15.2.2           direct            fix 15.2.3  fix-check WARN",
        "   EPSS 93%, fix-check: next@15.2.3 was published 6 hours ago",
        "3  HIGH      lodash@4.17.20        via a > b > c …   fix 4.17.21  fix-check OK",
        "   EPSS 21%, 3 more advisories",
        "",
        "+ 2 more: run with --all",
        "not checked: 3 packages (private registry, workspace link)",
        "KEV unavailable: exploited bugs may be ranked too low",
        "",
      ].join("\n"),
    );
  });

  it("says no fix yet when there is none", () => {
    const r = { ...result, findings: [finding({ noFix: true, fix: null })], skipped: [], notes: [] };
    expect(scanToTerminal(r, false)).toContain("1  HIGH      x@1.0.0  direct  no fix yet");
  });

  it("cleans terminal escapes from names and summaries", () => {
    const r = { ...result, findings: [finding({ name: "evil\u001b[2J", path: ["evil\u001b[2J"], fixCheck: { verdict: "warn", reasons: ["bad\u001b]0;x\u0007"] } })], skipped: [], notes: [] };
    const out = scanToTerminal(r, false);
    expect(out).not.toMatch(/[\u001b\u0007]/);
    expect(scanSummaryLine(r)).not.toMatch(/\u001b/);
  });

  it("says no known vulnerabilities when there are none", () => {
    const r = { ...result, summary: { packages: 40, advisories: 0, findings: 0, shown: 0 }, findings: [], skipped: [], notes: [] };
    expect(scanToTerminal(r, false)).toBe("safehop scan: package-lock.json, 40 packages, 0 advisories, 0 that matter\n\nno known vulnerabilities in 40 packages\n");
  });

  it("colors labels only when asked", () => {
    expect(scanToTerminal(result, true)).toContain("\u001b[31mMALWARE");
    expect(scanToTerminal(result, false)).not.toContain("\u001b[");
  });

  it("says not used by your code on the detail line", () => {
    const r = { ...result, findings: [finding({ reach: { status: "not-used" } })], skipped: [], notes: [] };
    expect(scanToTerminal(r, false)).toContain("   not used by your code");
  });

  it("adds the unknown reason to the notes", () => {
    const r: ScanResult = { ...result, findings: [finding({ reach: { status: "unknown", reason: "no source files found" } })], skipped: [], notes: [], reach: { status: "unknown", reason: "no source files found", files: 0 } };
    expect(scanToTerminal(r, false).trimEnd().split("\n").at(-1)).toBe("reachability unknown: no source files found");
  });

  it("leaves out the reachability note when there are no findings", () => {
    const r: ScanResult = { ...result, summary: { packages: 40, advisories: 0, findings: 0, shown: 0 }, findings: [], skipped: [], notes: [], reach: { status: "unknown", reason: "no source files found", files: 0 } };
    expect(scanToTerminal(r, false)).not.toContain("reachability");
  });

  it("cleans a hostile file name in evidence", () => {
    const evil = "a\u001b[31m.js";
    const r: ScanResult = {
      ...result,
      findings: [finding({ reach: { status: "used", via: "x", evidence: { kind: "import", file: evil, line: 1 } } })],
      reach: { status: "unknown", reason: `dynamic require or import at ${evil}:1`, files: 1 },
    };
    expect(scanToTerminal(r, false)).not.toMatch(/\u001b/);
    const json = JSON.parse(scanToJson(r));
    expect(JSON.stringify(json.findings[0].reach)).not.toContain("\\u001b");
    expect(json.reach.reason).not.toMatch(/\u001b/);
  });
});

describe("scanSummaryLine and scanToJson", () => {
  it("summarises the shown findings on one line", () => {
    expect(scanSummaryLine(result)).toBe(
      "3 THAT MATTER  812 packages, 14 advisories: flatmap-stream@0.1.1 (malware), next@15.2.2 (kev), lodash@4.17.20 (high)",
    );
  });

  it("prints the whole result as JSON", () => {
    expect(JSON.parse(scanToJson(result))).toEqual(result);
    expect(scanToJson(result).endsWith("}\n")).toBe(true);
  });

  it("marks a not-used finding in the summary line", () => {
    const r = { ...result, findings: [finding({ name: "lodash", version: "4.17.20", reach: { status: "not-used" } })] };
    expect(scanSummaryLine(r)).toContain("lodash@4.17.20 (high, not used)");
  });
});
