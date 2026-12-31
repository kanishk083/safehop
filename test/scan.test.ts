import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { noCache } from "../src/intel/cache.js";
import { KEV_URL } from "../src/intel/kev.js";
import { OSV_QUERYBATCH, OSV_VULN, replayFetchJson } from "../src/intel/http.js";
import { scanExitCode, scanProject, type ScanDeps, type ScanResult } from "../src/scan/scan.js";
import { EPSS_URL } from "../src/intel/epss.js";
import { scanToJson, scanToTerminal } from "../src/report/scan-format.js";
import type { FetchJson } from "../src/types.js";

const replay = replayFetchJson("fixtures");
const deps: ScanDeps = { fetchJson: replay, now: new Date("2026-12-28T12:00:00Z"), cache: noCache };
const failing = (match: (url: string) => boolean): FetchJson => async (url, init) => {
  if (match(url)) throw new Error("offline");
  return replay(url, init);
};

describe("scanProject", () => {
  it("reports a failed EPSS batch in terminal and JSON while retaining successful scores", async () => {
    let batches = 0;
    let unavailable = 0;
    // Extend one recorded advisory with synthetic aliases only to force two EPSS batches.
    const aliases = Array.from({ length: 160 }, (_, i) => `CVE-2024-${10000 + i}`);
    const partial: FetchJson = async (url, init) => {
      if (url.startsWith(`${EPSS_URL}?`)) {
        batches++;
        if (batches === 2) {
          unavailable = (new URL(url).searchParams.get("cve") ?? "").split(",").length;
          return { status: 503, body: null };
        }
      }
      const res = await replay(url, init);
      if (url === `${OSV_VULN}GHSA-35jh-r3h4-6jhm`) {
        const body = res.body as { aliases: string[] };
        return { ...res, body: { ...body, aliases: [...body.aliases, ...aliases] } };
      }
      return res;
    };
    const r = await scanProject("test/projects/small", { ...deps, fetchJson: partial });
    expect(batches).toBe(2);
    expect(unavailable).toBeGreaterThan(0);
    const note = `EPSS partly unavailable: ${unavailable} CVEs not scored`;
    expect(r.notes).toEqual([note]);
    expect(r.findings.find((f) => f.name === "lodash")?.tier).toBe("epss");
    expect(scanToTerminal(r, false)).toContain(note);
    expect(JSON.parse(scanToJson(r)).notes).toEqual([note]);
  });

  it("scans a project end to end from replayed responses", async () => {
    const r = await scanProject("test/projects/small", deps);
    expect(r.findings.map((f) => `${f.name}@${f.version}:${f.tier}`)).toEqual(["flatmap-stream@0.1.1:malware", "lodash@4.17.20:epss"]);
    expect(r.findings[1]?.fix).toBe("4.18.0");
    expect(r.findings[1]?.fixCheck).toEqual({ verdict: "warn", reasons: ["known vulnerabilities: GHSA-f23m-r3pf-42rh"] });
    expect(r.findings[0]?.fixCheck).toBeUndefined();
    expect(r.summary).toEqual({ packages: 3, advisories: 7, findings: 2, shown: 2 });
    expect(r.lockfile.kind).toBe("npm");
    expect(r.sources).toContain("EPSS scores from FIRST.org (https://www.first.org/epss)");
    expect(r.notes).toEqual([]);
  });

  it("reports a fix check that cannot run as unknown instead of failing the scan", async () => {
    const noRegistry: FetchJson = async (url, init) => (url.startsWith("https://registry.npmjs.org/") ? { status: 503, body: null } : replay(url, init));
    const r = await scanProject("test/projects/small", { ...deps, fetchJson: noRegistry });
    expect(r.findings[1]?.fixCheck?.verdict).toBe("unknown");
    const gone: FetchJson = async (url, init) =>
      url === "https://registry.npmjs.org/lodash" ? { status: 200, body: { name: "lodash", "dist-tags": {}, versions: {}, time: {} } } : replay(url, init);
    const r2 = await scanProject("test/projects/small", { ...deps, fetchJson: gone });
    expect(r2.findings[1]?.fixCheck?.verdict).toBe("unknown");
    expect(r2.findings[1]?.fixCheck?.reasons[0]).toMatch(/4\.18\.0/);
  });

  it("fails the scan when OSV cannot be reached", async () => {
    await expect(scanProject("test/projects/small", { ...deps, fetchJson: failing((u) => u === OSV_QUERYBATCH) })).rejects.toThrow();
  });

  it("adds the KEV note and still ranks when KEV is down", async () => {
    const r = await scanProject("test/projects/small", { ...deps, fetchJson: failing((u) => u === KEV_URL) });
    expect(r.notes).toEqual(["KEV unavailable: exploited bugs may be ranked too low"]);
    expect(r.findings.map((f) => f.name)).toEqual(["flatmap-stream", "lodash"]);
  });

  it("adds the EPSS note when FIRST is down", async () => {
    const r = await scanProject("test/projects/small", { ...deps, fetchJson: failing((u) => u.includes("api.first.org")) });
    expect(r.notes).toEqual(["EPSS unavailable: exploit likelihood not used in ranking"]);
    expect(r.findings[1]?.tier).toBe("other");
  });

  it("never sends skipped packages to OSV", async () => {
    const bodies: string[] = [];
    const recording: FetchJson = async (url, init) => {
      if (url === OSV_QUERYBATCH) bodies.push(init?.body ?? "");
      return replay(url, init);
    };
    const r = await scanProject("test/projects/skips", { ...deps, fetchJson: recording });
    const names = bodies.flatMap((b) => (JSON.parse(b) as { queries: { package: { name: string } }[] }).queries.map((q) => q.package.name));
    expect(names).toEqual(["left-pad"]);
    expect(r.skipped.map((s) => s.reason).sort()).toEqual(["invalid name or version", "private registry"]);
  });

  it("never sends an unresolved private package to OSV when .npmrc points to a private registry", async () => {
    const dir = mkdtempSync(join(tmpdir(), "safehop-private-registry-"));
    try {
      writeFileSync(join(dir, ".npmrc"), "@corp:registry=https://npm.corp.example/\n");
      writeFileSync(join(dir, "package-lock.json"), JSON.stringify({
        name: "private-registry",
        lockfileVersion: 3,
        packages: {
          "": { dependencies: { "@corp/secret-thing": "1.0.0", "left-pad": "1.3.0" } },
          "node_modules/@corp/secret-thing": { version: "1.0.0" },
          "node_modules/left-pad": { version: "1.3.0", resolved: "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz" },
        },
      }));
      const sent: string[] = [];
      const recording: FetchJson = async (url, init) => {
        if (url === OSV_QUERYBATCH) {
          sent.push(...(JSON.parse(init?.body ?? "") as { queries: { package: { name: string } }[] }).queries.map((q) => q.package.name));
        }
        return replay(url, init);
      };
      const r = await scanProject(dir, { ...deps, fetchJson: recording });
      expect(sent).toEqual(["left-pad"]);
      expect(r.skipped).toContainEqual({ name: "@corp/secret-thing", reason: "registry unknown" });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("asks OSV nothing for a project with no scannable packages", async () => {
    const calls: string[] = [];
    const r = await scanProject("test/projects/none", {
      ...deps,
      fetchJson: async (url, init) => {
        calls.push(url);
        return replay(url, init);
      },
    });
    expect(calls.filter((u) => u === OSV_QUERYBATCH)).toEqual([]);
    expect(r.findings).toEqual([]);
    expect(r.summary.packages).toBe(0);
  });

  it("fix-checks each unique name@fix only once when multiple versions share a fix", async () => {
    const dir = mkdtempSync(join(tmpdir(), "safehop-dedupe-"));
    try {
      writeFileSync(
        join(dir, "package-lock.json"),
        JSON.stringify({
          name: "dedupe",
          version: "1.0.0",
          lockfileVersion: 3,
          requires: true,
          packages: {
            "": { name: "dedupe", version: "1.0.0", dependencies: { lodash: "4.17.20" } },
            "node_modules/lodash": {
              version: "4.17.20",
              resolved: "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz",
            },
            "node_modules/a/node_modules/lodash": {
              version: "4.17.15",
              resolved: "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz",
            },
          },
        }),
      );

      let registryCalls = 0;
      const smallBatch = await replay(OSV_QUERYBATCH, {
        method: "POST",
        body: JSON.stringify({
          queries: [
            { package: { ecosystem: "npm", name: "flatmap-stream" }, version: "0.1.1" },
            { package: { ecosystem: "npm", name: "left-pad" }, version: "1.3.0" },
            { package: { ecosystem: "npm", name: "lodash" }, version: "4.17.20" },
          ],
        }),
      });
      const lodashResult = (smallBatch.body as { results: unknown[] }).results[2];

      const countingFetch: FetchJson = async (url, init) => {
        if (url === OSV_QUERYBATCH) {
          return { status: 200, body: { results: [lodashResult, lodashResult] } };
        }
        if (url === "https://registry.npmjs.org/lodash") {
          registryCalls += 1;
        }
        return replay(url, init);
      };

      const r = await scanProject(dir, { ...deps, fetchJson: countingFetch });
      expect(r.findings).toHaveLength(2);
      expect(r.findings.map((f) => `${f.name}@${f.version}->${f.fix}`)).toEqual([
        "lodash@4.17.20->4.18.0",
        "lodash@4.17.15->4.18.0",
      ]);
      expect(r.findings[0]?.fixCheck).toEqual(r.findings[1]?.fixCheck);
      expect(r.findings[0]?.fixCheck?.verdict).toBe("warn");
      expect(registryCalls).toBe(1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("marks findings used or not used from the project's source", async () => {
    const dir = mkdtempSync(join(tmpdir(), "safehop-reach-scan-"));
    try {
      writeFileSync(join(dir, "package-lock.json"), readFileSync("test/projects/small/package-lock.json"));
      mkdirSync(join(dir, "src"));
      writeFileSync(join(dir, "src", "index.js"), 'const _ = require("lodash");\n');
      const r = await scanProject(dir, deps);
      expect(r.reach).toEqual({ status: "done", files: 1 });
      expect(r.findings.find((f) => f.name === "lodash")?.reach).toEqual({ status: "used", via: "lodash", evidence: { kind: "import", file: "src/index.js", line: 1 } });
      expect(r.findings.find((f) => f.name === "flatmap-stream")?.reach).toEqual({ status: "not-used" });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("walks source next to the lockfile", async () => {
    const dir = mkdtempSync(join(tmpdir(), "safehop-reach-lock-"));
    try {
      writeFileSync(join(dir, "package-lock.json"), readFileSync("test/projects/small/package-lock.json"));
      mkdirSync(join(dir, "src"));
      writeFileSync(join(dir, "src", "index.js"), 'import "lodash";\n');
      const r = await scanProject("test/projects/small", deps, { lockfile: join(dir, "package-lock.json") });
      expect(r.reach).toEqual({ status: "done", files: 1 });
      expect(r.findings.find((f) => f.name === "lodash")?.reach.status).toBe("used");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("keeps scanning when reachability is unknown and says why", async () => {
    const r = await scanProject("test/projects/small", deps);
    expect(r.reach).toEqual({ status: "unknown", reason: "no source files found", files: 0 });
    expect(r.findings.map((f) => `${f.name}@${f.version}:${f.tier}`)).toEqual(["flatmap-stream@0.1.1:malware", "lodash@4.17.20:epss"]);
    expect(r.findings[1]?.reach).toEqual({ status: "unknown", reason: "no source files found" });
  });
});

describe("scanExitCode", () => {
  const result = (tiers: string[]): ScanResult =>
    ({ findings: tiers.map((tier) => ({ tier })), summary: { findings: tiers.length } }) as unknown as ScanResult;

  it("exit code: 1 on malware or KEV, 1 on any finding with strict, else 0", () => {
    expect(scanExitCode(result(["malware"]), false)).toBe(1);
    expect(scanExitCode(result(["kev"]), false)).toBe(1);
    expect(scanExitCode(result(["epss", "other"]), false)).toBe(0);
    expect(scanExitCode(result(["other"]), true)).toBe(1);
    expect(scanExitCode(result([]), true)).toBe(0);
  });
});
