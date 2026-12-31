import { describe, expect, it } from "vitest";
import { noCache } from "../src/intel/cache.js";
import { replayFetchJson } from "../src/intel/http.js";
import { readLockfile } from "../src/lockfile/read.js";
import { scanExitCode, scanProject } from "../src/scan/scan.js";

const replayDeps = { fetchJson: replayFetchJson("fixtures"), now: new Date("2026-12-28T12:00:00Z"), cache: noCache };
const LOCKFILES = ["package-lock.json", "pnpm-lock.yaml"];

describe("examples/vulnerable-app", () => {
  it("reads the same packages from both lockfiles", () => {
    const ids = LOCKFILES.map((f) =>
      readLockfile("x", `examples/vulnerable-app/${f}`)
        .packages.map((p) => `${p.name}@${p.version}${p.devOnly ? ":dev" : ""}`)
        .sort(),
    );
    expect(ids[0]).toContain("flatmap-stream@0.1.1");
    expect(ids[0]).toContain("event-stream@3.3.6");
    expect(ids[0]).toContain("minimist@1.2.5:dev");
    for (const id of ["flatmap-stream@0.1.1", "event-stream@3.3.6", "minimist@1.2.5:dev", "next@15.2.2", "lodash@4.17.20"]) {
      expect(ids[1]).toContain(id);
    }
  });

  it.each(LOCKFILES)("vulnerable-app (%s) shows the expected top 3", async (lockfile) => {
    const r = await scanProject("examples/vulnerable-app", replayDeps, { lockfile: `examples/vulnerable-app/${lockfile}` });
    expect(r.findings.slice(0, 3).map((f) => `${f.name}@${f.version}:${f.tier}`)).toEqual([
      "flatmap-stream@0.1.1:malware",
      "next@15.2.2:kev",
      "lodash@4.17.20:epss",
    ]);
    expect(r.findings.find((f) => f.name === "minimist")?.devOnly).toBe(true);
    expect(scanExitCode(r, false)).toBe(1);
  });

  it.each(LOCKFILES)("vulnerable-app (%s) knows what the code uses", async (lockfile) => {
    const r = await scanProject("examples/vulnerable-app", replayDeps, { lockfile: `examples/vulnerable-app/${lockfile}` });
    const reach = (n: string) => r.findings.find((f) => f.name === n)?.reach;
    expect(r.reach).toEqual({ status: "done", files: 1 });
    expect(reach("lodash")).toMatchObject({ status: "used", via: "lodash", evidence: { kind: "import", file: "src/index.js" } });
    expect(reach("flatmap-stream")).toMatchObject({ status: "used", via: "event-stream" });
    expect(reach("next")).toMatchObject({ status: "used", evidence: { kind: "script" } });
    expect(reach("qs")).toEqual({ status: "not-used" });
    expect(reach("minimist")).toEqual({ status: "not-used" });
    expect(r.findings.slice(0, 3).map((f) => `${f.name}@${f.version}:${f.tier}`)).toEqual(["flatmap-stream@0.1.1:malware", "next@15.2.2:kev", "lodash@4.17.20:epss"]);
  });
});
