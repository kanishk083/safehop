import { describe, expect, it } from "vitest";
import { getOsvRecords, type OsvRecord, type Severity } from "../src/intel/osv.js";
import { replayFetchJson } from "../src/intel/http.js";
import { noCache } from "../src/intel/cache.js";
import { buildFindings, fixedVersion } from "../src/rank/score.js";
import type { InstalledPackage } from "../src/lockfile/types.js";

const recorded = await getOsvRecords(
  [
    { id: "GHSA-35jh-r3h4-6jhm", modified: "m" },
    { id: "MAL-2025-20690", modified: "m" },
  ],
  replayFetchJson("fixtures"),
  noCache,
);
const lodashRecord = recorded.get("GHSA-35jh-r3h4-6jhm") as OsvRecord;
const malRecord = recorded.get("MAL-2025-20690") as OsvRecord;

const pkg = (name: string, over: Partial<InstalledPackage> = {}): InstalledPackage => ({
  name,
  version: "1.0.0",
  direct: true,
  devOnly: false,
  depth: 1,
  path: [name],
  roots: [{ importer: ".", name }],
  ...over,
});
const rec = (id: string, name: string, over: { severity?: Severity; fixed?: string | null; aliases?: string[]; withdrawn?: boolean } = {}): OsvRecord => {
  const fixed = over.fixed === undefined ? "9.0.0" : over.fixed;
  return {
    id,
    aliases: over.aliases ?? [],
    severity: over.severity ?? "MODERATE",
    withdrawn: over.withdrawn ?? false,
    affected: [{ name, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, ...(fixed ? [{ fixed }] : [])] }] }],
  };
};
const NO_KEV = new Set<string>();
const NO_EPSS = new Map<string, number>();
const order = (fs: { name: string }[]) => fs.map((f) => f.name);

describe("fixedVersion", () => {
  it("takes the fix from the scanned package's entry only", () => {
    expect(fixedVersion(lodashRecord, "lodash", "4.17.20")).toBe("4.17.21");
    expect(fixedVersion(lodashRecord, "lodash.template", "4.5.0")).toBeNull();
    expect(fixedVersion(lodashRecord, "lodash-rails", "4.17.20")).toBeNull();
  });

  it("picks the fix inside the installed version's own range", () => {
    const r: OsvRecord = {
      ...rec("GHSA-x", "p"),
      affected: [
        { name: "p", ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.2.3" }, { introduced: "2.0.0" }, { fixed: "2.1.1" }] }] },
      ],
    };
    expect(fixedVersion(r, "p", "2.0.5")).toBe("2.1.1");
    expect(fixedVersion(r, "p", "1.0.0")).toBe("1.2.3");
  });

  it("says no fix for a version in an open range", () => {
    const r: OsvRecord = {
      ...rec("GHSA-x", "p"),
      affected: [{ name: "p", ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.0.0" }, { introduced: "2.0.0" }] }] }],
    };
    expect(fixedVersion(r, "p", "2.5.0")).toBeNull();
  });
});

describe("buildFindings", () => {
  it("ranks malware first even in a dev dependency", () => {
    const fs = buildFindings(
      [pkg("flatmap-stream", { devOnly: true, version: "0.1.1" }), pkg("next")],
      [[malRecord], [rec("GHSA-n", "next", { aliases: ["CVE-2025-29927"], severity: "CRITICAL" })]],
      new Set(["CVE-2025-29927"]),
      NO_EPSS,
    );
    expect(fs.map((f) => [f.name, f.tier, f.rank])).toEqual([
      ["flatmap-stream", "malware", 1],
      ["next", "kev", 2],
    ]);
    expect(fs[0]?.fix).toBeNull();
    expect(fs[0]?.noFix).toBe(false);
  });

  it("ranks KEV above high EPSS above severity", () => {
    const fs = buildFindings(
      [pkg("sev"), pkg("epss"), pkg("kev")],
      [
        [rec("GHSA-s", "sev", { severity: "CRITICAL" })],
        [rec("GHSA-e", "epss", { severity: "LOW", aliases: ["CVE-2021-1111"] })],
        [rec("GHSA-k", "kev", { severity: "LOW", aliases: ["CVE-2021-2222"] })],
      ],
      new Set(["CVE-2021-2222"]),
      new Map([["CVE-2021-1111", 0.5], ["CVE-2021-2222", 0.01]]),
    );
    expect(order(fs)).toEqual(["kev", "epss", "sev"]);
    expect(fs[1]?.epss).toBe(0.5);
  });

  it("keeps low EPSS in the severity tier", () => {
    const fs = buildFindings([pkg("a")], [[rec("GHSA-a", "a", { aliases: ["CVE-2021-1"] })]], NO_KEV, new Map([["CVE-2021-1", 0.09]]));
    expect(fs[0]?.tier).toBe("other");
  });

  it("pushes a dev-only CRITICAL below a prod HIGH", () => {
    const fs = buildFindings(
      [pkg("dev", { devOnly: true }), pkg("prod")],
      [[rec("GHSA-d", "dev", { severity: "CRITICAL" })], [rec("GHSA-p", "prod", { severity: "HIGH" })]],
      NO_KEV,
      NO_EPSS,
    );
    expect(fs.map((f) => [f.name, f.points])).toEqual([
      ["prod", 3],
      ["dev", 2.5],
    ]);
  });

  it("pushes a deep package down by half a point", () => {
    const fs = buildFindings(
      [pkg("deep", { depth: 3, direct: false }), pkg("shallow", { depth: 2, direct: false })],
      [[rec("GHSA-d", "deep", { severity: "HIGH" })], [rec("GHSA-s", "shallow", { severity: "HIGH" })]],
      NO_KEV,
      NO_EPSS,
    );
    expect(fs.map((f) => [f.name, f.points])).toEqual([
      ["shallow", 3],
      ["deep", 2.5],
    ]);
  });

  it("gives one package with four advisories one slot and the highest fix", () => {
    const fs = buildFindings(
      [pkg("p")],
      [
        [
          rec("GHSA-1", "p", { fixed: "1.0.5", severity: "LOW" }),
          rec("GHSA-2", "p", { fixed: "1.2.0", severity: "HIGH" }),
          rec("GHSA-3", "p", { fixed: "1.0.10" }),
          rec("GHSA-4", "p", { fixed: "1.1.0" }),
        ],
      ],
      NO_KEV,
      NO_EPSS,
    );
    expect(fs).toHaveLength(1);
    expect(fs[0]?.fix).toBe("1.2.0");
    expect(fs[0]?.severity).toBe("HIGH");
    expect(fs[0]?.advisories.map((a) => a.id)).toEqual(["GHSA-1", "GHSA-2", "GHSA-3", "GHSA-4"]);
  });

  it("says no fix when any advisory has none", () => {
    const fs = buildFindings([pkg("p")], [[rec("GHSA-1", "p"), rec("GHSA-2", "p", { fixed: null })]], NO_KEV, NO_EPSS);
    expect(fs[0]?.fix).toBeNull();
    expect(fs[0]?.noFix).toBe(true);
  });

  it("shows the top 3 plus every malware and KEV past 3", () => {
    const names = ["m1", "m2", "k1", "k2", "o1", "o2", "o3"];
    const fs = buildFindings(
      names.map((n) => pkg(n)),
      names.map((n) =>
        n.startsWith("m") ? [{ ...malRecord, id: `MAL-${n}`, affected: [{ name: n, ranges: [] }] }] : [rec(`GHSA-${n}`, n, { aliases: n.startsWith("k") ? [`CVE-2020-${n === "k1" ? 1111 : 2222}`] : [] })],
      ),
      new Set(["CVE-2020-1111", "CVE-2020-2222"]),
      NO_EPSS,
    );
    expect(fs.filter((f) => f.shown).map((f) => [f.name, f.rank])).toEqual([
      ["m1", 1],
      ["m2", 2],
      ["k1", 3],
      ["k2", 4],
    ]);
    expect(fs.every((f) => f.shown === (f.rank <= 4))).toBe(true);
  });

  it("shows everything with all", () => {
    const names = ["a", "b", "c", "d", "e"];
    const fs = buildFindings(names.map((n) => pkg(n)), names.map((n) => [rec(`GHSA-${n}`, n)]), NO_KEV, NO_EPSS, true);
    expect(fs.every((f) => f.shown)).toBe(true);
  });

  it("ignores withdrawn advisories", () => {
    const fs = buildFindings([pkg("w"), pkg("x")], [[rec("GHSA-w", "w", { withdrawn: true })], [rec("GHSA-x", "x"), rec("GHSA-y", "x", { withdrawn: true, fixed: null })]], NO_KEV, NO_EPSS);
    expect(order(fs)).toEqual(["x"]);
    expect(fs[0]?.advisories.map((a) => a.id)).toEqual(["GHSA-x"]);
    expect(fs[0]?.noFix).toBe(false);
  });

  it("orders deterministically on ties", () => {
    const ps = [pkg("b", { version: "2.0.0" }), pkg("b", { version: "1.0.0" }), pkg("a", { depth: 2 }), pkg("c")];
    const rs = ps.map((p) => [rec(`GHSA-${p.name}${p.version}`, p.name)]);
    const one = buildFindings(ps, rs, NO_KEV, NO_EPSS);
    const two = buildFindings([...ps].reverse(), [...rs].reverse(), NO_KEV, NO_EPSS);
    expect(one.map((f) => `${f.name}@${f.version}`)).toEqual(["b@1.0.0", "b@2.0.0", "c@1.0.0", "a@1.0.0"]);
    expect(two.map((f) => `${f.name}@${f.version}`)).toEqual(one.map((f) => `${f.name}@${f.version}`));
  });

  it("makes no finding for a package with no advisories", () => {
    expect(buildFindings([pkg("clean")], [[]], NO_KEV, NO_EPSS)).toEqual([]);
  });

  it("lowers a not-used finding by 1.5 points inside its tier", () => {
    const pkgs = [pkg("a"), pkg("b")];
    const recs = [[rec("GHSA-a", "a", { severity: "CRITICAL" })], [rec("GHSA-b", "b", { severity: "HIGH" })]];
    const reach = (p: InstalledPackage) => (p.name === "a" ? ({ status: "not-used" } as const) : ({ status: "used", via: "b", evidence: { kind: "jsx", file: "x.tsx" } } as const));
    const fs = buildFindings(pkgs, recs, NO_KEV, NO_EPSS, false, reach);
    expect(order(fs)).toEqual(["b", "a"]);
    expect(fs.find((f) => f.name === "a")?.points).toBe(2.5);
    expect(fs.find((f) => f.name === "a")?.reach).toEqual({ status: "not-used" });
  });

  it("never moves malware or KEV for reachability", () => {
    const pkgs = [pkg("m"), pkg("k"), pkg("o")];
    const recs = [[malRecord].map((r) => ({ ...r, affected: [{ name: "m", ranges: [] }] })), [rec("GHSA-k", "k", { severity: "LOW", aliases: ["CVE-2025-1"] })], [rec("GHSA-o", "o", { severity: "CRITICAL" })]];
    const fs = buildFindings(pkgs, recs, new Set(["CVE-2025-1"]), NO_EPSS, false, () => ({ status: "not-used" }));
    expect(order(fs)).toEqual(["m", "k", "o"]);
    expect(fs.find((f) => f.name === "k")?.points).toBe(1);
    expect(fs.find((f) => f.name === "o")?.points).toBe(2.5);
  });

  it("stacks the not-used penalty with dev-only", () => {
    const fs = buildFindings([pkg("a", { devOnly: true })], [[rec("GHSA-a", "a", { severity: "CRITICAL" })]], NO_KEV, NO_EPSS, false, () => ({ status: "not-used" }));
    expect(fs[0]?.points).toBe(1);
  });
});
