import semver from "semver";
import type { OsvRecord, Severity } from "../intel/osv.js";
import type { InstalledPackage } from "../lockfile/types.js";
import { NOT_COMPUTED, type Reach } from "../reach/reach.js";

export const TOP_N = 3;
/** FIRST's EPSS: probability of exploitation in the next 30 days. */
export const EPSS_HIGH = 0.1;
export const DEV_PENALTY = 1.5;
export const DEEP_PENALTY = 0.5;
export const DEEP_DEPTH = 3;
/** Applies only to the epss and other tiers: malware and KEV are never moved by reachability. */
export const NOT_USED_PENALTY = 1.5;
export const SEVERITY_POINTS: Record<Severity, number> = { CRITICAL: 4, HIGH: 3, MODERATE: 2, UNKNOWN: 2, LOW: 1 };
const SEVERITY_ORDER: Severity[] = ["LOW", "UNKNOWN", "MODERATE", "HIGH", "CRITICAL"];

export type Tier = "malware" | "kev" | "epss" | "other";
const TIER_ORDER: Tier[] = ["malware", "kev", "epss", "other"];

export interface Advisory {
  id: string;
  aliases: string[];
  severity: Severity;
  summary?: string;
  fixed: string | null;
}

export interface Finding extends InstalledPackage {
  advisories: Advisory[];
  malware: boolean;
  kev: boolean;
  epss: number | null;
  severity: Severity;
  tier: Tier;
  points: number;
  fix: string | null;
  noFix: boolean;
  rank: number;
  shown: boolean;
  reach: Reach;
}

/** The smallest version that leaves the installed version's affected range, or null when there is none. */
export function fixedVersion(record: OsvRecord, name: string, version: string): string | null {
  const ok = (v: string | undefined): v is string => typeof v === "string" && semver.valid(v) !== null;
  const candidates: string[] = [];
  const allFixed: string[] = [];
  for (const a of record.affected) {
    if (a.name !== name) continue;
    for (const range of a.ranges) {
      if (range.type !== "SEMVER" && range.type !== "ECOSYSTEM") continue;
      let start: string | null = null;
      let open = false;
      const inside = (end: (v: string) => boolean) =>
        open && (start === null || semver.gte(version, start)) && end(version);
      for (const ev of range.events) {
        if ("introduced" in ev) {
          if (open && inside(() => true)) return null;
          start = ev.introduced === "0" || !ok(ev.introduced) ? null : ev.introduced;
          open = true;
        } else if ("fixed" in ev && open) {
          const fixed = ev.fixed;
          if (!ok(fixed)) {
            if (inside(() => true)) return null;
          } else {
            allFixed.push(fixed);
            if (inside((v) => semver.lt(v, fixed))) candidates.push(fixed);
          }
          open = false;
        } else if ("last_affected" in ev && open) {
          const last = ev.last_affected;
          if (inside((v) => !ok(last) || semver.lte(v, last))) return null;
          open = false;
        }
      }
      if (open && inside(() => true)) return null;
    }
  }
  const above = (list: string[]) => list.filter((f) => semver.gt(f, version)).sort(semver.compare)[0] ?? null;
  return candidates.length > 0 ? above(candidates) : above(allFixed);
}

const cvesOf = (r: OsvRecord) => [r.id, ...r.aliases].filter((id) => id.startsWith("CVE-"));

function compare(a: Finding, b: Finding): number {
  const byEpss = (b.epss ?? -1) - (a.epss ?? -1);
  return (
    TIER_ORDER.indexOf(a.tier) - TIER_ORDER.indexOf(b.tier) ||
    (a.tier === "malware" || a.tier === "kev" ? byEpss : b.points - a.points || byEpss) ||
    a.depth - b.depth ||
    (a.name < b.name ? -1 : a.name > b.name ? 1 : 0) ||
    semver.compare(a.version, b.version)
  );
}

/** One finding per installed package that has live advisories, ranked; records[i] belongs to pkgs[i]. */
export function buildFindings(
  pkgs: InstalledPackage[],
  records: OsvRecord[][],
  kev: Set<string>,
  epss: Map<string, number>,
  all = false,
  reach: (p: InstalledPackage) => Reach = () => NOT_COMPUTED,
): Finding[] {
  const findings: Finding[] = [];
  pkgs.forEach((p, i) => {
    const live = (records[i] ?? []).filter((r) => !r.withdrawn);
    if (live.length === 0) return;
    const malware = live.some((r) => r.id.startsWith("MAL-"));
    const cves = live.flatMap(cvesOf);
    const isKev = cves.some((c) => kev.has(c));
    const scores = cves.map((c) => epss.get(c)).filter((s): s is number => s !== undefined);
    const maxEpss = scores.length > 0 ? Math.max(...scores) : null;
    const advisories: Advisory[] = live.map((r) => ({
      id: r.id,
      aliases: r.aliases,
      severity: r.severity,
      ...(r.summary !== undefined && { summary: r.summary }),
      fixed: r.id.startsWith("MAL-") ? null : fixedVersion(r, p.name, p.version),
    }));
    const severity = advisories.reduce<Severity>(
      (best, a) => (SEVERITY_ORDER.indexOf(a.severity) > SEVERITY_ORDER.indexOf(best) ? a.severity : best),
      "LOW",
    );
    const tier: Tier = malware ? "malware" : isKev ? "kev" : maxEpss !== null && maxEpss >= EPSS_HIGH ? "epss" : "other";
    const noFix = !malware && advisories.some((a) => a.fixed === null);
    const r = reach(p);
    const notUsed = r.status === "not-used" && (tier === "epss" || tier === "other");
    const fix = malware || noFix ? null : (advisories.map((a) => a.fixed as string).sort(semver.rcompare)[0] ?? null);
    findings.push({
      ...p,
      advisories,
      malware,
      kev: isKev,
      epss: maxEpss,
      severity,
      tier,
      points: SEVERITY_POINTS[severity] - (p.devOnly ? DEV_PENALTY : 0) - (p.depth >= DEEP_DEPTH ? DEEP_PENALTY : 0) - (notUsed ? NOT_USED_PENALTY : 0),
      fix,
      noFix,
      rank: 0,
      shown: false,
      reach: r,
    });
  });
  findings.sort(compare);
  findings.forEach((f, i) => {
    f.rank = i + 1;
    f.shown = all || f.rank <= TOP_N || f.tier === "malware" || f.tier === "kev";
  });
  return findings;
}
