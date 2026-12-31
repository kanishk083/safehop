import { checkPackage, type CheckDeps } from "../fixsafety/check.js";
import type { Cache } from "../intel/cache.js";
import { getEpss } from "../intel/epss.js";
import { getKev } from "../intel/kev.js";
import { getOsvRecords, queryOsvBatch } from "../intel/osv.js";
import { dirname } from "node:path";
import { readLockfile } from "../lockfile/read.js";
import type { SkippedPackage } from "../lockfile/types.js";
import { buildFindings, type Finding } from "../rank/score.js";
import { reachOf } from "../reach/reach.js";
import { findUsage, type Usage } from "../reach/usage.js";
import type { Verdict } from "../types.js";

export interface ScanDeps extends CheckDeps {
  cache: Cache;
}

export interface FixCheck {
  verdict: Verdict;
  /** Messages of the fix version's non-info signals. */
  reasons: string[];
}

export interface ScanResult {
  lockfile: { file: string; kind: "npm" | "pnpm"; lockfileVersion: string };
  summary: { packages: number; advisories: number; findings: number; shown: number };
  findings: (Finding & { fixCheck?: FixCheck })[];
  skipped: SkippedPackage[];
  sources: string[];
  notes: string[];
  reach: { status: "done" | "unknown"; reason?: string; files: number };
}

export const SOURCES = ["OSV.dev", "CISA KEV (CC0)", "EPSS scores from FIRST.org (https://www.first.org/epss)"];
export const KEV_NOTE = "KEV unavailable: exploited bugs may be ranked too low";
export const EPSS_NOTE = "EPSS unavailable: exploit likelihood not used in ranking";
const FIX_CHECK_CONCURRENCY = 4;

/** Reads the lockfile, looks up every package in OSV, ranks the findings and checks each shown fix. */
export async function scanProject(dir: string, deps: ScanDeps, opts: { lockfile?: string; all?: boolean } = {}): Promise<ScanResult> {
  const lock = readLockfile(dir, opts.lockfile);
  const pkgs = lock.packages;
  let usage: Usage;
  try {
    usage = findUsage(dirname(lock.file), lock.importers);
  } catch (e) {
    usage = { status: "unknown", files: 0, reason: `could not read the project: ${e instanceof Error ? e.message : String(e)}` };
  }
  const refs = pkgs.length > 0 ? await queryOsvBatch(pkgs, deps.fetchJson) : [];
  const records = await getOsvRecords(refs.flat(), deps.fetchJson, deps.cache);
  const perPackage = refs.map((list) => list.map((r) => records.get(r.id)).filter((r) => r !== undefined));

  const live = perPackage.flat().filter((r) => !r.withdrawn);
  const cves = [...new Set(live.flatMap((r) => [r.id, ...r.aliases]).filter((id) => id.startsWith("CVE-")))];
  const notes: string[] = [];
  const kev = live.length > 0 ? await getKev(deps.fetchJson, deps.cache) : new Set<string>();
  if (kev === null) notes.push(KEV_NOTE);
  const epss = await getEpss(cves, deps.fetchJson, deps.cache);
  if (epss.scores === null) notes.push(EPSS_NOTE);
  else if (epss.unavailable > 0) notes.push(`EPSS partly unavailable: ${epss.unavailable} CVEs not scored`);

  const findings: ScanResult["findings"] = buildFindings(pkgs, perPackage, kev ?? new Set(), epss.scores ?? new Map(), opts.all, (p) =>
    reachOf(p, usage),
  );
  const toCheck = findings.filter((f) => f.shown && f.fix !== null);
  const byFix = new Map<string, ScanResult["findings"]>();
  for (const f of toCheck) {
    const spec = `${f.name}@${f.fix}`;
    const group = byFix.get(spec);
    if (group) group.push(f);
    else byFix.set(spec, [f]);
  }
  const uniqueFixes = [...byFix.entries()];
  const workers = Array.from({ length: Math.min(FIX_CHECK_CONCURRENCY, uniqueFixes.length) }, async () => {
    for (let entry = uniqueFixes.shift(); entry; entry = uniqueFixes.shift()) {
      const [spec, group] = entry;
      let fixCheck: FixCheck;
      try {
        const r = await checkPackage(spec, deps);
        fixCheck = { verdict: r.verdict, reasons: r.signals.filter((s) => s.level !== "info").map((s) => s.message) };
      } catch (e) {
        fixCheck = { verdict: "unknown", reasons: [`could not check ${spec}: ${e instanceof Error ? e.message : String(e)}`] };
      }
      for (const f of group) {
        f.fixCheck = { verdict: fixCheck.verdict, reasons: [...fixCheck.reasons] };
      }
    }
  });
  await Promise.all(workers);

  return {
    lockfile: { file: lock.file, kind: lock.kind, lockfileVersion: lock.lockfileVersion },
    summary: {
      packages: pkgs.length,
      advisories: new Set(live.map((r) => r.id)).size,
      findings: findings.length,
      shown: findings.filter((f) => f.shown).length,
    },
    findings,
    skipped: lock.skipped,
    sources: SOURCES,
    notes,
    reach: usage.status === "done" ? { status: "done", files: usage.files } : { status: "unknown", reason: usage.reason, files: usage.files },
  };
}

/** 1 when a malware or exploited (KEV) finding exists, or any finding with strict. */
export function scanExitCode(r: ScanResult, strict: boolean): 0 | 1 {
  if (r.findings.some((f) => f.tier === "malware" || f.tier === "kev")) return 1;
  return strict && r.findings.length > 0 ? 1 : 0;
}
