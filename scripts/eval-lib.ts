// The eval runner: replays real npm attacks and real clean releases through `safehop check` as of the
// moment each was live. Pure apart from reading the committed data in evals/; never touches the network.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import semver from "semver";
import { checkPackage } from "../src/fixsafety/check.js";
import { immediatePrevious, previousVersion } from "../src/fixsafety/resolve.js";
import { PUBLISHER_LOOKBACK } from "../src/fixsafety/signals.js";
import { fixtureName } from "../src/intel/http.js";
import type { CheckResult, FetchJson, Packument, SignalId, Verdict } from "../src/types.js";

/** Each case is checked this long after its real publish time. */
export const EVAL_DELAY_HOURS = 2;

export interface AttackCase {
  name: string;
  version: string;
  summary: string;
  sources: string[];
  /** Changes a cited source establishes, applied on top of a copy of the real previous version. */
  rebuild: {
    from?: string;
    scripts?: Record<string, string>;
    dependencies?: Record<string, string>;
    publisher?: string;
    dropProvenance?: boolean;
  };
  expected: Outcome;
  note?: string;
}

export interface CleanSet {
  rule: Record<string, unknown>;
  releases: { name: string; version: string }[];
  excluded: { name: string; version: string; reason: string }[];
}

export type Outcome = "blocked" | "asked" | "quiet";

export interface CaseResult {
  name: string;
  version: string;
  outcome: Outcome;
  signals: SignalId[];
}

export interface EvalReport {
  attacks: CaseResult[];
  clean: CaseResult[];
}

/** Puts the removed attack version back: the real previous version plus only the cited changes. */
export function rebuildAttack(real: Packument, c: AttackCase): Packument {
  if (Object.hasOwn(real.versions, c.version)) throw new Error(`${c.name}@${c.version} still exists on npm: use the real data`);
  if (!real.time[c.version]) throw new Error(`${c.name}@${c.version} has no publish time on npm`);
  const from = c.rebuild.from ?? immediatePrevious(asOf(real, c.version).p, c.version);
  const base = from ? real.versions[from] : undefined;
  if (!base) throw new Error(`${c.name}@${c.version}: no previous version to rebuild from`);
  const target = structuredClone(base);
  delete target.deprecated;
  target.version = c.version;
  if (c.rebuild.scripts) target.scripts = { ...target.scripts, ...c.rebuild.scripts };
  if (c.rebuild.dependencies) target.dependencies = { ...target.dependencies, ...c.rebuild.dependencies };
  if (c.rebuild.publisher) target._npmUser = { name: c.rebuild.publisher };
  if (c.rebuild.dropProvenance && target.dist) delete target.dist.attestations;
  return { ...real, versions: { ...real.versions, [c.version]: target } };
}

/** The packument as npm served it EVAL_DELAY_HOURS after `version` was published, and that moment. */
export function asOf(p: Packument, version: string): { p: Packument; now: Date } {
  const published = Date.parse(p.time[version] ?? "");
  if (Number.isNaN(published)) throw new Error(`${p.name}@${version} has no publish time`);
  const now = new Date(published + EVAL_DELAY_HOURS * 3_600_000);
  const visible = (v: string) => Date.parse(p.time[v] ?? "") <= now.getTime();
  const versions = Object.fromEntries(Object.entries(p.versions).filter(([v]) => visible(v)));
  const time = Object.fromEntries(Object.entries(p.time).filter(([k]) => k === "created" || (k !== "modified" && visible(k))));
  return { p: { ...p, "dist-tags": {}, versions, time }, now };
}

/** The versions a check of `version` reads: itself, both baselines, and each baseline's publisher lookback. */
export function neededVersions(full: Packument, version: string): string[] {
  const { p } = asOf(full, version);
  const baselines = [previousVersion(p, version), immediatePrevious(p, version)].filter((b): b is string => b !== null);
  const keys = Object.keys(p.versions).filter((v) => semver.valid(v));
  const lookback = baselines.flatMap((b) => keys.filter((v) => semver.lte(v, b)).sort(semver.rcompare).slice(0, PUBLISHER_LOOKBACK));
  return [...new Set([version, ...baselines, ...lookback])];
}

/** Keeps only `keep` (and their publish times, plus `created`). */
export function trimTo(p: Packument, keep: string[]): Packument {
  const versions = Object.fromEntries(keep.filter((v) => p.versions[v]).map((v) => [v, p.versions[v]!]));
  const time: Record<string, string> = {};
  if (p.time.created) time.created = p.time.created;
  for (const v of keep) if (p.time[v]) time[v] = p.time[v]!;
  return { name: p.name, "dist-tags": {}, versions, time };
}

/** `safehop check name@version` as of publish + EVAL_DELAY_HOURS, with no advisory data. */
export async function evalVersion(full: Packument, version: string): Promise<CheckResult> {
  const { p, now } = asOf(full, version);
  const fetchJson: FetchJson = async (url) =>
    url.includes("osv.dev") ? { status: 200, body: { vulns: [], results: [] } } : { status: 200, body: p };
  return checkPackage(`${p.name}@${version}`, { fetchJson, now });
}

export function outcomeOf(verdict: Verdict): Outcome {
  return verdict === "block" ? "blocked" : verdict === "ok" ? "quiet" : "asked";
}

const readJson = <T>(file: string): T => JSON.parse(readFileSync(file, "utf8")) as T;

async function score(p: Packument, name: string, version: string): Promise<CaseResult> {
  const r = await evalVersion(p, version);
  return { name, version, outcome: outcomeOf(r.verdict), signals: r.signals.map((s) => s.id).sort() };
}

export async function runEval(dir: string): Promise<EvalReport> {
  const { cases } = readJson<{ cases: AttackCase[] }>(join(dir, "attacks.json"));
  const attacks: CaseResult[] = [];
  for (const c of cases) {
    const real = readJson<Packument>(join(dir, "registry/attacks", `${fixtureName(c.name)}.json`));
    attacks.push(await score(rebuildAttack(real, c), c.name, c.version));
  }
  const set = readJson<CleanSet>(join(dir, "clean.json"));
  const packuments = new Map<string, Packument>();
  const clean: CaseResult[] = [];
  for (const { name, version } of set.releases) {
    if (!packuments.has(name)) packuments.set(name, readJson<Packument>(join(dir, "registry/clean", `${fixtureName(name)}.json`)));
    clean.push(await score(packuments.get(name)!, name, version));
  }
  return { attacks, clean };
}

const count = (rs: CaseResult[], o: Outcome) => rs.filter((r) => r.outcome === o).length;
const row = (r: CaseResult) => `  ${`${r.name}@${r.version}`.padEnd(36)} ${r.outcome.padEnd(8)} ${r.signals.join(", ")}`;

export function formatReport(r: EvalReport): string {
  const a = r.attacks;
  const c = r.clean;
  const lines = [
    `safehop check, run ${EVAL_DELAY_HOURS} h after each release was published, with no advisory data`,
    "",
    `Attacks blocked:          ${count(a, "blocked")}/${a.length}  (asked ${count(a, "asked")}, not flagged ${count(a, "quiet")})`,
    `Clean releases blocked:   ${count(c, "blocked")}/${c.length}  (asked ${count(c, "asked")}, not flagged ${count(c, "quiet")})`,
    "",
    "Every attack:",
    ...a.map(row),
    "",
    `Clean releases blocked (false alarms): ${count(c, "blocked") === 0 ? "none" : ""}`,
    ...c.filter((x) => x.outcome === "blocked").map(row),
  ];
  return lines.join("\n").replace(/ +$/gm, "") + "\n";
}
