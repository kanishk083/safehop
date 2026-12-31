import { clean } from "../fixsafety/signals.js";
import type { ScanResult } from "../scan/scan.js";

type Row = ScanResult["findings"][number];

const RED = "\u001b[31m";
const YELLOW = "\u001b[33m";
const RESET = "\u001b[0m";
const MAX_VIA = 3;

const id = (f: Row) => clean(`${f.name}@${f.version}`);
const label = (f: Row) => (f.malware ? "MALWARE" : f.kev ? "KEV" : f.severity);
const plural = (n: number, word: string, many = `${word}s`) => `${n} ${n === 1 ? word : many}`;

/** Reachability is labelled only where it moved the finding: never on malware or KEV. */
const notUsed = (f: Row) => f.reach.status === "not-used" && (f.tier === "epss" || f.tier === "other");

function via(f: Row): string {
  if (f.direct || f.path.length <= 1) return "direct";
  const parents = f.path.slice(0, -1).map(clean);
  return `via ${parents.slice(0, MAX_VIA).join(" > ")}${parents.length > MAX_VIA ? " …" : ""}`;
}

function action(f: Row): string {
  if (f.malware) return "remove it";
  if (f.fix === null) return "no fix yet";
  return `fix ${clean(f.fix)}${f.fixCheck ? `  fix-check ${f.fixCheck.verdict.toUpperCase()}` : ""}`;
}

function detail(f: Row): string {
  const parts: string[] = [];
  if (f.epss !== null) parts.push(`EPSS ${f.epss < 0.01 ? "<1" : Math.round(f.epss * 100)}%`);
  if (f.devOnly) parts.push("dev-only");
  if (notUsed(f)) parts.push("not used by your code");
  if (f.advisories.length > 1) parts.push(`${f.advisories.length - 1} more ${f.advisories.length === 2 ? "advisory" : "advisories"}`);
  const reason = f.fixCheck && f.fixCheck.verdict !== "ok" ? f.fixCheck.reasons[0] : undefined;
  if (reason) parts.push(`fix-check: ${clean(reason)}`);
  return parts.join(", ");
}

export function scanToTerminal(r: ScanResult, color: boolean): string {
  const shown = r.findings.filter((f) => f.shown);
  const lines = [
    `safehop scan: ${clean(r.lockfile.file)}, ${plural(r.summary.packages, "package")}, ${plural(r.summary.advisories, "advisory", "advisories")}, ${shown.length} that matter`,
    "",
  ];
  if (r.findings.length === 0) lines.push(`no known vulnerabilities in ${plural(r.summary.packages, "package")}`);

  const rankW = Math.max(0, ...shown.map((f) => String(f.rank).length));
  const nameW = Math.max(0, ...shown.map((f) => id(f).length));
  const viaW = Math.max(0, ...shown.map((f) => via(f).length));
  for (const f of shown) {
    const tag = label(f).padEnd(8);
    const painted = color ? `${f.malware || f.kev ? RED : YELLOW}${tag}${RESET}` : tag;
    lines.push(`${String(f.rank).padEnd(rankW)}  ${painted}  ${id(f).padEnd(nameW)}  ${via(f).padEnd(viaW)}  ${action(f)}`);
    const more = detail(f);
    if (more) lines.push(`${" ".repeat(rankW + 2)}${more}`);
  }

  const tail: string[] = [];
  const hidden = r.findings.length - shown.length;
  if (hidden > 0) tail.push(`+ ${hidden} more: run with --all`);
  if (r.skipped.length > 0) {
    const reasons = [...new Set(r.skipped.map((s) => s.reason))];
    tail.push(`not checked: ${plural(r.skipped.length, "package")} (${reasons.join(", ")})`);
  }
  tail.push(...r.notes.map(clean));
  if (r.reach.status === "unknown" && r.findings.length > 0) tail.push(`reachability unknown: ${clean(r.reach.reason ?? "")}`);
  if (tail.length > 0 && r.findings.length > 0) lines.push("");
  lines.push(...tail);
  return lines.join("\n") + "\n";
}

function cleanReach(reach: Row["reach"]): Row["reach"] {
  if (reach.status === "unknown") return { status: "unknown", reason: clean(reach.reason) };
  if (reach.status === "not-used") return reach;
  const e = reach.evidence;
  return { status: "used", via: clean(reach.via), evidence: "file" in e ? { ...e, file: clean(e.file) } : e.script === null ? e : { ...e, script: clean(e.script) } };
}

export function scanToJson(r: ScanResult): string {
  const out: ScanResult = {
    ...r,
    findings: r.findings.map((f) => ({ ...f, reach: cleanReach(f.reach) })),
    reach: r.reach.reason === undefined ? r.reach : { ...r.reach, reason: clean(r.reach.reason) },
  };
  return JSON.stringify(out, null, 2) + "\n";
}

/** One line for agents: how many findings matter, then each shown finding. */
export function scanSummaryLine(r: ScanResult): string {
  const shown = r.findings.filter((f) => f.shown);
  const head = `${shown.length} THAT MATTER  ${plural(r.summary.packages, "package")}, ${plural(r.summary.advisories, "advisory", "advisories")}`;
  const items = shown.map((f) => `${id(f)} (${f.malware ? "malware" : f.kev ? "kev" : f.severity.toLowerCase()}${notUsed(f) ? ", not used" : ""})`);
  return items.length > 0 ? `${head}: ${items.join(", ")}` : head;
}
