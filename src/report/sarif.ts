import { relative } from "node:path";
import { clean } from "../fixsafety/signals.js";
import type { Severity } from "../intel/osv.js";
import type { ScanResult } from "../scan/scan.js";
import { VERSION } from "../version.js";

type Row = ScanResult["findings"][number];

export const SARIF_RULES: { id: string; securitySeverity: string }[] = [
  { id: "safehop/malware", securitySeverity: "10.0" },
  { id: "safehop/exploited", securitySeverity: "9.5" },
  { id: "safehop/vulnerable-critical", securitySeverity: "9.0" },
  { id: "safehop/vulnerable-high", securitySeverity: "7.5" },
  { id: "safehop/vulnerable-moderate", securitySeverity: "5.0" },
  { id: "safehop/vulnerable-low", securitySeverity: "2.0" },
];

const DESCRIPTIONS: Record<string, string> = {
  "safehop/malware": "A package in the lockfile is known malware",
  "safehop/exploited": "A package has a vulnerability on CISA's Known Exploited Vulnerabilities list",
  "safehop/vulnerable-critical": "A package has a critical vulnerability",
  "safehop/vulnerable-high": "A package has a high-severity vulnerability",
  "safehop/vulnerable-moderate": "A package has a moderate or unrated vulnerability",
  "safehop/vulnerable-low": "A package has a low-severity vulnerability",
};

const BY_SEVERITY: Record<Severity, string> = {
  CRITICAL: "safehop/vulnerable-critical",
  HIGH: "safehop/vulnerable-high",
  MODERATE: "safehop/vulnerable-moderate",
  UNKNOWN: "safehop/vulnerable-moderate",
  LOW: "safehop/vulnerable-low",
};

const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");

/** The 1-based line that opens the package's lockfile entry for that version, or 1 when not found. */
export function entryLine(lockText: string, kind: "npm" | "pnpm", name: string, version: string): number {
  const lines = lockText.split(/\r?\n/);
  if (kind === "npm") {
    const key = new RegExp(`^(\\s*)"(?:[^"]*/)?node_modules/${esc(name)}"\\s*:\\s*\\{`);
    const ver = new RegExp(`^\\s*"version"\\s*:\\s*"${esc(version)}"`);
    for (let i = 0; i < lines.length; i++) {
      const m = key.exec(lines[i] as string);
      if (!m) continue;
      const indent = (m[1] as string).length;
      for (let j = i + 1; j < lines.length; j++) {
        const line = lines[j] as string;
        if (ver.test(line)) return i + 1;
        const lead = line.length - line.trimStart().length;
        if (line.trim() !== "" && lead <= indent) break;
      }
    }
    return 1;
  }
  const start = Math.max(0, lines.findIndex((l) => /^packages:\s*$/.test(l)));
  const key = new RegExp(`^\\s+['"]?/?${esc(name)}[@/]${esc(version)}(\\(.*\\))?(_[^'":]*)?['"]?:\\s*$`);
  for (let i = start; i < lines.length; i++) if (key.test(lines[i] as string)) return i + 1;
  return 1;
}

export function ruleOf(f: Row): string {
  if (f.malware) return "safehop/malware";
  if (f.kev) return "safehop/exploited";
  return BY_SEVERITY[f.severity];
}

function reachText(f: Row): string | null {
  const r = f.reach;
  if (r.status === "unknown") return "reachability unknown";
  // Never next to malware or KEV, as in the terminal: reachability does not lower those.
  if (r.status === "not-used") return f.tier === "epss" || f.tier === "other" ? "not used by your code" : null;
  const e = r.evidence;
  if (e.kind === "import") return `used via ${clean(r.via)} at ${clean(e.file)}:${e.line}`;
  if (e.kind === "script") return `used via ${clean(r.via)}`;
  return `used via ${clean(r.via)} at ${clean(e.file)}`;
}

/** One plain-text line: package, advisory ids, what to do, and whether the project uses it. */
export function findingMessage(f: Row): string {
  const ids = f.advisories.map((a) => clean(a.id)).join(", ");
  const action = f.malware ? "remove it" : f.fix === null ? "no fix yet" : `fix ${clean(f.fix)}${f.fixCheck ? ` (fix-check ${f.fixCheck.verdict.toUpperCase()})` : ""}`;
  const reach = reachText(f);
  return [`${clean(`${f.name}@${f.version}`)}: ${ids}`, action, ...(reach ? [reach] : [])].join(". ");
}

/** SARIF 2.1.0 for GitHub code scanning: one result per finding, located at its lockfile entry. */
/** The lockfile path relative to cwd, with forward slashes. */
export const lockfileUri = (r: ScanResult, cwd: string): string => relative(cwd, r.lockfile.file).split("\\").join("/");

export function scanToSarif(r: ScanResult, lockText: string, cwd: string): string {
  const uri = lockfileUri(r, cwd);
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "safehop",
            version: VERSION,
            informationUri: "https://github.com/kanishk083/safehop",
            rules: SARIF_RULES.map((rule) => ({
              id: rule.id,
              shortDescription: { text: DESCRIPTIONS[rule.id] },
              properties: { "security-severity": rule.securitySeverity, tags: ["security", "supply-chain"] },
            })),
          },
        },
        results: r.findings.map((f) => ({
          ruleId: ruleOf(f),
          ruleIndex: SARIF_RULES.findIndex((rule) => rule.id === ruleOf(f)),
          level: f.malware || f.kev ? "error" : f.shown ? "warning" : "note",
          message: { text: findingMessage(f) },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri, uriBaseId: "%SRCROOT%" },
                region: { startLine: entryLine(lockText, r.lockfile.kind, f.name, f.version) },
              },
            },
          ],
          partialFingerprints: { "safehop/v1": clean(`${f.name}@${f.version}`) },
          properties: { rank: f.rank, tier: f.tier, reach: f.reach.status, epss: f.epss },
        })),
      },
    ],
  };
  return JSON.stringify(sarif, null, 2) + "\n";
}
