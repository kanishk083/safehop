import { clean } from "../fixsafety/signals.js";
import type { ScanResult } from "../scan/scan.js";

type Row = ScanResult["findings"][number];

/** Untrusted text made inert in Markdown: no links, images, HTML, table breaks or code spans. */
export const mdText = (s: string): string => clean(s).replace(/[\\|<>[\]()!*_#`]/g, "\\$&");

const kind = (f: Row) => (f.malware ? "MALWARE" : f.kev ? "KEV" : f.severity);

function via(f: Row): string {
  if (f.direct || f.path.length <= 1) return "direct";
  return `via ${f.path.slice(0, -1).map(mdText).join(" > ")}`;
}

function used(f: Row): string {
  const r = f.reach;
  if (r.status === "unknown") return "unknown";
  // Reachability never lowers malware or KEV, so it is not shown for them.
  if (r.status === "not-used") return f.tier === "epss" || f.tier === "other" ? "no" : "n/a";
  const e = r.evidence;
  return e.kind === "import" ? `yes, ${mdText(e.file)}:${e.line}` : e.kind === "script" ? `yes, npm script${e.script ? ` ${mdText(e.script)}` : ""}` : `yes, ${mdText(e.file)}`;
}

function action(f: Row): string {
  if (f.malware) return "remove it";
  if (f.fix === null) return "no fix yet";
  return `fix ${mdText(f.fix)}${f.fixCheck ? `, fix-check ${f.fixCheck.verdict.toUpperCase()}` : ""}`;
}

/** The step summary: a table of the shown findings, then the notes. */
export function scanToMarkdown(r: ScanResult): string {
  const shown = r.findings.filter((f) => f.shown);
  const lines = [
    "### Safehop scan",
    "",
    `${r.summary.packages} packages, ${r.summary.advisories} advisories, **${shown.length} that matter**`,
    "",
  ];
  if (shown.length === 0) lines.push("No known vulnerabilities.");
  else {
    lines.push("| Rank | Kind | Package | Via | Used | Action |", "|---|---|---|---|---|---|");
    for (const f of shown) lines.push(`| ${f.rank} | ${kind(f)} | ${mdText(`${f.name}@${f.version}`)} | ${via(f)} | ${used(f)} | ${action(f)} |`);
  }
  const notes = [...r.notes];
  const hidden = r.findings.length - shown.length;
  if (hidden > 0) notes.unshift(`${hidden} more findings ranked lower: run safehop scan --all`);
  if (r.reach.status === "unknown" && r.findings.length > 0) notes.push(`reachability unknown: ${r.reach.reason ?? ""}`);
  if (notes.length > 0) lines.push("", ...notes.map((n) => `- ${mdText(n)}`));
  return lines.join("\n") + "\n";
}
