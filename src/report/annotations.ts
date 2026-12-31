import { clean } from "../fixsafety/signals.js";
import type { ScanResult } from "../scan/scan.js";
import { entryLine, findingMessage, lockfileUri } from "./sarif.js";

/** GitHub's escaping for a workflow command's message. */
export const escapeData = (s: string): string => s.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");

/** GitHub's escaping for a workflow command's property values. */
export const escapeProperty = (s: string): string => escapeData(s).replace(/:/g, "%3A").replace(/,/g, "%2C");

/** One ::error (malware, KEV) or ::warning (other) annotation per shown finding, at its lockfile entry. */
export function annotationLines(r: ScanResult, lockText: string, cwd: string): string[] {
  const file = escapeProperty(clean(lockfileUri(r, cwd)));
  return r.findings
    .filter((f) => f.shown)
    .map((f) => {
      const level = f.malware || f.kev ? "error" : "warning";
      const kind = f.malware ? "malware" : f.kev ? "exploited vulnerability" : `${f.severity.toLowerCase()} vulnerability`;
      const title = escapeProperty(clean(`Safehop: ${kind} in ${f.name}@${f.version}`));
      const line = entryLine(lockText, r.lockfile.kind, f.name, f.version);
      return `::${level} file=${file},line=${line},title=${title}::${escapeData(findingMessage(f))}`;
    });
}
