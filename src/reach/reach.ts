import type { InstalledPackage } from "../lockfile/types.js";
import type { Evidence, Usage } from "./usage.js";

export type Reach =
  | { status: "used"; via: string; evidence: Evidence }
  | { status: "not-used" }
  | { status: "unknown"; reason: string };

export const NOT_COMPUTED: Reach = { status: "unknown", reason: "reachability not computed" };

/** Whether the project's own code uses any direct dependency that leads to this package. */
export function reachOf(pkg: InstalledPackage, usage: Usage): Reach {
  if (usage.status === "unknown") return { status: "unknown", reason: usage.reason };
  if (pkg.roots.length === 0) return { status: "unknown", reason: "no route from the project to this package" };
  for (const root of pkg.roots) {
    const evidence = usage.used.get(root.importer)?.get(root.name);
    if (evidence) return { status: "used", via: root.name, evidence };
  }
  return { status: "not-used" };
}
