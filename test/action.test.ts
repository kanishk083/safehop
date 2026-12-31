import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { parse } from "yaml";
import { runAction } from "../src/action.js";
import { noCache } from "../src/intel/cache.js";
import { replayFetchJson } from "../src/intel/http.js";
import { annotationLines, escapeData, escapeProperty } from "../src/report/annotations.js";
import { mdText, scanToMarkdown } from "../src/report/markdown.js";
import { scanProject } from "../src/scan/scan.js";

const LOCK = "examples/vulnerable-app/package-lock.json";
const replayDeps = { fetchJson: replayFetchJson("fixtures"), now: new Date("2026-12-28T12:00:00Z"), cache: noCache };
const baseEnv = { SAFEHOP_FIXTURES: "fixtures", SAFEHOP_NOW: "2026-12-28T12:00:00Z" };
const dirs: string[] = [];
const temp = () => {
  const d = mkdtempSync(join(tmpdir(), "safehop-action-"));
  dirs.push(d);
  return d;
};
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});
const capture = () => {
  const io = { o: "", e: "", out: (s: string) => (io.o += s), err: (s: string) => (io.e += s) };
  return io;
};

describe("workflow command escaping", () => {
  it("escapes workflow-command characters", () => {
    expect(escapeData("50%\r\nx")).toBe("50%25%0D%0Ax");
    expect(escapeProperty("a:b,c")).toBe("a%3Ab%2Cc");
    expect(escapeProperty("5%\n")).toBe("5%25%0A");
  });

  it("makes markdown text inert", () => expect(mdText("[x](http://e) <img> |a| `c` \u001b")).not.toMatch(/(?<!\\)[[\]()<>|`]|\u001b/));
});

describe("annotations and summary", () => {
  it("annotates each shown finding at its lockfile line", async () => {
    const r = await scanProject("examples/vulnerable-app", replayDeps, { lockfile: LOCK });
    const lines = annotationLines(r, readFileSync(LOCK, "utf8"), process.cwd());
    expect(lines).toHaveLength(r.findings.filter((f) => f.shown).length);
    const at = (name: string) => lines.find((l) => l.includes(`${name}@`)) ?? "";
    expect(at("flatmap-stream")).toMatch(/^::error file=examples\/vulnerable-app\/package-lock\.json,line=[1-9]\d*,title=/);
    expect(at("next")).toMatch(/^::error file=examples\/vulnerable-app\/package-lock\.json,line=[1-9]\d*,title=/);
    expect(at("lodash")).toMatch(/^::warning file=examples\/vulnerable-app\/package-lock\.json,line=[1-9]\d*,title=/);
    for (const l of lines) expect(l).not.toMatch(/[\r\n]/);
  });

  it("writes a markdown table of the shown findings with inert text", async () => {
    const r = await scanProject("examples/vulnerable-app", replayDeps, { lockfile: LOCK });
    r.findings[0]!.name = "evil](http://x)<b>";
    const md = scanToMarkdown(r);
    expect(md).toContain("| Rank | Kind | Package | Via | Used | Action |");
    expect(md).toMatch(/\| 1 \| MALWARE \|/);
    expect(md).not.toContain("](http://x)");
    expect(md).not.toContain("<b>");
  });
});

describe("runAction", () => {
  it("runs end to end: log, summary, outputs, SARIF and exit code", async () => {
    const d = temp();
    const output = join(d, "out.txt");
    const summary = join(d, "summary.md");
    writeFileSync(output, "");
    writeFileSync(summary, "");
    const io = capture();
    const code = await runAction(
      { ...baseEnv, INPUT_PATH: "examples/vulnerable-app", INPUT_LOCKFILE: LOCK, INPUT_STRICT: "false", INPUT_SARIF_FILE: join(d, "s.sarif"), GITHUB_OUTPUT: output, GITHUB_STEP_SUMMARY: summary },
      io,
      "tok123",
    );
    expect(code).toBe(1);
    expect(io.o.startsWith("::stop-commands::tok123\nsafehop scan:")).toBe(true);
    expect(io.o).toContain("\n::tok123::\n");
    expect(io.o.indexOf("::error ")).toBeGreaterThan(io.o.indexOf("::tok123::"));
    const md = readFileSync(summary, "utf8");
    expect(md).toContain("| 1 |");
    expect(md).toContain("MALWARE");
    const out = readFileSync(output, "utf8");
    expect(out).toMatch(/exit-code<<(\S+)\n1\n\1\n/);
    expect(out).toMatch(/findings<<(\S+)\n\d+\n\1\n/);
    expect(out).toContain(join(d, "s.sarif"));
    const s = JSON.parse(readFileSync(join(d, "s.sarif"), "utf8"));
    expect(s.runs[0].results.map((x: { ruleId: string }) => x.ruleId)).toContain("safehop/malware");
  });

  it("fails only on any finding with strict", async () => {
    const d = temp();
    const code = await runAction({ ...baseEnv, INPUT_PATH: "test/projects/small", INPUT_STRICT: "true", INPUT_SARIF_FILE: join(d, "s.sarif") }, capture(), "t");
    expect(code).toBe(1);
  });

  it("exits 2 and says why when the scan cannot run", async () => {
    const d = temp();
    const output = join(d, "out.txt");
    writeFileSync(output, "");
    const io = capture();
    const code = await runAction({ ...baseEnv, INPUT_PATH: "test/projects", INPUT_SARIF_FILE: join(d, "s.sarif"), GITHUB_OUTPUT: output }, io, "t");
    expect(code).toBe(2);
    expect(io.e).toMatch(/no lockfile found/);
    expect(readFileSync(output, "utf8")).toMatch(/exit-code<<(\S+)\n2\n\1\n/);
  });
});

describe("action.yml", () => {
  it("parses as YAML with the inputs, outputs and composite steps the README documents", () => {
    const a = parse(readFileSync("action.yml", "utf8"), { strict: true, uniqueKeys: true }) as {
      inputs: Record<string, unknown>;
      outputs: Record<string, unknown>;
      runs: { using: string; steps: { run?: string }[] };
    };
    expect(Object.keys(a.inputs)).toEqual(["path", "lockfile", "strict", "sarif-file"]);
    expect(Object.keys(a.outputs)).toEqual(["exit-code", "findings", "sarif-file"]);
    expect(a.runs.using).toBe("composite");
    expect(a.runs.steps.every((s) => typeof s.run === "string")).toBe(true);
  });
});

