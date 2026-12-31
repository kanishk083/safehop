import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { main } from "../src/cli.js";

const env = { SAFEHOP_FIXTURES: "fixtures", SAFEHOP_NOW: "2026-12-28T12:00:00Z", NO_COLOR: "1" };

async function run(args: string[], extraEnv: Record<string, string> = {}) {
  let out = "";
  let err = "";
  const code = await main(args, { ...env, ...extraEnv }, { out: (s) => (out += s), err: (s) => (err += s) });
  return { code, out, err };
}

describe("safehop check", () => {
  it("exits 0 for a clean package", async () => {
    const r = await run(["check", "safehop-demo-clean"]);
    expect(r.code).toBe(0);
    expect(r.out).toContain("OK");
  });

  it("exits 1 and explains a block", async () => {
    const r = await run(["check", "safehop-demo-axioslike"]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("BLOCK");
    expect(r.out).toContain("provenance");
  });

  it("prints JSON for several packages", async () => {
    const r = await run(["check", "safehop-demo-clean", "safehop-demo-axioslike", "--json"]);
    expect(r.code).toBe(1);
    const parsed = JSON.parse(r.out) as { results: { verdict: string }[] };
    expect(parsed.results.map((x) => x.verdict)).toEqual(["ok", "block"]);
  });

  it("exits 2 without a package", async () => {
    const r = await run(["check"]);
    expect(r.code).toBe(2);
    expect(r.err).toMatch(/usage/i);
  });

  it("treats warnings as failures only with --strict", async () => {
    expect((await run(["check", "safehop-demo-warn"])).code).toBe(0);
    expect((await run(["check", "safehop-demo-warn", "--strict"])).code).toBe(1);
  });

  it("exits 2 when the result is unknown", async () => {
    const r = await run(["check", "left-pad@99.0.0"]);
    expect(r.code).toBe(2);
  });

  it("exits 2 on an unknown command", async () => {
    expect((await run(["frobnicate"])).code).toBe(2);
  });
});

describe("safehop hook claude", () => {
  const hook = async (stdin: string) => {
    let out = "";
    const code = await main(["hook", "claude"], env, { out: (s) => (out += s), err: () => {}, readStdin: async () => stdin });
    return { code, out };
  };

  it("denies a poisoned install read from stdin", async () => {
    const r = await hook(JSON.stringify({ tool_name: "Bash", tool_input: { command: "npm i safehop-demo-axioslike" } }));
    expect(r.code).toBe(0);
    expect(JSON.parse(r.out).hookSpecificOutput.permissionDecision).toBe("deny");
  });

  it("exits 2 for an unknown hook target", async () => {
    expect((await run(["hook", "cursor"])).code).toBe(2);
  });
});

describe("safehop hook claude never exits without a decision", () => {
  it("asks when stdin cannot be read", async () => {
    let out = "";
    const code = await main(["hook", "claude"], env, {
      out: (s) => (out += s),
      err: () => {},
      readStdin: async () => {
        throw new Error("EPIPE");
      },
    });
    expect(code).toBe(0);
    expect(JSON.parse(out).hookSpecificOutput.permissionDecision).toBe("ask");
  });

  it("asks when SAFEHOP_NOW is invalid", async () => {
    let out = "";
    const code = await main(["hook", "claude"], { ...env, SAFEHOP_NOW: "nope" }, {
      out: (s) => (out += s),
      err: () => {},
      readStdin: async () => JSON.stringify({ tool_name: "Bash", tool_input: { command: "npm i left-pad" } }),
    });
    expect(code).toBe(0);
    expect(JSON.parse(out).hookSpecificOutput.permissionDecision).toBe("ask");
  });
});

describe("safehop scan", () => {
  it("prints the ranked report and exits 1 on malware", async () => {
    const r = await run(["scan", "test/projects/small"]);
    expect(r.code).toBe(1);
    expect(r.out).toMatch(/^safehop scan: .*package-lock\.json, 3 packages, 7 advisories, 2 that matter/);
    expect(r.out).toContain("MALWARE");
  });

  it("safehop scan exits 2 with a message when two lockfiles exist", async () => {
    const r = await run(["scan", "test/projects/two-locks"]);
    expect(r.code).toBe(2);
    expect(r.err).toMatch(/^safehop: found package-lock\.json and pnpm-lock\.yaml: use --lockfile/);
  });

  it("safehop scan --json prints the ScanResult", async () => {
    const r = await run(["scan", "test/projects/small", "--json"]);
    const parsed = JSON.parse(r.out) as { findings: { name: string }[]; summary: { findings: number } };
    expect(parsed.findings.map((f) => f.name)).toEqual(["flatmap-stream", "lodash"]);
    expect(parsed.summary.findings).toBe(2);
  });

  it("uses --lockfile and defaults to the current directory", async () => {
    const r = await run(["scan", "--lockfile", "test/projects/two-locks/package-lock.json", "--json"]);
    expect(r.code).toBe(1);
    expect(JSON.parse(r.out).lockfile.kind).toBe("npm");
  });

  it("exits 2 when the directory has no lockfile", async () => {
    const r = await run(["scan", "test/projects"]);
    expect(r.code).toBe(2);
    expect(r.err).toMatch(/no lockfile found/);
  });

  it("scan --sarif writes the file and still prints the normal output", async () => {
    const dir = mkdtempSync(join(tmpdir(), "safehop-sarif-"));
    try {
      const file = join(dir, "out.sarif");
      const r = await run(["scan", "test/projects/small", "--sarif", file]);
      expect(r.code).toBe(1);
      expect(r.out).toMatch(/^safehop scan:/);
      const s = JSON.parse(readFileSync(file, "utf8"));
      expect(s.version).toBe("2.1.0");
      expect(s.runs[0].results).toHaveLength(2);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("scan --sarif to an unwritable path exits 2 with a message", async () => {
    const file = join(tmpdir(), "safehop-no-such-dir-x9", "deeper", "out.sarif");
    const r = await run(["scan", "test/projects/small", "--sarif", file]);
    expect(r.code).toBe(2);
    expect(r.err).toMatch(/^safehop: cannot write .*out\.sarif: /);
  });
});


describe("damaged lockfile CLI errors", () => {
  it.each(["package-lock.json", "pnpm-lock.yaml"])("exits 2 with a named error for %s", async (file) => {
    const dir = mkdtempSync(join(tmpdir(), "safehop-damaged-"));
    try {
      writeFileSync(join(dir, file), file.endsWith(".json")
        ? JSON.stringify({ lockfileVersion: 3, packages: [] })
        : "lockfileVersion: '9.0'\nsnapshots: []\n");
      const r = await run(["scan", dir]);
      expect(r.code).toBe(2);
      expect(r.out).toBe("");
      expect(r.err).toContain(`${file} is damaged:`);
      expect(r.err).not.toMatch(/TypeError|Cannot read|scan failed/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
