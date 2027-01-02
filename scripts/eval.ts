// npm run eval: prints the score from the committed data in evals/. With --write-readme, also updates README.md.
import { readFileSync, writeFileSync } from "node:fs";
import { formatReport, runEval } from "./eval-lib.js";

const README_BLOCK = /(<!-- eval:start -->\n```text\n)[\s\S]*?(```\n<!-- eval:end -->)/;

const report = formatReport(await runEval("evals"));
process.stdout.write(report);
if (process.argv.includes("--write-readme")) {
  const readme = readFileSync("README.md", "utf8");
  if (!README_BLOCK.test(readme)) throw new Error("README.md has no <!-- eval:start --> block");
  writeFileSync("README.md", readme.replace(README_BLOCK, (_, a: string, b: string) => a + report + b));
}
