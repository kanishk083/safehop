import { configDefaults, defineConfig } from "vitest/config";

const HEAVY = ["test/reach-usage.test.ts", "test/eval.test.ts"];

export default defineConfig({
  test: {
    // PowerShell tests start a real pwsh process (~1 s of CPU each). On a 2-core CI runner a cold start can pass
    // 5 s. 20 s stays above the parser's own 10 s timeout, so a stuck parse fails with Safehop's message.
    testTimeout: 20_000,
    // The reachability speed tests are CPU-bound for seconds. Run them after everything else, so they never
    // starve a PowerShell start into its 10 s timeout on a 2-core runner.
    projects: [
      { extends: true, test: { name: "main", exclude: [...configDefaults.exclude, ...HEAVY], sequence: { groupOrder: 0 } } },
      { extends: true, test: { name: "heavy", include: HEAVY, sequence: { groupOrder: 1 } } },
    ],
  },
});
