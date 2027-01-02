# How the Safehop score is measured

`npm run eval` answers two questions with real npm data:

1. **Attacks blocked:** of 22 real npm supply-chain attacks, how many would `safehop check` have blocked while the malicious version was live?
2. **False alarms:** of every recent release of the 100 most-downloaded npm packages, how many would it have blocked even though the release was clean?

It runs offline from the files in this folder and prints the same result on every machine. The README shows that exact output, and a test (`test/eval.test.ts`) fails if the two ever differ.

## The rules, fixed before the run

| Rule | Why |
|---|---|
| Each release is checked **2 hours after it was published**. Versions published later are hidden. | Real attacks were live for hours (chalk and debug about 2 h, nx about 4 h). This is the moment an agent would install them. |
| **No advisory data.** The vulnerability database (OSV) answers empty for every case. | Today OSV lists most of these attacks as malware. Using that would be hindsight. The eval measures only what Safehop sees in the registry itself. |
| Only **block** counts as blocked. **Asked** (warn) is reported separately on both sides. | Safehop warns about every release under 72 hours old, and the install hook turns a warning into a question for you. Counting questions as alarms would make every clean release an alarm. |

## Attack side: `attacks.json`

22 real incidents from 2018 to 2025, one version per package, each with its sources.

npm removed every one of these malicious versions, but it still records when each was published, and the versions before it are real and still available. So each malicious version is **rebuilt**:

- Start from an exact copy of the real previous version.
- Apply only the changes a cited source establishes: an added install script, a different publisher, a new dependency, or missing provenance.
- Anything the sources do not establish stays as it was in the previous version.

Missing evidence can therefore only make Safehop look worse, never better. Where a source names an install script but not its exact command, the command is recorded as `(command not recorded in sources)`; Safehop only looks at which install scripts exist.

Each case also records the outcome predicted before the run (`expected`) and, where Safehop cannot see the attack, a `note` saying why. For example, a maintainer who ships malware in the library code itself, from their usual account, with no install script, looks exactly like a normal release to Safehop.

## Clean side: `clean.json`

No hand-picking. The rule:

- The first 100 names of the [npm-high-impact](https://github.com/wooorm/npm-high-impact) `topDownload` list (ranked by npm downloads), pinned to commit `caacc114`.
- Every non-prerelease version each of them published between 2026-06-01 and 2026-12-01, so each release had at least a month to be reported as malicious.
- Minus any version OSV lists as malware at recording time (listed under `excluded`).

Every clean release Safehop would block is listed by name in the output.

## Recorded data: `registry/`

Real registry responses, trimmed to the versions a check actually reads: the release itself, its two baseline versions, and the five versions before each baseline (used for the publisher check). The recorder runs each check on both the full and the trimmed data and stops if the results differ, so trimming cannot change the score.

To re-record (network, maintainers only):

```sh
npx tsx scripts/record-evals.ts            # both sides
npx tsx scripts/record-evals.ts attacks    # or one side
npm run eval -- --write-readme              # then refresh the README block
```

## Findings from the first recording (2027-01-01)

- 13 of 22 attacks blocked. The 9 Safehop only asks about changed the library code itself, from the account that usually publishes, with no install script. Nothing in the registry metadata reveals them.
- 37 of 567 clean releases blocked. 23 of them are projects moving to npm trusted publishing: the first releases published by "GitHub Actions", with a provenance attestation the older versions lacked, count as a new publisher. 7 more are other publisher changes (for example a new maintainer on yargs, and Microsoft's publishing account for tslib and TypeScript 7), and 7 are pnpm 12 adding real install scripts.

## What the score does not measure

- The malware feed: once OSV lists an attack, Safehop blocks it outright. That happens after someone reports it, so it is left out here.
- Attacks on packages outside this list, or ones nobody has documented.
- The `scan` command's ranking.
