# Safehop

**Stops your AI agent from installing a poisoned npm version.**

When a Claude Code agent runs `npm i safehop-demo-axioslike@1.1.1`, the Safehop hook denies the command
and the agent sees this reason:

```
Safehop: safehop-demo-axioslike@1.1.1 BLOCK: 1.1.1 was published 2h ago (under 72h); 1.1.0 had a provenance
attestation, 1.1.1 does not: possibly published outside the usual CI; 1.1.1 adds a dependency not in 1.1.0:
plain-crypto-js
```

(A synthetic test package; a screen recording is coming, see [docs/demo.md](docs/demo.md).)

AI coding agents run `npm install` without a human reading what they install. Most supply-chain attacks
on npm look the same from the outside: a hijacked maintainer account publishes a fresh version that adds
an install script, drops its provenance attestation, or comes from a new publisher. Safehop checks every
version npm could pick for the packages a command names, against the public registry and OSV, before the
install runs.

No signup, no API key, no telemetry. Safehop never runs install scripts or package code.

## Install

### 1. CLI

```sh
npx safehop check left-pad@1.3.0 safehop-demo-axioslike@1.1.1
```

```
OK      left-pad@1.3.0
BLOCK   safehop-demo-axioslike@1.1.1
        - 1.1.1 was published 2h ago (under 72h)
        - 1.1.0 had a provenance attestation, 1.1.1 does not: possibly published outside the usual CI
        - 1.1.1 adds a dependency not in 1.1.0: plain-crypto-js
```

(`safehop-demo-axioslike` is a synthetic test package that lives in `fixtures/`. To replay this exact
output from a clone of this repo, run `SAFEHOP_FIXTURES=fixtures SAFEHOP_NOW=2026-12-28T12:00:00Z npm run dev -- check ...`.)

Pass a bare name (`left-pad`) and Safehop checks every version npm could pick for it.

| Exit code | Meaning |
|---|---|
| 0 | every package is ok or warn |
| 1 | at least one block (or warn, with `--strict`) |
| 2 | at least one unknown (could not check), or a usage error |

`--json` prints machine-readable results. Use `--strict` in CI: git, URL and file specs can't be
looked up, so they are `warn`, and only `--strict` turns a warn into a failing exit code.

#### Scan a project

```sh
npx safehop scan [dir] [--lockfile <path>] [--json] [--sarif <file>] [--all] [--strict]
```

Reads `package-lock.json`, `npm-shrinkwrap.json` or `pnpm-lock.yaml` (no install, no `node_modules`),
finds every known advisory, and shows the 3 that matter, plus every malware or actively exploited one.
For each fix it suggests, it runs the same checks as `safehop check`, because the fix version itself can
be a trap.

```
safehop scan: examples/vulnerable-app/package-lock.json, 66 packages, 58 advisories, 3 that matter

1  MALWARE   flatmap-stream@0.1.1  via event-stream  remove it
   2 more advisories
2  KEV       next@15.2.2           direct            fix 15.5.29  fix-check OK
   EPSS 99%, 39 more advisories
3  HIGH      lodash@4.17.20        direct            fix 4.18.0  fix-check WARN
   EPSS 21%, 3 more advisories, fix-check: known vulnerabilities: GHSA-f23m-r3pf-42rh

+ 5 more: run with --all
```

(Real data, recorded. Replay it from a clone with
`SAFEHOP_FIXTURES=fixtures SAFEHOP_NOW=2026-12-28T12:00:00Z npm run dev -- scan examples/vulnerable-app --lockfile examples/vulnerable-app/package-lock.json`.)

How findings are ranked: **malware** (OSV `MAL-…`) first, then **KEV** (on CISA's Known Exploited
Vulnerabilities list), then **EPSS** of 10% or more (the chance of exploitation in the next 30 days), then
the rest by severity. A dev-only package, or one 3 or more levels deep, ranks lower; malware and KEV
never do.

**Is it used?** `scan` also reads the project's own files, without running anything, to see whether
the code uses each vulnerable package: an `import` or `require` of it (or of the direct dependency that
pulls it in), JSX (which uses `react`, or tsconfig's `jsxImportSource`), a command in an npm script
(`next build` uses `next`), or its name in a config file (`postcss.config.js`, `.eslintrc.json`, the
`prettier` field of package.json, and so on). A finding the code doesn't use gets `not used by your
code` and ranks lower; it is never hidden, and malware and KEV findings never move. When Safehop can't
be sure (a `require(variable)`, `.vue`, `.svelte` or `.astro` files, no source files at all), it says
`reachability unknown` and ranks as before. This is import-level: it knows lodash is imported, not
whether the vulnerable lodash function is called. In the example, `qs@6.5.2` (HIGH, EPSS 20%) is never
imported, so it ranks below lodash.

`--sarif <file>` also writes the findings as SARIF 2.1.0, for GitHub code scanning (see the GitHub
Action below). The normal output still goes to stdout.

| Exit code | Meaning |
|---|---|
| 0 | no malware or KEV finding |
| 1 | at least one malware or KEV finding (or any finding, with `--strict`) |
| 2 | could not scan: no or ambiguous lockfile, unsupported format, OSV unreachable, or the SARIF file could not be written |

**What `scan` sends, and where.** The names and versions of the project's public-registry dependencies
go to api.osv.dev, the CVE ids it found go to api.first.org, and the KEV list is downloaded from
cisa.gov. Packages from a private registry (npm lockfiles), entries with no `resolved` URL, and
local or git packages are not sent. Entries without a `resolved` URL are listed as `registry unknown`
in the skipped packages, even when they came from the public registry, because the lockfile does not
prove their origin. pnpm lockfiles don't record the registry, so every registry package in them is sent.
Check the `not checked` count in scan output: skipped packages receive no OSV verdict, and a scan
can still exit 0 when it has no malware or KEV findings. Answers are cached
(OSV records by advisory version, KEV and EPSS for 24 hours) in `%LOCALAPPDATA%\safehop\cache` on
Windows and `$XDG_CACHE_HOME/safehop` or `~/.cache/safehop` elsewhere; set `SAFEHOP_CACHE_DIR` to
change it. If KEV or EPSS can't be reached, the last cached copy is used, or ranking runs without it,
and the output says so. If only some EPSS batches fail, successful scores are retained and both terminal
output and JSON notes report how many CVEs could not be scored.

Speed: a 1,270-package lockfile took 6.7 s cold and 4.1 s with a warm cache.

EPSS scores from [FIRST.org](https://www.first.org/epss). KEV data from CISA (CC0).

### 2. Claude Code hook (recommended for agents)

The hook runs before every shell command Claude Code executes. When the command installs npm packages
(`npm i`, `pnpm add`, `yarn add`, `bun add`, `npx`, `pnpm dlx`, `npm create`, and wrapped or chained
forms of these), Safehop checks them first.

Install it once globally, so the hook doesn't download Safehop on every command:

```sh
npm i -g safehop
```

Then add this to `~/.claude/settings.json` (all projects) or `.claude/settings.json` (one project):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|PowerShell",
        "hooks": [{ "type": "command", "command": "safehop hook claude" }]
      }
    ]
  }
}
```

| Safehop result | What Claude Code does |
|---|---|
| block | the command is denied, with the reason shown to the agent |
| warn, unknown, or a command Safehop cannot fully read | you are asked to approve |
| ok | nothing; your normal permission settings apply |

A network failure, a check that takes longer than 25 seconds, or an error inside Safehop never silently
lets an install through: each one becomes a question to you.

For named packages, the hook reads `.npmrc` registry selectors in the current directory, its ancestors,
and your user and global npm config files (including paths set through npm's environment variables). If a scope
points away from the public npm registry, Safehop does not send that package name to npm or OSV and asks
you to approve the install. A whole-registry override also asks without checking those package names.
The nearest project setting takes precedence over the user setting. Auth tokens are ignored, never
shown in the reason, and never sent to Safehop's lookup services. If the command changes directory or selects
another project directory, Safehop asks because it cannot reliably identify that project's `.npmrc`.

**How the hook reads a command.** Each command is read by a real parser for the shell that will run it:
Bash tool commands by [sh-syntax](https://www.npmjs.com/package/sh-syntax) (the mvdan/sh bash parser),
PowerShell tool commands by PowerShell's own parser, which Safehop starts with the command on stdin and
never runs. Safehop then looks at the exact words each command will receive, including commands inside
pipelines, substitutions, functions, `bash -c`, `pwsh -c`, `eval` and `iex` (three levels deep). Anything
the parser rejects, or any shell feature Safehop does not explicitly understand, is sent to you to approve.

### 3. MCP server (any MCP client)

```sh
claude mcp add safehop -- npx -y safehop mcp
```

Tools:

- `check_package` with `name` and optional `version`
- `check_install_plan` with `packages`, a list of up to 50 specs

- `scan_project` with `path`, a project directory: the same result as `safehop scan --json`

The agent is told not to install on block, and to ask you on warn or unknown. MCP depends on the agent
choosing to call the tool, so for Claude Code use the hook as well.

### 4. GitHub Action

Runs `safehop scan` on every push or pull request. The run log shows the normal output, the run page
gets a table of the findings that matter, the pull request gets an annotation on each one's lockfile
line, and a SARIF file is written for GitHub code scanning.

```yaml
name: safehop
on: [push, pull_request]
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce # v7.2.0
        with:
          node-version: 22
      - uses: kanishk083/safehop@<commit-sha> # pin to a full commit SHA
        with:
          path: .            # project directory
          # lockfile: path/to/package-lock.json   (when the directory has more than one)
          # strict: true     (fail on any finding, not only malware or KEV)
          # sarif-file: safehop.sarif
```

Outputs: `exit-code` (as for `safehop scan`), `findings` (how many matter) and `sarif-file`. The step
fails like the CLI does: on malware or KEV, or on any finding with `strict: true`.

To see the results in the repository's **Security** tab, upload the SARIF file. Code scanning needs a
public repository, or GitHub Code Security on a private one; the table and annotations work everywhere.

```yaml
  scan:
    permissions:
      contents: read
      security-events: write
    steps:
      # ...the steps above, then upload even if the safehop step failed:
      - uses: github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7
        if: always()
        with:
          sarif_file: safehop.sarif
```

Safehop isn't on npm yet, so the Action builds itself from its own source on each run (about 30 s,
with `npm ci --ignore-scripts`). It needs Node 22 or newer, set up by `actions/setup-node` as above.
Nothing it reads from the scanned project or from OSV can be read as a workflow command: the log output
runs inside `stop-commands`, and annotations and the summary table are escaped.

## What Safehop checks

Every check resolves the versions npm could actually install (dist-tags, ranges, `engines` limits), then
compares each one with the version before it and with the last version older than 72 hours.

| Signal | Level | Catches |
|---|---|---|
| `malware` | block | the version has an OSV malware advisory (`MAL-…`) |
| `not-found` | block | the package doesn't exist: a hallucinated or typo name (slopsquatting) |
| `unpublished` | block | the version was removed from npm, often because it was malicious |
| `young-version` | warn | published less than 72 hours ago |
| `new-install-script` | warn | adds a `preinstall`, `install` or `postinstall` script |
| `provenance-dropped` | warn | earlier versions had a provenance attestation, this one doesn't |
| `publisher-change` | warn | published by an account that published none of the previous 5 versions |
| `new-dependency` | warn | adds a dependency, or swaps one to a git, URL or file source |
| `size-jump` | warn | more than doubles in unpacked size (and grows by over 100 KB) |
| `new-package` | warn | the package itself is less than 30 days old |
| `advisory` | warn | the version has known vulnerabilities in OSV |
| `unverifiable` | warn | a git, URL, file or alias spec that can't be looked up on the registry; `unknown` when a range could resolve to more than 5 versions |
| `network` | unknown | the registry or OSV couldn't be reached, so Safehop never says ok |

**Takeover rule:** a version under 72 hours old that also adds an install script, drops provenance or
changes publisher is **blocked**, not warned. That combination is what the ua-parser-js (2021) hijack
looked like. The event-stream (2018) attack came from a maintainer who had been handed the package weeks
earlier, so its malicious 3.3.6 shows a `new-dependency` warning rather than a block.

## How well it works

Safehop was replayed against 22 real npm attacks and every recent release of the 100 most-downloaded
npm packages, each checked 2 hours after it was published, with no advisory data (no hindsight). Only a
block counts; "asked" means the install hook would have asked you first. Method, rules and sources:
[evals/README.md](evals/README.md). Rerun it with `npm run eval`.

<!-- eval:start -->
```text
safehop check, run 2 h after each release was published, with no advisory data

Attacks blocked:          13/22  (asked 9, not flagged 0)
Clean releases blocked:   37/567  (asked 530, not flagged 0)

Every attack:
  event-stream@3.3.6                   asked    new-dependency, young-version
  ua-parser-js@0.7.29                  blocked  new-install-script, young-version
  coa@2.0.3                            blocked  new-install-script, young-version
  rc@1.2.9                             blocked  new-install-script, young-version
  eslint-scope@3.7.2                   blocked  new-install-script, young-version
  node-ipc@10.1.1                      asked    young-version
  @solana/web3.js@1.95.6               asked    young-version
  @rspack/core@1.1.7                   blocked  new-install-script, young-version
  @lottiefiles/lottie-player@2.0.5     asked    young-version
  eslint-config-prettier@10.1.6        blocked  new-install-script, young-version
  is@3.3.1                             asked    young-version
  nx@21.5.0                            blocked  provenance-dropped, young-version
  chalk@5.6.1                          blocked  publisher-change, young-version
  debug@4.4.2                          asked    young-version
  @ctrl/tinycolor@4.1.1                blocked  new-install-script, young-version
  @ledgerhq/connect-kit@1.1.5          asked    young-version
  xrpl@4.2.1                           blocked  publisher-change, young-version
  rand-user-agent@1.0.110              asked    young-version
  synckit@0.11.9                       blocked  new-install-script, young-version
  eslint-plugin-prettier@4.2.2         blocked  new-install-script, young-version
  @duckdb/node-api@1.3.3               asked    young-version
  posthog-node@4.18.1                  blocked  new-install-script, young-version

Clean releases blocked (false alarms):
  semver@5.7.3                         blocked  publisher-change, young-version
  semver@6.3.2                         blocked  publisher-change, young-version
  minimatch@11.0.6                     blocked  publisher-change, young-version
  minimatch@11.0.7                     blocked  publisher-change, young-version
  minimatch@11.0.8                     blocked  publisher-change, young-version
  lru-cache@11.5.4                     blocked  publisher-change, young-version
  picomatch@4.0.5                      blocked  publisher-change, young-version
  tslib@2.9.1                          blocked  publisher-change, young-version
  glob@14.0.5                          blocked  publisher-change, young-version
  glob@14.0.6                          blocked  publisher-change, young-version
  react-is@19.0.7                      blocked  publisher-change, young-version
  react-is@19.1.8                      blocked  publisher-change, young-version
  react-is@19.2.7                      blocked  publisher-change, young-version
  source-map@0.8.0                     blocked  publisher-change, young-version
  typescript@7.0.2                     blocked  new-dependency, publisher-change, young-version
  postcss@8.5.16                       blocked  publisher-change, young-version
  nanoid@3.3.15                        blocked  publisher-change, young-version
  nanoid@5.1.12                        blocked  publisher-change, young-version
  nanoid@5.1.13                        blocked  publisher-change, young-version
  nanoid@5.1.14                        blocked  publisher-change, young-version
  nanoid@5.1.15                        blocked  publisher-change, young-version
  yargs@16.2.2                         blocked  publisher-change, young-version
  yargs@17.7.3                         blocked  publisher-change, young-version
  yargs@18.1.0                         blocked  publisher-change, young-version
  yargs@18.2.0                         blocked  publisher-change, young-version
  content-type@3.0.0                   blocked  publisher-change, young-version
  pnpm@10.34.6                         blocked  publisher-change, young-version
  pnpm@12.0.0                          blocked  new-dependency, new-install-script, young-version
  pnpm@12.1.0                          blocked  new-dependency, new-install-script, young-version
  pnpm@12.3.0                          blocked  new-install-script, young-version
  pnpm@12.3.1                          blocked  new-install-script, young-version
  pnpm@12.3.2                          blocked  new-install-script, young-version
  pnpm@12.3.3                          blocked  new-install-script, young-version
  pnpm@12.3.4                          blocked  new-install-script, young-version
  cookie@2.0.0                         blocked  publisher-change, young-version
  tr46@7.0.0                           blocked  publisher-change, young-version
  path-to-regexp@9.0.0                 blocked  publisher-change, young-version
```
<!-- eval:end -->

Most false blocks come from projects moving to npm trusted publishing: the first releases published by
"GitHub Actions" look like a new publisher. The attacks Safehop only asks about changed library code from
the usual account, with no install script, which the registry alone cannot reveal.

## Limits

Safehop is honest about what it does not do:

- **Reachability is import-level.** `scan` knows whether your code imports a package, not whether it
  calls the vulnerable function: npm advisories rarely name it. Test files count as uses, and so does
  a package used only in a build script.
- **Some projects get `reachability unknown`.** Any `require(variable)` or `import(variable)`, any
  `.vue`, `.svelte` or `.astro` file, or more than 20,000 source files makes the whole project unknown,
  and findings rank as if reachability didn't exist.
- **`scan` reads npm and pnpm lockfiles only.** yarn and bun lockfiles, and npm v1 lockfiles (npm 6),
  give a clear error. Without a lockfile there is nothing to scan.
- **The incident fixtures are reconstructions.** npm removed the malicious event-stream 3.3.6 and
  ua-parser-js 0.7.29, so the test data for them is rebuilt from public incident reports. See
  [fixtures/README.md](fixtures/README.md).
- **Variables and substitutions are never resolved.** When a package-manager command or the program name
  depends on `$VAR`, `$(...)` or similar, Safehop can't know the value, so you are asked to approve.
- **Scripts on disk aren't followed.** `bash install.sh` or `./setup.ps1` is not opened and read.
- **`cmd.exe` syntax isn't parsed.** `cmd /c` with a package-manager command in it is sent to you to approve.
- **PowerShell commands take about half a second to check**, because PowerShell's own parser is started
  for each one. Bash commands take about a millisecond.
- **Installs with no package names are not checked.** `npm install`, `npm ci`, `pnpm install` and `yarn`
  install what package.json and the lockfile say. An agent that edits package.json and then runs a bare
  `npm install` is not stopped (`npm pkg set dependencies.…` on the command line is flagged). A whole-registry
  `.npmrc` override still triggers a question before a bare install.
- **Only the named packages are checked, not their dependencies.** A new dependency is reported as a
  `new-dependency` signal, but its own versions aren't checked yet.
- **Indirect installs are not seen.** If an agent writes a script that installs packages and then runs
  it, the hook sees only `node script.js`.
- **Only the hook reads `.npmrc` registry selectors.** CLI and MCP checks still use the public npm
  registry. The hook does not verify packages served by private registries; it asks you. Registry flags
  and variables on the command itself are detected and sent to you to approve. Inherited npm registry
  variables are also checked. Other package-manager config files are not resolved.

## How it compares

| Tool | Overlap | What Safehop adds |
|---|---|---|
| OWASP cve-lite-cli | Scanning, fix commands, a cooldown warning | Its warning only reads a cooldown window the user already set. No provenance or maintainer signals. |
| Socket CLI / safe npm | Reachability, install-time blocking | Free and local; no commercial backend or account |
| Aikido Safe Chain | Blocks malware at install time | Not tied to one vendor's feed |
| SafeInstall, safe-npm | Block install scripts | Many signals combined into one verdict |
| npm/pnpm/Renovate cooldowns | Package-age gate | Renovate skips its cooldown for security updates, the exact path attackers use |
| Dependabot | Fix PRs | Checks whether the fix version itself is safe to install |

## Roadmap

Fewer false alarms when a project moves to npm trusted publishing (the biggest source of false blocks in the
evaluation), yarn and bun lockfiles, then the 30-repo report.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately as described in
[SECURITY.md](SECURITY.md).

## License

Apache-2.0
