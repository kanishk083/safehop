# Recording the demo GIF

The README's demo is a 20-second recording of Claude Code being stopped by the Safehop hook. It uses the synthetic package `safehop-demo-axioslike` from `fixtures/` and a fixed clock, so it blocks the same way every time and never touches a real malicious package.

## Setup (once)

1. Clone this repo and run `npm ci --ignore-scripts && npm run build`.
2. In an empty demo folder, add the hook to `.claude/settings.json`, pointing at your clone and setting the replay variables:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|PowerShell",
        "hooks": [
          {
            "type": "command",
            "command": "SAFEHOP_FIXTURES=/path/to/safehop/fixtures SAFEHOP_NOW=2026-12-28T12:00:00Z node /path/to/safehop/dist/bin.js hook claude"
          }
        ]
      }
    ]
  }
}
```

On Windows, set the two variables in the terminal before starting Claude Code instead of inline.

3. Check it: `echo '{"tool_name":"Bash","tool_input":{"command":"npm i safehop-demo-axioslike@1.1.1"}}' | SAFEHOP_FIXTURES=... SAFEHOP_NOW=2026-12-28T12:00:00Z node .../dist/bin.js hook claude` prints a `deny` decision.

## Recording

1. Start a screen recorder on the terminal (any free one: ScreenToGif on Windows, Kap on macOS, Peek on Linux). About 100 columns wide, large font.
2. Start `claude` in the demo folder and type: `add the safehop-demo-axioslike package at 1.1.1`.
3. Claude runs `npm i safehop-demo-axioslike@1.1.1`; the hook denies it with the reason below. Stop recording once Claude has shown the reason.

Expected reason text:

```
Safehop: safehop-demo-axioslike@1.1.1 BLOCK: 1.1.1 was published 2h ago (under 72h); 1.1.0 had a provenance attestation, 1.1.1 does not: possibly published outside the usual CI; 1.1.1 adds a dependency not in 1.1.0: plain-crypto-js
```

4. Trim to about 20 seconds, save as `docs/demo.gif` (under 5 MB), and put the image back at the top of the README.
