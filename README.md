# Secret Sniffer

Find leaked secrets — API keys, tokens and private keys — in code and git diffs,
with an **entropy** score for each match. Runs in the browser, on the command
line, and as a **pre-commit hook** that blocks a commit before a secret ever
reaches history.

**Live demo:** https://tejashvi09.github.io/secret-sniffer/
Paste code or a `git diff`; nothing you paste is uploaded.

Build #003 of my [100 Builds](https://tejashvitiwari.com/builds/) series. One
engine (`src/`) runs everywhere — the browser, the CLI and the tests all share it.

## Why entropy?

Provider keys have recognisable shapes (an AWS access key is always `AKIA` + 16
characters), and those are matched exactly. But plenty of secrets have no vendor
prefix. For those, Secret Sniffer measures the **Shannon entropy** of a value
assigned to something named like a secret: a real key is close to random
(~4–6 bits/char), while a word like `password` or a placeholder like `xxxx…` is
far lower. That gap tells a live key from a dummy without ever knowing the key.

Every match is **redacted** in all output — a scanner that reprinted your keys
into a terminal, a CI log or a bug report would just move the leak somewhere new.

## Command line

```sh
npx secret-sniffer scan src/**         # scan one or more files
git diff | npx secret-sniffer -        # scan a unified diff from stdin
npx secret-sniffer --staged            # scan staged changes (for a hook / CI)
npx secret-sniffer --install-hook      # add a pre-commit hook to this repo
```

Options:

| flag | meaning |
| --- | --- |
| `--json` | machine-readable output (never includes the raw secret) |
| `--min <sev>` | exit `1` only if the worst finding is ≥ this (`info`…`critical`) |
| `-h`, `--help` | show help |

Exit codes: `0` nothing to block on · `1` a secret at/above `--min` was found ·
`2` usage or environment error. The non-zero exit is what lets it stand in front
of a commit or fail a CI job.

### Pre-commit hook

```sh
npx secret-sniffer --install-hook
```

This writes a `pre-commit` hook that scans **only your staged changes** and fails
the commit if it finds a secret — so a key never reaches the repo in the first
place. Override a single commit with `git commit --no-verify`.

## Library

```ts
import { scanText, scanDiff, worstSeverity } from "secret-sniffer";

const findings = scanText(source);
// scanDiff(diff) reports only ADDED lines, mapped to their new-file line numbers.

for (const f of findings) {
  console.log(f.severity, f.title, `line ${f.line}`, f.redacted, `${f.entropy} bits/char`);
}
console.log("worst:", worstSeverity(findings));
```

`f.secret` holds the raw value for programmatic use; `f.redacted` is the only form
meant for display.

## What it detects

AWS access keys and secret keys · GitHub personal/OAuth/app tokens · Stripe live
keys · Google API keys · Slack tokens and incoming webhooks · npm tokens · private
key blocks · JWTs · passwords embedded in connection URLs · and generic
high-entropy secrets assigned in source.

It errs toward precision over recall: it won't catch a secret it has no rule for,
and it isn't a substitute for scoping credentials and rotating them. What it does
well is stop the common, boring leak — a key pasted in "just for a second."

## Develop

```sh
npm install
npm test            # type-check + run the test suite
npm run build:web   # compile the engine to lib/ (what the browser demo loads)
npm run build       # compile everything to dist/ (CLI + library)
```

## License

MIT
