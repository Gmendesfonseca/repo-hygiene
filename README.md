# repo-hygiene

A small Rust CLI that audits whether a git repository is ready to be made public.
It checks the README, the license, the `.gitignore`, scans tracked files for
secrets, and can optionally look at the GitHub description and topics.

> Not a replacement for [gitleaks](https://github.com/gitleaks/gitleaks) or
> similar tools. The secret rules are deliberately small. See
> [Limitations](#limitations).

## What it checks

| Check       | Looks at                                                         | Severity                                |
|-------------|------------------------------------------------------------------|-----------------------------------------|
| `readme`    | exists, has at least N lines (default 10), a title, a usage/run/install heading | missing: error, thin or incomplete: warning |
| `license`   | a `LICENSE` or `COPYING` file; detects MIT, Apache-2.0, GPL-3.0, BSD-3-Clause | missing: error, unrecognised text: warning |
| `gitignore` | a root `.gitignore`; tracked `node_modules/`, `target/`, `dist/` and `.env*` files | missing file: warning, tracked files: error |
| `secrets`   | tracked text files, using the rules below                        | every finding: error                    |
| `metadata`  | GitHub description and topics (only with `--github`)             | empty: warning                          |

When `PATH` is a git repository the file list comes from `git ls-files`, so
only tracked files count. Otherwise the directory is walked (skipping `.git`).

## Install

```sh
cargo install --git https://github.com/Gmendesfonseca/repo-hygiene
```

Without the GitHub metadata check (smaller build, no TLS dependencies):

```sh
cargo install --git https://github.com/Gmendesfonseca/repo-hygiene --no-default-features
```

Requires Rust 1.88 or newer.

## Usage

```text
repo-hygiene check [PATH] [--format text|json] [--fail-on warn|error]
                   [--min-readme-lines N] [--github OWNER/REPO]
```

`PATH` defaults to the current directory.

```console
$ repo-hygiene check ../demo
repo-hygiene: ../demo

⚠ readme     README.md: README has 1 lines, expected at least 10
⚠ readme     README.md: README has no usage, run or install section
✗ license    no LICENSE or COPYING file found
⚠ gitignore  no .gitignore at the repository root
✗ secrets    config.txt:1 AWS access key id: AKIA****

Summary: 2 errors, 3 warnings
```

`✓` is a passing item, `⚠` a warning and `✗` an error. Secret values are
always redacted: at most the first 4 characters are shown, and only for values
of 12 characters or more.

Fail on warnings too (useful in CI):

```sh
repo-hygiene check . --fail-on warn
```

Check GitHub metadata. `GITHUB_TOKEN` is read from the environment if set (it
raises the rate limit and allows private repositories) and is never printed:

```sh
repo-hygiene check . --github owner/repo
```

### Allowlist

Put path globs in `.repo-hygiene-allow` at the repository root, one per line.
Lines starting with `#` are comments. A pattern without `/` matches at any depth.
Matching files are skipped by the secrets check.

```text
# test fixtures contain fake credentials
tests/fixtures/**
*.pem.example
```

## JSON output

`--format json` prints one object. `schema_version` is bumped on breaking changes.

```json
{
  "schema_version": 1,
  "path": "../demo",
  "summary": { "errors": 2, "warnings": 3 },
  "checks": [
    {
      "name": "secrets",
      "findings": [
        {
          "severity": "error",
          "message": "AWS access key id: AKIA****",
          "file": "config.txt",
          "line": 1,
          "rule": "aws-access-key-id"
        }
      ]
    }
  ]
}
```

| Field                | Type                 | Notes                                                  |
|----------------------|----------------------|--------------------------------------------------------|
| `schema_version`     | number               | currently `1`                                          |
| `path`               | string               | the `PATH` argument as given                           |
| `summary.errors`     | number               | count of `error` findings                              |
| `summary.warnings`   | number               | count of `warning` findings                            |
| `checks[].name`      | string               | `readme`, `license`, `gitignore`, `secrets`, `metadata`|
| `checks[].findings`  | array                | always present; passing checks report one `info` item  |
| `findings[].severity`| `info` `warning` `error` |                                                    |
| `findings[].message` | string               | human readable, secrets redacted                       |
| `findings[].file`    | string or `null`     | path relative to `PATH`                                |
| `findings[].line`    | number or `null`     | 1-based                                                |
| `findings[].rule`    | string or `null`     | rule id for secrets and tracked-file findings          |

Every key is always present; absent values are `null`.

## Exit codes

| Code | Meaning                                                              |
|------|----------------------------------------------------------------------|
| 0    | nothing at or above `--fail-on` (default `error`)                    |
| 1    | at least one finding at or above `--fail-on`                         |
| 2    | usage error or IO error (bad flag, missing path, invalid allowlist)  |

`info` findings never affect the exit code.

## Secret rules

| Rule id                 | Matches                                                      |
|-------------------------|--------------------------------------------------------------|
| `aws-access-key-id`     | `AKIA` or `ASIA` followed by 16 uppercase letters or digits  |
| `aws-secret-assignment` | an `aws_secret_access_key`-style name assigned a 40 character value |
| `github-token`          | `ghp_` tokens and `github_pat_` tokens                       |
| `slack-token`           | `xoxa-`, `xoxb-`, `xoxp-`, `xoxr-`, `xoxs-` tokens           |
| `private-key`           | PEM `BEGIN ... PRIVATE KEY` headers                          |
| `generic-secret`        | `password`, `passwd`, `secret` or `token` assigned a quoted literal of 12+ characters (values starting with `$`, `{`, `<` or `%` are treated as placeholders) |
| `env-file-value`        | any non-empty `KEY=value` line in a tracked `.env` or `.env.*` file (`.example`, `.sample` and `.template` files are exempt) |

Binary files, files over 1 MB and files that are not valid UTF-8 are skipped.

## Limitations

- Pattern matching only: no entropy analysis, no validation of whether a key is live.
- Only the current files are scanned, not git history. A secret removed in an
  earlier commit is still in history; use gitleaks or trufflehog for that.
- One line at a time, so multi-line secrets (other than the PEM header) are missed.
- License detection looks for characteristic phrases; it is a heuristic, not a
  full SPDX matcher. GPL-3.0 does not distinguish "only" from "or later".
- `.gitignore` is checked by existence and by tracked files, not by its content.

## Development

```sh
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
cargo run -- check .
```

Tests never use the network: the GitHub lookup sits behind a `MetadataSource`
trait and tests use a fake. Fake credentials in tests are assembled at runtime.
See [docs/adr/0001-why-rust.md](docs/adr/0001-why-rust.md) for why this is in Rust.

## Roadmap

- Scan git history, not just the current tree.
- A config file for the minimum README length and extra rules.
- More license detection (MPL-2.0, ISC, LGPL) and a `CONTRIBUTING`/`SECURITY` check.
- SARIF output for GitHub code scanning.
- Entropy-based detection for generic high-entropy strings.

## License

MIT, see [LICENSE](LICENSE).
