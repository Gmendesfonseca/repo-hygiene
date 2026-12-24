# repo-hygiene

A small Rust CLI that audits whether a git repository is ready to be made public.
It checks the README, the license, the `.gitignore`, scans tracked files for
secrets, and can optionally look at the GitHub description and topics. It can
also audit every public repository of a GitHub user or organization through the
API alone, with no cloning ([Audit an owner](#audit-an-owner)).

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

### Owner mode checks

`--owner` runs these API-only checks on each repository instead:

| Check        | Looks at                                                          | Severity                                  |
|--------------|-------------------------------------------------------------------|-------------------------------------------|
| `readme`     | the README from the contents API, at least N lines (default 10)   | missing: error, thin: warning             |
| `license`    | the license GitHub detected                                       | none: error, unrecognised: warning        |
| `metadata`   | description and topics                                            | empty: warning                            |
| `protection` | default branch protected by branch protection or a ruleset        | unprotected: warning, not readable: skipped |
| `archived`   | the archived flag                                                 | archived: info                            |
| `stale`      | no push for more than `--stale-days` days (default 365)           | stale: warning, archived: skipped         |

## Install

```sh
cargo install --git https://github.com/Gmendesfonseca/repo-hygiene
```

Without the GitHub metadata check (smaller build, no TLS dependencies):

```sh
cargo install --git https://github.com/Gmendesfonseca/repo-hygiene --no-default-features
```

Requires Rust 1.88 or newer.

Once a release is tagged, prebuilt binaries for Linux (x86_64), macOS (Apple
silicon) and Windows (x86_64) are attached to it on the
[releases page](https://github.com/Gmendesfonseca/repo-hygiene/releases), with a
`SHA256SUMS` file to verify the download.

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
raises the rate limit and allows private repositories), is sent only to the API
and is never printed. `GITHUB_API_URL` points the client at a GitHub Enterprise
server:

```sh
repo-hygiene check . --github owner/repo
```

### Audit an owner

```text
repo-hygiene --owner LOGIN [--format text|json] [--fail-on warn|error]
                           [--min-readme-lines N] [--stale-days N]
                           [--include-forks]
```

Lists the public repositories of a user or organization (following the API's
pagination) and runs the [owner mode checks](#owner-mode-checks) on each one.
Forks are skipped unless `--include-forks` is given. Archived repositories are
always audited, reported as `info`, and exempt from the stale check. Needs a
build with the `github` feature, which is the default. It sends `GITHUB_TOKEN`
as a bearer token when set, only to URLs under the API base, and never prints it;
without a token the API allows
60 requests an hour and up to three are used per repository, so a token is
needed for more than a handful of repositories. `GITHUB_API_URL` works as it
does for `check --github`.

A branch whose protection settings GitHub will not show to the caller is
reported as `skipped` with the reason, never as a failure. See
[docs/adr/0002-owner-audit-via-api.md](docs/adr/0002-owner-audit-via-api.md).

Real run (output trimmed to a few repositories; the summary covers all 28):

```console
$ repo-hygiene --owner Gmendesfonseca
repo-hygiene: Gmendesfonseca (28 repositories, stale after 365 days)

REPO                                                   README  LICENSE  METADATA  PROTECTION  ARCHIVED  STALE
ai-project                                             ✓       ✗        ✓         ⚠           ✓         ⚠
Algorithms-ADS                                         ✗       ✓        ✓         ⚠           i         -
imob-system-backend-v2                                 ⚠       ✓        ✓         ⚠           ✓         ⚠
repo-hygiene                                           ✓       ✓        ✓         ⚠           ✓         ✓
seleto-marketplace                                     ✓       ✓        ⚠         ⚠           ✓         ✓
…

Legend: ✓ pass  i info  ⚠ warning  ✗ error  - skipped

Details
✗ ai-project                                             license    no license detected
⚠ ai-project                                             protection default branch master is not protected
⚠ ai-project                                             stale      last push 395 days ago, limit is 365
✗ Algorithms-ADS                                         readme     no README found
⚠ Algorithms-ADS                                         protection default branch main is not protected
i Algorithms-ADS                                         archived   repository is archived
- Algorithms-ADS                                         stale      archived repositories are frozen on purpose
⚠ imob-system-backend-v2                                 readme     README has 1 lines, expected at least 10
⚠ imob-system-backend-v2                                 protection default branch master is not protected
⚠ imob-system-backend-v2                                 stale      last push 662 days ago, limit is 365
⚠ repo-hygiene                                           protection default branch main is not protected
⚠ seleto-marketplace                                     metadata   no topics
⚠ seleto-marketplace                                     protection default branch main is not protected
…

Summary: 15 errors, 35 warnings, 4 skipped
```

`✓` is a passing check, `i` info, `⚠` a warning, `✗` an error and `-` a
skipped check. The exit code follows the same rules as `check`, so the run
above exits 1 because some repositories have a missing README or license.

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

### Owner mode JSON

`repo-hygiene --owner LOGIN --format json` prints a different document, told
apart by `"mode": "owner"`. Its `schema_version` is independent of the one above.

```json
{
  "schema_version": 1,
  "mode": "owner",
  "owner": "Gmendesfonseca",
  "stale_days": 365,
  "summary": { "repos": 28, "errors": 15, "warnings": 35, "skipped": 4 },
  "repos": [
    {
      "name": "ai-project",
      "url": "https://github.com/Gmendesfonseca/ai-project",
      "default_branch": "master",
      "archived": false,
      "fork": false,
      "pushed_at": "2025-11-03T02:21:05Z",
      "checks": [
        { "name": "license", "status": "error", "message": "no license detected" }
      ]
    }
  ]
}
```

| Field                | Type                 | Notes                                                  |
|----------------------|----------------------|--------------------------------------------------------|
| `schema_version`     | number               | currently `1`                                          |
| `mode`               | string               | always `owner`                                         |
| `owner`              | string               | the `--owner` argument                                 |
| `stale_days`         | number               | the stale threshold used                               |
| `summary.repos`      | number               | repositories audited                                   |
| `summary.errors`     | number               | checks with status `error`                             |
| `summary.warnings`   | number               | checks with status `warning`                           |
| `summary.skipped`    | number               | checks that could not run                              |
| `repos[].name`       | string               | repository name                                        |
| `repos[].url`        | string               | web URL                                                |
| `repos[].default_branch` | string or `null` |                                                        |
| `repos[].archived`   | boolean              |                                                        |
| `repos[].fork`       | boolean              |                                                        |
| `repos[].pushed_at`  | string or `null`     | RFC 3339 UTC time of the last push                     |
| `repos[].checks[].name`    | string         | `readme`, `license`, `metadata`, `protection`, `archived`, `stale` |
| `repos[].checks[].status`  | string         | `pass`, `info`, `skipped`, `warning` or `error`        |
| `repos[].checks[].message` | string         | human readable                                         |

Every repository lists all six checks, in that order. The example shows one
check for brevity.

## Exit codes

| Code | Meaning                                                              |
|------|----------------------------------------------------------------------|
| 0    | nothing at or above `--fail-on` (default `error`)                    |
| 1    | at least one finding at or above `--fail-on`                         |
| 2    | usage error or IO error (bad flag, missing path, invalid allowlist)  |

In owner mode, 1 means at least one check at or above `--fail-on` (`skipped`
never counts), and 2 also covers an unknown owner, a rate limit or any other
API failure, with the reason on stderr.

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
- Owner mode reads only what the API exposes: it does not look at file
  contents beyond the README, scan for secrets, or see private repositories.
  Branch protection needs admin rights on the repository to be read in detail;
  without them the check is skipped, except that active rulesets are visible to
  everyone.
- A rate limit aborts the whole owner audit (exit 2) instead of reporting a
  partial result.

## Development

```sh
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
cargo run -- check .
```

Tests never use the network: both modes reach GitHub through one client behind a
`Transport` trait, replayed from recorded responses in `tests/fixtures/github/`,
and the CLI tests serve the same files from a local server through
`GITHUB_API_URL`. Fake credentials in tests are assembled at runtime. See
[docs/adr/0001-why-rust.md](docs/adr/0001-why-rust.md) for why this is in Rust
and [docs/adr/0002-owner-audit-via-api.md](docs/adr/0002-owner-audit-via-api.md)
for the owner audit.

## Roadmap

- Owner mode: conditional requests with ETags to save rate limit, a
  `--repo-pattern` filter, and a SARIF or Markdown report.
- Owner mode for private repositories when the token can see them.
- Scan git history, not just the current tree.
- A config file for the minimum README length and extra rules.
- More license detection (MPL-2.0, ISC, LGPL) and a `CONTRIBUTING`/`SECURITY` check.
- SARIF output for GitHub code scanning.
- Entropy-based detection for generic high-entropy strings.

## License

MIT, see [LICENSE](LICENSE).
