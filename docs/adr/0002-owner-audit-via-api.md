# 2. Audit an owner through the API

Status: accepted

## Context

The single-repository mode needs a checkout. Checking everything a person
publishes should not mean cloning dozens of repositories, so owner mode needs a
cheaper source of truth, and it has to say clearly what it could not see.

## Decision

`repo-hygiene --owner LOGIN` uses only the GitHub REST API, read-only.

- **API only, not cloning.** One listing request per 100 repositories
  (`/users/{owner}/repos`, following `Link: rel="next"`) already carries the
  description, topics, license, archived flag, default branch and last push
  time. Per repository, the README (`/readme`) and the branch protection
  lookups add at most three requests. Cloning would be slower, needs disk and
  credentials for every repository, and still could not see settings such as
  protection. The cost is that file contents are not scanned: owner mode does not
  look for secrets, and the README check is a line count.
- **Protection.** First `/rules/branches/{branch}`, which lists the active
  rules that apply to the branch and is readable by anyone: any rule means
  protected "by a ruleset". Otherwise `/branches/{branch}/protection`: 200 is
  protected, a 404 whose message says the branch is not protected is
  unprotected. Unprotected is a warning because protection is a choice, not a
  defect.
- **Forbidden is `skipped`.** The classic protection endpoint needs admin
  rights. A 401, a 403, or a 404 that is not the "not protected" message means
  the API refused to answer, not that the branch is open. Reporting that as
  unprotected would be a false claim, and reporting it as a failure would make
  the exit code depend on the token's permissions. It is shown as `skipped`
  with the reason and never counts toward the exit code.
- **Rate limits and auth.** `GITHUB_TOKEN` is sent as a bearer token only to
  URLs under the API base and never printed. Unauthenticated callers get 60 requests per
  hour, so a larger owner needs a token. A 429, or a 403 with no requests
  remaining, aborts the run with exit 2, the reset time and the advice to set a
  token. A partial report could be mistaken for a clean one.
- **Testability.** The client is split into a `Transport` (one GET) and a
  typed `GithubApi`. Tests replay recorded responses from
  `tests/fixtures/github/`, inject the current time, and the CLI tests serve
  the same files from a local server through `GITHUB_API_URL`. A pagination link
  that leaves the API base is refused, so the token cannot leak through it.
- **Stale.** More than `--stale-days` whole days since the last push, strictly:
  a push exactly that long ago is still fresh. Archived repositories are
  exempt because they are frozen on purpose.

## Consequences

- No new dependencies: dates are parsed by a small helper and HTTP reuses `ureq`.
- Owner mode covers public repositories only, and does not see file contents
  beyond the README.
- The per-repository request count grows with the number of repositories; a
  later change could use conditional requests to stay under the limit.
- Any active ruleset rule counts as protection, including rules that only
  restrict, for example, branch creation. This errs towards reporting protected.
