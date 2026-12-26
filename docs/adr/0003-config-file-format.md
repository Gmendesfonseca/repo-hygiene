# ADR 3: the config file is TOML

## Context

`.repo-hygiene.toml` holds a few settings, allow globs and secret rules. JSON
would need no new dependency, since `serde_json` is already there.

## Decision

Use TOML, through the `toml` crate with only the parsing features.

- Secret rules are regular expressions. TOML literal strings (`'...'`) take them
  as written; in JSON every backslash is doubled, and a wrong escape in a rule
  can leave a pattern that is valid and matches nothing.
- The file controls what an audit ignores, so it has to explain itself. TOML has
  comments, JSON does not.
- It is the format Rust users already edit, and that similar scanners use.

The parsed table is checked by hand, not derived, so that every error names the
key and never quotes the file's text.

## Consequences

One more direct dependency and a few small crates under it. The repository being
audited controls the file: applying it is announced, `--no-config` ignores it,
and a symlink in its place is refused.
