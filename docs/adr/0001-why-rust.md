# 1. Why Rust

Status: accepted

## Context

`repo-hygiene` is a small command-line tool that walks a repository, runs a few
checks and sets an exit code. It is meant to run in CI and on a laptop, so it
should start fast and be easy to install without a runtime.

## Decision

Write it in Rust.

- A single static binary: `cargo install --git` is the whole install story.
- Fast startup and cheap file scanning, which matters when it runs on every push.
- `clap`, `serde` and `regex` give a typed CLI, a stable JSON output and
  linear-time matching without much code.
- The author wants to learn Rust, and a bounded CLI with clear inputs and
  outputs is a good size for that.

## Consequences

- Contributors need a Rust toolchain (minimum version in `Cargo.toml`).
- Compile times are longer than for a script; CI caches are worth adding later.
- The same checks could be a shell script or a Python tool with less code, which
  is accepted in exchange for the points above.
