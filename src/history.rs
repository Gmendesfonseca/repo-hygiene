//! Streams every blob reachable from any ref, oldest commit first.

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use anyhow::{Context as _, Result, bail};

const GITLINK_MODE: &str = "160000";

pub(crate) struct Blob<'a> {
    pub path: &'a str,
    /// The oldest commit that put these bytes at this path. `None` for a blob
    /// that a ref reaches without a commit.
    pub commit: Option<&'a str>,
}

/// What could not be looked at.
#[derive(Default)]
pub(crate) struct Gaps {
    pub shallow: bool,
    pub missing_objects: usize,
}

struct Entry {
    oid: String,
    path: String,
    commit: Option<String>,
}

/// Calls `visit` with the content of each blob of at most `max_bytes` that
/// `wanted` accepts.
pub(crate) fn scan(
    root: &Path,
    max_bytes: u64,
    wanted: impl Fn(&Blob) -> bool,
    mut visit: impl FnMut(&Blob, Vec<u8>),
) -> Result<Gaps> {
    let shallow = is_shallow(root)?;
    let mut entries = introduced_blobs(root)?;
    let missing = add_loose_blobs(root, &mut entries)?;

    let mut sizes = Batch::spawn(root, "--batch-check")?;
    let mut contents = Batch::spawn(root, "--batch")?;
    for entry in &entries {
        let blob = Blob {
            path: &entry.path,
            commit: entry.commit.as_deref(),
        };
        if missing.contains(&entry.oid) || !wanted(&blob) {
            continue;
        }
        match sizes.header(&entry.oid)? {
            Some((kind, size)) if kind == "blob" && size <= max_bytes => {
                visit(&blob, contents.content(&entry.oid)?);
            }
            _ => {}
        }
    }
    Ok(Gaps {
        shallow,
        missing_objects: missing.len(),
    })
}

fn git(root: &Path) -> Command {
    let mut command = crate::git::command(root);
    // Without an explicit git dir, git would look for a repository further up.
    // Replace refs and grafts could hide commits.
    command
        .args(["--git-dir=.git", "--no-replace-objects"])
        .args(["-c", "advice.graftFileDeprecated=false"])
        .env("GIT_GRAFT_FILE", "/dev/null")
        .env_remove("GIT_COMMON_DIR");
    command
}

fn is_shallow(root: &Path) -> Result<bool> {
    let not_a_repository = || {
        format!(
            "--history needs the root of a git repository, which {} is not",
            root.display()
        )
    };
    if !root.join(".git").exists() {
        bail!(not_a_repository());
    }
    let output = git(root)
        .args(["rev-parse", "--is-shallow-repository"])
        .output()
        .context("running git")?;
    if !output.status.success() {
        bail!(
            "{}: {}",
            not_a_repository(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(output.stdout.starts_with(b"true"))
}

/// Runs git and hands each `delimiter`-terminated piece of its output to `each`.
fn stream(root: &Path, args: &[&str], delimiter: u8, mut each: impl FnMut(&[u8])) -> Result<()> {
    let mut child = git(root)
        .args(args)
        .stdout(Stdio::piped())
        .spawn()
        .context("running git")?;
    let mut reader = BufReader::new(child.stdout.take().expect("stdout is piped"));
    let mut piece = Vec::new();
    while reader.read_until(delimiter, &mut piece)? > 0 {
        if piece.last() == Some(&delimiter) {
            piece.pop();
        }
        each(&piece);
        piece.clear();
    }
    let status = child.wait()?;
    if !status.success() {
        bail!("git {} failed ({status})", args[0]);
    }
    Ok(())
}

/// One entry per distinct (blob, path), in the order the commits introduced them.
fn introduced_blobs(root: &Path) -> Result<Vec<Entry>> {
    let mut entries = Vec::new();
    let mut seen = HashSet::new();
    let mut commit = String::new();
    // Set between a change record and the path that follows it.
    let mut pending: Option<String> = None;
    let args = [
        "log",
        "--all",
        "--date-order",
        "--reverse",
        "--root",
        "--diff-merges=separate",
        "--raw",
        "--no-abbrev",
        "--no-renames",
        "--no-show-signature",
        "--no-notes",
        "-z",
        "--format=%x01%H",
        "--",
    ];
    stream(root, &args, 0, |token| {
        if let Some(oid) = pending.take() {
            let path = String::from_utf8_lossy(token).into_owned();
            if seen.insert((oid.clone(), path.clone())) {
                entries.push(Entry {
                    oid,
                    path,
                    commit: Some(commit.clone()),
                });
            }
            return;
        }
        let token = token.strip_prefix(b"\n").unwrap_or(token);
        if let Some(hash) = token.strip_prefix(b"\x01") {
            commit = String::from_utf8_lossy(hash).into_owned();
        } else if token.starts_with(b":") {
            // ":<old mode> <new mode> <old oid> <new oid> <status>"
            let record = String::from_utf8_lossy(token);
            let mut fields = record.split(' ').skip(1);
            let mode = fields.next().unwrap_or_default();
            let oid = fields.nth(1).unwrap_or_default();
            let deleted = oid.bytes().all(|byte| byte == b'0');
            // A deleted or submodule entry still has a path to consume.
            let oid = if deleted || mode == GITLINK_MODE {
                ""
            } else {
                oid
            };
            pending = Some(oid.to_string());
        }
    })?;
    entries.retain(|entry| !entry.oid.is_empty());
    Ok(entries)
}

/// Adds the objects that no commit diff mentioned, such as a tagged blob, and
/// returns the ids of the objects this clone does not have.
fn add_loose_blobs(root: &Path, entries: &mut Vec<Entry>) -> Result<HashSet<String>> {
    let known: HashSet<String> = entries.iter().map(|entry| entry.oid.clone()).collect();
    let mut missing = HashSet::new();
    let args = ["rev-list", "--objects", "--all", "--missing=print"];
    stream(root, &args, b'\n', |line| {
        let line = String::from_utf8_lossy(line);
        let (oid, path) = line.split_once(' ').unwrap_or((&line, ""));
        if let Some(oid) = oid.strip_prefix('?') {
            missing.insert(oid.to_string());
        } else if is_oid(oid) && !known.contains(oid) {
            // Commits and trees are listed too; their type rules them out later.
            entries.push(Entry {
                oid: oid.to_string(),
                path: path.to_string(),
                commit: None,
            });
        }
    })?;
    Ok(missing)
}

fn is_oid(text: &str) -> bool {
    matches!(text.len(), 40 | 64) && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// A running `git cat-file`, asked about one object at a time.
struct Batch {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
}

impl Batch {
    fn spawn(root: &Path, mode: &str) -> Result<Self> {
        let mut child = git(root)
            .args(["cat-file", mode])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .context("running git cat-file")?;
        Ok(Self {
            input: child.stdin.take(),
            output: BufReader::new(child.stdout.take().expect("stdout is piped")),
            child,
        })
    }

    /// The type and size of `oid`, or `None` when the object is missing.
    fn header(&mut self, oid: &str) -> Result<Option<(String, u64)>> {
        let input = self.input.as_mut().expect("open until drop");
        writeln!(input, "{oid}")?;
        input.flush()?;
        let mut line = String::new();
        if self.output.read_line(&mut line)? == 0 {
            bail!("git cat-file stopped while reading {oid}");
        }
        let mut fields = line.split_whitespace().skip(1);
        let kind = fields.next().unwrap_or_default();
        Ok(fields
            .next()
            .and_then(|size| size.parse().ok())
            .map(|size| (kind.to_string(), size)))
    }

    /// Only for a `--batch` process.
    fn content(&mut self, oid: &str) -> Result<Vec<u8>> {
        let Some((_, size)) = self.header(oid)? else {
            bail!("git cat-file lost object {oid}");
        };
        // The content is followed by a newline.
        let mut bytes = vec![0; usize::try_from(size)? + 1];
        self.output.read_exact(&mut bytes)?;
        bytes.pop();
        Ok(bytes)
    }
}

impl Drop for Batch {
    fn drop(&mut self) {
        // Closing stdin ends the process.
        self.input = None;
        let _ = self.child.wait();
    }
}
