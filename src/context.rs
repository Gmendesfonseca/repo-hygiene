use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context as _, Result, bail};
use walkdir::WalkDir;

/// What every check gets to look at: the repository root and its file list.
pub struct Context {
    pub root: PathBuf,
    /// Paths relative to `root`, using `/` separators.
    pub files: Vec<String>,
    /// True when `files` came from `git ls-files` (so they are really tracked).
    pub from_git: bool,
}

impl Context {
    pub fn new(root: &Path) -> Result<Self> {
        if !root.is_dir() {
            bail!("{} is not a directory", root.display());
        }
        let git_files = if root.join(".git").exists() {
            git_ls_files(root)
        } else {
            None
        };
        let from_git = git_files.is_some();
        let files = match git_files {
            Some(files) => files,
            None => walk_files(root)?,
        };
        Ok(Self {
            root: root.to_path_buf(),
            files,
            from_git,
        })
    }

    /// Returns the first root-level file whose name satisfies `matches`.
    pub fn find_root_file(&self, matches: impl Fn(&str) -> bool) -> Option<String> {
        let mut names: Vec<&String> = self
            .files
            .iter()
            .filter(|f| !f.contains('/') && matches(f))
            .collect();
        names.sort();
        names.first().map(|n| (*n).clone())
    }

    pub fn read_to_string(&self, relative: &str) -> Result<String> {
        let path = self.root.join(relative);
        std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))
    }
}

fn git_ls_files(root: &Path) -> Option<Vec<String>> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["ls-files", "-z"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let mut files: Vec<String> = output
        .stdout
        .split(|byte| *byte == 0)
        .filter(|name| !name.is_empty())
        .map(|name| String::from_utf8_lossy(name).into_owned())
        .collect();
    files.sort();
    Some(files)
}

fn walk_files(root: &Path) -> Result<Vec<String>> {
    let mut files = Vec::new();
    let walker = WalkDir::new(root)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|entry| entry.file_name() != ".git");
    for entry in walker {
        let entry = entry.with_context(|| format!("walking {}", root.display()))?;
        if !entry.file_type().is_file() {
            continue;
        }
        let relative = entry.path().strip_prefix(root)?;
        let parts: Vec<_> = relative
            .components()
            .map(|c| c.as_os_str().to_string_lossy())
            .collect();
        files.push(parts.join("/"));
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn walk_fallback_lists_files_with_forward_slashes_and_skips_dot_git() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::create_dir_all(dir.path().join(".git")).unwrap();
        std::fs::write(dir.path().join("src/main.rs"), "fn main() {}").unwrap();
        std::fs::write(dir.path().join("README.md"), "# x").unwrap();
        std::fs::write(dir.path().join(".git/HEAD"), "ref").unwrap();

        // `.git` exists but is not a real repository, so git fails and we fall back.
        let ctx = Context::new(dir.path()).unwrap();

        assert_eq!(ctx.files, vec!["README.md", "src/main.rs"]);
        assert!(!ctx.from_git);
    }

    #[test]
    fn find_root_file_ignores_nested_files() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("docs")).unwrap();
        std::fs::write(dir.path().join("docs/LICENSE"), "x").unwrap();
        let ctx = Context::new(dir.path()).unwrap();

        assert_eq!(ctx.find_root_file(|n| n == "LICENSE"), None);
    }

    #[test]
    fn missing_directory_is_an_error() {
        assert!(Context::new(Path::new("/definitely/not/here")).is_err());
    }
}

#[cfg(test)]
pub mod test_support {
    use super::Context;

    /// Builds a throwaway (non-git) directory holding `files` and a `Context` for it.
    pub fn fixture(files: &[(&str, &str)]) -> (tempfile::TempDir, Context) {
        let dir = tempfile::tempdir().unwrap();
        for (name, content) in files {
            let path = dir.path().join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        }
        let ctx = Context::new(dir.path()).unwrap();
        (dir, ctx)
    }
}
