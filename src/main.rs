use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use clap::error::ErrorKind;
use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};

use repo_hygiene::checks::Severity;
use repo_hygiene::checks::metadata::{MetadataCheck, MetadataSource, parse_slug};
use repo_hygiene::checks::readme::DEFAULT_MIN_LINES;
use repo_hygiene::config::{CONFIG_FILE, Config};
use repo_hygiene::context::Context;
use repo_hygiene::github_api::parse_login;
use repo_hygiene::owner::DEFAULT_STALE_DAYS;
use repo_hygiene::report::{Render, Report};
use repo_hygiene::{Options, build_checks, sarif};

const EXIT_FINDINGS: u8 = 1;
const EXIT_ERROR: u8 = 2;

#[derive(Parser)]
#[command(
    version,
    about = "Audit a git repository's public-readiness",
    args_conflicts_with_subcommands = true
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,

    #[command(flatten)]
    owner: OwnerArgs,
}

#[derive(Subcommand)]
enum Command {
    /// Run all checks against a repository
    Check(CheckArgs),
}

// Plain comments here: a doc comment on a flattened struct replaces the help text
// of the command that includes it.
#[derive(Args)]
struct CommonArgs {
    /// Output format; sarif works with `check` only
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,

    /// Lowest severity that makes the exit code 1 [default: error]
    #[arg(long, value_enum)]
    fail_on: Option<FailOn>,

    /// Minimum number of lines a README should have [default: 10]
    #[arg(long)]
    min_readme_lines: Option<usize>,
}

#[derive(Args)]
struct CheckArgs {
    /// Repository directory
    #[arg(default_value = ".")]
    path: PathBuf,

    #[command(flatten)]
    common: CommonArgs,

    /// Also scan every blob reachable from any ref for secrets
    #[arg(long, overrides_with = "no_history")]
    history: bool,

    /// Do not scan history, whatever the config file says
    #[arg(long)]
    no_history: bool,

    /// Ignore the repository's .repo-hygiene.toml
    #[arg(long)]
    no_config: bool,

    /// Also check the description and topics of a GitHub repository (owner/repo)
    #[arg(long, value_name = "OWNER/REPO", value_parser = parse_slug)]
    github: Option<String>,
}

/// Audit every public repository of a GitHub user or organization (API only).
#[derive(Args)]
#[command(
    mut_arg("format", |arg| arg.requires("owner")),
    mut_arg("fail_on", |arg| arg.requires("owner")),
    mut_arg("min_readme_lines", |arg| arg.requires("owner"))
)]
struct OwnerArgs {
    /// GitHub user or organization to audit; reads GITHUB_TOKEN if set
    #[arg(long, value_name = "LOGIN", value_parser = parse_login)]
    owner: Option<String>,

    #[command(flatten)]
    common: CommonArgs,

    /// Warn when the last push is more than this many days ago
    #[arg(long, default_value_t = DEFAULT_STALE_DAYS, requires = "owner")]
    stale_days: u32,

    /// Also audit forks, which are skipped by default
    #[arg(long, requires = "owner")]
    include_forks: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
    Sarif,
}

#[derive(Clone, Copy, ValueEnum)]
enum FailOn {
    Warn,
    Error,
}

impl From<FailOn> for Severity {
    fn from(value: FailOn) -> Self {
        match value {
            FailOn::Warn => Severity::Warning,
            FailOn::Error => Severity::Error,
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match (cli.command, cli.owner.owner.is_some()) {
        (Some(Command::Check(args)), _) => check(args),
        (None, true) if matches!(cli.owner.common.format, Format::Sarif) => Cli::command()
            .error(
                ErrorKind::ArgumentConflict,
                "--format sarif works with `check` only, not with --owner",
            )
            .exit(),
        (None, true) => audit_owner(cli.owner),
        (None, false) => Cli::command()
            .error(
                ErrorKind::MissingSubcommand,
                "give a subcommand (`check`) or --owner <LOGIN>",
            )
            .exit(),
    };
    match result {
        Ok(true) => ExitCode::from(EXIT_FINDINGS),
        Ok(false) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::from(EXIT_ERROR)
        }
    }
}

/// Returns whether the run found anything at or above the `--fail-on` level.
fn check(args: CheckArgs) -> Result<bool> {
    let ctx = Context::new(&args.path)?;
    let metadata = args
        .github
        .map(|repo| github_source().map(|source| MetadataCheck::new(repo, source)))
        .transpose()?;
    let config = if args.no_config {
        None
    } else {
        Config::load(&ctx.root)?
    };
    if let Some(config) = &config {
        eprintln!(
            "note: applied {CONFIG_FILE} from the repository ({}); --no-config ignores it",
            config.summary()
        );
    }
    let applied = config.is_some().then(|| CONFIG_FILE.to_string());
    let config = config.unwrap_or_default();

    let mut disabled = config.disabled;
    if args.history {
        // Asking for a history scan outranks a file that turns secrets off.
        disabled.retain(|name| name != "secrets");
    }
    let options = Options {
        min_readme_lines: args
            .common
            .min_readme_lines
            .or(config.min_readme_lines)
            .unwrap_or(DEFAULT_MIN_LINES),
        history: args.history || (!args.no_history && config.history.unwrap_or(false)),
        disabled,
        allow: config.allow,
        secret_rules: config.secret_rules,
    };
    let fail_on = args
        .common
        .fail_on
        .map(Severity::from)
        .or(config.fail_on)
        .unwrap_or(Severity::Error);
    let extra_rules = options.secret_rules.clone();
    let checks = build_checks(&ctx, options, metadata)?;
    let mut report = Report::run(&args.path.display().to_string(), &ctx, &checks);
    report.config = applied;

    match args.common.format {
        Format::Sarif => {
            println!("{}", sarif::to_sarif(&report, &extra_rules));
            Ok(report.has_findings_at_or_above(fail_on))
        }
        format => Ok(emit(&report, format, fail_on)),
    }
}

/// Prints the report and returns whether it reaches the `fail_on` level.
fn emit(report: &impl Render, format: Format, fail_on: Severity) -> bool {
    match format {
        Format::Text => print!("{}", report.to_text()),
        Format::Json => println!("{}", report.to_json()),
        Format::Sarif => unreachable!("only `check` produces SARIF"),
    }
    report.has_findings_at_or_above(fail_on)
}

#[cfg(feature = "github")]
fn github_client() -> repo_hygiene::github_api::GithubClient<repo_hygiene::github_api::HttpTransport>
{
    use repo_hygiene::github_api::{GithubClient, HttpTransport, api_url_from_env};

    let base = api_url_from_env();
    GithubClient::new(HttpTransport::from_env(&base), base)
}

#[cfg(feature = "github")]
fn github_source() -> Result<Box<dyn MetadataSource>> {
    Ok(Box::new(github_client()))
}

#[cfg(not(feature = "github"))]
fn github_source() -> Result<Box<dyn MetadataSource>> {
    anyhow::bail!("--github needs a build with the `github` cargo feature")
}

#[cfg(feature = "github")]
fn audit_owner(args: OwnerArgs) -> Result<bool> {
    use std::time::{SystemTime, UNIX_EPOCH};

    use repo_hygiene::owner::{AuditOptions, audit_owner};

    let owner = args.owner.expect("checked by the caller");
    let client = github_client();
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
    let options = AuditOptions {
        now,
        stale_days: args.stale_days,
        min_readme_lines: args.common.min_readme_lines.unwrap_or(DEFAULT_MIN_LINES),
        include_forks: args.include_forks,
    };
    let report = audit_owner(&client, &owner, &options)?;
    let fail_on = args.common.fail_on.map_or(Severity::Error, Severity::from);
    Ok(emit(&report, args.common.format, fail_on))
}

#[cfg(not(feature = "github"))]
fn audit_owner(_args: OwnerArgs) -> Result<bool> {
    anyhow::bail!("--owner needs a build with the `github` cargo feature")
}
