use std::fmt;

use clap::{Parser, Subcommand};
use keygen::*;
use manifest::{DerivePlanItem, KeyType};
use secrecy::SecretString;
use snafu::{ResultExt, Snafu};

mod auth;
mod extension;
mod keygen;
mod manifest;
mod protocol;
mod version;

/// Root Secret source. Affects RS acquisition only, not derivation semantics.
#[derive(clap::ValueEnum, Clone)]
enum RootSecretFrom {
    /// Use WebAuthn Passkey as Root Secret.
    Passkey,
    /// Import Root Secret from a BIP39 mnemonic.
    RecoveryCode,
}

impl fmt::Display for RootSecretFrom {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RootSecretFrom::Passkey => write!(f, "passkey"),
            RootSecretFrom::RecoveryCode => write!(f, "recovery code"),
        }
    }
}

/// Deterministic key derivation using Passkeys.
///
/// Global CLI flags mirror Manifest input semantics but are not part of the Manifest itself.
#[derive(Parser)]
#[command(version = &**version::VERSION, about, long_about, arg_required_else_help = true)]
struct Cli {
    /// Username registered to the Passkey; defaults to the system username.
    #[arg(short, long, default_value_t = whoami::username().unwrap_or_default())]
    username: String,
    /// Optional workspace name for Passkey user display (not part of derivation).
    #[arg(short, long)]
    workspace: Option<String>,
    /// Enable workspace-level password binding (interactive input, not on the command line).
    #[arg(short = 'p', long)]
    with_password: bool,
    /// Root Secret source selection.
    #[arg(short, long, default_value_t = RootSecretFrom::Passkey)]
    root_secret_from: RootSecretFrom,
    /// WebAuthn Relying Party origin URL.
    /// The server uses this as the RP origin and opens the remote page with ?port=<local_port>.
    #[arg(long, default_value = "https://pass-keygen.github.io/pass-keygen/")]
    rp_origin: String,
    /// Try opening browser automatically for authorization.
    #[arg(long, action = clap::ArgAction::Set, default_value_t = true)]
    open_browser: bool,
    /// Path or URL to a manifest file for batch key derivation.
    #[arg(short, long)]
    manifest: Option<String>,
    /// HTTP header for manifest download (may be repeated). Format: "Name: Value".
    #[arg(long)]
    manifest_http_header: Vec<String>,
    /// Overwrite existing key files without prompting.
    #[arg(short = 'f', long)]
    force: bool,
    /// Derivation subcommand.
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate SSH private key.
    Ssh(ssh::KeygenArgs),
    Bip39(bip39::KeygenArgs),
    Gpg(gpg::KeygenArgs),
}

#[derive(Debug, Snafu)]
enum Error {
    #[snafu(display("{source}"))]
    Ssh { source: ssh::Error },
    #[snafu(display("{source}"))]
    Bip39 { source: bip39::Error },
    #[snafu(display("{source}"))]
    Gpg { source: gpg::Error },
    #[snafu(display("{source}"))]
    Manifest { source: manifest::Error },
    #[snafu(display("{source}"))]
    AuthServer { source: auth::server::Error },
    #[snafu(display("Failed to read password: {source}"))]
    PasswordRead { source: std::io::Error },
    #[snafu(display("Recovery code import is not yet implemented"))]
    RecoveryCodeNotImplemented,
    #[snafu(display("No subcommand or --manifest provided, see --help"))]
    NoCommand,
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    let cli = Cli::parse();

    if cli.manifest.is_none() && cli.command.is_none() {
        return NoCommandSnafu.fail();
    }

    // Build the derive plan and account context before authorization.
    let ctx = build_derive_plan(&cli).await?;

    let seed = match cli.root_secret_from {
        RootSecretFrom::Passkey => {
            let password = if cli.with_password {
                prompt_password()?
            } else {
                None
            };
            auth::run_passkey_authorization(
                password,
                ctx.username,
                ctx.workspace,
                ctx.account_editable,
                cli.open_browser,
                cli.rp_origin.clone(),
                ctx.derive_plan,
            )
            .await?
        }
        RootSecretFrom::RecoveryCode => {
            return RecoveryCodeNotImplementedSnafu.fail();
        }
    };

    // --manifest takes priority over subcommand.
    if let Some(manifest) = ctx.manifest {
        return manifest::execute_manifest(&manifest, &seed, cli.force).context(ManifestSnafu);
    }

    match cli.command {
        Some(Commands::Ssh(args)) => ssh::keygen(&args, &seed, cli.force).context(SshSnafu),
        Some(Commands::Bip39(args)) => bip39::keygen(&args, &seed).context(Bip39Snafu),
        Some(Commands::Gpg(args)) => gpg::keygen(&args, &seed).context(GpgSnafu),
        None => NoCommandSnafu.fail(),
    }
}

/// Plan and account context for Passkey authorization.
struct DerivePlanContext {
    derive_plan: Vec<DerivePlanItem>,
    username: String,
    workspace: String,
    /// If true, username/workspace are editable on the auth page (from CLI). If false, locked (from manifest).
    account_editable: bool,
    /// Pre-loaded manifest for batch derivation (avoids loading twice).
    manifest: Option<manifest::Manifest>,
}

/// Build derive plan and account context from CLI or manifest.
async fn build_derive_plan(cli: &Cli) -> Result<DerivePlanContext, Error> {
    // --manifest takes priority over subcommand.
    if let Some(ref manifest_source) = cli.manifest {
        let headers: Vec<(&str, &str)> = cli
            .manifest_http_header
            .iter()
            .map(|h| manifest::parse_header(h))
            .collect::<Result<Vec<_>, _>>()
            .context(ManifestSnafu)?;

        let m = manifest::load_manifest(manifest_source, &headers)
            .await
            .context(ManifestSnafu)?;

        let username = m.username.clone().unwrap_or_else(|| cli.username.clone());
        let workspace = m
            .workspace
            .clone()
            .unwrap_or_else(|| cli.workspace.clone().unwrap_or_default());
        let account_editable = m.username.is_none() && m.workspace.is_none();

        let derive_plan = m.to_plan_items();

        return Ok(DerivePlanContext {
            derive_plan,
            username,
            workspace,
            account_editable,
            manifest: Some(m),
        });
    }

    // Single subcommand — build a one-item plan. Account always editable (from CLI).
    let item = match cli.command {
        Some(Commands::Ssh(ref args)) => DerivePlanItem {
            key_type: KeyType::new("ssh"),
            identity: args.identity.clone(),
            export_target: args.output.display().to_string(),
        },
        Some(Commands::Gpg(ref args)) => DerivePlanItem {
            key_type: KeyType::new("gpg"),
            identity: args.identity.clone(),
            export_target: "stdout".to_owned(),
        },
        Some(Commands::Bip39(ref args)) => DerivePlanItem {
            key_type: KeyType::new("bip39"),
            identity: args.identity.clone().unwrap_or_default(),
            export_target: "stdout".to_owned(),
        },
        None => {
            return Ok(DerivePlanContext {
                derive_plan: vec![],
                username: cli.username.clone(),
                workspace: cli.workspace.clone().unwrap_or_default(),
                account_editable: true,
                manifest: None,
            });
        }
    };

    Ok(DerivePlanContext {
        derive_plan: vec![item],
        username: cli.username.clone(),
        workspace: cli.workspace.clone().unwrap_or_default(),
        account_editable: true,
        manifest: None,
    })
}

fn prompt_password() -> Result<Option<SecretString>, Error> {
    eprint!("Enter workspace password (leave empty for none): ");
    let password = rpassword::read_password().context(PasswordReadSnafu)?;
    if password.is_empty() {
        Ok(None)
    } else {
        Ok(Some(SecretString::from(password)))
    }
}
