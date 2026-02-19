use std::collections::HashSet;
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use secrecy::SecretSlice;
use serde::Deserialize;
use snafu::{ResultExt, Snafu};

use serde::Serialize;

use crate::keygen::{DerivedKey, bip39, gpg, ssh};

// ---------------------------------------------------------------------------
// Derive plan (display-only, passed to the web UI)
// ---------------------------------------------------------------------------

/// Lightweight summary of a single key to be derived, used for display on the
/// Passkey authorization page so the user can confirm what will be generated.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct DerivePlanItem {
    pub key_type: KeyType,
    pub identity: String,
    pub export_target: String,
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, Snafu)]
pub(crate) enum Error {
    #[snafu(display("Failed to read manifest file: {source}"))]
    ReadFile { source: std::io::Error },

    #[snafu(display("Failed to fetch manifest from URL: {source}"))]
    HttpFetch { source: reqwest::Error },

    #[snafu(display("Manifest URL returned HTTP {status}"))]
    HttpStatus { status: u16 },

    #[snafu(display("Failed to read manifest response body: {source}"))]
    HttpBody { source: reqwest::Error },

    #[snafu(display("Invalid header \"{raw}\": expected \"Name: Value\" format"))]
    InvalidHeader { raw: String },

    #[snafu(display("Invalid header name \"{raw}\": {source}"))]
    InvalidHeaderName {
        raw: String,
        source: reqwest::header::InvalidHeaderName,
    },

    #[snafu(display("Invalid header value \"{raw}\": {source}"))]
    InvalidHeaderValue {
        raw: String,
        source: reqwest::header::InvalidHeaderValue,
    },

    #[snafu(display("Failed to parse manifest YAML: {source}"))]
    ParseYaml { source: serde_yaml::Error },

    #[snafu(display("Unsupported manifest version: {version}, expected 1"))]
    UnsupportedVersion { version: u32 },

    #[snafu(display(
        "Duplicate derive input at keys[{index}]: type={key_type}, identity={identity}"
    ))]
    DuplicateKey {
        index: usize,
        key_type: KeyType,
        identity: String,
    },

    #[snafu(display("keys[{index}]: unsupported derive version \"{version}\", expected \"v1\""))]
    UnsupportedDeriveVersion { index: usize, version: String },

    #[snafu(display("keys[{index}]: {source}"))]
    SshKeygen { index: usize, source: ssh::Error },

    #[snafu(display("keys[{index}]: {source}"))]
    GpgKeygen { index: usize, source: gpg::Error },

    #[snafu(display("keys[{index}]: {source}"))]
    Bip39Keygen { index: usize, source: bip39::Error },

    #[snafu(display("keys[{index}].export[{export_index}]: export.command must not be empty"))]
    EmptyCommand { index: usize, export_index: usize },

    #[snafu(display("keys[{index}]: export array must not be empty"))]
    EmptyExportArray { index: usize },

    #[snafu(display(
        "keys[{index}].export[{export_index}]: {} already exists, use --force to overwrite",
        path.display()
    ))]
    OutputExists {
        index: usize,
        export_index: usize,
        path: PathBuf,
    },

    #[snafu(display(
        "keys[{index}].export[{export_index}]: failed to write export file: {source}"
    ))]
    WriteExportFile {
        index: usize,
        export_index: usize,
        source: std::io::Error,
    },

    #[snafu(display(
        "keys[{index}].export[{export_index}]: failed to read existing export file: {source}"
    ))]
    ReadExportFile {
        index: usize,
        export_index: usize,
        source: std::io::Error,
    },

    #[snafu(display(
        "keys[{index}].export[{export_index}]: failed to run command `{command}`: {source}"
    ))]
    CommandSpawn {
        index: usize,
        export_index: usize,
        command: String,
        source: std::io::Error,
    },

    #[snafu(display(
        "keys[{index}].export[{export_index}]: failed to write to command `{command}` stdin: {source}"
    ))]
    CommandWrite {
        index: usize,
        export_index: usize,
        command: String,
        source: std::io::Error,
    },

    #[snafu(display(
        "keys[{index}].export[{export_index}]: command `{command}` exited with {status}"
    ))]
    CommandFailed {
        index: usize,
        export_index: usize,
        command: String,
        status: std::process::ExitStatus,
    },
}

// ---------------------------------------------------------------------------
// Data model — mirrors design doc §13.3
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub(crate) struct Manifest {
    pub version: u32,
    /// Username for Passkey; if set, not editable on auth page.
    pub username: Option<String>,
    /// Workspace for Passkey; if set, not editable on auth page.
    pub workspace: Option<String>,
    pub keys: Vec<KeyEntry>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct KeyEntry {
    pub derive: DeriveSpec,
    pub export: Option<ExportArray>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum KeyType {
    Ssh,
    Gpg,
    Bip39,
}

impl fmt::Display for KeyType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyType::Ssh => write!(f, "ssh"),
            KeyType::Gpg => write!(f, "gpg"),
            KeyType::Bip39 => write!(f, "bip39"),
        }
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct DeriveSpec {
    #[serde(rename = "type")]
    pub key_type: KeyType,
    pub version: String,
    pub inputs: DeriveInputs,
}

#[derive(Debug, Deserialize)]
pub(crate) struct DeriveInputs {
    pub identity: String,
}

/// Array of export targets.
#[derive(Debug, Deserialize)]
#[serde(transparent)]
pub(crate) struct ExportArray(Vec<ExportSpec>);

impl ExportArray {
    pub fn iter(&self) -> impl Iterator<Item = &ExportSpec> {
        self.0.iter()
    }

    #[allow(unused)]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CommandExport {
    pub command: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FileExport {
    pub path: String,
    pub mode: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum ExportSpec {
    Command(CommandExport),
    File(FileExport),
}

// ---------------------------------------------------------------------------
// Load & validate
// ---------------------------------------------------------------------------

impl Manifest {
    /// Load a manifest from a local file path.
    pub fn load(path: &Path) -> Result<Self, Error> {
        let content = std::fs::read_to_string(path).context(ReadFileSnafu)?;
        Self::from_yaml(&content)
    }

    /// Load a manifest from a URL with optional custom headers.
    pub async fn load_url(url: &str, headers: &[(&str, &str)]) -> Result<Self, Error> {
        let mut header_map = HeaderMap::new();
        for &(name, value) in headers {
            let hn: HeaderName = name.parse().context(InvalidHeaderNameSnafu { raw: name })?;
            let hv: HeaderValue = value
                .parse()
                .context(InvalidHeaderValueSnafu { raw: value })?;
            header_map.insert(hn, hv);
        }

        let response = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .context(HttpFetchSnafu)?
            .get(url)
            .headers(header_map)
            .send()
            .await
            .context(HttpFetchSnafu)?;

        let status = response.status().as_u16();
        if !response.status().is_success() {
            return HttpStatusSnafu { status }.fail();
        }

        let content = response.text().await.context(HttpBodySnafu)?;
        Self::from_yaml(&content)
    }

    /// Parse YAML content into a validated Manifest.
    fn from_yaml(content: &str) -> Result<Self, Error> {
        let manifest: Manifest = serde_yaml::from_str(content).context(ParseYamlSnafu)?;
        manifest.validate()?;
        Ok(manifest)
    }

    fn validate(&self) -> Result<(), Error> {
        if self.version != 1 {
            return UnsupportedVersionSnafu {
                version: self.version,
            }
            .fail();
        }
        let mut key_inputs = HashSet::new();
        for (index, key) in self.keys.iter().enumerate() {
            let unique_key = (key.derive.key_type, key.derive.inputs.identity.clone());
            if !key_inputs.insert(unique_key) {
                return DuplicateKeySnafu {
                    index,
                    key_type: key.derive.key_type,
                    identity: key.derive.inputs.identity.clone(),
                }
                .fail();
            }

            if key.derive.version != "v1" {
                return UnsupportedDeriveVersionSnafu {
                    index,
                    version: key.derive.version.clone(),
                }
                .fail();
            }

            // Validate export array if present
            if let Some(ref export_array) = key.export {
                // Reject empty export arrays
                if export_array.is_empty() {
                    return EmptyExportArraySnafu { index }.fail();
                }

                // Validate each export in the array
                for (export_idx, export_spec) in export_array.iter().enumerate() {
                    if let ExportSpec::Command(cmd_export) = export_spec
                        && cmd_export.command.is_empty()
                    {
                        return EmptyCommandSnafu {
                            index,
                            export_index: export_idx,
                        }
                        .fail();
                    }
                }
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Plan extraction (display only, no I/O)
// ---------------------------------------------------------------------------

impl Manifest {
    /// Build a list of [`DerivePlanItem`]s for display purposes.
    pub fn to_plan_items(&self) -> Vec<DerivePlanItem> {
        self.keys
            .iter()
            .map(|key| DerivePlanItem {
                key_type: key.derive.key_type,
                identity: key.derive.inputs.identity.clone(),
                export_target: describe_export(key.export.as_ref()),
            })
            .collect()
    }
}

/// Human-readable description of an export target.
fn describe_export(export: Option<&ExportArray>) -> String {
    match export {
        Some(array) => {
            let targets: Vec<String> = array
                .iter()
                .map(|spec| match spec {
                    ExportSpec::File(f) => f.path.clone(),
                    ExportSpec::Command(c) => format!("command: {}", c.command.join(" ")),
                })
                .collect();
            targets.join(", ")
        }
        None => "stdout".to_owned(),
    }
}

/// Load a manifest from a file path or URL **without** executing it.
///
/// This is used before Passkey authorization so the page can display the
/// derive plan to the user.
pub(crate) async fn load_manifest(
    source: &str,
    headers: &[(&str, &str)],
) -> Result<Manifest, Error> {
    if is_url(source) {
        Manifest::load_url(source, headers).await
    } else {
        Manifest::load(Path::new(source))
    }
}

// ---------------------------------------------------------------------------
// Execute
// ---------------------------------------------------------------------------

/// Return `true` if `source` looks like an HTTP(S) URL.
fn is_url(source: &str) -> bool {
    source.starts_with("http://") || source.starts_with("https://")
}

/// Parse a raw `"Name: Value"` string into a `(name, value)` pair.
pub(crate) fn parse_header(raw: &str) -> Result<(&str, &str), Error> {
    let (name, value) = raw.split_once(':').ok_or_else(|| Error::InvalidHeader {
        raw: raw.to_owned(),
    })?;
    Ok((name.trim(), value.trim()))
}

/// Derive every declared key in a pre-loaded manifest.
pub(crate) fn execute_manifest(
    manifest: &Manifest,
    seed: &SecretSlice<u8>,
    force: bool,
) -> Result<(), Error> {
    for (index, key) in manifest.keys.iter().enumerate() {
        eprintln!(
            "[manifest] deriving keys[{index}] (type={}, identity={})",
            key.derive.key_type, key.derive.inputs.identity
        );

        let identity = &key.derive.inputs.identity;
        let derived = match key.derive.key_type {
            KeyType::Ssh => {
                ssh::derive_key_bytes(identity, seed).context(SshKeygenSnafu { index })?
            }
            KeyType::Gpg => {
                gpg::derive_key_bytes(identity, seed).context(GpgKeygenSnafu { index })?
            }
            KeyType::Bip39 => {
                bip39::derive_key_bytes(identity, seed).context(Bip39KeygenSnafu { index })?
            }
        };

        // Export to all configured targets, or stdout if none specified
        if let Some(ref export_array) = key.export {
            for (export_idx, export_spec) in export_array.iter().enumerate() {
                write_single_export(&derived, export_spec, index, export_idx, force)?;
            }
        } else {
            // No export spec — print primary data to stdout
            let primary_data = match &derived {
                DerivedKey::KeyPair { private_key, .. } => private_key.as_slice(),
                DerivedKey::Blob(data) => data.as_slice(),
            };
            print!("{}", String::from_utf8_lossy(primary_data));
        }
    }

    Ok(())
}

/// Write derived key data to a single export target.
fn write_single_export(
    derived: &DerivedKey,
    export: &ExportSpec,
    index: usize,
    export_index: usize,
    force: bool,
) -> Result<(), Error> {
    let (primary_data, public_data) = match derived {
        DerivedKey::KeyPair {
            private_key,
            public_key,
        } => (private_key.as_slice(), Some(public_key.as_slice())),
        DerivedKey::Blob(data) => (data.as_slice(), None),
    };

    match export {
        ExportSpec::Command(cmd_export) => {
            pipe_to_command(&cmd_export.command, primary_data, index, export_index)?;
        }
        ExportSpec::File(file_export) => {
            let file_path = expand_tilde(&file_export.path);

            // Determine whether the primary file needs writing.
            let primary_needs_write = if file_path.exists() {
                let existing = std::fs::read(&file_path).context(ReadExportFileSnafu {
                    index,
                    export_index,
                })?;
                if existing == primary_data {
                    false // content identical, skip
                } else if !force {
                    return OutputExistsSnafu {
                        index,
                        export_index,
                        path: file_path,
                    }
                    .fail();
                } else {
                    true // force overwrite
                }
            } else {
                true // file does not exist, write it
            };

            if primary_needs_write {
                std::fs::write(&file_path, primary_data).context(WriteExportFileSnafu {
                    index,
                    export_index,
                })?;
            }

            // Handle the .pub file independently.
            if let Some(pub_data) = public_data {
                let pub_path = file_path.with_extension("pub");
                let pub_needs_write = if pub_path.exists() {
                    let existing = std::fs::read(&pub_path).context(ReadExportFileSnafu {
                        index,
                        export_index,
                    })?;
                    if existing == pub_data {
                        false
                    } else if !force {
                        return OutputExistsSnafu {
                            index,
                            export_index,
                            path: pub_path,
                        }
                        .fail();
                    } else {
                        true
                    }
                } else {
                    true
                };

                if pub_needs_write {
                    std::fs::write(&pub_path, pub_data).context(WriteExportFileSnafu {
                        index,
                        export_index,
                    })?;
                }
            }

            #[cfg(unix)]
            if let Some(mode_str) = file_export.mode.as_deref()
                && primary_needs_write
            {
                apply_unix_mode(&file_path, mode_str);
            }
        }
    }

    Ok(())
}

/// Pipe data to a command via stdin.
fn pipe_to_command(
    cmd: &[String],
    data: &[u8],
    index: usize,
    export_index: usize,
) -> Result<(), Error> {
    // Expand ~ in path-like arguments so Command (no shell) receives absolute paths.
    // Only expand "~" or "~/..." (current user's home); skip "~user" (unsupported).
    let args: Vec<String> = cmd[1..]
        .iter()
        .map(|arg| {
            if arg == "~" || arg.starts_with("~/") {
                expand_tilde(arg).display().to_string()
            } else {
                arg.clone()
            }
        })
        .collect();

    let command_display = cmd.join(" ");

    let mut child = Command::new(&cmd[0])
        .args(&args)
        .stdin(Stdio::piped())
        .spawn()
        .context(CommandSpawnSnafu {
            index,
            export_index,
            command: &command_display,
        })?;

    child
        .stdin
        .take()
        .unwrap()
        .write_all(data)
        .context(CommandWriteSnafu {
            index,
            export_index,
            command: &command_display,
        })?;

    let status = child.wait().context(CommandSpawnSnafu {
        index,
        export_index,
        command: &command_display,
    })?;

    if !status.success() {
        return CommandFailedSnafu {
            index,
            export_index,
            command: command_display,
            status,
        }
        .fail();
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Expand a leading `~` to the user's home directory.
fn expand_tilde(path: &str) -> PathBuf {
    if let Some(mut rest) = path.strip_prefix("~")
        && let Some(home) = home::home_dir()
    {
        rest = rest.trim_start_matches('/');
        if rest.is_empty() {
            return home;
        }
        return home.join(rest);
    }
    PathBuf::from(path)
}

/// Parse an octal mode string (e.g. "0600", "600", "0o600") and apply it.
#[cfg(unix)]
fn apply_unix_mode(path: &Path, mode_str: &str) {
    use std::os::unix::fs::PermissionsExt;

    if let Some(mode) = parse_octal_mode(mode_str) {
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    }
}

#[cfg(unix)]
fn parse_octal_mode(s: &str) -> Option<u32> {
    let s = s.trim();
    let digits = s
        .strip_prefix("0o")
        .or_else(|| s.strip_prefix('0'))
        .unwrap_or(s);
    u32::from_str_radix(digits, 8).ok()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Helper: parse YAML string into Manifest and validate.
    fn parse_and_validate(yaml: &str) -> Result<Manifest, Error> {
        let manifest: Manifest = serde_yaml::from_str(yaml).context(ParseYamlSnafu)?;
        manifest.validate()?;
        Ok(manifest)
    }

    // -- valid manifests --------------------------------------------------

    #[test]
    fn valid_single_ssh_key() {
        let yaml = r#"
version: 1

keys:
  - derive:
      type: ssh
      version: v1
      inputs:
        identity: github.com
    export:
      - path: "~/.ssh/id_ed25519_github"
        mode: "0600"
"#;
        let m = parse_and_validate(yaml).unwrap();
        assert_eq!(m.version, 1);
        assert_eq!(m.keys.len(), 1);
        assert_eq!(m.keys[0].derive.key_type, KeyType::Ssh);
        assert_eq!(m.keys[0].derive.version, "v1");
        assert_eq!(m.keys[0].derive.inputs.identity, "github.com");

        let export_array = m.keys[0].export.as_ref().unwrap();
        assert_eq!(export_array.len(), 1);
        let exports: Vec<&ExportSpec> = export_array.iter().collect();
        match exports[0] {
            ExportSpec::File(f) => {
                assert_eq!(f.path, "~/.ssh/id_ed25519_github");
                assert_eq!(f.mode.as_deref(), Some("0600"));
            }
            _ => panic!("expected ExportSpec::File"),
        }
    }

    #[test]
    fn valid_multiple_key_types() {
        let yaml = r#"
version: 1

keys:
  - derive:
      type: ssh
      version: v1
      inputs:
        identity: gitlab.com
  - derive:
      type: gpg
      version: v1
      inputs:
        identity: user@example.com
  - derive:
      type: bip39
      version: v1
      inputs:
        identity: ethereum
"#;
        let m = parse_and_validate(yaml).unwrap();
        assert_eq!(m.keys.len(), 3);
        assert_eq!(m.keys[0].derive.key_type, KeyType::Ssh);
        assert_eq!(m.keys[1].derive.key_type, KeyType::Gpg);
        assert_eq!(m.keys[2].derive.key_type, KeyType::Bip39);
    }

    #[test]
    fn valid_export_optional() {
        let yaml = r#"
version: 1

keys:
  - derive:
      type: gpg
      version: v1
      inputs:
        identity: test@example.com
"#;
        let m = parse_and_validate(yaml).unwrap();
        assert!(m.keys[0].export.is_none());
    }

    #[test]
    fn valid_empty_keys() {
        let yaml = r#"
version: 1

keys: []
"#;
        let m = parse_and_validate(yaml).unwrap();
        assert!(m.keys.is_empty());
    }

    #[test]
    fn valid_username_workspace() {
        let yaml = r#"
version: 1
username: alice
workspace: company-a

keys:
  - derive:
      type: ssh
      version: v1
      inputs:
        identity: github.com
"#;
        let m = parse_and_validate(yaml).unwrap();
        assert_eq!(m.username.as_deref(), Some("alice"));
        assert_eq!(m.workspace.as_deref(), Some("company-a"));
    }

    // -- validation errors ------------------------------------------------

    #[test]
    fn reject_unsupported_version() {
        let yaml = r#"
version: 2

keys: []
"#;
        let err = parse_and_validate(yaml).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("Unsupported manifest version: 2"),
            "got: {msg}"
        );
    }

    #[test]
    fn reject_duplicate_derive_inputs() {
        let yaml = r#"
version: 1

keys:
  - derive:
      type: ssh
      version: v1
      inputs:
        identity: a.com
  - derive:
      type: ssh
      version: v1
      inputs:
        identity: a.com
"#;
        let err = parse_and_validate(yaml).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("Duplicate derive input"), "got: {msg}");
    }

    #[test]
    fn reject_unsupported_derive_type() {
        let yaml = r#"
version: 1

keys:
  - derive:
      type: rsa
      version: v1
      inputs:
        identity: example.com
"#;
        let err = parse_and_validate(yaml).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("parse manifest YAML"), "got: {msg}");
    }

    #[test]
    fn reject_unsupported_derive_version() {
        let yaml = r#"
version: 1

keys:
  - derive:
      type: ssh
      version: v2
      inputs:
        identity: example.com
"#;
        let err = parse_and_validate(yaml).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("unsupported derive version \"v2\""),
            "got: {msg}"
        );
    }

    // -- YAML parse errors ------------------------------------------------

    #[test]
    fn reject_missing_required_field() {
        let yaml = r#"
version: 1

keys:
  - derive:
      type: ssh
      version: v1
"#;
        let err = parse_and_validate(yaml).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("parse manifest YAML"), "got: {msg}");
    }

    #[test]
    fn reject_malformed_yaml() {
        let yaml = "{{not yaml at all";
        let err = parse_and_validate(yaml).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("parse manifest YAML"), "got: {msg}");
    }

    // -- export command parsing -------------------------------------------

    #[test]
    fn valid_export_command() {
        let yaml = r#"
version: 1

keys:
  - derive:
      type: gpg
      version: v1
      inputs:
        identity: user@example.com
    export:
      - command: ["gpg", "--import", "--batch"]
"#;
        let m = parse_and_validate(yaml).unwrap();
        let export_array = m.keys[0].export.as_ref().unwrap();
        assert_eq!(export_array.len(), 1);
        let exports: Vec<&ExportSpec> = export_array.iter().collect();
        match exports[0] {
            ExportSpec::Command(cmd) => {
                assert_eq!(cmd.command, ["gpg", "--import", "--batch"]);
            }
            _ => panic!("expected ExportSpec::Command"),
        }
    }

    #[test]
    fn valid_export_command_single_element() {
        let yaml = r#"
version: 1

keys:
  - derive:
      type: gpg
      version: v1
      inputs:
        identity: test@example.com
    export:
      - command: ["gpg"]
"#;
        let m = parse_and_validate(yaml).unwrap();
        let export_array = m.keys[0].export.as_ref().unwrap();
        assert_eq!(export_array.len(), 1);
        let exports: Vec<&ExportSpec> = export_array.iter().collect();
        match exports[0] {
            ExportSpec::Command(cmd) => assert_eq!(cmd.command, ["gpg"]),
            _ => panic!("expected ExportSpec::Command"),
        }
    }

    #[test]
    fn reject_export_command_and_path() {
        let yaml = r#"
version: 1

keys:
  - derive:
      type: ssh
      version: v1
      inputs:
        identity: example.com
    export:
      - path: "~/.ssh/id_ed25519"
        command: ["gpg", "--import"]
"#;
        let err = parse_and_validate(yaml).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("parse manifest YAML"), "got: {msg}");
    }

    #[test]
    fn reject_empty_command() {
        let yaml = r#"
version: 1

keys:
  - derive:
      type: gpg
      version: v1
      inputs:
        identity: test@example.com
    export:
      - command: []
"#;
        let err = parse_and_validate(yaml).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("must not be empty"), "got: {msg}");
    }

    #[test]
    fn valid_mixed_export_types() {
        let yaml = r#"
version: 1

keys:
  - derive:
      type: ssh
      version: v1
      inputs:
        identity: github.com
    export:
      - path: "~/.ssh/id_ed25519_github"
        mode: "0600"
  - derive:
      type: gpg
      version: v1
      inputs:
        identity: user@example.com
    export:
      - command: ["gpg", "--import", "--batch"]
  - derive:
      type: bip39
      version: v1
      inputs:
        identity: ethereum
"#;
        let m = parse_and_validate(yaml).unwrap();
        assert_eq!(m.keys.len(), 3);

        // SSH uses path
        let ssh_exports: Vec<&ExportSpec> = m.keys[0].export.as_ref().unwrap().iter().collect();
        assert!(matches!(ssh_exports[0], ExportSpec::File(_)));

        // GPG uses command
        let gpg_exports: Vec<&ExportSpec> = m.keys[1].export.as_ref().unwrap().iter().collect();
        assert!(matches!(gpg_exports[0], ExportSpec::Command(_)));

        // BIP39 has no export
        assert!(m.keys[2].export.is_none());
    }

    // -- expand_tilde -----------------------------------------------------

    #[test]
    fn expand_tilde_with_home_prefix() {
        let result = expand_tilde("~/foo/bar");
        let home = home::home_dir().unwrap();
        assert_eq!(result, home.join("foo/bar"));
    }

    #[test]
    fn expand_tilde_absolute_path_unchanged() {
        let result = expand_tilde("/etc/config");
        assert_eq!(result, PathBuf::from("/etc/config"));
    }

    #[test]
    fn expand_tilde_relative_path_unchanged() {
        let result = expand_tilde("relative/path");
        assert_eq!(result, PathBuf::from("relative/path"));
    }

    #[test]
    fn expand_tilde_bare_tilde() {
        // Bare "~" expands to the home directory (consistent with shell behavior).
        let result = expand_tilde("~");
        let home = home::home_dir().unwrap();
        assert_eq!(result, home);
    }

    // -- parse_octal_mode -------------------------------------------------

    #[cfg(unix)]
    mod unix_mode_tests {
        use super::*;

        #[test]
        fn parse_c_style_octal() {
            assert_eq!(parse_octal_mode("0600"), Some(0o600));
        }

        #[test]
        fn parse_rust_style_octal() {
            assert_eq!(parse_octal_mode("0o600"), Some(0o600));
        }

        #[test]
        fn parse_bare_digits() {
            assert_eq!(parse_octal_mode("600"), Some(0o600));
        }

        #[test]
        fn parse_0755() {
            assert_eq!(parse_octal_mode("0755"), Some(0o755));
        }

        #[test]
        fn parse_0000() {
            assert_eq!(parse_octal_mode("0000"), Some(0));
        }

        #[test]
        fn parse_with_whitespace() {
            assert_eq!(parse_octal_mode("  0644  "), Some(0o644));
        }

        #[test]
        fn parse_invalid_returns_none() {
            assert_eq!(parse_octal_mode("xyz"), None);
        }
    }

    // -- ExportArray tests (multi-target export) -----------------------------

    #[test]
    fn parse_array_single_element() {
        let yaml = r#"
version: 1

keys:
  - derive:
      type: ssh
      version: v1
      inputs:
        identity: github.com
    export:
      - path: "~/.ssh/id_ed25519_github"
"#;
        let m = parse_and_validate(yaml).unwrap();
        assert_eq!(m.keys.len(), 1);
        let export_array = m.keys[0].export.as_ref().unwrap();
        assert_eq!(export_array.len(), 1);
    }

    #[test]
    fn parse_array_multiple_files() {
        let yaml = r#"
version: 1

keys:
  - derive:
      type: ssh
      version: v1
      inputs:
        identity: github.com
    export:
      - path: "~/.ssh/id_primary"
      - path: "~/.ssh/id_backup"
        mode: "0600"
"#;
        let m = parse_and_validate(yaml).unwrap();
        let export_array = m.keys[0].export.as_ref().unwrap();
        assert_eq!(export_array.len(), 2);

        let exports: Vec<&ExportSpec> = export_array.iter().collect();
        match exports[0] {
            ExportSpec::File(f) => assert_eq!(f.path, "~/.ssh/id_primary"),
            _ => panic!("expected file export"),
        }
        match exports[1] {
            ExportSpec::File(f) => {
                assert_eq!(f.path, "~/.ssh/id_backup");
                assert_eq!(f.mode.as_deref(), Some("0600"));
            }
            _ => panic!("expected file export"),
        }
    }

    #[test]
    fn parse_array_multiple_commands() {
        let yaml = r#"
version: 1

keys:
  - derive:
      type: gpg
      version: v1
      inputs:
        identity: test@example.com
    export:
      - command: ["gpg", "--import", "--batch"]
      - command: ["cat"]
"#;
        let m = parse_and_validate(yaml).unwrap();
        let export_array = m.keys[0].export.as_ref().unwrap();
        assert_eq!(export_array.len(), 2);
    }

    #[test]
    fn parse_array_mixed_file_and_command() {
        let yaml = r#"
version: 1

keys:
  - derive:
      type: gpg
      version: v1
      inputs:
        identity: test@example.com
    export:
      - path: "/tmp/gpg_backup.key"
      - command: ["gpg", "--import", "--batch"]
"#;
        let m = parse_and_validate(yaml).unwrap();
        let export_array = m.keys[0].export.as_ref().unwrap();
        assert_eq!(export_array.len(), 2);

        let exports: Vec<&ExportSpec> = export_array.iter().collect();
        assert!(matches!(exports[0], ExportSpec::File(_)));
        assert!(matches!(exports[1], ExportSpec::Command(_)));
    }

    #[test]
    fn reject_empty_export_array() {
        let yaml = r#"
version: 1

keys:
  - derive:
      type: ssh
      version: v1
      inputs:
        identity: test.com
    export: []
"#;
        let err = parse_and_validate(yaml).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("must not be empty"), "got: {msg}");
    }

    #[test]
    fn reject_empty_command_in_array() {
        let yaml = r#"
version: 1

keys:
  - derive:
      type: gpg
      version: v1
      inputs:
        identity: test@example.com
    export:
      - command: ["gpg", "--import"]
      - command: []
"#;
        let err = parse_and_validate(yaml).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("must not be empty") && msg.contains("export[1]"),
            "got: {msg}"
        );
    }

    #[test]
    fn describe_export_array_single() {
        let yaml = r#"
version: 1

keys:
  - derive:
      type: ssh
      version: v1
      inputs:
        identity: github.com
    export:
      - path: "~/.ssh/id_ed25519"
"#;
        let m = parse_and_validate(yaml).unwrap();
        let plan = m.to_plan_items();
        assert_eq!(plan[0].export_target, "~/.ssh/id_ed25519");
    }

    #[test]
    fn describe_export_array_multiple() {
        let yaml = r#"
version: 1

keys:
  - derive:
      type: ssh
      version: v1
      inputs:
        identity: github.com
    export:
      - path: "~/.ssh/id_primary"
      - path: "~/.ssh/id_backup"
      - command: ["cat"]
"#;
        let m = parse_and_validate(yaml).unwrap();
        let plan = m.to_plan_items();
        assert_eq!(
            plan[0].export_target,
            "~/.ssh/id_primary, ~/.ssh/id_backup, command: cat"
        );
    }

    #[test]
    fn describe_export_none_still_stdout() {
        let yaml = r#"
version: 1

keys:
  - derive:
      type: gpg
      version: v1
      inputs:
        identity: test@example.com
"#;
        let m = parse_and_validate(yaml).unwrap();
        let plan = m.to_plan_items();
        assert_eq!(plan[0].export_target, "stdout");
    }
}
