use std::path::{Path, PathBuf};

use super::{Error, ExportExtension, ExportResult};
use crate::keygen::DerivedKey;

pub(crate) struct FileExtension {
    pub force: bool,
}

impl ExportExtension for FileExtension {
    fn export(
        &mut self,
        _key_type: &str,
        _identity: &str,
        derived: &DerivedKey,
        config: &serde_json::Value,
    ) -> Result<ExportResult, Error> {
        let path_str = config["path"].as_str().ok_or_else(|| Error::FileExport {
            message: "missing 'path' in file export config".to_owned(),
        })?;

        let mode = config["mode"].as_str();
        let force = config["force"].as_bool().unwrap_or(self.force);

        let (primary_data, public_data) = match derived {
            DerivedKey::KeyPair {
                private_key,
                public_key,
            } => (private_key.as_slice(), Some(public_key.as_slice())),
            DerivedKey::Blob(data) => (data.as_slice(), None),
        };

        let file_path = expand_tilde(path_str);

        // Determine whether the primary file needs writing.
        let primary_needs_write = if file_path.exists() {
            let existing = std::fs::read(&file_path).map_err(|e| Error::FileExport {
                message: format!("failed to read existing file {}: {e}", file_path.display()),
            })?;
            if existing == primary_data {
                false
            } else if !force {
                return Err(Error::FileExport {
                    message: format!(
                        "{} already exists, use --force to overwrite",
                        file_path.display()
                    ),
                });
            } else {
                true
            }
        } else {
            true
        };

        if primary_needs_write {
            std::fs::write(&file_path, primary_data).map_err(|e| Error::FileExport {
                message: format!("failed to write {}: {e}", file_path.display()),
            })?;
        }

        // Handle the .pub file independently.
        if let Some(pub_data) = public_data {
            let pub_path = file_path.with_extension("pub");
            let pub_needs_write = if pub_path.exists() {
                let existing = std::fs::read(&pub_path).map_err(|e| Error::FileExport {
                    message: format!("failed to read existing file {}: {e}", pub_path.display()),
                })?;
                if existing == pub_data {
                    false
                } else if !force {
                    return Err(Error::FileExport {
                        message: format!(
                            "{} already exists, use --force to overwrite",
                            pub_path.display()
                        ),
                    });
                } else {
                    true
                }
            } else {
                true
            };

            if pub_needs_write {
                std::fs::write(&pub_path, pub_data).map_err(|e| Error::FileExport {
                    message: format!("failed to write {}: {e}", pub_path.display()),
                })?;
            }
        }

        #[cfg(unix)]
        if let Some(mode_str) = mode {
            if primary_needs_write {
                apply_unix_mode(&file_path, mode_str);
            }
        }

        Ok(ExportResult { message: None })
    }
}

// ---------------------------------------------------------------------------
// Helpers (moved from manifest.rs)
// ---------------------------------------------------------------------------

/// Expand a leading `~` to the user's home directory.
pub(crate) fn expand_tilde(path: &str) -> PathBuf {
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
pub(crate) fn parse_octal_mode(s: &str) -> Option<u32> {
    let s = s.trim();
    let digits = s
        .strip_prefix("0o")
        .or_else(|| s.strip_prefix('0'))
        .unwrap_or(s);
    u32::from_str_radix(digits, 8).ok()
}
