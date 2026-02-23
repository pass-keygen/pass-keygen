use std::io::Write;
use std::process::{Command, Stdio};

use super::builtin_file::expand_tilde;
use super::{Error, ExportExtension, ExportResult};
use crate::keygen::DerivedKey;

pub(crate) struct CommandExtension;

impl ExportExtension for CommandExtension {
    fn export(
        &mut self,
        _key_type: &str,
        _identity: &str,
        derived: &DerivedKey,
        config: &serde_json::Value,
    ) -> Result<ExportResult, Error> {
        let command: Vec<String> = config["command"]
            .as_array()
            .ok_or_else(|| Error::CommandExport {
                message: "missing 'command' array in command export config".to_owned(),
            })?
            .iter()
            .map(|v| {
                v.as_str()
                    .map(|s| s.to_owned())
                    .ok_or_else(|| Error::CommandExport {
                        message: "command array elements must be strings".to_owned(),
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;

        if command.is_empty() {
            return Err(Error::CommandExport {
                message: "command must not be empty".to_owned(),
            });
        }

        let primary_data = match derived {
            DerivedKey::KeyPair { private_key, .. } => private_key.as_slice(),
            DerivedKey::Blob(data) => data.as_slice(),
        };

        pipe_to_command(&command, primary_data)
    }
}

/// Pipe data to a command via stdin.
fn pipe_to_command(cmd: &[String], data: &[u8]) -> Result<ExportResult, Error> {
    // Expand ~ in path-like arguments so Command (no shell) receives absolute paths.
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
        .map_err(|e| Error::CommandExport {
            message: format!("failed to run command `{command_display}`: {e}"),
        })?;

    child
        .stdin
        .take()
        .unwrap()
        .write_all(data)
        .map_err(|e| Error::CommandExport {
            message: format!("failed to write to command `{command_display}` stdin: {e}"),
        })?;

    let status = child.wait().map_err(|e| Error::CommandExport {
        message: format!("failed to wait for command `{command_display}`: {e}"),
    })?;

    if !status.success() {
        return Err(Error::CommandExport {
            message: format!("command `{command_display}` exited with {status}"),
        });
    }

    Ok(ExportResult { message: None })
}
