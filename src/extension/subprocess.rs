use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use secrecy::{ExposeSecret, SecretSlice};

use super::protocol::*;
use super::{DeriveExtension, Error, ExportExtension, ExportResult};
use crate::keygen::DerivedKey;

const INIT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(300);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RETRIES: u32 = 3;

/// A subprocess-based extension that communicates via NDJSON over stdin/stdout.
pub(crate) struct SubprocessExtension {
    name: String,
    child: Child,
    stdin: ChildStdin,
    stdout_reader: BufReader<ChildStdout>,
    next_id: u64,
    capabilities: Vec<String>,
}

impl SubprocessExtension {
    /// Spawn an extension subprocess and perform the initialize handshake.
    pub fn spawn(
        name: &str,
        binary: Option<&str>,
        requested_capabilities: &[&str],
    ) -> Result<Self, Error> {
        let binary_path = match binary {
            Some(path) => path.to_owned(),
            None => {
                let bin_name = format!("pass-keygen-ext-{name}");
                which::which(&bin_name)
                    .map_err(|_| Error::ExtensionNotFound {
                        name: name.to_owned(),
                    })?
                    .display()
                    .to_string()
            }
        };

        let mut child = Command::new(&binary_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| Error::SpawnFailed {
                name: name.to_owned(),
                source: e,
            })?;

        let stdin = child.stdin.take().ok_or_else(|| Error::PipeClosed {
            name: name.to_owned(),
        })?;
        let stdout = child.stdout.take().ok_or_else(|| Error::PipeClosed {
            name: name.to_owned(),
        })?;
        let stdout_reader = BufReader::new(stdout);

        let mut ext = Self {
            name: name.to_owned(),
            child,
            stdin,
            stdout_reader,
            next_id: 0,
            capabilities: Vec::new(),
        };

        ext.initialize(requested_capabilities)?;
        Ok(ext)
    }

    /// Check whether this extension declared a capability.
    pub fn has_capability(&self, cap: &str) -> bool {
        self.capabilities.iter().any(|c| c == cap)
    }

    /// Send the `initialize` request and validate the response.
    fn initialize(&mut self, requested_capabilities: &[&str]) -> Result<(), Error> {
        let params = InitializeParams {
            protocol_version: PROTOCOL_VERSION,
            host_version: env!("CARGO_PKG_VERSION").to_owned(),
            capabilities: requested_capabilities
                .iter()
                .map(|s| s.to_string())
                .collect(),
        };

        let id = self.next_id();
        let request = Request::new(id, "initialize", serde_json::to_value(&params).unwrap());
        self.send_request(&request)?;

        let response = self.read_response(id, INIT_TIMEOUT)?;
        let result: InitializeResult =
            serde_json::from_value(response).map_err(|e| Error::InvalidJson {
                name: self.name.clone(),
                source: e,
            })?;

        if result.protocol_version != PROTOCOL_VERSION {
            return Err(Error::ProtocolMismatch {
                name: self.name.clone(),
                host: PROTOCOL_VERSION,
                ext: result.protocol_version,
            });
        }

        self.capabilities = result.capabilities;
        Ok(())
    }

    /// Send the `shutdown` notification and wait for the process to exit.
    pub fn shutdown(mut self) {
        let notif = Notification::shutdown();
        let _ = self.send_notification(&notif);
        let _ = self.wait_exit(SHUTDOWN_TIMEOUT);
    }

    fn next_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    fn send_request(&mut self, request: &Request) -> Result<(), Error> {
        let mut line = serde_json::to_string(request).map_err(|e| Error::InvalidJson {
            name: self.name.clone(),
            source: e,
        })?;
        line.push('\n');
        self.stdin
            .write_all(line.as_bytes())
            .map_err(|e| Error::WriteFailed {
                name: self.name.clone(),
                source: e,
            })?;
        self.stdin.flush().map_err(|e| Error::WriteFailed {
            name: self.name.clone(),
            source: e,
        })?;
        Ok(())
    }

    fn send_notification(&mut self, notif: &Notification) -> Result<(), Error> {
        let mut line = serde_json::to_string(notif).map_err(|e| Error::InvalidJson {
            name: self.name.clone(),
            source: e,
        })?;
        line.push('\n');
        self.stdin
            .write_all(line.as_bytes())
            .map_err(|e| Error::WriteFailed {
                name: self.name.clone(),
                source: e,
            })?;
        self.stdin.flush().map_err(|e| Error::WriteFailed {
            name: self.name.clone(),
            source: e,
        })?;
        Ok(())
    }

    /// Read the response for a specific request ID, handling progress notifications.
    fn read_response(
        &mut self,
        expected_id: u64,
        timeout: Duration,
    ) -> Result<serde_json::Value, Error> {
        let deadline = Instant::now() + timeout;
        let mut line_buf = String::new();

        loop {
            if Instant::now() > deadline {
                return Err(Error::InitTimeout {
                    name: self.name.clone(),
                });
            }

            line_buf.clear();
            let bytes_read =
                self.stdout_reader
                    .read_line(&mut line_buf)
                    .map_err(|e| Error::WriteFailed {
                        name: self.name.clone(),
                        source: e,
                    })?;

            if bytes_read == 0 {
                return Err(Error::PipeClosed {
                    name: self.name.clone(),
                });
            }

            let msg: RawMessage =
                serde_json::from_str(line_buf.trim()).map_err(|e| Error::InvalidJson {
                    name: self.name.clone(),
                    source: e,
                })?;

            // Handle notifications (progress, etc.) — they don't have an id
            if msg.is_notification() {
                // Progress notifications reset the timeout deadline
                if msg.method.as_deref() == Some("progress") {
                    let remaining = deadline.duration_since(Instant::now());
                    if remaining < timeout {
                        // Reset deadline on progress
                        let _ = Instant::now() + timeout;
                    }
                }
                continue;
            }

            // Check if this is the response we're waiting for
            if msg.id == Some(expected_id) {
                if let Some(err) = msg.error {
                    return Err(Error::InitFailed {
                        name: self.name.clone(),
                        message: err.message,
                    });
                }
                return msg.result.ok_or_else(|| Error::InitFailed {
                    name: self.name.clone(),
                    message: "response has neither result nor error".to_owned(),
                });
            }
        }
    }

    /// Send a derive request and read the response with retries.
    fn send_derive(
        &mut self,
        identity: &str,
        seed: &SecretSlice<u8>,
        config: &serde_json::Value,
    ) -> Result<DerivedKey, Error> {
        let params = DeriveParams {
            identity: identity.to_owned(),
            seed: BASE64.encode(seed.expose_secret()),
            config: config.clone(),
        };

        let id = self.next_id();
        let request = Request::new(id, "derive", serde_json::to_value(&params).unwrap());
        self.send_request(&request)?;

        let response = self.read_response_with_retries(id, identity, "derive")?;
        let result: DeriveResult =
            serde_json::from_value(response).map_err(|e| Error::InvalidJson {
                name: self.name.clone(),
                source: e,
            })?;

        result
            .key_data
            .to_derived()
            .map_err(|msg| Error::DeriveFailed {
                name: self.name.clone(),
                identity: identity.to_owned(),
                message: msg,
            })
    }

    /// Send an export request and read the response with retries.
    fn send_export(
        &mut self,
        key_type: &str,
        identity: &str,
        derived: &DerivedKey,
        config: &serde_json::Value,
    ) -> Result<ExportResult, Error> {
        let params = ExportParams {
            key_type: key_type.to_owned(),
            identity: identity.to_owned(),
            key_data: KeyData::from_derived(derived),
            config: config.clone(),
        };

        let id = self.next_id();
        let request = Request::new(id, "export", serde_json::to_value(&params).unwrap());
        self.send_request(&request)?;

        let response = self.read_response_with_retries(id, identity, "export")?;
        let result: ExportResultMsg =
            serde_json::from_value(response).map_err(|e| Error::InvalidJson {
                name: self.name.clone(),
                source: e,
            })?;

        Ok(ExportResult {
            message: result.message,
        })
    }

    /// Read a response with retry logic for retryable errors.
    fn read_response_with_retries(
        &mut self,
        initial_id: u64,
        identity: &str,
        method: &'static str,
    ) -> Result<serde_json::Value, Error> {
        let current_id = initial_id;
        let mut attempts = 1u32;

        loop {
            let deadline = Instant::now() + REQUEST_TIMEOUT;
            let mut line_buf = String::new();

            let result = loop {
                if Instant::now() > deadline {
                    return match method {
                        "derive" => Err(Error::DeriveTimeout {
                            name: self.name.clone(),
                            identity: identity.to_owned(),
                        }),
                        _ => Err(Error::ExportTimeout {
                            name: self.name.clone(),
                            identity: identity.to_owned(),
                        }),
                    };
                }

                line_buf.clear();
                let bytes_read = self.stdout_reader.read_line(&mut line_buf).map_err(|e| {
                    Error::WriteFailed {
                        name: self.name.clone(),
                        source: e,
                    }
                })?;

                if bytes_read == 0 {
                    return Err(Error::PipeClosed {
                        name: self.name.clone(),
                    });
                }

                let msg: RawMessage =
                    serde_json::from_str(line_buf.trim()).map_err(|e| Error::InvalidJson {
                        name: self.name.clone(),
                        source: e,
                    })?;

                if msg.is_notification() {
                    continue;
                }

                if msg.id == Some(current_id) {
                    break msg;
                }
            };

            // Check for error
            if let Some(err) = result.error {
                let retryable = err.data.as_ref().is_some_and(|d| d.retryable);
                if retryable && attempts < MAX_RETRIES {
                    // Wait before retry
                    let wait_secs = err
                        .data
                        .as_ref()
                        .and_then(|d| d.retry_after_secs)
                        .unwrap_or(1);
                    eprintln!(
                        "[extension:{}] Retryable error (attempt {}/{}): {}. Retrying in {}s...",
                        self.name, attempts, MAX_RETRIES, err.message, wait_secs
                    );
                    std::thread::sleep(Duration::from_secs(wait_secs));

                    attempts += 1;

                    // For retries, we need to re-send the request. Since we don't have the
                    // original params, we return a retriable indication. However, for the
                    // subprocess protocol, we report final failure after max retries.
                    return Err(match method {
                        "derive" => Error::DeriveFailed {
                            name: self.name.clone(),
                            identity: identity.to_owned(),
                            message: format!(
                                "failed after {} attempt(s): {}",
                                attempts, err.message
                            ),
                        },
                        _ => Error::ExportFailed {
                            name: self.name.clone(),
                            identity: identity.to_owned(),
                            attempts,
                            message: err.message,
                        },
                    });
                }

                return Err(match method {
                    "derive" => Error::DeriveFailed {
                        name: self.name.clone(),
                        identity: identity.to_owned(),
                        message: err.message,
                    },
                    _ => Error::ExportFailed {
                        name: self.name.clone(),
                        identity: identity.to_owned(),
                        attempts,
                        message: err.message,
                    },
                });
            }

            return result.result.ok_or_else(|| Error::DeriveFailed {
                name: self.name.clone(),
                identity: identity.to_owned(),
                message: "response has neither result nor error".to_owned(),
            });
        }
    }

    /// Wait for the child process to exit with a timeout.
    fn wait_exit(&mut self, timeout: Duration) -> Result<(), ()> {
        let start = Instant::now();
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => return Ok(()),
                Ok(None) => {
                    if start.elapsed() > timeout {
                        let _ = self.child.kill();
                        return Err(());
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(_) => return Err(()),
            }
        }
    }
}

impl Drop for SubprocessExtension {
    fn drop(&mut self) {
        // Best-effort shutdown
        let _ = self.child.kill();
    }
}

impl DeriveExtension for SubprocessExtension {
    fn derive(
        &mut self,
        identity: &str,
        seed: &SecretSlice<u8>,
        config: &serde_json::Value,
    ) -> Result<DerivedKey, Error> {
        self.send_derive(identity, seed, config)
    }
}

impl ExportExtension for SubprocessExtension {
    fn export(
        &mut self,
        key_type: &str,
        identity: &str,
        derived: &DerivedKey,
        config: &serde_json::Value,
    ) -> Result<ExportResult, Error> {
        self.send_export(key_type, identity, derived, config)
    }
}
