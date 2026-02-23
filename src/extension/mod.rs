use std::collections::HashMap;

use snafu::Snafu;

use crate::keygen::DerivedKey;

pub(crate) mod builtin_bip39;
pub(crate) mod builtin_command;
pub(crate) mod builtin_file;
pub(crate) mod builtin_gpg;
pub(crate) mod builtin_ssh;
pub(crate) mod protocol;
pub(crate) mod subprocess;

// ---------------------------------------------------------------------------
// Error
// ---------------------------------------------------------------------------

#[derive(Debug, Snafu)]
pub(crate) enum Error {
    #[snafu(display("Extension \"{name}\" not found in PATH"))]
    ExtensionNotFound { name: String },

    #[snafu(display("Failed to spawn extension \"{name}\": {source}"))]
    SpawnFailed {
        name: String,
        source: std::io::Error,
    },

    #[snafu(display("Extension \"{name}\": initialize timed out"))]
    InitTimeout { name: String },

    #[snafu(display("Extension \"{name}\": initialization failed: {message}"))]
    InitFailed { name: String, message: String },

    #[snafu(display(
        "Extension \"{name}\": protocol version mismatch (host={host}, extension={ext})"
    ))]
    ProtocolMismatch { name: String, host: u64, ext: u64 },

    #[snafu(display("Extension \"{name}\": export timed out for identity \"{identity}\""))]
    ExportTimeout { name: String, identity: String },

    #[snafu(display(
        "Extension \"{name}\": export failed for identity \"{identity}\" after {attempts} attempt(s): {message}"
    ))]
    ExportFailed {
        name: String,
        identity: String,
        attempts: u32,
        message: String,
    },

    #[snafu(display("Extension \"{name}\": derive failed for identity \"{identity}\": {message}"))]
    DeriveFailed {
        name: String,
        identity: String,
        message: String,
    },

    #[snafu(display("Extension \"{name}\": derive timed out for identity \"{identity}\""))]
    DeriveTimeout { name: String, identity: String },

    #[snafu(display("Extension \"{name}\": invalid JSON: {source}"))]
    InvalidJson {
        name: String,
        source: serde_json::Error,
    },

    #[snafu(display("Extension \"{name}\": pipe closed unexpectedly"))]
    PipeClosed { name: String },

    #[snafu(display("Extension \"{name}\": failed to write to stdin: {source}"))]
    WriteFailed {
        name: String,
        source: std::io::Error,
    },

    #[snafu(display("Extension \"{name}\": capability \"{capability}\" not supported"))]
    CapabilityNotSupported { name: String, capability: String },

    #[snafu(display("Built-in derive extension error: {source}"))]
    SshDerive { source: crate::keygen::ssh::Error },

    #[snafu(display("Built-in derive extension error: {source}"))]
    GpgDerive { source: crate::keygen::gpg::Error },

    #[snafu(display("Built-in derive extension error: {source}"))]
    Bip39Derive { source: crate::keygen::bip39::Error },

    #[snafu(display("File export error: {message}"))]
    FileExport { message: String },

    #[snafu(display("Command export error: {message}"))]
    CommandExport { message: String },
}

// ---------------------------------------------------------------------------
// Export result
// ---------------------------------------------------------------------------

/// Result returned from a successful export operation.
#[derive(Debug)]
pub(crate) struct ExportResult {
    #[allow(dead_code)]
    pub message: Option<String>,
}

// ---------------------------------------------------------------------------
// Traits
// ---------------------------------------------------------------------------

/// Algorithm extension — derives key material from a seed.
pub(crate) trait DeriveExtension {
    fn derive(
        &mut self,
        identity: &str,
        seed: &secrecy::SecretSlice<u8>,
        config: &serde_json::Value,
    ) -> Result<DerivedKey, Error>;
}

/// Export extension — exports derived key material to a target.
pub(crate) trait ExportExtension {
    fn export(
        &mut self,
        key_type: &str,
        identity: &str,
        derived: &DerivedKey,
        config: &serde_json::Value,
    ) -> Result<ExportResult, Error>;
}

// ---------------------------------------------------------------------------
// Extension Registry
// ---------------------------------------------------------------------------

/// Manages all extensions — built-in and external.
pub(crate) struct ExtensionRegistry {
    derive_extensions: HashMap<String, Box<dyn DeriveExtension>>,
    export_extensions: HashMap<String, Box<dyn ExportExtension>>,
    subprocesses: HashMap<String, subprocess::SubprocessExtension>,
}

impl ExtensionRegistry {
    /// Create a new registry with built-in extensions pre-registered.
    pub fn new(force: bool) -> Self {
        let mut derive_extensions: HashMap<String, Box<dyn DeriveExtension>> = HashMap::new();
        derive_extensions.insert("ssh".to_owned(), Box::new(builtin_ssh::SshExtension));
        derive_extensions.insert("gpg".to_owned(), Box::new(builtin_gpg::GpgExtension));
        derive_extensions.insert("bip39".to_owned(), Box::new(builtin_bip39::Bip39Extension));

        let mut export_extensions: HashMap<String, Box<dyn ExportExtension>> = HashMap::new();
        export_extensions.insert(
            "file".to_owned(),
            Box::new(builtin_file::FileExtension { force }),
        );
        export_extensions.insert(
            "command".to_owned(),
            Box::new(builtin_command::CommandExtension),
        );

        Self {
            derive_extensions,
            export_extensions,
            subprocesses: HashMap::new(),
        }
    }

    /// Get a derive extension by name.
    /// Built-in: returns in-process impl. Unknown: spawns subprocess.
    pub fn get_derive(
        &mut self,
        name: &str,
        binary: Option<&str>,
    ) -> Result<&mut dyn DeriveExtension, Error> {
        // Check if already registered (built-in or previously spawned subprocess)
        if self.derive_extensions.contains_key(name) {
            return Ok(self.derive_extensions.get_mut(name).unwrap().as_mut());
        }

        // Check if subprocess already spawned with derive capability
        if self.subprocesses.contains_key(name) {
            let sub = self.subprocesses.get(name).unwrap();
            if !sub.has_capability("derive") {
                return Err(Error::CapabilityNotSupported {
                    name: name.to_owned(),
                    capability: "derive".to_owned(),
                });
            }
            // Move to derive_extensions for borrowing convenience
            let sub = self.subprocesses.remove(name).unwrap();
            self.derive_extensions
                .insert(name.to_owned(), Box::new(sub));
            return Ok(self.derive_extensions.get_mut(name).unwrap().as_mut());
        }

        // Spawn new subprocess extension
        let sub = subprocess::SubprocessExtension::spawn(name, binary, &["derive"])?;
        if !sub.has_capability("derive") {
            return Err(Error::CapabilityNotSupported {
                name: name.to_owned(),
                capability: "derive".to_owned(),
            });
        }
        self.derive_extensions
            .insert(name.to_owned(), Box::new(sub));
        Ok(self.derive_extensions.get_mut(name).unwrap().as_mut())
    }

    /// Get an export extension by name.
    /// "file"/"command": built-in. Unknown: spawns subprocess.
    pub fn get_export(
        &mut self,
        name: &str,
        binary: Option<&str>,
    ) -> Result<&mut dyn ExportExtension, Error> {
        // Check if already registered
        if self.export_extensions.contains_key(name) {
            return Ok(self.export_extensions.get_mut(name).unwrap().as_mut());
        }

        // Check if subprocess already spawned with export capability
        if self.subprocesses.contains_key(name) {
            let sub = self.subprocesses.get(name).unwrap();
            if !sub.has_capability("export") {
                return Err(Error::CapabilityNotSupported {
                    name: name.to_owned(),
                    capability: "export".to_owned(),
                });
            }
            let sub = self.subprocesses.remove(name).unwrap();
            self.export_extensions
                .insert(name.to_owned(), Box::new(sub));
            return Ok(self.export_extensions.get_mut(name).unwrap().as_mut());
        }

        // Spawn new subprocess extension
        let sub = subprocess::SubprocessExtension::spawn(name, binary, &["export"])?;
        if !sub.has_capability("export") {
            return Err(Error::CapabilityNotSupported {
                name: name.to_owned(),
                capability: "export".to_owned(),
            });
        }
        self.export_extensions
            .insert(name.to_owned(), Box::new(sub));
        Ok(self.export_extensions.get_mut(name).unwrap().as_mut())
    }

    /// Shutdown all subprocess extensions gracefully.
    pub fn shutdown_all(&mut self) {
        // Collect all SubprocessExtensions from derive/export maps and subprocess map
        // We need to send shutdown to each one. Since SubprocessExtension could be
        // in any of the three maps, we iterate through subprocesses map directly.
        for (_, sub) in self.subprocesses.drain() {
            sub.shutdown();
        }

        // For derive/export extensions, we can't easily downcast. The subprocess
        // extensions in these maps will be dropped, which kills the child process.
        // The SubprocessExtension::drop will handle cleanup.
        self.derive_extensions.clear();
        self.export_extensions.clear();
    }
}
