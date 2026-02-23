use secrecy::SecretSlice;
use snafu::ResultExt;

use super::{DeriveExtension, Error, SshDeriveSnafu};
use crate::keygen::{DerivedKey, ssh};

pub(crate) struct SshExtension;

impl DeriveExtension for SshExtension {
    fn derive(
        &mut self,
        identity: &str,
        seed: &SecretSlice<u8>,
        _config: &serde_json::Value,
    ) -> Result<DerivedKey, Error> {
        ssh::derive_key_bytes(identity, seed).context(SshDeriveSnafu)
    }
}
