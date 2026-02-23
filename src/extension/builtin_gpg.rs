use secrecy::SecretSlice;
use snafu::ResultExt;

use super::{DeriveExtension, Error, GpgDeriveSnafu};
use crate::keygen::{DerivedKey, gpg};

pub(crate) struct GpgExtension;

impl DeriveExtension for GpgExtension {
    fn derive(
        &mut self,
        identity: &str,
        seed: &SecretSlice<u8>,
        _config: &serde_json::Value,
    ) -> Result<DerivedKey, Error> {
        gpg::derive_key_bytes(identity, seed).context(GpgDeriveSnafu)
    }
}
