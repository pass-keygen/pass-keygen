use secrecy::SecretSlice;
use snafu::ResultExt;

use super::{Bip39DeriveSnafu, DeriveExtension, Error};
use crate::keygen::{DerivedKey, bip39};

pub(crate) struct Bip39Extension;

impl DeriveExtension for Bip39Extension {
    fn derive(
        &mut self,
        identity: &str,
        seed: &SecretSlice<u8>,
        _config: &serde_json::Value,
    ) -> Result<DerivedKey, Error> {
        bip39::derive_key_bytes(identity, seed).context(Bip39DeriveSnafu)
    }
}
