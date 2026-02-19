use zeroize::Zeroizing;

pub(super) mod bip39;
pub(super) mod gpg;
pub(super) mod ssh;

/// Keygen derivation result, without any I/O operations.
///
/// Sensitive fields are wrapped in [`Zeroizing`] so that private key material
/// is automatically zeroed when dropped.
pub(crate) enum DerivedKey {
    /// Key pair (e.g. SSH): private key + public key, written to two separate files.
    KeyPair {
        private_key: Zeroizing<Vec<u8>>,
        public_key: Vec<u8>,
    },
    /// Single data blob (GPG armored key, BIP39 mnemonic, etc.).
    Blob(Zeroizing<Vec<u8>>),
}
