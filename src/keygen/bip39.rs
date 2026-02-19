use bip39::Mnemonic;
use clap::Args;
use secrecy::{ExposeSecret, SecretSlice};
use snafu::{ResultExt, Snafu};
use zeroize::Zeroizing;

use super::DerivedKey;
use crate::protocol::derive_key;

const DERIVE_TYPE: &str = "bip39";
const DERIVE_VERSION: u16 = 1;

#[derive(Debug, Snafu)]
pub(crate) enum Error {
    #[snafu(display("Failed to generate mnemonic: {source}"))]
    GenerateMnemonic { source: bip39::Error },
}

/// BIP39 derivation subcommand args, equivalent to Manifest `derive` inputs.
#[derive(Debug, Args)]
pub(crate) struct KeygenArgs {
    #[arg(
        short,
        long,
        help = "Label for the derived mnemonic (e.g. ethereum, bitcoin); empty if omitted"
    )]
    pub(crate) identity: Option<String>,
}

/// Derive BIP39 mnemonic bytes without performing any I/O.
pub(crate) fn derive_key_bytes(
    identity: &str,
    seed: &SecretSlice<u8>,
) -> Result<DerivedKey, Error> {
    let derived_seed = derive_key(seed, DERIVE_TYPE, DERIVE_VERSION, identity);
    let mnemonic =
        Mnemonic::from_entropy(derived_seed.expose_secret()).context(GenerateMnemonicSnafu)?;
    Ok(DerivedKey::Blob(Zeroizing::new(
        mnemonic.to_string().into_bytes(),
    )))
}

pub(crate) fn keygen(args: &KeygenArgs, seed: &SecretSlice<u8>) -> Result<(), Error> {
    let identity = args.identity.as_deref().unwrap_or_default();
    let derived = derive_key_bytes(identity, seed)?;
    let DerivedKey::Blob(data) = derived else {
        unreachable!("BIP39 derive always returns Blob")
    };
    println!("{}", String::from_utf8_lossy(&data));
    Ok(())
}
