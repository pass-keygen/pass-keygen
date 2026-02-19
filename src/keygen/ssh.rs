use std::path::{Path, PathBuf};

use clap::Args;
use secrecy::{ExposeSecret, SecretSlice};
use snafu::{ResultExt, Snafu};
use ssh_key::{LineEnding, PrivateKey, PublicKey, private::KeypairData, public::KeyData};
use zeroize::Zeroizing;

use super::DerivedKey;
use crate::protocol::{default_identity, derive_key};

const DERIVE_TYPE: &str = "ssh";
const DERIVE_VERSION: u16 = 1;

#[derive(Debug, Snafu)]
pub(crate) enum Error {
    InvalidSeedLength,
    #[snafu(display("Failed to create SSH key: {source}"))]
    CreateKey {
        source: ssh_key::Error,
    },
    #[snafu(display("Failed to serialize SSH key: {source}"))]
    SerializeKey {
        source: ssh_key::Error,
    },
    #[snafu(display("Failed to write SSH key file: {source}"))]
    WriteFile {
        source: std::io::Error,
    },
    #[snafu(display("{} already exists, use --force to overwrite", path.display()))]
    OutputExists {
        path: PathBuf,
    },
}

/// SSH derivation subcommand args (ed25519), equivalent to Manifest `derive` inputs.
#[derive(Debug, Args)]
pub(crate) struct KeygenArgs {
    #[arg(short, long, default_value_t = default_identity())]
    pub(crate) identity: String,

    #[arg(short, long, default_value = default_output().into_os_string())]
    pub(crate) output: PathBuf,
}

/// Derive SSH key bytes without performing any I/O.
pub(crate) fn derive_key_bytes(
    identity: &str,
    seed: &SecretSlice<u8>,
) -> Result<DerivedKey, Error> {
    let derived_seed = derive_key(seed, DERIVE_TYPE, DERIVE_VERSION, identity);
    let seed_arr: [u8; 32] = derived_seed
        .expose_secret()
        .try_into()
        .map_err(|_| Error::InvalidSeedLength)?;

    let keypair = ssh_key::private::Ed25519Keypair::from_seed(&seed_arr);
    let public_key = PublicKey::new(KeyData::Ed25519(keypair.public), identity.to_owned());
    let private_key = PrivateKey::new(KeypairData::Ed25519(keypair), identity.to_owned())
        .context(CreateKeySnafu)?;

    let private_bytes = private_key
        .to_openssh(LineEnding::LF)
        .context(SerializeKeySnafu)?
        .as_bytes()
        .to_vec();
    let public_bytes = public_key
        .to_openssh()
        .context(SerializeKeySnafu)?
        .into_bytes();

    Ok(DerivedKey::KeyPair {
        private_key: Zeroizing::new(private_bytes),
        public_key: public_bytes,
    })
}

pub(crate) fn keygen(args: &KeygenArgs, seed: &SecretSlice<u8>, force: bool) -> Result<(), Error> {
    if !force {
        if args.output.exists() {
            return Err(Error::OutputExists {
                path: args.output.clone(),
            });
        }
        let pub_path = args.output.with_extension("pub");
        if pub_path.exists() {
            return Err(Error::OutputExists { path: pub_path });
        }
    }

    let derived = derive_key_bytes(&args.identity, seed)?;
    let DerivedKey::KeyPair {
        private_key,
        public_key,
    } = derived
    else {
        unreachable!("SSH derive always returns KeyPair")
    };

    std::fs::write(&args.output, &private_key).context(WriteFileSnafu)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&args.output, std::fs::Permissions::from_mode(0o600));
    }

    std::fs::write(args.output.with_extension("pub"), &public_key).context(WriteFileSnafu)?;

    Ok(())
}

pub fn default_output() -> PathBuf {
    home::home_dir()
        .unwrap_or_else(|| Path::new(".").to_path_buf())
        .join(".ssh")
        .join("id_ed25519")
}
