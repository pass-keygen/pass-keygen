use std::path::PathBuf;
use std::time::{Duration, UNIX_EPOCH};

use crate::protocol::{default_identity, derive_key};
use clap::Args;
use openpgp::armor;
use openpgp::cert::prelude::*;
use openpgp::packet::key::{Key4, PrimaryRole, SecretParts, SubordinateRole};
use openpgp::packet::prelude::*;
use openpgp::packet::signature::SignatureBuilder;
use openpgp::packet::signature::subpacket::{Subpacket, SubpacketValue};
use openpgp::serialize::Marshal;
use openpgp::types::{
    CompressionAlgorithm, Features, HashAlgorithm, KeyFlags, SignatureType, SymmetricAlgorithm,
};
use secrecy::{ExposeSecret, SecretSlice};
use sequoia_openpgp as openpgp;
use snafu::{ResultExt, Snafu};
use zeroize::Zeroizing;

use super::DerivedKey;

const DERIVE_TYPE: &str = "gpg";
const DERIVE_TYPE_ENCRYPT: &str = "gpg-encrypt";
const DERIVE_VERSION: u16 = 1;

#[derive(Debug, Snafu)]
pub(crate) enum Error {
    InvalidSeedLength,
    #[snafu(display("Failed to create GPG key: {source}"))]
    CreateKey {
        source: sequoia_openpgp::anyhow::Error,
    },
    #[snafu(display("Failed to write GPG key file: {source}"))]
    WriteKey {
        source: std::io::Error,
    },
    #[snafu(display("Failed to serialize GPG key: {source}"))]
    SerializeKey {
        source: sequoia_openpgp::anyhow::Error,
    },
    #[snafu(display("{} already exists, use --force to overwrite", path.display()))]
    OutputExists {
        path: PathBuf,
    },
}

/// GPG derivation subcommand args (ed25519), equivalent to Manifest `derive` inputs.
#[derive(Debug, Args)]
pub(crate) struct KeygenArgs {
    #[arg(short, long, default_value_t = default_identity())]
    pub(crate) identity: String,
}

/// Derive GPG key bytes without performing any I/O.
pub(crate) fn derive_key_bytes(
    identity: &str,
    seed: &SecretSlice<u8>,
) -> Result<DerivedKey, Error> {
    let derived_seed = derive_key(seed, DERIVE_TYPE, DERIVE_VERSION, identity);

    let creation_time = UNIX_EPOCH + Duration::from_secs(1767225600); // 2026-01-01 00:00:00 UTC

    // Import Ed25519 private key from the derived 32-byte seed
    let primary_key: Key<SecretParts, PrimaryRole> =
        Key4::<SecretParts, PrimaryRole>::import_secret_ed25519(
            derived_seed.expose_secret(),
            creation_time,
        )
        .context(CreateKeySnafu)?
        .into();

    // Obtain a KeyPair for signing
    let mut signer = primary_key.clone().into_keypair().context(CreateKeySnafu)?;

    // Create UserID
    let uid = UserID::from(identity.to_owned());

    // Create the self-signature for the UserID.
    // Note: During Ed25519 signing, sequoia adds a random salt to enhance security,
    // so signature bytes differ across runs, but the underlying key material (private/public key) is deterministic.
    let sig = SignatureBuilder::new(SignatureType::PositiveCertification)
        .set_hash_algo(HashAlgorithm::SHA512)
        .set_signature_creation_time(creation_time)
        .and_then(|b| b.set_key_flags(KeyFlags::empty().set_signing().set_certification()))
        .and_then(|b| {
            b.set_preferred_hash_algorithms(vec![
                HashAlgorithm::SHA512,
                HashAlgorithm::SHA384,
                HashAlgorithm::SHA256,
            ])
        })
        .and_then(|b| {
            b.set_preferred_symmetric_algorithms(vec![
                SymmetricAlgorithm::AES256,
                SymmetricAlgorithm::AES128,
            ])
        })
        .and_then(|b| {
            b.set_preferred_compression_algorithms(vec![
                CompressionAlgorithm::Zlib,
                CompressionAlgorithm::Uncompressed,
            ])
        })
        .and_then(|b| {
            b.modify_hashed_area(|mut a| {
                a.replace(Subpacket::new(
                    SubpacketValue::Features(Features::empty().set_seipdv1()),
                    false,
                )?)?;
                Ok(a)
            })
        })
        .and_then(|b| b.sign_userid_binding(&mut signer, primary_key.parts_as_public(), &uid))
        .context(CreateKeySnafu)?;

    // Create a Cv25519 encryption subkey from the derived seed (separate HKDF info)
    let enc_seed = derive_key(seed, DERIVE_TYPE_ENCRYPT, DERIVE_VERSION, identity);
    let subkey: Key<SecretParts, SubordinateRole> =
        Key4::<SecretParts, SubordinateRole>::import_secret_cv25519(
            enc_seed.expose_secret(),
            HashAlgorithm::SHA256,
            SymmetricAlgorithm::AES256,
            creation_time,
        )
        .context(CreateKeySnafu)?
        .into();

    // Create the subkey binding signature
    let subkey_sig = SignatureBuilder::new(SignatureType::SubkeyBinding)
        .set_hash_algo(HashAlgorithm::SHA512)
        .set_signature_creation_time(creation_time)
        .and_then(|b| {
            b.set_key_flags(
                KeyFlags::empty()
                    .set_transport_encryption()
                    .set_storage_encryption(),
            )
        })
        .and_then(|b| b.sign_subkey_binding(&mut signer, None, &subkey))
        .context(CreateKeySnafu)?;

    // Assemble the certificate from packets
    let cert = Cert::from_packets(
        [
            Packet::from(primary_key),
            uid.into(),
            sig.into(),
            Packet::SecretSubkey(subkey),
            subkey_sig.into(),
        ]
        .into_iter(),
    )
    .context(CreateKeySnafu)?;

    // Export as ASCII Armor format
    let mut buffer = Vec::new();
    {
        let mut writer =
            armor::Writer::new(&mut buffer, armor::Kind::SecretKey).context(WriteKeySnafu)?;
        cert.as_tsk()
            .serialize(&mut writer)
            .context(SerializeKeySnafu)?;
        writer.finalize().context(WriteKeySnafu)?;
    }

    Ok(DerivedKey::Blob(Zeroizing::new(buffer)))
}

pub(crate) fn keygen(args: &KeygenArgs, seed: &SecretSlice<u8>) -> Result<(), Error> {
    let derived = derive_key_bytes(&args.identity, seed)?;
    let DerivedKey::Blob(buffer) = derived else {
        unreachable!("GPG derive always returns Blob")
    };
    println!("{}", String::from_utf8_lossy(&buffer));
    Ok(())
}
