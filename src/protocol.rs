use hkdf::Hkdf;
use secrecy::{ExposeSecret, ExposeSecretMut, SecretSlice, SecretString};
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

pub fn normalize_prf_input(password: Option<&SecretString>) -> String {
    let password_norm = password
        .map(|pwd| Zeroizing::new(pwd.expose_secret().nfkc().to_string()))
        .unwrap_or_default();

    let password_hash = Sha256::digest(password_norm.as_bytes());
    format!("pass-keygen\n{}", hex::encode(password_hash.as_slice()))
        .nfkc()
        .to_string()
}

pub fn normalize_info(ty: &str, version: u16, identity: &str) -> String {
    format!("type={}\nversion=v{}\nidentity={}", ty, version, identity)
        .nfkc()
        .to_string()
}

pub fn derive_key(
    seed: &SecretSlice<u8>,
    ty: &str,
    version: u16,
    identity: &str,
) -> SecretSlice<u8> {
    let info = normalize_info(ty, version, identity);
    let mut okm = SecretSlice::new(vec![0; 32].into_boxed_slice());
    Hkdf::<Sha256>::new(None, seed.expose_secret())
        .expand(info.as_bytes(), okm.expose_secret_mut())
        .expect("32 is valid output size for Sha256");
    okm
}

pub fn default_identity() -> String {
    match (whoami::username(), whoami::hostname()) {
        (Ok(user), Ok(host)) => {
            format!("{}@{}", user, host)
        }
        (Ok(user), Err(_)) => user,
        (Err(_), Ok(host)) => host,
        _ => "".to_string(),
    }
}
