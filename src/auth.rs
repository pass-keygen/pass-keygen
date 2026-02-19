use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use secrecy::{SecretSlice, SecretString};
use snafu::ResultExt;

use crate::manifest::DerivePlanItem;
use crate::protocol;
use crate::{AuthServerSnafu, Error};

pub(crate) mod server;

pub(crate) async fn run_passkey_authorization(
    password: Option<SecretString>,
    default_username: String,
    default_workspace: String,
    account_editable: bool,
    open_browser: bool,
    rp_origin: String,
    derive_plan: Vec<DerivePlanItem>,
) -> Result<SecretSlice<u8>, Error> {
    let prf_input_raw = protocol::normalize_prf_input(password.as_ref());
    let prf_input_b64 = BASE64_URL_SAFE_NO_PAD.encode(prf_input_raw.as_bytes());

    let rp_origin_url = url::Url::parse(&rp_origin).expect("invalid --rp-origin URL");

    let config = server::ServerConfig {
        rp_origin: rp_origin_url.clone(),
        username: default_username,
        workspace: default_workspace,
        account_editable,
        prf_input: prf_input_b64,
        derive_plan,
    };
    let (listener, local_port) = server::bind().await.context(AuthServerSnafu)?;

    let mut browser_url = rp_origin_url;
    browser_url
        .query_pairs_mut()
        .append_pair("localport", &local_port.to_string());

    if open_browser {
        if webbrowser::open(browser_url.as_str()).is_err() {
            eprintln!("Could not open browser automatically.");
            eprintln!("Please open this URL manually: {browser_url}");
        }
    } else {
        eprintln!(
            "Open this URL to continue authorization: {}",
            browser_url.as_str()
        );
    }

    eprintln!("Passkey authorization server running at: {browser_url}");
    let prf_output = server::run_with_listener(listener, config)
        .await
        .context(AuthServerSnafu)?;
    eprintln!("Authorization finished. Server has shut down.");
    Ok(SecretSlice::new(prf_output.into_boxed_slice()))
}
