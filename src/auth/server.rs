use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use snafu::{OptionExt, ResultExt, Snafu};
use std::sync::{Arc, Mutex};
use tower_http::cors::CorsLayer;

use tokio::sync::mpsc;
use url::Url;
use uuid::Uuid;
use webauthn_rs::prelude::{
    CreationChallengeResponse, PasskeyRegistration, RegisterPublicKeyCredential,
    RequestChallengeResponse, Webauthn, WebauthnBuilder, WebauthnError,
};

#[derive(Debug, Snafu)]
pub(crate) enum Error {
    #[snafu(display("Invalid origin host"))]
    InvalidOriginHost,
    #[snafu(display("Failed to initialize WebAuthn: {source}"))]
    InitWebauthn { source: WebauthnError },
    #[snafu(display("Failed to bind listener: {source}"))]
    BindListener { source: std::io::Error },
    #[snafu(display("Failed to read listener address: {source}"))]
    LocalAddr { source: std::io::Error },
    #[snafu(display("No PRF result received from browser"))]
    NoResult,
}

use crate::manifest::DerivePlanItem;

#[derive(Clone, Serialize)]
pub(crate) struct ServerConfig {
    #[serde(skip)]
    pub(crate) rp_origin: Url,
    pub(crate) username: String,
    pub(crate) workspace: String,
    pub(crate) account_editable: bool,
    pub(crate) prf_input: String,
    pub(crate) derive_plan: Vec<DerivePlanItem>,
}

#[derive(Clone)]
struct AppState {
    webauthn: Arc<Webauthn>,
    config: ServerConfig,
    pending_registration: Arc<Mutex<Option<PasskeyRegistration>>>,
    result_tx: mpsc::Sender<Vec<u8>>,
    shutdown_notify: Arc<tokio::sync::Notify>,
}

#[derive(Debug, Snafu)]
enum ApiError {
    #[snafu(display("missing username or workspace"))]
    InvalidAccount,
    #[snafu(display("no pending registration session"))]
    NoPendingRegistration,
    #[snafu(display("registration start failed"))]
    StartRegistration { source: WebauthnError },
    #[snafu(display("registration finish failed"))]
    FinishRegistration { source: WebauthnError },
    #[snafu(display("authentication start failed"))]
    StartAuthentication { source: WebauthnError },
    #[snafu(display("missing PRF output in request"))]
    MissingPrf,
    #[snafu(display("invalid PRF output encoding"))]
    PrfDecode,
    #[snafu(display("state poisoned"))]
    StatePoisoned,
}

#[derive(Serialize)]
struct ApiErrorBody {
    error: String,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = match self {
            ApiError::InvalidAccount | ApiError::MissingPrf | ApiError::PrfDecode => {
                StatusCode::BAD_REQUEST
            }
            ApiError::NoPendingRegistration => StatusCode::UNPROCESSABLE_ENTITY,
            ApiError::StartRegistration { .. }
            | ApiError::FinishRegistration { .. }
            | ApiError::StartAuthentication { .. }
            | ApiError::StatePoisoned => StatusCode::INTERNAL_SERVER_ERROR,
        };
        let body = ApiErrorBody {
            error: self.to_string(),
        };
        (status, Json(body)).into_response()
    }
}

#[derive(Deserialize)]
struct RegisterStartRequest {
    username: String,
    workspace: String,
}

#[derive(Deserialize)]
struct RegisterFinishRequest {
    credential: RegisterPublicKeyCredential,
    prf_output: String,
}

#[derive(Deserialize)]
struct AuthFinishRequest {
    prf_output: String,
}

pub(crate) async fn bind() -> Result<(tokio::net::TcpListener, u16), Error> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .context(BindListenerSnafu)?;
    let local_addr = listener.local_addr().context(LocalAddrSnafu)?;
    Ok((listener, local_addr.port()))
}

pub(crate) async fn run_with_listener(
    listener: tokio::net::TcpListener,
    config: ServerConfig,
) -> Result<Vec<u8>, Error> {
    let (result_tx, mut result_rx) = mpsc::channel(2);
    let shutdown_notify = Arc::new(tokio::sync::Notify::new());
    let router = build_router(config, result_tx, shutdown_notify.clone())?;

    let server_handle = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = shutdown_notify.notified().await;
            })
            .await
    });

    // Wait for server to finish gracefully (ignore join/serve errors)
    let _ = server_handle.await;

    let prf_output = result_rx.recv().await.ok_or(Error::NoResult)?;

    Ok(prf_output)
}

fn build_router(
    config: ServerConfig,
    result_tx: mpsc::Sender<Vec<u8>>,
    shutdown_notify: Arc<tokio::sync::Notify>,
) -> Result<Router, Error> {
    let rp_origin = &config.rp_origin;
    let webauthn = WebauthnBuilder::new(
        rp_origin.host_str().context(InvalidOriginHostSnafu)?,
        rp_origin,
    )
    .context(InitWebauthnSnafu)?
    .build()
    .context(InitWebauthnSnafu)?;

    let state = AppState {
        webauthn: Arc::new(webauthn),
        config,
        pending_registration: Arc::new(Mutex::new(None)),
        result_tx,
        shutdown_notify,
    };

    let cors = CorsLayer::very_permissive();

    Ok(Router::new()
        .route("/api/config", get(get_config))
        .route("/api/register/start", post(register_start))
        .route("/api/register/finish", post(register_finish))
        .route("/api/auth/start", post(auth_start))
        .route("/api/auth/finish", post(auth_finish))
        .layer(cors)
        .with_state(state))
}

async fn get_config(State(state): State<AppState>) -> Json<ServerConfig> {
    Json(state.config)
}

async fn register_start(
    State(state): State<AppState>,
    Json(req): Json<RegisterStartRequest>,
) -> Result<Json<CreationChallengeResponse>, ApiError> {
    let username = req.username.trim().to_string();
    let workspace = req.workspace.trim().to_string();
    if username.is_empty() || workspace.is_empty() {
        return Err(ApiError::InvalidAccount);
    }
    let user_id = Uuid::new_v4();
    let user_name = format!("{}@{}", username, workspace);
    let (options, reg_state) = state
        .webauthn
        .start_passkey_registration(user_id, &user_name, &user_name, None)
        .context(StartRegistrationSnafu)?;

    *state
        .pending_registration
        .lock()
        .map_err(|_| ApiError::StatePoisoned)? = Some(reg_state);

    Ok(Json(options))
}

async fn register_finish(
    State(state): State<AppState>,
    Json(req): Json<RegisterFinishRequest>,
) -> Result<StatusCode, ApiError> {
    let prf_bytes = decode_prf_output(&req.prf_output)?;

    let pending = {
        state
            .pending_registration
            .lock()
            .map_err(|_| ApiError::StatePoisoned)?
            .take()
            .ok_or(ApiError::NoPendingRegistration)?
    };

    // Attestation verification as sanity check
    let _ = state
        .webauthn
        .finish_passkey_registration(&req.credential, &pending)
        .context(FinishRegistrationSnafu)?;

    finalize_with_prf(&state, prf_bytes).await?;

    Ok(StatusCode::OK)
}

async fn auth_start(
    State(state): State<AppState>,
) -> Result<Json<RequestChallengeResponse>, ApiError> {
    let (challenge, _) = state
        .webauthn
        .start_discoverable_authentication()
        .context(StartAuthenticationSnafu)?;
    Ok(Json(challenge))
}

async fn auth_finish(
    State(state): State<AppState>,
    Json(req): Json<AuthFinishRequest>,
) -> Result<StatusCode, ApiError> {
    let prf_bytes = decode_prf_output(&req.prf_output)?;
    // No server-side signature verification -- we only need the PRF output.
    finalize_with_prf(&state, prf_bytes).await?;

    Ok(StatusCode::NO_CONTENT)
}

fn decode_prf_output(b64: &str) -> Result<Vec<u8>, ApiError> {
    if b64.is_empty() {
        return Err(ApiError::MissingPrf);
    }
    URL_SAFE_NO_PAD.decode(b64).map_err(|_| ApiError::PrfDecode)
}

async fn finalize_with_prf(state: &AppState, prf_output: Vec<u8>) -> Result<(), ApiError> {
    // Clear pending state
    {
        *state
            .pending_registration
            .lock()
            .map_err(|_| ApiError::StatePoisoned)? = None;
    }
    // Send PRF result to CLI
    let _ = state.result_tx.send(prf_output).await;
    // Trigger graceful shutdown
    state.shutdown_notify.notify_waiters();
    Ok(())
}
