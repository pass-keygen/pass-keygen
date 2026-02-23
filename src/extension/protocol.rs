use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// JSON-RPC envelope
// ---------------------------------------------------------------------------

/// A JSON-RPC 2.0 request (host -> extension).
#[derive(Debug, Serialize)]
pub(crate) struct Request {
    pub jsonrpc: &'static str,
    pub id: u64,
    pub method: &'static str,
    pub params: serde_json::Value,
}

impl Request {
    pub fn new(id: u64, method: &'static str, params: serde_json::Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            method,
            params,
        }
    }
}

/// A JSON-RPC 2.0 notification (no id, host -> extension or extension -> host).
#[derive(Debug, Serialize)]
pub(crate) struct Notification {
    pub jsonrpc: &'static str,
    pub method: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub params: Option<serde_json::Value>,
}

impl Notification {
    pub fn shutdown() -> Self {
        Self {
            jsonrpc: "2.0",
            method: "shutdown",
            params: None,
        }
    }
}

/// A raw JSON-RPC message read from the extension's stdout.
/// Can be a response (has id + result/error) or a notification (has method, no id).
#[derive(Debug, Deserialize)]
pub(crate) struct RawMessage {
    #[allow(dead_code)]
    pub jsonrpc: String,
    pub id: Option<u64>,
    pub result: Option<serde_json::Value>,
    pub error: Option<RpcError>,
    pub method: Option<String>,
    #[allow(dead_code)]
    pub params: Option<serde_json::Value>,
}

impl RawMessage {
    /// Returns true if this is a notification (no id).
    pub fn is_notification(&self) -> bool {
        self.id.is_none() && self.method.is_some()
    }
}

// ---------------------------------------------------------------------------
// Error envelope
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub(crate) struct RpcError {
    #[allow(dead_code)]
    pub code: i64,
    pub message: String,
    #[serde(default)]
    pub data: Option<RpcErrorData>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RpcErrorData {
    #[serde(default)]
    pub retryable: bool,
    #[serde(default)]
    pub retry_after_secs: Option<u64>,
}

// ---------------------------------------------------------------------------
// Initialize
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub(crate) struct InitializeParams {
    pub protocol_version: u64,
    pub host_version: String,
    pub capabilities: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct InitializeResult {
    pub protocol_version: u64,
    #[allow(dead_code)]
    pub name: String,
    #[allow(dead_code)]
    pub version: String,
    pub capabilities: Vec<String>,
}

// ---------------------------------------------------------------------------
// Derive
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub(crate) struct DeriveParams {
    pub identity: String,
    pub seed: String, // base64-encoded
    pub config: serde_json::Value,
}

#[derive(Debug, Deserialize)]
pub(crate) struct DeriveResult {
    pub key_data: KeyData,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct KeyData {
    pub format: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_key: Option<String>, // base64-encoded
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>, // base64-encoded
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<String>, // base64-encoded, for Blob format
}

// ---------------------------------------------------------------------------
// Export
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub(crate) struct ExportParams {
    pub key_type: String,
    pub identity: String,
    pub key_data: KeyData,
    pub config: serde_json::Value,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ExportResultMsg {
    #[allow(dead_code)]
    pub status: String,
    pub message: Option<String>,
}

// ---------------------------------------------------------------------------
// Progress notification (extension -> host)
// ---------------------------------------------------------------------------

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
pub(crate) struct ProgressParams {
    #[allow(dead_code)]
    pub request_id: Option<u64>,
    #[allow(dead_code)]
    pub message: String,
}

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

pub(crate) const PROTOCOL_VERSION: u64 = 1;

// ---------------------------------------------------------------------------
// Helpers — convert DerivedKey to/from protocol KeyData
// ---------------------------------------------------------------------------

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use zeroize::Zeroizing;

use crate::keygen::DerivedKey;

impl KeyData {
    /// Convert a `DerivedKey` to the protocol's `KeyData`.
    pub fn from_derived(derived: &DerivedKey) -> Self {
        match derived {
            DerivedKey::KeyPair {
                private_key,
                public_key,
            } => KeyData {
                format: "keypair".to_owned(),
                private_key: Some(BASE64.encode(private_key.as_slice())),
                public_key: Some(BASE64.encode(public_key.as_slice())),
                data: None,
            },
            DerivedKey::Blob(blob) => KeyData {
                format: "blob".to_owned(),
                private_key: None,
                public_key: None,
                data: Some(BASE64.encode(blob.as_slice())),
            },
        }
    }

    /// Convert protocol `KeyData` back to `DerivedKey`.
    pub fn to_derived(&self) -> Result<DerivedKey, String> {
        match self.format.as_str() {
            "keypair" => {
                let private_key = self
                    .private_key
                    .as_ref()
                    .ok_or("missing private_key in keypair format")?;
                let public_key = self
                    .public_key
                    .as_ref()
                    .ok_or("missing public_key in keypair format")?;
                Ok(DerivedKey::KeyPair {
                    private_key: Zeroizing::new(
                        BASE64
                            .decode(private_key)
                            .map_err(|e| format!("invalid base64 private_key: {e}"))?,
                    ),
                    public_key: BASE64
                        .decode(public_key)
                        .map_err(|e| format!("invalid base64 public_key: {e}"))?,
                })
            }
            "blob" => {
                let data = self.data.as_ref().ok_or("missing data in blob format")?;
                Ok(DerivedKey::Blob(Zeroizing::new(
                    BASE64
                        .decode(data)
                        .map_err(|e| format!("invalid base64 data: {e}"))?,
                )))
            }
            other => Err(format!("unknown key_data format: {other}")),
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_serialization() {
        let req = Request::new(1, "initialize", serde_json::json!({"protocol_version": 1}));
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains("\"jsonrpc\":\"2.0\""));
        assert!(json.contains("\"id\":1"));
        assert!(json.contains("\"method\":\"initialize\""));
    }

    #[test]
    fn shutdown_notification_serialization() {
        let notif = Notification::shutdown();
        let json = serde_json::to_string(&notif).unwrap();
        assert!(json.contains("\"method\":\"shutdown\""));
        assert!(!json.contains("\"params\""));
    }

    #[test]
    fn raw_message_response_deserialization() {
        let json = r#"{"jsonrpc":"2.0","id":0,"result":{"protocol_version":1,"name":"test","version":"0.1.0","capabilities":["export"]}}"#;
        let msg: RawMessage = serde_json::from_str(json).unwrap();
        assert_eq!(msg.id, Some(0));
        assert!(msg.result.is_some());
        assert!(!msg.is_notification());
    }

    #[test]
    fn raw_message_notification_deserialization() {
        let json = r#"{"jsonrpc":"2.0","method":"progress","params":{"request_id":2,"message":"Uploading..."}}"#;
        let msg: RawMessage = serde_json::from_str(json).unwrap();
        assert!(msg.is_notification());
        assert_eq!(msg.method.as_deref(), Some("progress"));
    }

    #[test]
    fn raw_message_error_deserialization() {
        let json = r#"{"jsonrpc":"2.0","id":2,"error":{"code":-1,"message":"Rate limited","data":{"retryable":true,"retry_after_secs":60}}}"#;
        let msg: RawMessage = serde_json::from_str(json).unwrap();
        assert_eq!(msg.id, Some(2));
        let err = msg.error.as_ref().unwrap();
        assert_eq!(err.code, -1);
        assert_eq!(err.message, "Rate limited");
        assert!(err.data.as_ref().unwrap().retryable);
        assert_eq!(err.data.as_ref().unwrap().retry_after_secs, Some(60));
    }

    #[test]
    fn key_data_roundtrip_keypair() {
        let derived = DerivedKey::KeyPair {
            private_key: Zeroizing::new(b"private-bytes".to_vec()),
            public_key: b"public-bytes".to_vec(),
        };
        let kd = KeyData::from_derived(&derived);
        assert_eq!(kd.format, "keypair");
        let back = kd.to_derived().unwrap();
        match back {
            DerivedKey::KeyPair {
                private_key,
                public_key,
            } => {
                assert_eq!(private_key.as_slice(), b"private-bytes");
                assert_eq!(public_key.as_slice(), b"public-bytes");
            }
            _ => panic!("expected KeyPair"),
        }
    }

    #[test]
    fn key_data_roundtrip_blob() {
        let derived = DerivedKey::Blob(Zeroizing::new(b"blob-data".to_vec()));
        let kd = KeyData::from_derived(&derived);
        assert_eq!(kd.format, "blob");
        let back = kd.to_derived().unwrap();
        match back {
            DerivedKey::Blob(data) => {
                assert_eq!(data.as_slice(), b"blob-data");
            }
            _ => panic!("expected Blob"),
        }
    }

    #[test]
    fn initialize_params_serialization() {
        let params = InitializeParams {
            protocol_version: 1,
            host_version: "0.1.0".to_owned(),
            capabilities: vec!["export".to_owned()],
        };
        let json = serde_json::to_value(&params).unwrap();
        assert_eq!(json["protocol_version"], 1);
        assert_eq!(json["host_version"], "0.1.0");
    }

    #[test]
    fn initialize_result_deserialization() {
        let json =
            r#"{"protocol_version":1,"name":"github","version":"0.1.0","capabilities":["export"]}"#;
        let result: InitializeResult = serde_json::from_str(json).unwrap();
        assert_eq!(result.protocol_version, 1);
        assert_eq!(result.name, "github");
        assert_eq!(result.capabilities, vec!["export"]);
    }
}
