//! GUI <-> agent protocol: newline-delimited JSON over a per-user local endpoint (Windows named pipe with an owner-only DACL,
//! remote clients rejected; Unix socket 0600 in development). A closed set of typed requests; no generic "run"/"exec"/"fetch".
//! Tokens never cross this boundary: the GUI receives status, never secrets.

use serde::{Deserialize, Serialize};

use crate::discovery::Deployment;

pub const MAX_LINE: usize = 64 * 1024;
pub const PROTOCOL: u32 = 1;
/// Longest `PollEvents` wait; below the client's 30 s read timeout.
pub const MAX_POLL_MS: u32 = 25_000;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Service {
    Portal,
    Files,
    Chat,
    Mail,
    Calendar,
    Contacts,
    /// The portal's meetings page (`<portal>/meet`); the portal says when meetings are not set up.
    Meetings,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Hello { protocol: u32, client: String },
    Status {},
    Discover { input: String },
    /// Starts the OIDC sign-in. `in_app`: the caller (the GUI shell, never the webview's choice) shows the authorize page in its own
    /// sign-in window, so the agent returns the page in `SignInStarted.window` instead of opening the system browser.
    SignIn {
        discovery_id: String,
        #[serde(default)]
        in_app: bool,
    },
    /// Signs an existing account in again (same deployment, same person; the loopback redirect still completes in the agent).
    SignInAgain {
        account_id: String,
        #[serde(default)]
        in_app: bool,
    },
    SignOut { account_id: String },
    RemoveAccount { account_id: String },
    OpenService { account_id: String, service: Service },
    OpenExternal { account_id: String, url: String },
    /// The service's start URL for an in-app window (checked against the account's origins) and the origins that window may
    /// navigate to. No token is involved: the window signs in with the deployment's own web sign-in.
    ServiceUrl { account_id: String, service: Service },
    /// Opens the account's sync folder (the agent's own path, never one from the caller) in Explorer / Finder.
    OpenSyncFolder { account_id: String },
    SetPaused { paused: bool },
    /// Fresh access token for this account's files origin, for the mapped drive's `bearer_token_command` (`ou-agent token`).
    /// Same-user only (endpoint DACL); the GUI bridge refuses it, so the webview can never obtain a token.
    AccessToken { account_id: String },
    /// Approves exactly the held sync plan `plan_id` (ou-files guard); any other plan stays held.
    ApprovePlan { account_id: String, plan_id: String },
    /// Discards the held plan; nothing is deleted or overwritten.
    RejectPlan { account_id: String, plan_id: String },
    // --- Chat (ou-chat in the agent; payload shapes: desktop/app/src/chat/types.ts). Tokens never cross IPC. ---
    /// Signs in to chat through MAS in the system browser (silent when the browser's Keycloak session is alive).
    ChatSignIn {
        account_id: String,
        #[serde(default)]
        in_app: bool,
    },
    ChatSignOut { account_id: String },
    ChatRooms { account_id: String },
    /// Newest `limit` (1..=200) messages, decrypted where possible.
    ChatHistory { account_id: String, room_id: String, limit: u32 },
    ChatSend { account_id: String, room_id: String, body: String },
    /// Uploads a local file the user picked or dropped (regular file only; size limit from the server).
    ChatSendFile { account_id: String, room_id: String, path: String },
    /// Saves an attachment into the user's Downloads folder (never overwrites) and returns the path.
    ChatDownload { account_id: String, room_id: String, event_id: String },
    ChatSearch { account_id: String, query: String },
    ChatMarkRead { account_id: String, room_id: String, event_id: String },
    /// Posts a meeting link into the room and opens it in the browser; only when the deployment announces a meetings host.
    ChatStartMeeting { account_id: String, room_id: String },
    /// Long poll for agent events after sequence number `since` (wait at most `wait_ms`, capped at 25 s).
    PollEvents { since: u64, wait_ms: u32 },
    /// Exits the agent (tray "Quit Office Unbound"); closing the window does not send this.
    Shutdown {},
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    SignedIn,
    SigningIn,
    /// Refresh token missing, expired or revoked: the user must sign in again. Sync is paused, nothing is deleted.
    SignedOut,
    /// Server unreachable; retrying with backoff.
    Offline,
    Error,
}

/// A sync run held by the data-safety guard, waiting for the user's decision.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HeldPlan {
    pub plan_id: String,
    pub reason: String,
    pub deletes: u32,
    pub overwrites: u32,
    /// Up to 50 affected paths (relative to the sync root) for the confirmation dialog.
    pub sample: Vec<String>,
}

/// File sync of one account (ou-files engine driven by the agent).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SyncState {
    /// The sync engine is not installed next to the agent (or the account has no files service).
    Unavailable,
    /// Waiting for the next cycle; the last one finished (or none has run yet).
    Idle,
    Syncing,
    /// The data-safety guard held a plan with many deletions or overwrites: nothing runs until the person approves it.
    Held,
    /// Skipped for a reason that resolves itself (offline, signed out, paused); `detail` says which.
    Waiting,
    Error,
}

/// The sync folder and how its last cycle went. Times are Unix seconds.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SyncStatus {
    pub state: SyncState,
    pub folder: String,
    #[serde(default)]
    pub last_synced: Option<u64>,
    #[serde(default)]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DriveState {
    Mounted,
    Unmounted,
    Reconnecting,
    Error,
}

/// Mapped drive state. `not_yet_saved` = writes acknowledged locally but not uploaded yet: never shown as "saved".
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DriveStatus {
    pub letter: String,
    pub state: DriveState,
    pub not_yet_saved: u32,
    pub failed: u32,
}

/// A secret string in an IPC message: serialised as a plain string, redacted in `Debug`.
#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(transparent)]
pub struct SecretString(pub String);

impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AccountStatus {
    pub id: String,
    pub label: String,
    pub deployment: String,
    pub domain: String,
    pub state: SessionState,
    pub detail: Option<String>,
    pub services: Vec<Service>,
    pub files_url: String,
    #[serde(default)]
    pub held: Option<HeldPlan>,
    #[serde(default)]
    pub drive: Option<DriveStatus>,
    /// File sync (`None`: the account has no sync yet, e.g. signed out before the first cycle).
    #[serde(default)]
    pub sync: Option<SyncStatus>,
    /// Chat session of this account (`None`: chat not available or not compiled in).
    #[serde(default)]
    pub chat: Option<SessionState>,
}

/// Agent events for the GUI (delivered through `PollEvents`). Chat payloads are ou-chat's serialised types.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    ChatNotification { account_id: String, notification: serde_json::Value },
    ChatBadge { account_id: String, count: u64 },
    ChatSignedIn { account_id: String },
    ChatSignedOut { account_id: String },
    AccountChanged { account_id: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Response {
    Hello { protocol: u32, agent: String },
    Status { accounts: Vec<AccountStatus>, paused: bool, agent: String },
    Discovered { discovery_id: String, deployment: Deployment },
    /// `window`: set only for an `in_app` sign-in: the GUI shell opens it in a sign-in window (never sent to the webview).
    SignInStarted {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        window: Option<SignInWindow>,
    },
    ServiceUrl { url: String, deployment: String, origins: Vec<String> },
    SignedIn { account: AccountStatus },
    AccessToken { token: SecretString },
    ChatRooms { rooms: serde_json::Value, badge: u64 },
    ChatHistory { messages: serde_json::Value },
    ChatSent { event_id: String },
    ChatDownloaded { path: String },
    ChatSearch { result: serde_json::Value },
    ChatMeeting { url: String },
    Events { next: u64, events: Vec<(u64, Event)> },
    Ok,
    Error { message: String },
}

/// An interactive sign-in page for the GUI's sign-in window: the authorize URL (https, the IdP's or MAS's origin) and the origins
/// the window may navigate to (the deployment's origins plus the exact loopback redirect origin of this sign-in).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SignInWindow {
    pub url: String,
    pub origins: Vec<String>,
}

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum IpcError {
    #[error("message too large")]
    TooLarge,
    #[error("invalid message")]
    Invalid,
}

pub fn decode_request(line: &str) -> Result<Request, IpcError> {
    if line.len() > MAX_LINE {
        return Err(IpcError::TooLarge);
    }
    serde_json::from_str(line).map_err(|_| IpcError::Invalid)
}

pub fn decode_line<T: serde::de::DeserializeOwned>(line: &str) -> Result<T, IpcError> {
    if line.len() > MAX_LINE {
        return Err(IpcError::TooLarge);
    }
    serde_json::from_str(line).map_err(|_| IpcError::Invalid)
}

pub fn encode<T: Serialize>(m: &T) -> String {
    let mut s = serde_json::to_string(m).expect("serialisable");
    s.push('\n');
    s
}

/// Matrix room id (`!opaque:server`) as received over IPC.
pub fn valid_room_id(id: &str) -> bool {
    id.starts_with('!') && id.len() <= 255 && id.contains(':') && !id.chars().any(|c| c.is_control() || c.is_whitespace())
}

/// Matrix event id (`$opaque`, room v3+).
pub fn valid_event_id(id: &str) -> bool {
    id.starts_with('$') && id.len() <= 255 && !id.chars().any(|c| c.is_control() || c.is_whitespace())
}

/// Validates ids received over IPC before they are used as map keys or path components.
pub fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closed_request_set() {
        assert_eq!(decode_request(r#"{"type":"status"}"#).unwrap(), Request::Status {});
        assert_eq!(decode_request(r#"{"type":"exec","cmd":"calc.exe"}"#), Err(IpcError::Invalid));
        assert_eq!(decode_request(r#"{"type":"status","extra":1}"#), Err(IpcError::Invalid), "unknown fields refused");
        assert_eq!(decode_request(&"x".repeat(MAX_LINE + 1)), Err(IpcError::TooLarge));
        let r = Request::OpenService { account_id: "ab12".into(), service: Service::Chat };
        assert_eq!(decode_request(encode(&r).trim_end()).unwrap(), r);
        // in_app defaults to false (system browser) for callers that do not set it.
        assert_eq!(decode_request(r#"{"type":"sign_in","discovery_id":"d1"}"#).unwrap(), Request::SignIn { discovery_id: "d1".into(), in_app: false });
        let r = Request::ServiceUrl { account_id: "ab12".into(), service: Service::Meetings };
        assert_eq!(encode(&r).trim_end(), r#"{"type":"service_url","account_id":"ab12","service":"meetings"}"#);
        assert_eq!(decode_request(r#"{"type":"open_sync_folder","account_id":"ab12","path":"C:/"}"#), Err(IpcError::Invalid), "no caller path");
    }

    #[test]
    fn sign_in_started_without_window_keeps_its_old_shape() {
        assert_eq!(encode(&Response::SignInStarted { window: None }).trim_end(), r#"{"type":"sign_in_started"}"#);
        let r: Response = decode_line(r#"{"type":"sign_in_started"}"#).unwrap();
        assert_eq!(r, Response::SignInStarted { window: None });
    }

    #[test]
    fn token_response_debug_is_redacted() {
        let r = Response::AccessToken { token: SecretString("eyJsecret".into()) };
        assert!(!format!("{r:?}").contains("eyJsecret"));
        assert!(encode(&r).contains("eyJsecret"), "serialised for the same-user CLI only");
    }

    #[test]
    fn matrix_ids() {
        assert!(valid_room_id("!abc:matrix.example.com"));
        assert!(!valid_room_id("#alias:matrix.example.com"));
        assert!(!valid_room_id("!abc"));
        assert!(valid_event_id("$Abc_123"));
        assert!(!valid_event_id("$a b"));
        let e = Event::ChatBadge { account_id: "aa".into(), count: 3 };
        assert_eq!(serde_json::to_value(&e).unwrap()["event"], "chat_badge");
    }

    #[test]
    fn ids() {
        assert!(valid_id("0123456789abcdef0123456789abcdef"));
        assert!(!valid_id("../../etc"));
        assert!(!valid_id(""));
    }
}
