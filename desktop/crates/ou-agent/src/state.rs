//! Agent state and request handling. One `Agent` per user; the GUI is only a client.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ou_core::accounts::{new_account_id, Account, Modules, Registry};
use ou_core::discovery::{self, Deployment};
use ou_core::ipc::{valid_id, AccountStatus, Request, Response, Service, SessionState, PROTOCOL};
use ou_core::oidc::{self, ClientConfig, ProviderMetadata};
use ou_core::secrets::{AccountSecrets, SecretStore};
use ou_core::session::{Session, TokenError, TokenProvider, KEYCLOAK_SECRET};
use ou_core::urlpolicy;
use tokio::sync::Mutex;

use crate::{info, warn};

pub const SIGN_IN_TIMEOUT: Duration = Duration::from_secs(300);
/// Keycloak offline sessions expire after an idle period (30 days by default); one refresh per 12 h keeps them alive without
/// polling the server more often.
pub const KEEPALIVE: Duration = Duration::from_secs(12 * 3600);
const DISCOVERY_TTL: Duration = Duration::from_secs(600);
pub const SCOPES: &[&str] = &["openid", "profile", "email", "offline_access"];

struct Live {
    session: Arc<Session>,
    state: SessionState,
    detail: Option<String>,
}

pub struct Agent {
    pub root: PathBuf,
    store: Arc<dyn SecretStore>,
    http: ou_core::reqwest::Client,
    registry: Mutex<Registry>,
    live: Mutex<HashMap<String, Live>>,
    pending: Mutex<HashMap<String, (Deployment, Instant)>>,
    signing_in: Mutex<Option<String>>,
    paused: Mutex<bool>,
    pub events: Arc<crate::events::Events>,
    #[cfg(feature = "chat")]
    chat: Arc<crate::chat::ChatHub>,
    pub shutdown: tokio::sync::Notify,
    pub sync: Arc<crate::sync::SyncHub>,
}

fn http_client() -> ou_core::reqwest::Client {
    #[cfg(feature = "test-support")]
    {
        ou_core::http::test_client()
    }
    #[cfg(not(feature = "test-support"))]
    {
        ou_core::http::client().expect("HTTP client")
    }
}

fn status_of(a: &Account, l: Option<&Live>) -> AccountStatus {
    let mut services = vec![Service::Portal, Service::Files];
    if a.deployment.chat_web_url.is_some() && a.modules.chat {
        services.push(Service::Chat);
    }
    if a.deployment.mail_web_url.is_some() {
        services.extend([Service::Mail, Service::Calendar, Service::Contacts]);
    }
    if a.deployment.portal_url.is_some() {
        services.push(Service::Meetings);
    }
    if a.deployment.portal_url.is_none() {
        services.retain(|s| *s != Service::Portal);
    }
    AccountStatus {
        id: a.id.clone(),
        label: a.label.clone(),
        deployment: a.deployment.name.clone(),
        domain: a.deployment.domain.clone(),
        state: l.map(|l| l.state).unwrap_or(SessionState::SignedOut),
        detail: l.and_then(|l| l.detail.clone()),
        services,
        files_url: a.deployment.files_url.clone(),
        held: None,
        drive: None,
        sync: None,
        chat: None,
    }
}

pub fn service_url(a: &Account, s: Service) -> Option<String> {
    let d = &a.deployment;
    match s {
        Service::Portal => d.portal_url.clone(),
        Service::Files => Some(d.files_url.clone()),
        Service::Chat => d.chat_web_url.clone(),
        Service::Mail => d.mail_web_url.clone(),
        // grommunio-web serves calendar and contacts inside the webmail app; it has no stable deep link to either (its URL
        // actions are only `mailto` and `profile`), so both open the webmail start page.
        Service::Calendar | Service::Contacts => d.mail_web_url.clone(),
        // The portal's meetings page; the portal itself says when meetings are not set up for the organisation.
        Service::Meetings => d.portal_url.as_deref().and_then(|p| sub_path(p, "meet")),
    }
}

/// `base` with `/<seg>` appended to its path (keeps a portal mounted under a path prefix).
fn sub_path(base: &str, seg: &str) -> Option<String> {
    let mut u = url::Url::parse(base).ok()?;
    let path = format!("{}/{seg}", u.path().trim_end_matches('/'));
    u.set_path(&path);
    u.set_query(None);
    u.set_fragment(None);
    Some(u.to_string())
}

/// Origins named by a Matrix `auth_metadata` document (MSC2965: MAS's issuer and authorization endpoint), https only. Element in
/// an app window signs in through MAS, so the chat window must be allowed to show it.
pub fn auth_metadata_origins(body: &str) -> Vec<url::Url> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else { return vec![] };
    ["issuer", "authorization_endpoint"]
        .iter()
        .filter_map(|k| v.get(*k)?.as_str())
        .filter_map(|s| url::Url::parse(s).ok())
        .filter(|u| ou_core::http::allowed_scheme(u) && u.username().is_empty())
        .collect()
}

impl Agent {
    pub fn new(root: PathBuf, store: Arc<dyn SecretStore>) -> Result<Arc<Self>, String> {
        let registry = Registry::load(&root).map_err(|e| e.to_string())?;
        Ok(Arc::new(Self {
            root,
            store,
            http: http_client(),
            registry: Mutex::new(registry),
            live: Mutex::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
            signing_in: Mutex::new(None),
            paused: Mutex::new(false),
            events: Arc::new(crate::events::Events::default()),
            #[cfg(feature = "chat")]
            chat: Arc::new(crate::chat::ChatHub::default()),
            shutdown: tokio::sync::Notify::new(),
            sync: Arc::new(crate::sync::SyncHub::default()),
        }))
    }

    /// At start: rebuild sessions for accounts that have a stored refresh token and check each once.
    pub async fn restore(self: &Arc<Self>) {
        let accounts = self.registry.lock().await.accounts.clone();
        for a in accounts {
            let me = self.clone();
            #[cfg(feature = "chat")]
            {
                let (hub, root, store, ev, a2) = (self.chat.clone(), self.root.clone(), self.store.clone(), self.events.clone(), a.clone());
                tokio::spawn(async move { hub.restore(&a2, &root, store, ev).await });
            }
            tokio::spawn(async move { me.check_account(&a).await });
        }
    }

    async fn check_account(&self, a: &Account) {
        let has = AccountSecrets::new(self.store.as_ref(), &a.id).ok().and_then(|s| s.get(KEYCLOAK_SECRET).ok().flatten()).is_some();
        if !has {
            return;
        }
        let meta = match ProviderMetadata::discover(&self.http, &a.deployment.issuer).await {
            Ok(m) => m,
            Err(e) => {
                warn!("account {}: identity provider unreachable: {e}", a.id);
                self.set_live_state(a, None, SessionState::Offline, Some("server unreachable, retrying".into())).await;
                return;
            }
        };
        let session = Arc::new(Session::new(&a.id, KEYCLOAK_SECRET, &a.deployment.client_id, meta, a.origins(), self.http.clone(), self.store.clone()));
        let files = url::Url::parse(&a.deployment.files_url).expect("validated at discovery");
        let (state, detail) = match session.access_token(&files).await {
            Ok(_) => (SessionState::SignedIn, None),
            Err(TokenError::SignedOut) => (SessionState::SignedOut, Some("sign in again".into())),
            Err(TokenError::Offline(e)) => (SessionState::Offline, Some(e)),
            Err(e) => (SessionState::Error, Some(e.to_string())),
        };
        info!("account {}: {:?}", a.id, state);
        self.set_live_state(a, Some(session), state, detail).await;
    }

    async fn set_live_state(&self, a: &Account, session: Option<Arc<Session>>, state: SessionState, detail: Option<String>) {
        let mut live = self.live.lock().await;
        match (live.get_mut(&a.id), session) {
            (Some(l), Some(s)) => {
                l.session = s;
                l.state = state;
                l.detail = detail;
            }
            (Some(l), None) => {
                l.state = state;
                l.detail = detail;
            }
            (None, Some(s)) => {
                live.insert(a.id.clone(), Live { session: s, state, detail });
            }
            (None, None) => {}
        }
    }

    pub async fn is_paused(&self) -> bool {
        *self.paused.lock().await
    }

    /// Accounts with a live, signed-in session (the sync loop's work list).
    pub async fn signed_in_sessions(&self) -> Vec<(Account, Arc<Session>)> {
        let reg = self.registry.lock().await.accounts.clone();
        let live = self.live.lock().await;
        reg.into_iter()
            .filter_map(|a| live.get(&a.id).filter(|l| l.state == SessionState::SignedIn).map(|l| (a.clone(), l.session.clone())))
            .collect()
    }

    /// Periodic keep-alive (one refresh per account every KEEPALIVE); no other background polling.
    pub async fn keepalive_loop(self: Arc<Self>) {
        let mut tick = tokio::time::interval(KEEPALIVE);
        tick.tick().await;
        loop {
            tick.tick().await;
            if *self.paused.lock().await {
                continue;
            }
            let accounts = self.registry.lock().await.accounts.clone();
            for a in accounts {
                self.check_account(&a).await;
            }
        }
    }

    pub async fn status(&self) -> Response {
        let reg = self.registry.lock().await;
        let live = self.live.lock().await;
        let signing = self.signing_in.lock().await.clone();
        let mut accounts: Vec<AccountStatus> = reg.accounts.iter().map(|a| status_of(a, live.get(&a.id))).collect();
        for st in accounts.iter_mut() {
            let (sync, held) = self.sync.status(&st.id).await;
            st.sync = sync;
            st.held = held;
        }
        #[cfg(feature = "chat")]
        for st in accounts.iter_mut() {
            if reg.get(&st.id).map(|a| a.deployment.matrix_url.is_some() && a.modules.chat).unwrap_or(false) {
                st.chat = Some(self.chat.state(&st.id).await.unwrap_or(SessionState::SignedOut));
            }
        }
        if let Some(name) = signing {
            accounts.push(AccountStatus {
                id: String::new(),
                label: name.clone(),
                deployment: name,
                domain: String::new(),
                state: SessionState::SigningIn,
                detail: Some("finish signing in on your organisation's sign-in page".into()),
                services: vec![],
                files_url: String::new(),
                held: None,
                drive: None,
                sync: None,
                chat: None,
            });
        }
        Response::Status { accounts, paused: *self.paused.lock().await, agent: ou_core::VERSION.into() }
    }

    async fn discover(&self, input: &str) -> Response {
        let d = match self.discover_inner(input).await {
            Ok(d) => d,
            Err(e) => return Response::Error { message: e },
        };
        let id = new_account_id();
        let mut p = self.pending.lock().await;
        p.retain(|_, (_, t)| t.elapsed() < DISCOVERY_TTL);
        p.insert(id.clone(), (d.clone(), Instant::now()));
        Response::Discovered { discovery_id: id, deployment: d }
    }

    async fn discover_inner(&self, input: &str) -> Result<Deployment, String> {
        #[cfg(feature = "test-support")]
        if let Ok(j) = std::env::var("OU_TEST_DISCOVERY_JSON") {
            return serde_json::from_str(&j).map_err(|e| e.to_string());
        }
        let parsed = discovery::parse_input(input).map_err(|e| e.to_string())?;
        discovery::discover(&discovery::HttpFetcher(self.http.clone()), &parsed).await.map_err(|e| e.to_string())
    }

    async fn sign_in(self: &Arc<Self>, discovery_id: &str, in_app: bool) -> Response {
        let Some((d, _)) = self.pending.lock().await.remove(discovery_id) else {
            return Response::Error { message: "this sign-in request expired; enter your address again".into() };
        };
        self.start_sign_in(d, in_app).await
    }

    /// Runs the sign-in for `d`; with `in_app`, waits for the authorize page and returns it for the GUI's sign-in window.
    async fn start_sign_in(self: &Arc<Self>, d: Deployment, in_app: bool) -> Response {
        {
            let mut s = self.signing_in.lock().await;
            if s.is_some() {
                return Response::Error { message: "another sign-in is in progress".into() };
            }
            *s = Some(d.name.clone());
        }
        let origins = d.origins();
        let (handoff, rx) = if in_app {
            let (h, rx) = crate::signin::Handoff::new();
            (Some(h), Some(rx))
        } else {
            (None, None)
        };
        let me = self.clone();
        tokio::spawn(async move {
            let r = me.sign_in_flow(d, handoff.clone()).await;
            *me.signing_in.lock().await = None;
            match r {
                Ok(id) => info!("account {id}: signed in"),
                Err(e) => {
                    warn!("sign-in failed: {e}");
                    if let Some(h) = handoff {
                        h.fail(&e);
                    }
                }
            }
        });
        match rx {
            Some(rx) => crate::signin::started(rx, &origins).await,
            None => Response::SignInStarted { window: None },
        }
    }

    async fn sign_in_again(self: &Arc<Self>, id: &str, in_app: bool) -> Response {
        let Some(a) = self.account(id).await else { return Response::Error { message: "unknown account".into() } };
        self.start_sign_in(a.deployment, in_app).await
    }

    async fn sign_in_flow(&self, d: Deployment, handoff: Option<crate::signin::Handoff>) -> Result<String, String> {
        let meta = ProviderMetadata::discover(&self.http, &d.issuer).await.map_err(|e| e.to_string())?;
        let client = ClientConfig { client_id: d.client_id.clone(), scopes: SCOPES.iter().map(|s| s.to_string()).collect() };
        let (tokens, claims) = oidc::sign_in(&self.http, &meta, &client, d.login_hint.as_deref(), SIGN_IN_TIMEOUT, crate::signin::opener(handoff))
            .await
            .map_err(|e| e.to_string())?;
        let claims = claims.ok_or("the identity provider returned no ID token")?;
        let label = claims.email.clone().or(claims.preferred_username.clone()).unwrap_or_else(|| claims.sub.clone());
        let mut reg = self.registry.lock().await;
        // Same person signing in again: reuse the account (keeps its sync settings), new tokens.
        let account = match reg.accounts.iter().find(|a| a.deployment.issuer == d.issuer && a.subject == claims.sub) {
            Some(a) => a.clone(),
            None => {
                let a = Account {
                    id: new_account_id(),
                    deployment: d,
                    subject: claims.sub.clone(),
                    label,
                    created_at: oidc::now(),
                    modules: Modules::default(),
                    sync_root: None,
                };
                reg.add(a.clone()).map_err(|e| e.to_string())?;
                reg.save(&self.root).map_err(|e| e.to_string())?;
                a
            }
        };
        drop(reg);
        let session = Arc::new(Session::new(&account.id, KEYCLOAK_SECRET, &account.deployment.client_id, meta, account.origins(), self.http.clone(), self.store.clone()));
        session.adopt(tokens).await.map_err(|e| e.to_string())?;
        let mut live = self.live.lock().await;
        live.insert(account.id.clone(), Live { session, state: SessionState::SignedIn, detail: None });
        Ok(account.id)
    }

    async fn account(&self, id: &str) -> Option<Account> {
        if !valid_id(id) {
            return None;
        }
        self.registry.lock().await.get(id).cloned()
    }

    async fn sign_out(&self, id: &str) -> Response {
        let Some(a) = self.account(id).await else { return Response::Error { message: "unknown account".into() } };
        let session = self.live.lock().await.get(&a.id).map(|l| l.session.clone());
        match session {
            Some(s) => {
                if let Err(e) = s.sign_out().await {
                    return Response::Error { message: e.to_string() };
                }
            }
            None => {
                let _ = AccountSecrets::new(self.store.as_ref(), &a.id).map(|s| s.delete(KEYCLOAK_SECRET));
            }
        }
        self.set_live_state(&a, None, SessionState::SignedOut, Some("signed out".into())).await;
        info!("account {}: signed out", a.id);
        Response::Ok
    }

    /// Removes the account from this computer: signs out, deletes its secrets and its cache directory. The user's sync folder is
    /// never deleted by the app (brief: no promise of remote/local wipe without a verified feature).
    async fn remove(&self, id: &str) -> Response {
        let Some(a) = self.account(id).await else { return Response::Error { message: "unknown account".into() } };
        let _ = self.sign_out(id).await;
        if let Ok(s) = AccountSecrets::new(self.store.as_ref(), &a.id) {
            let _ = s.purge();
        }
        self.live.lock().await.remove(&a.id);
        self.sync.forget(&a.id).await;
        let mut reg = self.registry.lock().await;
        let _ = reg.remove(&a.id);
        if let Err(e) = reg.save(&self.root) {
            return Response::Error { message: e.to_string() };
        }
        let dir = a.data_dir(&self.root);
        if dir.starts_with(self.root.join("accounts")) {
            let _ = std::fs::remove_dir_all(dir);
        }
        info!("account {}: removed", a.id);
        Response::Ok
    }

    /// Never logged. Scoped to the account's files origin (the mapped drive's only server).
    async fn access_token(&self, id: &str) -> Response {
        let Some(a) = self.account(id).await else { return Response::Error { message: "unknown account".into() } };
        let session = self.live.lock().await.get(&a.id).map(|l| l.session.clone());
        let Some(session) = session else { return Response::Error { message: "signed out".into() } };
        let files = match url::Url::parse(&a.deployment.files_url) {
            Ok(u) => u,
            Err(_) => return Response::Error { message: "invalid files URL".into() },
        };
        match session.access_token(&files).await {
            Ok(t) => Response::AccessToken { token: ou_core::ipc::SecretString(t) },
            Err(e) => Response::Error { message: e.to_string() },
        }
    }

    async fn open_service(&self, id: &str, s: Service) -> Response {
        let Some(a) = self.account(id).await else { return Response::Error { message: "unknown account".into() } };
        let Some(u) = service_url(&a, s) else { return Response::Error { message: "this service is not available".into() } };
        self.open_external(&a, &u)
    }

    /// The start URL of an in-app service window and the origins it may navigate to (the deployment's own, plus MAS for chat).
    async fn service_window(&self, id: &str, s: Service) -> Response {
        let Some(a) = self.account(id).await else { return Response::Error { message: "unknown account".into() } };
        let Some(raw) = service_url(&a, s) else { return Response::Error { message: "this service is not available".into() } };
        let mut origins = a.origins();
        let u = match urlpolicy::open_external(&raw, &origins) {
            Ok(u) => u,
            Err(e) => return Response::Error { message: e.to_string() },
        };
        if s == Service::Chat {
            for o in self.mas_origins(&a).await {
                origins.add(&o);
            }
        }
        Response::ServiceUrl { url: u.to_string(), deployment: a.deployment.name.clone(), origins: origins.to_vec() }
    }

    /// MAS's origins from the homeserver's auth metadata (stable endpoint first, then MSC2965's unstable one); empty on failure.
    async fn mas_origins(&self, a: &Account) -> Vec<url::Url> {
        let Some(m) = a.deployment.matrix_url.as_deref() else { return vec![] };
        for path in ["_matrix/client/v1/auth_metadata", "_matrix/client/unstable/org.matrix.msc2965/auth_metadata"] {
            let Some(u) = sub_path(m, path) else { continue };
            let fut = self.http.get(&u).send();
            let Ok(Ok(r)) = tokio::time::timeout(Duration::from_secs(5), fut).await else { continue };
            if !r.status().is_success() {
                continue;
            }
            if let Ok(body) = r.text().await {
                let v = auth_metadata_origins(&body);
                if !v.is_empty() {
                    return v;
                }
            }
        }
        vec![]
    }

    async fn open_sync_folder(&self, id: &str) -> Response {
        let Some(a) = self.account(id).await else { return Response::Error { message: "unknown account".into() } };
        match crate::browser::open_folder(&crate::sync::folder(&a)) {
            Ok(()) => Response::Ok,
            Err(message) => Response::Error { message },
        }
    }

    fn open_external(&self, a: &Account, raw: &str) -> Response {
        match urlpolicy::open_external(raw, &a.origins()) {
            Ok(u) => match crate::browser::open(&u) {
                Ok(()) => Response::Ok,
                Err(e) => Response::Error { message: e },
            },
            Err(e) => Response::Error { message: e.to_string() },
        }
    }

    #[cfg(not(feature = "chat"))]
    async fn chat_request(&self, _req: Request) -> Response {
        Response::Error { message: "chat is not available in this build".into() }
    }

    #[cfg(feature = "chat")]
    async fn chat_request(self: &Arc<Self>, req: Request) -> Response {
        let id = match &req {
            Request::ChatSignIn { account_id, .. }
            | Request::ChatSignOut { account_id }
            | Request::ChatRooms { account_id }
            | Request::ChatHistory { account_id, .. }
            | Request::ChatSend { account_id, .. }
            | Request::ChatSendFile { account_id, .. }
            | Request::ChatDownload { account_id, .. }
            | Request::ChatSearch { account_id, .. }
            | Request::ChatMarkRead { account_id, .. }
            | Request::ChatStartMeeting { account_id, .. } => account_id.clone(),
            _ => return Response::Error { message: "not a chat request".into() },
        };
        let Some(a) = self.account(&id).await else { return Response::Error { message: "unknown account".into() } };
        if !a.modules.chat {
            return Response::Error { message: "chat is turned off for this account".into() };
        }
        let hub = &self.chat;
        match req {
            Request::ChatSignIn { in_app, .. } => hub.sign_in(a, self.root.clone(), self.store.clone(), self.events.clone(), in_app).await,
            Request::ChatSignOut { .. } => hub.sign_out(&a.id).await,
            Request::ChatRooms { .. } => hub.rooms(&a.id).await,
            Request::ChatHistory { room_id, limit, .. } => hub.history(&a.id, &room_id, limit).await,
            Request::ChatSend { room_id, body, .. } => hub.send(&a.id, &room_id, &body).await,
            Request::ChatSendFile { room_id, path, .. } => hub.send_file(&a.id, &room_id, &path).await,
            Request::ChatDownload { room_id, event_id, .. } => hub.download(&a.id, &room_id, &event_id).await,
            Request::ChatSearch { query, .. } => hub.search(&a.id, &query).await,
            Request::ChatMarkRead { room_id, event_id, .. } => hub.mark_read(&a.id, &room_id, &event_id).await,
            Request::ChatStartMeeting { room_id, .. } => hub.start_meeting(&a, &room_id).await,
            _ => Response::Error { message: "not a chat request".into() },
        }
    }

    pub async fn handle(self: &Arc<Self>, req: Request) -> Response {
        match req {
            Request::Hello { protocol, .. } => {
                if protocol != PROTOCOL {
                    return Response::Error { message: format!("protocol {protocol} not supported (agent speaks {PROTOCOL})") };
                }
                Response::Hello { protocol: PROTOCOL, agent: ou_core::VERSION.into() }
            }
            Request::Status {} => self.status().await,
            Request::Discover { input } => self.discover(&input).await,
            Request::SignIn { discovery_id, in_app } => self.sign_in(&discovery_id, in_app).await,
            Request::SignInAgain { account_id, in_app } => self.sign_in_again(&account_id, in_app).await,
            Request::ServiceUrl { account_id, service } => self.service_window(&account_id, service).await,
            Request::OpenSyncFolder { account_id } => self.open_sync_folder(&account_id).await,
            Request::SignOut { account_id } => self.sign_out(&account_id).await,
            Request::RemoveAccount { account_id } => self.remove(&account_id).await,
            Request::OpenService { account_id, service } => self.open_service(&account_id, service).await,
            Request::OpenExternal { account_id, url } => match self.account(&account_id).await {
                Some(a) => self.open_external(&a, &url),
                None => Response::Error { message: "unknown account".into() },
            },
            Request::SetPaused { paused } => {
                *self.paused.lock().await = paused;
                Response::Ok
            }
            Request::AccessToken { account_id } => self.access_token(&account_id).await,
            Request::ApprovePlan { account_id, plan_id } => match self.account(&account_id).await {
                Some(a) => match self.sync.approve(&self.root, &a, &plan_id).await {
                    Ok(()) => Response::Ok,
                    Err(message) => Response::Error { message },
                },
                None => Response::Error { message: "unknown account".into() },
            },
            Request::RejectPlan { account_id, plan_id } => match self.account(&account_id).await {
                Some(a) => match self.sync.reject(&a, &plan_id).await {
                    Ok(()) => Response::Ok,
                    Err(message) => Response::Error { message },
                },
                None => Response::Error { message: "unknown account".into() },
            },
            Request::PollEvents { since, wait_ms } => {
                let (next, events) = self.events.poll(since, wait_ms).await;
                Response::Events { next, events }
            }
            Request::ChatSignIn { .. }
            | Request::ChatSignOut { .. }
            | Request::ChatRooms { .. }
            | Request::ChatHistory { .. }
            | Request::ChatSend { .. }
            | Request::ChatSendFile { .. }
            | Request::ChatDownload { .. }
            | Request::ChatSearch { .. }
            | Request::ChatMarkRead { .. }
            | Request::ChatStartMeeting { .. } => self.chat_request(req).await,
            Request::Shutdown {} => {
                self.shutdown.notify_one();
                Response::Ok
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(portal: Option<&str>) -> Account {
        let d: Deployment = serde_json::from_value(serde_json::json!({
            "domain": "a.example", "name": "A", "issuer": "https://auth.a.example/realms/ou", "client_id": "c",
            "files_url": "https://cloud.a.example/", "portal_url": portal, "matrix_url": "https://matrix.a.example/",
            "chat_web_url": "https://chat.a.example/", "mail_web_url": "https://mail.a.example/web/",
            "source": "web_finger", "login_hint": null, "foreign_hosts": []
        }))
        .unwrap();
        Account { id: "aa".into(), deployment: d, subject: "s".into(), label: "l".into(), created_at: 0, modules: Modules::default(), sync_root: None }
    }

    #[test]
    fn service_urls_stay_on_the_deployment() {
        let a = account(Some("https://app.a.example/"));
        assert_eq!(service_url(&a, Service::Meetings).as_deref(), Some("https://app.a.example/meet"));
        assert_eq!(service_url(&a, Service::Calendar).as_deref(), Some("https://mail.a.example/web/"));
        assert_eq!(service_url(&a, Service::Files).as_deref(), Some("https://cloud.a.example/"));
        let b = account(Some("https://a.example/portal"));
        assert_eq!(service_url(&b, Service::Meetings).as_deref(), Some("https://a.example/portal/meet"));
        for s in [Service::Portal, Service::Files, Service::Chat, Service::Mail, Service::Calendar, Service::Contacts, Service::Meetings] {
            let u = service_url(&a, s).unwrap();
            assert!(urlpolicy::open_external(&u, &a.origins()).is_ok(), "{s:?}");
        }
        let st = status_of(&a, None);
        assert!(st.services.contains(&Service::Meetings));
        let none = account(None);
        assert_eq!(service_url(&none, Service::Meetings), None);
        let st = status_of(&none, None);
        assert!(!st.services.contains(&Service::Meetings) && !st.services.contains(&Service::Portal));
    }

    #[test]
    fn mas_origins_from_auth_metadata() {
        let v = auth_metadata_origins(r#"{"issuer":"https://mas.a.example/","authorization_endpoint":"https://mas.a.example/authorize"}"#);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].host_str(), Some("mas.a.example"));
        assert!(auth_metadata_origins(r#"{"issuer":"http://mas.a.example/"}"#).is_empty());
        assert!(auth_metadata_origins(r#"{"issuer":"javascript:alert(1)"}"#).is_empty());
        assert!(auth_metadata_origins("not json").is_empty());
    }
}
