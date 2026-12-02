//! File sync in the agent: one guarded `ou_files::engine::sync_cycle` per signed-in account every [`INTERVAL`] (sooner after an
//! approval, later after failures: [`ou_files::engine::backoff`]). The person's personal space is synced into
//! `<home>/Office Unbound - <domain>`. The data-safety guard decides whether a cycle runs; a held plan waits for `ApprovePlan`
//! of exactly that plan. The sync engine (`opencloudcmd`, GPL, a separate process) ships next to the agent; without it the
//! account shows sync as unavailable and nothing else changes.
use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ou_core::accounts::Account;
use ou_core::ipc::{HeldPlan, SyncState, SyncStatus};
use ou_core::session::{Session, TokenError, TokenProvider as _};
use ou_files::engine::{backoff, sync_cycle, CycleOutcome, EngineConfig};
use ou_files::guard::{GuardPolicy, Manifest};
use ou_files::webdav::{transfer_client, Client, FilesError, TokenProvider};
use tokio::sync::{Mutex, Notify};
use url::Url;

use crate::{info, warn};

/// Time between cycles of a healthy account. The engine itself only transfers what changed.
pub const INTERVAL: Duration = Duration::from_secs(120);
/// A run that takes longer is stopped; the engine's journal lets the next cycle continue.
pub const RUN_TIMEOUT: Duration = Duration::from_secs(2 * 3600);

/// The engine next to the agent: `engine/opencloudcmd(.exe)` (installer layout), the macOS app's `Resources/engine/OpenCloud.app`, or
/// beside the agent; `OU_SYNC_ENGINE` overrides
/// (development and the Linux test harness). `None`: sync unavailable in this installation.
pub fn engine_exe() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("OU_SYNC_ENGINE") {
        let p = PathBuf::from(p);
        return p.is_file().then_some(p);
    }
    let dir = std::env::current_exe().ok()?.parent()?.to_path_buf();
    let name = if cfg!(windows) { "opencloudcmd.exe" } else { "opencloudcmd" };
    let mut candidates = vec![dir.join("engine").join(name), dir.join(name)];
    if cfg!(target_os = "macos") {
        // macOS app layout: the agent is in Office Unbound.app/Contents/MacOS; the upstream OpenCloud.app (unmodified, so its own
        // signature and frameworks stay intact) is in Contents/Resources/engine.
        candidates.insert(0, dir.join("../Resources/engine/OpenCloud.app/Contents/MacOS").join(name));
    }
    candidates.into_iter().find(|p| p.is_file())
}

fn home() -> PathBuf {
    let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    std::env::var_os(var).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."))
}

/// The account's sync folder: its configured `sync_root`, else `<home>/Office Unbound - <domain>` (one folder per deployment, so
/// two accounts never share one; the guard's folder marker enforces that too).
pub fn folder(a: &Account) -> PathBuf {
    a.sync_root.clone().unwrap_or_else(|| default_folder(a))
}

pub fn default_folder(a: &Account) -> PathBuf {
    let domain: String = a.deployment.domain.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-').take(100).collect();
    home().join(format!("Office Unbound - {}", if domain.is_empty() { a.id.as_str() } else { domain.as_str() }))
}

pub fn state_dir(root: &Path, a: &Account) -> PathBuf {
    a.data_dir(root).join("sync")
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The account's OIDC session as the files client's token source, scoped to the files origin.
struct SessionTokens {
    session: Arc<Session>,
    files: Url,
}

impl TokenProvider for SessionTokens {
    fn access_token(&self) -> Pin<Box<dyn Future<Output = Result<String, FilesError>> + Send + '_>> {
        Box::pin(async move {
            self.session.access_token(&self.files).await.map_err(|e| match e {
                TokenError::Offline(m) => FilesError::Offline(m),
                _ => FilesError::Auth,
            })
        })
    }
}

#[derive(Default)]
struct Slot {
    status: Option<SyncStatus>,
    held: Option<HeldPlan>,
    failures: u32,
    next: Option<Instant>,
}

/// Per-account sync state shown by `Status`; `wake` runs the loop at once (after an approval).
#[derive(Default)]
pub struct SyncHub {
    slots: Mutex<HashMap<String, Slot>>,
    pub wake: Notify,
}

impl SyncHub {
    pub async fn status(&self, account_id: &str) -> (Option<SyncStatus>, Option<HeldPlan>) {
        let s = self.slots.lock().await;
        s.get(account_id).map(|x| (x.status.clone(), x.held.clone())).unwrap_or((None, None))
    }

    pub async fn forget(&self, account_id: &str) {
        self.slots.lock().await.remove(account_id);
    }

    async fn due(&self, account_id: &str) -> bool {
        self.slots.lock().await.get(account_id).and_then(|s| s.next).map_or(true, |t| Instant::now() >= t)
    }

    async fn set(&self, account_id: &str, status: SyncStatus, held: Option<HeldPlan>, failed: bool) {
        let mut s = self.slots.lock().await;
        let slot = s.entry(account_id.to_string()).or_default();
        slot.failures = if failed { slot.failures.saturating_add(1) } else { 0 };
        slot.next = Some(Instant::now() + if failed { backoff(slot.failures - 1) } else { INTERVAL });
        if let (Some(prev), true) = (slot.status.as_ref(), status.last_synced.is_none()) {
            let last = prev.last_synced;
            slot.status = Some(SyncStatus { last_synced: last, ..status });
        } else {
            slot.status = Some(status);
        }
        slot.held = held;
    }

    async fn mark_syncing(&self, account_id: &str, folder: &Path) {
        let mut s = self.slots.lock().await;
        let slot = s.entry(account_id.to_string()).or_default();
        let last = slot.status.as_ref().and_then(|x| x.last_synced);
        slot.status = Some(SyncStatus { state: SyncState::Syncing, folder: folder.display().to_string(), last_synced: last, detail: None });
    }

    /// Approves exactly the held plan `plan_id` (written into the guard manifest, which binds it to that plan) and runs the
    /// account's next cycle now. Plans without an id (a missing or foreign folder) cannot be approved here.
    pub async fn approve(&self, root: &Path, a: &Account, plan_id: &str) -> Result<(), String> {
        let held = self.slots.lock().await.get(&a.id).and_then(|s| s.held.clone());
        match held {
            Some(h) if !h.plan_id.is_empty() && h.plan_id == plan_id => {}
            Some(h) if h.plan_id.is_empty() => return Err("this hold cannot be approved here: check the sync folder".into()),
            _ => return Err("this plan is no longer the held plan".into()),
        }
        let dir = state_dir(root, a);
        let mut m = Manifest::load(&dir).map_err(|e| e.to_string())?.ok_or("no sync state for this account")?;
        m.approved_plan = Some(plan_id.to_string());
        m.save(&dir).map_err(|e| e.to_string())?;
        if let Some(s) = self.slots.lock().await.get_mut(&a.id) {
            s.next = None;
        }
        info!("account {}: sync plan approved", a.id);
        self.wake.notify_one();
        Ok(())
    }

    /// Keeps the hold (nothing is deleted or overwritten) and waits a full interval before checking again.
    pub async fn reject(&self, a: &Account, plan_id: &str) -> Result<(), String> {
        let mut s = self.slots.lock().await;
        let Some(slot) = s.get_mut(&a.id) else { return Err("no held plan".into()) };
        if slot.held.as_ref().map(|h| h.plan_id.as_str()) != Some(plan_id) {
            return Err("this plan is no longer the held plan".into());
        }
        slot.next = Some(Instant::now() + INTERVAL);
        info!("account {}: sync plan rejected; files stay as they are", a.id);
        Ok(())
    }
}

/// One cycle for one account. Never panics; every outcome becomes a status.
pub async fn run_account(hub: &SyncHub, root: &Path, a: &Account, session: Arc<Session>, exe: &Path) {
    let folder = folder(a);
    hub.mark_syncing(&a.id, &folder).await;
    let (status, held, failed) = match cycle(root, a, session, exe, &folder).await {
        Ok(CycleOutcome::Synced { item_errors, .. }) => {
            let detail = (!item_errors.is_empty()).then(|| format!("{} item(s) could not be synced: {}", item_errors.len(), item_errors.join("; ")));
            (st(SyncState::Idle, &folder, Some(now()), detail), None, false)
        }
        Ok(CycleOutcome::Skipped(r)) => (st(SyncState::Waiting, &folder, None, Some(r)), None, true),
        Ok(CycleOutcome::Held { reason, plan_id, local_deletes, remote_deletes, modified }) => {
            let plan = HeldPlan { plan_id, reason: reason.clone(), deletes: (local_deletes + remote_deletes) as u32, overwrites: modified as u32, sample: vec![] };
            (st(SyncState::Held, &folder, None, Some(reason)), Some(plan), false)
        }
        Ok(CycleOutcome::EngineFailed(e)) => (st(SyncState::Error, &folder, None, Some(e)), None, true),
        Err(e) => (st(SyncState::Error, &folder, None, Some(e)), None, true),
    };
    match status.state {
        SyncState::Idle => info!("account {}: synced", a.id),
        s => warn!("account {}: sync {:?}: {}", a.id, s, status.detail.as_deref().unwrap_or("")),
    }
    hub.set(&a.id, status, held, failed).await;
}

fn st(state: SyncState, folder: &Path, last_synced: Option<u64>, detail: Option<String>) -> SyncStatus {
    SyncStatus { state, folder: folder.display().to_string(), last_synced, detail }
}

async fn cycle(root: &Path, a: &Account, session: Arc<Session>, exe: &Path, folder: &Path) -> Result<CycleOutcome, String> {
    let files = Url::parse(&a.deployment.files_url).map_err(|e| e.to_string())?;
    let client = Client::new(transfer_client().map_err(|e| e.to_string())?, files.clone(), Arc::new(SessionTokens { session, files: files.clone() }))
        .map_err(|e| e.to_string())?;
    let space = match client.list_spaces().await {
        Ok(v) => v.into_iter().find(|s| s.drive_type == "personal").ok_or("your personal files space was not found on the server")?,
        Err(FilesError::Auth) => return Ok(CycleOutcome::Skipped("sign-in expired; sign in again to resume".into())),
        Err(FilesError::Offline(e)) => return Ok(CycleOutcome::Skipped(format!("offline: {e}"))),
        Err(e) => return Err(format!("could not list your files spaces: {e}")),
    };
    let sdir = state_dir(root, a);
    std::fs::create_dir_all(&sdir).map_err(|e| e.to_string())?;
    // Only before the very first sync: afterwards a missing folder means moved/unplugged, which the guard must see (never recreate).
    if Manifest::load(&sdir).map_err(|e| e.to_string())?.is_none() && !folder.exists() {
        std::fs::create_dir_all(folder).map_err(|e| format!("could not create the sync folder: {e}"))?;
    }
    let username = client.username().await.unwrap_or_default();
    let cfg = EngineConfig {
        exe: exe.to_path_buf(),
        server: files,
        space_id: space.id.clone(),
        local_dir: folder.to_path_buf(),
        remote_folder: String::new(),
        username,
        state_dir: sdir,
        unsynced_folders: vec![],
        download_limit_kbps: 0,
        max_sync_retries: 3,
        run_timeout: RUN_TIMEOUT,
    };
    sync_cycle(&client, &space, &cfg, &a.id, &GuardPolicy::default()).await.map_err(|e| e.to_string())
}

/// The agent's sync loop: every 15 s (or when woken) runs the accounts whose next cycle is due, one at a time.
pub async fn sync_loop(agent: Arc<crate::state::Agent>) {
    let Some(exe) = engine_exe() else {
        info!("file sync unavailable: the sync engine is not installed next to the agent");
        return;
    };
    info!("file sync engine: {}", exe.display());
    loop {
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(15)) => {}
            _ = agent.sync.wake.notified() => {}
        }
        if agent.is_paused().await {
            continue;
        }
        for (a, session) in agent.signed_in_sessions().await {
            if agent.sync.due(&a.id).await {
                run_account(&agent.sync, &agent.root, &a, session, &exe).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ou_core::discovery::{Deployment, Source};

    fn account(id: &str) -> Account {
        Account {
            id: id.into(),
            deployment: Deployment {
                domain: "acme.example".into(),
                name: "Acme".into(),
                issuer: "https://auth.acme.example/realms/ou".into(),
                client_id: "ou-desktop".into(),
                files_url: "https://cloud.acme.example".into(),
                portal_url: None,
                matrix_url: None,
                chat_web_url: None,
                mail_web_url: None,
                meet_url: None,
                office_url: None,
                source: Source::WebFinger,
                login_hint: None,
                foreign_hosts: vec![],
            },
            subject: "s".into(),
            label: "Ann".into(),
            created_at: 0,
            modules: Default::default(),
            sync_root: None,
        }
    }

    #[test]
    fn folder_names_are_per_deployment_and_safe() {
        let mut a = account("a2");
        assert!(default_folder(&a).ends_with("Office Unbound - acme.example"));
        a.deployment.domain = "../..\\evil".into();
        let f = default_folder(&a);
        assert!(f.ends_with("Office Unbound - ....evil"), "{f:?}");
        assert_eq!(f.parent(), Some(home().as_path()));
        a.sync_root = Some(PathBuf::from("/data/mine"));
        assert_eq!(folder(&a), PathBuf::from("/data/mine"));
    }

    #[tokio::test]
    async fn approval_is_bound_to_the_held_plan_and_reject_keeps_the_hold() {
        let root = std::env::temp_dir().join(format!("ou-sync-hub-{}", std::process::id()));
        let a = account("a2");
        let hub = SyncHub::default();
        assert!(hub.approve(&root, &a, "p1").await.is_err()); // nothing held
        let held = HeldPlan { plan_id: "p1".into(), reason: "60 of 100 files would be deleted".into(), deletes: 60, overwrites: 0, sample: vec![] };
        hub.set(&a.id, st(SyncState::Held, Path::new("/x"), None, None), Some(held), false).await;
        assert!(hub.approve(&root, &a, "p2").await.is_err()); // another plan
        assert!(hub.reject(&a, "p2").await.is_err());
        assert!(hub.reject(&a, "p1").await.is_ok());
        assert!(!hub.due(&a.id).await);
        // approving needs the manifest the held plan was computed against
        assert!(hub.approve(&root, &a, "p1").await.is_err());
        let dir = state_dir(&root, &a);
        std::fs::create_dir_all(&dir).unwrap();
        Manifest { account_id: "a2".into(), space_id: "s".into(), entries: Default::default(), approved_plan: None }.save(&dir).unwrap();
        hub.approve(&root, &a, "p1").await.unwrap();
        assert_eq!(Manifest::load(&dir).unwrap().unwrap().approved_plan.as_deref(), Some("p1"));
        assert!(hub.due(&a.id).await);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn a_failure_backs_off_and_keeps_the_last_sync_time() {
        let hub = SyncHub::default();
        hub.set("a", st(SyncState::Idle, Path::new("/x"), Some(42), None), None, false).await;
        hub.set("a", st(SyncState::Waiting, Path::new("/x"), None, Some("offline".into())), None, true).await;
        let (s, _) = hub.status("a").await;
        let s = s.unwrap();
        assert_eq!((s.state, s.last_synced), (SyncState::Waiting, Some(42)));
        assert!(!hub.due("a").await);
    }
}
