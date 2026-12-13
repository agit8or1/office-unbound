//! In-app windows for the deployment's web apps (Files, Mail/Calendar/Contacts, Portal, Meetings, Chat).
//!
//! Security model (ADR-0022 addendum, 0.1.0-alpha.4):
//! * These windows show remote pages and get **no IPC**: no capability lists them (capabilities/main.json names only "main"),
//!   Tauri 2 refuses app commands from remote origins unless a capability with a `remote` context allows them (none does), and
//!   every command also checks that it was called from the "main" window.
//! * Navigation is limited by `ou_core::urlpolicy::navigation` (pure, unit-tested): the account's own origins stay in the window;
//!   other https links open in the system browser; everything else is blocked. New-window requests (`target=_blank`,
//!   `window.open`) get the same decision and open as another managed in-app window or in the system browser, never as an
//!   unmanaged popup.
//! * The URL and the allowed origins come from the agent (`ServiceUrl`), never from the webview.
//! * The app's own sign-ins (Keycloak, and MAS for chat) run in the **system browser** (security audit 2026-12-12, RFC 8252:
//!   authorization code + PKCE + loopback redirect, state/nonce/issuer/audience checked by the agent). The app never shows its
//!   own authorization page in a webview, so it can never see the password or the identity provider's cookies.
//! * Each account has its **own web profile** (`ou_core::webprofile`): cookies, storage and caches are never shared between
//!   accounts (users, tenants, organisations); windows of one account share theirs, so one web sign-in covers all its services.
//!   Signing out or removing an account closes its windows and deletes its profile; profiles of accounts that no longer exist
//!   are swept at start. No token is ever injected: each web app signs in with its own web sign-in.
//! * TLS is the platform webview's (WebView2 / WKWebView) default validation; nothing here changes it. Downloads use the webview's
//!   own download handling (WebView2: the user's Downloads folder with its download bar); pages cannot write files anywhere else.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ou_core::ipc::{Request, Response, Service};
use ou_core::urlpolicy::{self, Navigation, OriginSet};
use tauri::webview::NewWindowResponse;
use tauri::{AppHandle, Manager, Runtime, Url, WebviewUrl, WebviewWindowBuilder};

static SEQ: AtomicU64 = AtomicU64::new(1);

fn next_label(prefix: &str) -> String {
    format!("{prefix}-{}", SEQ.fetch_add(1, Ordering::Relaxed))
}

/// Mail, Calendar and Contacts are one web app (grommunio-web), so they share one window per account.
fn window_key(s: Service) -> &'static str {
    match s {
        Service::Portal => "portal",
        Service::Files => "files",
        Service::Chat => "chat",
        Service::Mail | Service::Calendar | Service::Contacts => "mail",
        Service::Meetings => "meetings",
    }
}

fn window_title(s: Service) -> &'static str {
    match s {
        Service::Portal => "Portal",
        Service::Files => "Files",
        Service::Chat => "Chat",
        Service::Mail | Service::Calendar | Service::Contacts => "Mail, calendar and contacts",
        Service::Meetings => "Meetings",
    }
}

/// Windows of one account: `svc-<id>-<service>` and the pages they opened, `svc-<id>-page-<n>`.
fn account_prefix(account_id: &str) -> String {
    format!("svc-{account_id}-")
}

/// Puts the window into the account's own web profile (see the module docs).
fn with_profile<'a, R: Runtime, M: Manager<R>>(
    b: WebviewWindowBuilder<'a, R, M>,
    account_id: &str,
) -> tauri::Result<WebviewWindowBuilder<'a, R, M>> {
    let bad = || tauri::Error::InvalidWebviewUrl("invalid account");
    #[cfg(target_os = "macos")]
    {
        let id = ou_core::webprofile::store_id(account_id).ok_or_else(bad)?;
        Ok(b.data_store_identifier(id))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let dir = ou_core::webprofile::dir(&crate::app::root(), account_id).ok_or_else(bad)?;
        Ok(b.data_directory(dir))
    }
}

/// Hands a link to the system browser, at most one per second per window (a page cannot flood the desktop with tabs).
fn to_browser(last: &Mutex<Option<Instant>>, u: Url) {
    let mut g = last.lock().unwrap();
    if g.is_some_and(|t| t.elapsed() < Duration::from_secs(1)) {
        return;
    }
    *g = Some(Instant::now());
    std::thread::spawn(move || {
        let _ = ou_agent::browser::open(&u);
    });
}

/// Builds a window for remote pages of one account with the navigation policy applied to navigations and new windows.
/// `sign_in`: the window closes itself shortly after the agent's loopback page ("You can close this window") has loaded.
fn build_remote<R: Runtime>(
    app: &AppHandle<R>,
    label: &str,
    title: &str,
    url: Url,
    allowed: OriginSet,
    size: (f64, f64),
    account_id: &str,
) -> tauri::Result<tauri::WebviewWindow<R>> {
    let last = Arc::new(Mutex::new(None::<Instant>));
    let (nav_allowed, nav_last) = (allowed.clone(), last.clone());
    let (nw_allowed, nw_app, nw_title, nw_account) = (allowed, app.clone(), title.to_string(), account_id.to_string());
    with_profile(WebviewWindowBuilder::new(app, label, WebviewUrl::External(url)), account_id)?
        .title(title)
        .inner_size(size.0, size.1)
        .min_inner_size(420.0, 420.0)
        .center()
        // Let the pages receive file drops (uploads); the shell has no drop handling of its own for these windows.
        .disable_drag_drop_handler()
        .on_navigation(move |u| match urlpolicy::navigation(u, &nav_allowed) {
            Navigation::Allow => true,
            Navigation::Browser(u) => {
                to_browser(&nav_last, u);
                false
            }
            Navigation::Block => false,
        })
        .on_new_window(move |u, _features| {
            match urlpolicy::navigation(&u, &nw_allowed) {
                // An in-deployment link that asks for a new window: another managed in-app window with the same policy.
                Navigation::Allow if u.scheme() == "https" => {
                    let (app, allowed, title, acct) = (nw_app.clone(), nw_allowed.clone(), nw_title.clone(), nw_account.clone());
                    tauri::async_runtime::spawn(async move {
                        // Same account, same profile: the page stays inside that account's session.
                        let label = next_label(&format!("{}page", account_prefix(&acct)));
                        if let Ok(w) = build_remote(&app, &label, &title, u, allowed, (1100.0, 760.0), &acct) {
                            focus(&w);
                        }
                    });
                }
                Navigation::Browser(u) => to_browser(&last, u),
                _ => {}
            }
            NewWindowResponse::Deny
        })
        .build()
}

fn focus<R: Runtime>(w: &tauri::WebviewWindow<R>) {
    let _ = w.show();
    let _ = w.unminimize();
    let _ = w.set_focus();
}

/// Opens (or focuses) the in-app window of one account's service. The URL and its origins come from the agent.
pub async fn open_service<R: Runtime>(app: &AppHandle<R>, account_id: &str, service: Service) -> Result<(), String> {
    if !ou_core::ipc::valid_id(account_id) {
        return Err("unknown account".into());
    }
    let label = format!("{}{}", account_prefix(account_id), window_key(service));
    if let Some(w) = app.get_webview_window(&label) {
        focus(&w);
        return Ok(());
    }
    crate::app::ensure_agent().await?;
    let r = ou_agent::client::request(&crate::app::root(), &Request::ServiceUrl { account_id: account_id.into(), service }).await?;
    let (url, deployment, origins) = match r {
        Response::ServiceUrl { url, deployment, origins } => (url, deployment, origins),
        Response::Error { message } => return Err(message),
        _ => return Err("unexpected answer from the agent".into()),
    };
    let url = Url::parse(&url).map_err(|_| "invalid service URL".to_string())?;
    let allowed = OriginSet::from_origins(&origins);
    if urlpolicy::navigation(&url, &allowed) != Navigation::Allow {
        return Err("this link is not part of your Office Unbound deployment".into());
    }
    let title = format!("{} \u{2014} {deployment}", window_title(service));
    let w = build_remote(app, &label, &title, url, allowed, (1200.0, 820.0), account_id).map_err(|e| e.to_string())?;
    focus(&w);
    Ok(())
}

/// Sign-out or removal of an account: close its windows and delete its web profile, so the next person or tenant on this
/// computer starts from empty storage. The browsing data is cleared through a live webview of the profile first (the only way on
/// macOS, where the store is not a directory), then the directory is removed (Windows), retried while WebView2 lets go of it.
pub fn forget_account<R: Runtime>(app: &AppHandle<R>, account_id: &str) {
    if !ou_core::ipc::valid_id(account_id) {
        return;
    }
    let prefix = account_prefix(account_id);
    let mut cleared = false;
    for (label, w) in app.webview_windows() {
        if label.starts_with(&prefix) {
            cleared |= w.clear_all_browsing_data().is_ok();
            let _ = w.destroy();
        }
    }
    if !cleared {
        let label = next_label(&format!("{prefix}wipe"));
        if let Ok(b) = with_profile(WebviewWindowBuilder::new(app, &label, WebviewUrl::External("about:blank".parse().unwrap())), account_id) {
            if let Ok(w) = b.visible(false).build() {
                let _ = w.clear_all_browsing_data();
                let _ = w.destroy();
            }
        }
    }
    let id = account_id.to_string();
    tauri::async_runtime::spawn(async move {
        for _ in 0..10 {
            if ou_core::webprofile::remove(&crate::app::root(), &id).is_ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    });
}
