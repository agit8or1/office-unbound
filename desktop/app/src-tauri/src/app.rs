//! The Windows and macOS GUI (compiled only there; see main.rs).

use std::path::PathBuf;
use std::time::Duration;

use ou_core::ipc::{Request, Response, Service};
use serde::Serialize;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, WindowEvent};
use tauri_plugin_autostart::{MacosLauncher, ManagerExt};

pub(crate) fn root() -> PathBuf {
    ou_core::accounts::default_root()
}

fn agent_path() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let name = if cfg!(windows) { "ou-agent.exe" } else { "ou-agent" };
    Some(exe.parent()?.join(name))
}

/// Starts the agent if it is not running. Direct process start with no shell and no arguments from the webview.
pub(crate) async fn ensure_agent() -> Result<(), String> {
    if ou_agent::client::request(&root(), &Request::Status {}).await.is_ok() {
        return Ok(());
    }
    let path = agent_path().ok_or("agent not found")?;
    let mut cmd = std::process::Command::new(&path);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        cmd.creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS);
    }
    cmd.spawn().map_err(|e| format!("could not start {}: {e}", path.display()))?;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if ou_agent::client::request(&root(), &Request::Status {}).await.is_ok() {
            return Ok(());
        }
    }
    Err("the background agent did not start".into())
}

/// Commands answer only the app's own window. Remote service windows cannot reach them anyway (Tauri 2 refuses app commands from
/// remote origins without a `remote` capability, and none exists); this is the second lock.
fn main_only<R: tauri::Runtime>(w: &tauri::Webview<R>) -> Result<(), String> {
    if w.label() == "main" {
        Ok(())
    } else {
        Err("not allowed from this window".into())
    }
}

/// The webview's only door to the agent: the typed request set minus `Shutdown` (quitting is a tray action) and minus
/// `AccessToken` (tokens never reach the webview). Interactive sign-ins always run in the system browser (security audit
/// 2026-12-12: no embedded authorization page; the shell clears `in_app`, the webview cannot choose). A successful sign-out or
/// account removal also deletes that account's web profile (crate::windows::forget_account).
#[tauri::command]
async fn agent(app: AppHandle, webview: tauri::Webview, req: Request) -> Result<Response, String> {
    main_only(&webview)?;
    let req = match req {
        Request::Shutdown {} | Request::AccessToken { .. } => return Err("not allowed from the window".into()),
        Request::SignIn { discovery_id, .. } => Request::SignIn { discovery_id, in_app: false },
        Request::SignInAgain { account_id, .. } => Request::SignInAgain { account_id, in_app: false },
        Request::ChatSignIn { account_id, .. } => Request::ChatSignIn { account_id, in_app: false },
        r => r,
    };
    let forget = match &req {
        Request::SignOut { account_id } | Request::RemoveAccount { account_id } => Some(account_id.clone()),
        _ => None,
    };
    ensure_agent().await?;
    match ou_agent::client::request(&root(), &req).await? {
        // Never sent for in_app=false; refused rather than shown, so no path renders an authorization page in a webview.
        Response::SignInStarted { window: Some(_) } => Err("sign-in must use the system browser".into()),
        Response::Ok if forget.is_some() => {
            crate::windows::forget_account(&app, forget.as_deref().unwrap_or_default());
            Ok(Response::Ok)
        }
        r => Ok(r),
    }
}

/// Opens (or focuses) the in-app window of an account's service; the URL comes from the agent, never from the webview.
#[tauri::command]
async fn open_window(app: AppHandle, webview: tauri::Webview, account_id: String, service: Service) -> Result<(), String> {
    main_only(&webview)?;
    crate::windows::open_service(&app, &account_id, service).await
}

#[derive(Serialize)]
struct AppInfo {
    version: &'static str,
    data_dir: String,
    log_file: String,
    autostart: bool,
    /// "windows" or "macos": wording only (tray vs menu bar, Windows vs Mac sign-in).
    platform: &'static str,
}

#[tauri::command]
fn app_info(app: AppHandle, webview: tauri::Webview) -> Result<AppInfo, String> {
    main_only(&webview)?;
    let r = root();
    Ok(AppInfo {
        version: ou_core::VERSION,
        data_dir: r.display().to_string(),
        log_file: r.join("logs").join("agent.log").display().to_string(),
        autostart: app.autolaunch().is_enabled().unwrap_or(false),
        platform: if cfg!(target_os = "macos") { "macos" } else { "windows" },
    })
}

#[tauri::command]
fn set_autostart(app: AppHandle, webview: tauri::Webview, enabled: bool) -> Result<bool, String> {
    main_only(&webview)?;
    let al = app.autolaunch();
    if enabled { al.enable() } else { al.disable() }.map_err(|e| e.to_string())?;
    al.is_enabled().map_err(|e| e.to_string())
}

fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

async fn quit_all(app: AppHandle) {
    let _ = ou_agent::client::request(&root(), &Request::Shutdown {}).await;
    app.exit(0);
}

pub fn run() {
    let minimized = std::env::args().any(|a| a == "--minimized");
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| show_main(app)))
        .plugin(tauri_plugin_autostart::init(MacosLauncher::LaunchAgent, Some(vec!["--minimized"])))
        .invoke_handler(tauri::generate_handler![agent, open_window, app_info, set_autostart])
        .setup(move |app| {
            let open = MenuItem::with_id(app, "open", "Open Office Unbound", true, None::<&str>)?;
            let files = MenuItem::with_id(app, "files", "Open Files", true, None::<&str>)?;
            let pause = MenuItem::with_id(app, "pause", "Pause background activity", true, None::<&str>)?;
            let resume = MenuItem::with_id(app, "resume", "Resume background activity", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "Quit Office Unbound", true, None::<&str>)?;
            let sep = PredefinedMenuItem::separator(app)?;
            let menu = Menu::with_items(app, &[&open, &files, &pause, &resume, &sep, &quit])?;
            TrayIconBuilder::with_id("main")
                .icon(app.default_window_icon().cloned().expect("bundle icon"))
                .tooltip("Office Unbound")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, e| {
                    let app = app.clone();
                    match e.id.as_ref() {
                        "open" => show_main(&app),
                        "files" => {
                            tauri::async_runtime::spawn(async move {
                                if let Ok(Response::Status { accounts, .. }) = ou_agent::client::request(&root(), &Request::Status {}).await {
                                    if let Some(a) = accounts.into_iter().find(|a| !a.id.is_empty()) {
                                        let _ = crate::windows::open_service(&app, &a.id, Service::Files).await;
                                    }
                                }
                            });
                        }
                        "pause" | "resume" => {
                            let paused = e.id.as_ref() == "pause";
                            tauri::async_runtime::spawn(async move {
                                let _ = ou_agent::client::request(&root(), &Request::SetPaused { paused }).await;
                            });
                        }
                        "quit" => {
                            tauri::async_runtime::spawn(quit_all(app));
                        }
                        _ => {}
                    }
                })
                .on_tray_icon_event(|tray, e| {
                    if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = e {
                        show_main(tray.app_handle());
                    }
                })
                .build(app)?;
            tauri::async_runtime::spawn(async {
                let _ = ensure_agent().await;
                // Profiles of accounts that no longer exist (removed while the app was not running, or a delete that failed) go.
                if let Ok(Response::Status { accounts, .. }) = ou_agent::client::request(&root(), &Request::Status {}).await {
                    let keep: Vec<String> = accounts.into_iter().map(|a| a.id).collect();
                    ou_core::webprofile::sweep(&root(), &keep);
                }
            });
            if !minimized {
                show_main(app.handle());
            }
            Ok(())
        })
        .on_window_event(|w, e| {
            // Closing the main window keeps the app in the tray; background work lives in the agent anyway. Service and sign-in
            // windows close normally.
            if let (WindowEvent::CloseRequested { api, .. }, "main") = (e, w.label()) {
                api.prevent_close();
                let _ = w.hide();
            }
        })
        .run(tauri::generate_context!())
        .expect("Office Unbound Desktop failed to start");
}
