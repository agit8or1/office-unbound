//! Office Unbound Desktop GUI (Tauri 2: WebView2 on Windows, WKWebView on macOS). A client of the per-user background agent (`ou-agent.exe`, installed next
//! to this executable): closing the window only hides it; sync and sessions continue in the agent. "Quit Office Unbound" in
//! the tray stops both. The webview gets status, never tokens.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

// The GUI targets Windows (WebView2) and macOS (WKWebView, roadmap P11.13). On Linux this crate builds a stub, so
// `cargo test --workspace` needs no GTK, WebKitGTK or D-Bus development packages (ADR-0022: a Linux GUI is Phase 7).
#[cfg(any(windows, target_os = "macos"))]
mod app;
#[cfg(any(windows, target_os = "macos"))]
mod windows;

fn main() {
    #[cfg(any(windows, target_os = "macos"))]
    app::run();
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        eprintln!("Office Unbound Desktop's GUI is built for Windows and macOS only; the agent (ou-agent) runs everywhere.");
        std::process::exit(2);
    }
}
