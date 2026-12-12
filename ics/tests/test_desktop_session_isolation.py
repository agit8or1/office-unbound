"""Security audit 2026-12-12, desktop app: embedded OAuth and browser session isolation. Source-level regression checks of the Tauri
shell (it builds only for Windows/macOS in CI); the Rust behaviour is unit-tested in desktop/crates/ou-core/src/webprofile.rs and
oidc.rs (cargo test --workspace)."""
import re
from pathlib import Path

D = Path(__file__).resolve().parents[2] / "desktop"
APP = (D / "app/src-tauri/src/app.rs").read_text()
WIN = (D / "app/src-tauri/src/windows.rs").read_text()
OIDC = (D / "crates/ou-core/src/oidc.rs").read_text()


def test_the_shell_never_asks_for_an_embedded_sign_in_and_refuses_one():
    assert "in_app: true" not in APP
    for req in ("SignIn { discovery_id, in_app: false }", "SignInAgain { account_id, in_app: false }", "ChatSignIn { account_id, in_app: false }"):
        assert req in APP
    assert 'Response::SignInStarted { window: Some(_) } => Err("sign-in must use the system browser".into())' in APP
    assert "open_sign_in" not in APP and "open_sign_in" not in WIN


def test_every_remote_window_gets_its_accounts_own_profile():
    assert re.search(r"with_profile\(WebviewWindowBuilder::new\(app, label, WebviewUrl::External\(url\)\), account_id\)\?", WIN)
    assert WIN.count("WebviewWindowBuilder::new(") == 2          # the service/page builder and the wipe window: both via with_profile
    assert "data_directory(dir)" in WIN and "data_store_identifier(id)" in WIN
    assert "build_remote(&app, &label, &title, u, allowed, (1100.0, 760.0), &acct)" in WIN   # popups stay in the same account


def test_sign_out_and_removal_delete_the_profile_and_start_sweeps():
    assert "Request::SignOut { account_id } | Request::RemoveAccount { account_id } => Some(account_id.clone())" in APP
    assert "crate::windows::forget_account(&app" in APP
    assert "clear_all_browsing_data()" in WIN and "ou_core::webprofile::remove(" in WIN
    assert "ou_core::webprofile::sweep(&root(), &keep)" in APP


def test_the_agent_flow_keeps_pkce_state_nonce_issuer_audience_checks():
    for needle in ('append_pair("code_challenge_method", "S256")', 'append_pair("nonce", &nonce)', "ct_eq(got.as_bytes(), state.as_bytes())",
                   "if self.issuer != expected_issuer", "c.nonce.as_deref() != Some(nonce)", 'TcpListener::bind("127.0.0.1:0")'):
        assert needle in OIDC, needle
