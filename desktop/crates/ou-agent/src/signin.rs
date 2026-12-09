//! Where an interactive sign-in page (Keycloak, or MAS for chat) is shown.
//!
//! Without a GUI (or when the GUI shell does not ask for it) the agent opens the system browser, as before. When the GUI shell asks
//! for an in-app sign-in, the page URL is handed back in the request's response instead, and the shell opens it in a sign-in window
//! that shares its web profile with the service windows: after one sign-in every service window has the deployment's Keycloak
//! session. The PKCE verifier, the loopback listener and the code exchange never leave the agent; only the authorize URL (which
//! carries the public `state`, `nonce` and code challenge) crosses to the shell, and no token ever does.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use ou_core::ipc::{Response, SignInWindow};
use ou_core::urlpolicy::{self, OriginSet};
use tokio::sync::oneshot;
use url::Url;

use crate::warn;

/// How long a sign-in request waits for its page (IdP metadata, MAS client registration); below the IPC client's 30 s timeout.
pub const HANDOFF_WAIT: Duration = Duration::from_secs(20);

type Slot = Arc<Mutex<Option<oneshot::Sender<Result<Url, String>>>>>;

/// One-shot hand-off of the sign-in page (or of the error that prevented it) from the sign-in task to the waiting request.
#[derive(Clone)]
pub struct Handoff(Slot);

impl Handoff {
    pub fn new() -> (Self, oneshot::Receiver<Result<Url, String>>) {
        let (tx, rx) = oneshot::channel();
        (Self(Arc::new(Mutex::new(Some(tx)))), rx)
    }

    fn send(&self, r: Result<Url, String>) -> bool {
        match self.0.lock().unwrap().take() {
            Some(tx) => tx.send(r).is_ok(),
            None => false,
        }
    }

    /// The sign-in failed before its page could be shown: the waiting request returns this error.
    pub fn fail(&self, e: &str) {
        let _ = self.send(Err(e.to_string()));
    }
}

/// The page opener handed to the OIDC / MAS sign-in: the system browser, or the in-app hand-off. If nobody waits for the hand-off
/// any more (the request timed out), the page still opens in the system browser so the sign-in can finish.
pub fn opener(h: Option<Handoff>) -> impl FnOnce(&Url) -> Result<(), String> {
    move |u: &Url| match h {
        Some(h) if h.send(Ok(u.clone())) => Ok(()),
        _ => crate::browser::open(u),
    }
}

/// Waits for the hand-off and builds the response for the GUI shell.
pub async fn started(rx: oneshot::Receiver<Result<Url, String>>, deployment: &OriginSet) -> Response {
    match tokio::time::timeout(HANDOFF_WAIT, rx).await {
        Ok(Ok(Ok(u))) => match urlpolicy::sign_in_window_origins(&u, deployment) {
            Ok(set) => Response::SignInStarted { window: Some(SignInWindow { url: u.to_string(), origins: set.to_vec() }) },
            Err(e) => {
                // Cannot happen for our own Keycloak/MAS URLs; never show a page the window policy cannot contain.
                warn!("sign-in page not shown in the app ({e}); using the system browser");
                match crate::browser::open(&u) {
                    Ok(()) => Response::SignInStarted { window: None },
                    Err(message) => Response::Error { message },
                }
            }
        },
        Ok(Ok(Err(message))) => Response::Error { message },
        Ok(Err(_)) => Response::Error { message: "sign-in could not start".into() },
        // Still preparing: the opener falls back to the system browser when the page is ready.
        Err(_) => Response::SignInStarted { window: None },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn deployment() -> OriginSet {
        let mut s = OriginSet::new();
        s.add(&Url::parse("https://auth.a.example/realms/ou").unwrap());
        s
    }

    #[tokio::test]
    async fn the_page_is_handed_to_the_window_with_its_loopback_origin() {
        let (h, rx) = Handoff::new();
        let u = Url::parse("https://auth.a.example/realms/ou/auth?redirect_uri=http%3A%2F%2F127.0.0.1%3A40000&state=s").unwrap();
        opener(Some(h))(&u).unwrap();
        match started(rx, &deployment()).await {
            Response::SignInStarted { window: Some(w) } => {
                assert_eq!(w.url, u.as_str());
                assert!(w.origins.contains(&"http://127.0.0.1:40000".to_string()));
                assert!(w.origins.contains(&"https://auth.a.example:443".to_string()));
            }
            r => panic!("{r:?}"),
        }
    }

    #[tokio::test]
    async fn an_error_before_the_page_reaches_the_request() {
        let (h, rx) = Handoff::new();
        h.fail("identity provider unreachable");
        assert_eq!(started(rx, &deployment()).await, Response::Error { message: "identity provider unreachable".into() });
        let (h, rx) = Handoff::new();
        drop(h);
        assert!(matches!(started(rx, &deployment()).await, Response::Error { .. }));
    }

    #[cfg(feature = "test-support")]
    #[tokio::test]
    async fn a_late_page_falls_back_to_the_system_browser() {
        let (h, rx) = Handoff::new();
        drop(rx);
        let f = std::env::temp_dir().join(format!("ou-signin-test-{}.txt", std::process::id()));
        std::env::set_var("OU_TEST_BROWSER_FILE", &f);
        let u = Url::parse("https://auth.a.example/realms/ou/auth?redirect_uri=http%3A%2F%2F127.0.0.1%3A40000").unwrap();
        opener(Some(h))(&u).unwrap();
        assert_eq!(std::fs::read_to_string(&f).unwrap(), u.as_str());
        let _ = std::fs::remove_file(&f);
    }
}
