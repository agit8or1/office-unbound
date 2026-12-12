//! Per-account web profiles for the app's service windows (security audit 2026-12-12, browser session isolation).
//!
//! Every account gets its own browser storage: cookies, local/session storage, IndexedDB, cache and service workers. Two accounts
//! (two users, two tenants, two organisations, or the same person at two MSP customers) never see each other's sessions, and
//! signing out of one account deletes exactly that account's storage. Windows of the SAME account share the profile on purpose:
//! one sign-in covers mail, files, chat and the portal of that deployment (the intended SSO).
//!
//! Windows/Linux: a data directory `<root>/webview/<account id>` (WebView2 user data folder). macOS 14+: a WKWebsiteDataStore
//! identifier derived from the account id (WKWebView has no data directory). The account id is checked with
//! [`crate::ipc::valid_id`] first, so it can never escape `<root>/webview`.
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// Domain separation: the identifier of an account's store is not reusable as anything else.
const CONTEXT: &[u8] = b"ou-desktop/webview-profile/v1\0";

/// The account's profile directory, or None for an id that is not a valid account id.
pub fn dir(root: &Path, account_id: &str) -> Option<PathBuf> {
    crate::ipc::valid_id(account_id).then(|| root.join("webview").join(account_id))
}

/// The account's WKWebsiteDataStore identifier (16 bytes, a UUID's worth): SHA-256(context || id), first 16 bytes, with the
/// RFC 9562 version (8, custom) and variant bits set so WebKit accepts it as a UUID.
pub fn store_id(account_id: &str) -> Option<[u8; 16]> {
    if !crate::ipc::valid_id(account_id) {
        return None;
    }
    let h = Sha256::new().chain_update(CONTEXT).chain_update(account_id.as_bytes()).finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&h[..16]);
    id[6] = (id[6] & 0x0f) | 0x80;
    id[8] = (id[8] & 0x3f) | 0x80;
    Some(id)
}

/// Deletes an account's profile directory (sign-out, account removal). Missing is fine. WebView2 may still hold files for a moment
/// after the last window closed, so the caller retries; the directory is also swept at the next start ([`sweep`]).
pub fn remove(root: &Path, account_id: &str) -> std::io::Result<()> {
    let Some(d) = dir(root, account_id) else { return Ok(()) };
    match std::fs::remove_dir_all(&d) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Removes the profiles of accounts that are not signed in any more (`keep`: ids that may keep their storage). Run at start, before
/// any window exists, so nothing holds the files.
pub fn sweep(root: &Path, keep: &[String]) -> usize {
    let Ok(rd) = std::fs::read_dir(root.join("webview")) else { return 0 };
    let mut n = 0;
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if !keep.iter().any(|k| *k == name) && remove(root, &name).is_ok() && crate::ipc::valid_id(&name) {
            n += 1;
        }
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accounts_get_separate_profiles_and_bad_ids_none() {
        let root = Path::new("/r");
        assert_eq!(dir(root, "a1").unwrap(), Path::new("/r/webview/a1"));
        assert_ne!(dir(root, "a1"), dir(root, "a2"));
        for bad in ["", "..", "../x", "a/b", "a\\b"] {
            assert!(dir(root, bad).is_none(), "{bad}");
            assert!(store_id(bad).is_none(), "{bad}");
        }
        let (x, y) = (store_id("a1").unwrap(), store_id("a2").unwrap());
        assert_ne!(x, y);
        assert_eq!(x, store_id("a1").unwrap(), "stable across starts");
        assert_eq!(x[6] >> 4, 8);
        assert_eq!(x[8] >> 6, 2);
    }

    #[test]
    fn sign_out_removes_only_that_account_and_sweep_keeps_signed_in_ones() {
        let t = std::env::temp_dir().join(format!("ou-webprofile-{}", std::process::id()));
        for a in ["a1", "a2", "a3"] {
            let d = dir(&t, a).unwrap().join("EBWebView/Default");
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("Cookies"), b"session").unwrap();
        }
        remove(&t, "a1").unwrap();
        remove(&t, "a1").unwrap(); // idempotent
        assert!(!dir(&t, "a1").unwrap().exists());
        assert!(dir(&t, "a2").unwrap().join("EBWebView/Default/Cookies").exists());
        assert_eq!(sweep(&t, &["a2".to_string()]), 1);
        assert!(dir(&t, "a2").unwrap().exists() && !dir(&t, "a3").unwrap().exists());
        std::fs::remove_dir_all(&t).unwrap();
    }
}
