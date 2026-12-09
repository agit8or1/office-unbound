//! Opens a URL in the user's default browser. No shell: Windows uses ShellExecuteW with the URL as the only argument (the URL has
//! already passed `urlpolicy`/OIDC validation and is https); macOS runs `/usr/bin/open` and Linux dev `xdg-open`, each with an argument
//! vector.

use url::Url;

pub fn open(u: &Url) -> Result<(), String> {
    if u.scheme() != "https" && !cfg!(feature = "test-support") {
        return Err("only https URLs are opened".into());
    }
    #[cfg(feature = "test-support")]
    if let Ok(f) = std::env::var("OU_TEST_BROWSER_FILE") {
        return std::fs::write(f, u.as_str()).map_err(|e| e.to_string());
    }
    platform_open(u)
}

#[cfg(windows)]
fn platform_open(u: &Url) -> Result<(), String> {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    let w = |s: &str| s.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>();
    let (verb, file) = (w("open"), w(u.as_str()));
    // SAFETY: NUL-terminated wide strings that outlive the call.
    let r = unsafe { ShellExecuteW(std::ptr::null_mut(), verb.as_ptr(), file.as_ptr(), std::ptr::null(), std::ptr::null(), SW_SHOWNORMAL) };
    if (r as isize) > 32 {
        Ok(())
    } else {
        Err(format!("ShellExecuteW failed ({})", r as isize))
    }
}

#[cfg(target_os = "macos")]
fn platform_open(u: &Url) -> Result<(), String> {
    // The URL starts with "https:" (checked above), so `open` can never read it as one of its flags.
    std::process::Command::new("/usr/bin/open").arg(u.as_str()).spawn().map(|_| ()).map_err(|e| e.to_string())
}

#[cfg(not(any(windows, target_os = "macos")))]
fn platform_open(u: &Url) -> Result<(), String> {
    std::process::Command::new("xdg-open").arg(u.as_str()).spawn().map(|_| ()).map_err(|e| e.to_string())
}

/// Opens one of the agent's own folders (the account's sync folder) in Explorer / Finder. The path never comes from the GUI; it
/// must be an existing absolute directory, so nothing but a folder window can result (no program is ever started this way).
pub fn open_folder(p: &std::path::Path) -> Result<(), String> {
    if !p.is_absolute() {
        return Err("not an absolute folder path".into());
    }
    match std::fs::metadata(p) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => return Err("the sync folder is not a folder".into()),
        Err(_) => return Err("the sync folder does not exist yet".into()),
    }
    #[cfg(feature = "test-support")]
    if let Ok(f) = std::env::var("OU_TEST_BROWSER_FILE") {
        return std::fs::write(f, p.display().to_string()).map_err(|e| e.to_string());
    }
    platform_open_folder(p)
}

#[cfg(windows)]
fn platform_open_folder(p: &std::path::Path) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    let verb: Vec<u16> = "explore".encode_utf16().chain(std::iter::once(0)).collect();
    let file: Vec<u16> = p.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    // SAFETY: NUL-terminated wide strings that outlive the call. "explore" on a directory opens an Explorer window.
    let r = unsafe { ShellExecuteW(std::ptr::null_mut(), verb.as_ptr(), file.as_ptr(), std::ptr::null(), std::ptr::null(), SW_SHOWNORMAL) };
    if (r as isize) > 32 {
        Ok(())
    } else {
        Err(format!("ShellExecuteW failed ({})", r as isize))
    }
}

#[cfg(target_os = "macos")]
fn platform_open_folder(p: &std::path::Path) -> Result<(), String> {
    // Absolute path (starts with "/"), so `open` never reads it as a flag.
    std::process::Command::new("/usr/bin/open").arg(p).spawn().map(|_| ()).map_err(|e| e.to_string())
}

#[cfg(not(any(windows, target_os = "macos")))]
fn platform_open_folder(p: &std::path::Path) -> Result<(), String> {
    std::process::Command::new("xdg-open").arg(p).spawn().map(|_| ()).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    #[test]
    fn open_folder_refuses_files_relative_and_missing_paths() {
        assert!(super::open_folder(std::path::Path::new("relative/dir")).is_err());
        assert!(super::open_folder(&std::env::temp_dir().join("ou-no-such-folder-7f3a")).is_err());
        let f = std::env::temp_dir().join(format!("ou-open-folder-test-{}.txt", std::process::id()));
        std::fs::write(&f, b"x").unwrap();
        assert_eq!(super::open_folder(&f), Err("the sync folder is not a folder".into()));
        let _ = std::fs::remove_file(&f);
    }
}
