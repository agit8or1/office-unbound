fn main() {
    // tauri-build generates the Windows/macOS resources and context; nothing to do for the Linux stub.
    if matches!(std::env::var("CARGO_CFG_TARGET_OS").as_deref(), Ok("windows") | Ok("macos")) {
        tauri_build::build()
    }
}
