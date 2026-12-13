# Rust dependency exceptions (desktop workspace)

`desktop/Cargo.lock` is audited against RustSec every week and on every push (`.github/workflows/security.yml`, job `rust-audit`,
cargo-audit 0.23.0). A vulnerability, an unsound crate or a yanked version fails the job and must be fixed. An *unmaintained* advisory
is reported, not suppressed, and must have a row here (`.github/scripts/rust_audit_check.py` fails on a missing or stale row).

Targets: the GUI crate (`app/src-tauri`) depends on Tauri only for Windows and macOS (`cfg(any(windows, target_os = "macos"))`);
the other crates build everywhere. Cargo.lock lists every platform's dependencies, including ones no target of ours compiles.

## Fixed 2026-12-12 (0.14.1)
- **glib 0.18.5** (RUSTSEC-2024-0429, GHSA-wrw7-89jp-8q8g, unsound `VariantStrIter`): came only through Tauri's Linux GTK backend
  (gtk 0.18 via tauri, wry, tao, muda, tray-icon, webkit2gtk 2), which no target of ours compiles. `cargo update` to the newest
  compatible parents (tauri 2.12.7 to 2.13.1, wry 0.58.2, tao 0.38.0, muda 0.22.2, tray-icon 0.27.0, webkit2gtk 3.1.0, gtk 0.19.0)
  moves it to **glib 0.22.11** (patched from 0.20.0). No override was needed.
- **proc-macro-error 1.0.4** (RUSTSEC-2024-0370, unmaintained): dropped by the same update (gtk3-macros 0.19 no longer uses it).
- chrono 0.4.45 to 0.4.46 (still flagged, see below).

## Open (unmaintained; cannot be removed without forcing incompatible versions)
| Crate | Advisory | Parent chain | Compiled for | Why it stays |
|---|---|---|---|---|
| `chrono` | RUSTSEC-2026-0543 | matrix-sdk 0.20.0 → oauth2 5.0.0 → chrono 0.4.46 | Windows, macOS, Linux (ou-chat) | oauth2 5.0.0 and matrix-sdk 0.20.0 are the newest releases; both require chrono. Unmaintained, no known vulnerability. Re-check when oauth2 or matrix-sdk move to `time`/`jiff`. |
| `derivative` | RUSTSEC-2024-0388 | matrix-sdk 0.20.0 → matrix_indexed_db_futures 0.7.0 → wasm_evt_listener 0.1.0 → derivative 2.2.0 | none (wasm32 browser builds only) | Lock file entry only: matrix-sdk's IndexedDB store is for wasm32; `cargo tree --target all` reaches it on no desktop target. |
| `zbus_names` | RUSTSEC-2026-0371 | tauri-plugin-single-instance 2.5.5 → zbus 5.19.0 → zbus_names 4.3.5 | none (Linux D-Bus backend of the plugin; the plugin is a Windows/macOS-only dependency of ours) | Merged into zbus 6; the newest single-instance plugin (2.5.5) still requires zbus ^5.9. |
| `zvariant` | RUSTSEC-2026-0370 | same chain, zbus 5.19.0 → zvariant 5.15.1 | none (as above) | as above |
| `zvariant_derive` | RUSTSEC-2026-0372 | same chain, zvariant 5.15.1 → zvariant_derive 5.15.1 | none (as above) | as above |

Verified with `cargo tree --workspace --target all -i <crate>` and `cargo tree --target x86_64-pc-windows-msvc / aarch64-apple-darwin /
x86_64-unknown-linux-gnu` (none of the four Linux/wasm-only crates appears on those targets).

## Compiler warnings kept visible (not suppressed)

| Warning | Where | Why it stays | Plan |
|---|---|---|---|
| `rustls::crypto::ring::default_provider` deprecated since rustls 0.23.48 ("no support for post-quantum algorithms") | `desktop/crates/ou-core/src/http.rs` `install_crypto_provider()` | Since rustls 0.23.48, the *ring* provider has no hybrid post-quantum key exchange (X25519MLKEM768). Certificate verification and TLS 1.2/1.3 are unchanged. Switching to `aws-lc-rs` changes the crypto backend and the Windows cross-build toolchain (cmake, nasm), so it is a feature change, not a maintenance patch. | Move the desktop client to the `aws-lc-rs` provider with post-quantum key exchange in a desktop release; verify the Windows build and a live sign-in. No `#[allow(deprecated)]` until then. |
