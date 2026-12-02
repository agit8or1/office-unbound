# Office Unbound Desktop for Mac: build and smoke results (roadmap P11.13)

**Where:** GitHub-hosted macOS 15 runners, Apple silicon (`macos-15`) and Intel (`macos-15-intel`), workflow
`.github/workflows/desktop-macos.yml`, run [46899681455](https://github.com/agit8or1/office-unbound/actions/runs/46899681455),
commit `b014f32` (branch `desktop-macos-port`), 2026-12-02. Published as the GitHub pre-release
[`desktop-v0.1.0-alpha.3-macos`](https://github.com/agit8or1/office-unbound/releases/tag/desktop-v0.1.0-alpha.3-macos) (not "latest").

| Check | arm64 | x86_64 |
|---|---|---|
| Frontend typecheck, unit tests (9), build | PASS | PASS |
| `cargo test --workspace` (offline tests; ou-core 30 incl. the login keychain contract test, ou-files 41, ou-agent, ou-chat) | PASS | PASS |
| `keychain_contract` (set/get/list/delete/purge against the real login keychain) | PASS | PASS |
| Upstream OpenCloud 4.0.0 package: SHA-256 pinned (`desktop/ci/engine/macos.env`), `pkgutil --check-signature` Developer ID Installer: OpenCloud GmbH, Gatekeeper `accepted`, source "Notarized Developer ID" | PASS | PASS |
| App bundle: `office-unbound` and `ou-agent` present for the architecture; version 0.1.0-alpha.3 | PASS | PASS |
| Embedded OpenCloud.app keeps its upstream signature (`codesign --verify --deep --strict`); outer app ad hoc signature valid | PASS | PASS |
| `opencloudcmd --version` from inside the app: "OpenCloud Desktop 4.0.0.3642" | PASS | PASS |
| Agent alone: endpoint published, socket mode 600 in a 700 folder, `--status` answers, stops on `--quit` | PASS | PASS |
| GUI started: it starts the background agent itself and keeps running | PASS | PASS |
| Disk image created and `hdiutil verify` VALID (83.5 MB / 91.6 MB) | PASS | PASS |

The Windows workflow (`desktop-windows`) on the same commit also passed (the GUI crate now builds for Windows and macOS).

## Not covered yet

- Signing in to a real deployment, file sync and chat on a real Mac (the runners cannot reach the lab deployments). Owner/real-Mac test.
- Unsigned and not notarized: macOS asks once (System Settings > Privacy & Security > Open Anyway); an update may ask once for keychain access.
- No `cargo deny` supply-chain gate for the macOS target yet (the Windows target has one).
