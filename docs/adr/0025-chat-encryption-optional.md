# ADR-0025: Chat end-to-end encryption off by default, optional per room

Status: **Accepted** (owner decision 2026-12-12). Implementation: **Implementing** (0.13.82: code, image and tests; live check on
officeunbound8 pending). Status words: ADR-0000. Replaces the 2026-12-01 owner decision "keep chat E2EE, smooth the per-device confirm".

## Context

Owner, 2026-12-12: "chat is WAY too complicated with encryption keys, etc. it should just WORK". With end-to-end encryption on for
every room, Element (1.12.35) asks every person to set up an identity and save a recovery key, and every new browser or computer to
"Confirm your digital identity"; without a saved key or another signed-in device earlier messages are unreadable. This cannot be made
invisible while the server cannot read messages. Asked explicitly (three options: off by default and optional / off completely / keep
E2EE with fewer prompts), the owner chose **off by default, optional**.

## Decision

1. The homeserver's `/.well-known/matrix/client` sets `io.element.e2ee.default = false` (Element docs/e2ee.md): new rooms and DMs are
   created unencrypted. `force_disable` is **not** set: anyone can still turn encryption on for a room; nobody can turn it off.
2. element-web **1.12.35-ou3** (a layer on the signed 1.12.35-ou2 image, `blueprints/build/collab/element-web-ou3/`) asks for keys only
   when the person is in at least one encrypted room: post-login security screens, this-device recovery/verify toasts and other-device
   "unverified sign-in" toasts. Unchanged upstream behaviour for anyone in an encrypted room.
3. Existing encrypted rooms stay encrypted. Nothing is decrypted, exported or escrowed. The demo seed creates unencrypted rooms.

## Consequences

- Unencrypted chat is protected in transit (TLS) and stored on the organisation's own Synapse; its administrators (and anyone with the
  database or backups) can read it, as with Teams or Slack. Documented in docs/user/README.md and docs/admin/known-limitations.md.
- Server-side search, history on every device and the Windows app's chat work for all ordinary rooms without verification.
- Each Element upgrade must re-derive the patch: `patch_bundle.py` refuses any bundle but the exact upstream v1.12.35 file.
- Tests: `ics/tests/test_chat_encryption_optional.py`, `ics/tests/test_demo_seed.py`.
