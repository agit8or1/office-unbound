#!/usr/bin/env python3
"""Element Web 1.12.38-ou3: chat without encryption keys unless a room is encrypted (owner 2026-12-12: "chat is WAY too complicated
with encryption keys, etc. it should just WORK"; chose: encryption off by default, optional per room).

The homeserver's /.well-known/matrix/client says io.element.e2ee.default=false, so new rooms and DMs are created unencrypted and users
can still turn encryption on per room. That setting alone does not stop Element asking for keys at every sign-in (its "confirm your
identity" / set-up-encryption screens and the recovery and unverified-session toasts run whenever cross-signing exists or could be set
up). This patch gates exactly those three places on "the user is in at least one encrypted room":

  1. MatrixChat.postLoginSetup (element-web-app.js): no COMPLETE_SECURITY / E2E_SETUP screen after sign-in unless the user is in an
     encrypted room;
  2. DeviceListenerCurrentDevice.recheck (chunk 5438.js): no set-up-recovery / verify-this-device toast unless the user is in an
     encrypted room;
  3. DeviceListenerOtherDevices.recheck (chunk 5438.js): no "unverified sign-in" toasts unless the user is in an encrypted room.

Nothing is decrypted, exported or escrowed; encryption itself is untouched. A user in an encrypted room gets Element's unchanged flow.
Upstream behaviour reference: element-web v1.12.38 apps/web/src/components/structures/MatrixChat.tsx (postLoginSetup),
apps/web/src/device-listener/DeviceListenerCurrentDevice.ts and DeviceListenerOtherDevices.ts (recheck), docs/e2ee.md.

History: 1.12.35-ou3 patched only element-web-app.js. In 1.12.38 the device listeners moved to the lazily loaded chunk 5438.js (loaded by
name, no subresource integrity) and the minifier renamed the identifiers of patch 1; the logic of all three places is unchanged
(compared 2027-01-01 against the release tarball, sha256 ecd24924..., GitHub asset digest).

Every input must be the exact file of the v1.12.38 release (sha256 below) and every anchor must occur exactly once in its file.
usage: patch_bundle.py <bundle directory> <output directory>
"""
import hashlib
import sys
from pathlib import Path

VERSION = "1.12.38"
BUNDLE_DIR = "5520ee6bd995e28ec3fa"                                  # bundles/<hash>/ of the v1.12.38 release
UPSTREAM_SHA256 = {
    "element-web-app.js": "c7cee4b57be74b2dd6a191e672246dfeec2d3c137a4d28fb6cfadedb70246481",
    "5438.js": "5becf50ecb2b929cf920e11af0a1de5af1cb412eabd1d08292dc77149f573f6b",
}


def in_encrypted_room(client: str, crypto: str) -> str:
    return f"(await Promise.all({client}.getRooms().map(r=>{crypto}.isEncryptionEnabledInRoom(r.roomId)))).some(Boolean)"


# (file, name, anchor, replacement)
PATCHES = [
    ("element-web-app.js", "post-login screens",
     "n?this.setStateForNewView({view:YC.A.COMPLETE_SECURITY}):await(async e=>{const t=(0,Li.I)(e),i=e.getCrypto();return!i||t&&!await(0,wi.qM)"
     "(e.getRooms(),({roomId:e})=>i.isEncryptionEnabledInRoom(e))})(e)?this.onShowPostLoginScreen():(",
     "await(async e=>{const i=e.getCrypto();return!i||!" + in_encrypted_room("e", "i") + "})(e)?this.onShowPostLoginScreen():"
     "n?this.setStateForNewView({view:YC.A.COMPLETE_SECURITY}):("),
    ("5438.js", "this-device toasts",
     "async recheck(e){const t=this.client.getCrypto();if(!t)return;",
     "async recheck(e){const t=this.client.getCrypto();if(!t)return;if(!" + in_encrypted_room("this.client", "t")
     + "){this.setDeviceState(\"ok\",e);return}"),
    ("5438.js", "other-device toasts",
     "s=await n.isCrossSigningReady()",
     "s=await n.isCrossSigningReady()&&" + in_encrypted_room("this.client", "n")),
]


def patch(texts: dict[str, str]) -> dict[str, str]:
    out = dict(texts)
    for fname, name, old, new in PATCHES:
        n = out[fname].count(old)
        if n != 1:
            raise SystemExit(f"anchor '{name}' found {n} times in {fname} (expected 1): not the bundle this patch was made for")
        out[fname] = out[fname].replace(old, new)
    return out


def main(src: str, dst: str) -> None:
    texts = {}
    for fname, want in UPSTREAM_SHA256.items():
        raw = (Path(src) / fname).read_bytes()
        got = hashlib.sha256(raw).hexdigest()
        if got != want:
            raise SystemExit(f"{src}/{fname}: sha256 {got} is not the upstream v{VERSION} file")
        texts[fname] = raw.decode("utf-8")
    Path(dst).mkdir(parents=True, exist_ok=True)
    for fname, text in patch(texts).items():
        data = text.encode("utf-8")
        (Path(dst) / fname).write_bytes(data)
        print("patched", fname, hashlib.sha256(data).hexdigest())


if __name__ == "__main__":
    main(*sys.argv[1:3])
