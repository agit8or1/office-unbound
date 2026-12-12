#!/usr/bin/env python3
"""Element Web 1.12.35-ou3: chat without encryption keys unless a room is encrypted (owner 2026-12-12: "chat is WAY too complicated
with encryption keys, etc. it should just WORK"; chose: encryption off by default, optional per room).

The homeserver's /.well-known/matrix/client says io.element.e2ee.default=false, so new rooms and DMs are created unencrypted and users
can still turn encryption on per room. That setting alone does not stop Element asking for keys at every sign-in (its "confirm your
identity" / set-up-encryption screens and the recovery and unverified-session toasts run whenever cross-signing exists or could be set
up). This patch gates exactly those three places on "the user is in at least one encrypted room":

  1. MatrixChat.postLoginSetup: no COMPLETE_SECURITY / E2E_SETUP screen after sign-in unless the user is in an encrypted room;
  2. DeviceListenerCurrentDevice.recheck: no set-up-recovery / verify-this-device toast unless the user is in an encrypted room;
  3. DeviceListenerOtherDevices.recheck: no "unverified sign-in" toasts unless the user is in an encrypted room.

Nothing is decrypted, exported or escrowed; encryption itself is untouched. A user in an encrypted room gets Element's unchanged flow.
Upstream behaviour reference: element-web v1.12.35 apps/web/src/components/structures/MatrixChat.tsx (postLoginSetup),
apps/web/src/device-listener/DeviceListenerCurrentDevice.ts and DeviceListenerOtherDevices.ts (recheck), docs/e2ee.md.

The input must be the exact element-web-app.js of the PGP-verified v1.12.35 release (sha256 below); every anchor must occur once.
usage: patch_bundle.py <element-web-app.js> <out>
"""
import hashlib
import sys

UPSTREAM_SHA256 = "fb2be3572bb4351b84625e781026dbd40f97b59a7a82aceb6d2211be9bbf92a7"


def in_encrypted_room(client: str, crypto: str) -> str:
    return f"(await Promise.all({client}.getRooms().map(r=>{crypto}.isEncryptionEnabledInRoom(r.roomId)))).some(Boolean)"


PATCHES = [
    ("post-login screens",
     "i?this.setStateForNewView({view:ZT.A.COMPLETE_SECURITY}):await(async e=>{const t=(0,co.I)(e),n=e.getCrypto();return!n||t&&!await(0,Oe.qM)"
     "(e.getRooms(),({roomId:e})=>n.isEncryptionEnabledInRoom(e))})(e)?this.onShowPostLoginScreen():(",
     "await(async e=>{const n=e.getCrypto();return!n||!" + in_encrypted_room("e", "n") + "})(e)?this.onShowPostLoginScreen():"
     "i?this.setStateForNewView({view:ZT.A.COMPLETE_SECURITY}):("),
    ("this-device toasts",
     "async recheck(e){const t=this.client.getCrypto();if(!t)return;",
     "async recheck(e){const t=this.client.getCrypto();if(!t)return;if(!" + in_encrypted_room("this.client", "t")
     + "){this.setDeviceState(\"ok\",e);return}"),
    ("other-device toasts",
     "s=await n.isCrossSigningReady()",
     "s=await n.isCrossSigningReady()&&" + in_encrypted_room("this.client", "n")),
]


def patch(text: str) -> str:
    for name, old, new in PATCHES:
        n = text.count(old)
        if n != 1:
            raise SystemExit(f"anchor '{name}' found {n} times (expected 1): not the bundle this patch was made for")
        text = text.replace(old, new)
    return text


def main(src: str, dst: str) -> None:
    raw = open(src, "rb").read()
    got = hashlib.sha256(raw).hexdigest()
    if got != UPSTREAM_SHA256:
        raise SystemExit(f"{src}: sha256 {got} is not the upstream v1.12.35 element-web-app.js")
    out = patch(raw.decode("utf-8")).encode("utf-8")
    open(dst, "wb").write(out)
    print("patched", dst, hashlib.sha256(out).hexdigest())


if __name__ == "__main__":
    main(*sys.argv[1:3])
