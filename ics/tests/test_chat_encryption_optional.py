"""Chat without encryption keys (owner 2026-12-12: "chat is WAY too complicated with encryption keys, etc. it should just WORK"; chose:
end-to-end encryption off by default, optional per room). Two parts: the homeserver's well-known tells clients to create rooms and DMs
unencrypted (never force_disable: a user can still encrypt a room), and element-web -ou3 gates its three key prompts on the user being in
an encrypted room (blueprints/build/collab/element-web-ou3/patch_bundle.py; deployed: 1.12.35-ou3, recipe: 1.12.38-ou3)."""
import importlib.util
import json
import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
FRONT = (ROOT / "blueprints/catalog/templates/chat/front.conf").read_text()
OU3 = ROOT / "blueprints/build/collab/element-web-ou3"
spec = importlib.util.spec_from_file_location("patch_bundle", OU3 / "patch_bundle.py")
pb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pb)


def well_known():
    m = re.search(r"location = /\.well-known/matrix/client \{.*?return 200 '(.+?)';", FRONT, re.S)
    assert m
    return json.loads(m.group(1).replace("@MATRIX_HOST@", "m.example").replace("@MAS_HOST@", "mas.example"))


def test_new_rooms_are_unencrypted_but_encryption_stays_available():
    wk = well_known()
    assert wk["io.element.e2ee"] == {"default": False}
    assert "force_disable" not in json.dumps(wk)          # a user can still turn encryption on for a room
    assert wk["org.matrix.msc2965.authentication"]["issuer"] == "https://mas.example/"   # sign-in unchanged


def test_the_catalog_pins_a_patched_element_image():
    comp = yaml.safe_load((ROOT / "blueprints/catalog/components/chat.yaml").read_text())
    el = next(u for u in comp["artifacts"] if u["name"] == "element-web")
    assert el["version"] in ("1.12.35-ou3", "1.12.38-ou3")               # 1.12.35-ou3 until the owner builds and re-pins 1.12.38-ou3
    assert re.fullmatch(r"sha256:[0-9a-f]{64}", el["digest"])


PATCHED_SHA256 = {"element-web-app.js": "525355537d399c398268ff6f00b0f41446a9949e7d12ee3a062b132deee0ce50",
                  "5438.js": "4375fa301b3312a80685309a561cbf89caa8c0e841ccf095a3070b2d7e5f6976"}


def test_the_image_layer_checks_the_upstream_and_the_patched_files():
    cf = (OU3 / "Containerfile").read_text()
    for fname, sha in pb.UPSTREAM_SHA256.items():
        assert f"{sha}  $D/{fname}" in cf
        assert f"{PATCHED_SHA256[fname]}  /tmp/ou-patch/{fname}" in cf
    assert f"D=/usr/share/element-web/bundles/{pb.BUNDLE_DIR};" in cf and 'image.version="1.12.38-ou3"' in cf
    build = (OU3 / "build.sh").read_text()
    assert "BASE_DIGEST=${BASE_DIGEST:?" in build and f"bundles/{pb.BUNDLE_DIR}" in build
    collab = (ROOT / "blueprints/build/collab/build.sh").read_text()
    assert f"ELEMENT_V={pb.VERSION};" in collab and f"ou/element-web {pb.VERSION}-ou2" in collab


def synthetic():
    texts = {f: "/*head*/" for f in pb.UPSTREAM_SHA256}
    for fname, _, old, _ in pb.PATCHES:
        texts[fname] += old
    return {f: t + "/*tail*/" for f, t in texts.items()}


def test_every_prompt_is_gated_on_an_encrypted_room():
    res = pb.patch(synthetic())
    out = "".join(res.values())
    gate = "isEncryptionEnabledInRoom(r.roomId)))).some(Boolean)"
    assert out.count(gate) == 3
    # 1: after sign-in, the security screens only when crypto exists AND the user is in an encrypted room
    assert "return!i||!(await Promise.all(e.getRooms()" in res["element-web-app.js"]
    assert out.index("this.onShowPostLoginScreen()") < out.index("COMPLETE_SECURITY")
    # 2: this device: no recovery/verify toast without an encrypted room
    assert 'this.setDeviceState("ok",e);return}' in res["5438.js"]
    # 3: other devices: "unverified sign-in" toasts need cross-signing AND an encrypted room
    assert "s=await n.isCrossSigningReady()&&(await Promise.all(this.client.getRooms()" in res["5438.js"]
    # nothing that could weaken encryption itself
    for bad in ("force_disable", "exportRoomKeys", "resetEncryption", "bootstrapSecretStorage"):
        assert bad not in out


@pytest.mark.parametrize("drop", range(3))
def test_a_different_bundle_is_refused(drop):
    texts = synthetic()
    fname, _, old, _ = pb.PATCHES[drop]
    texts[fname] = texts[fname].replace(old, "")
    with pytest.raises(SystemExit, match="anchor"):
        pb.patch(texts)


def test_an_anchor_twice_is_refused():
    with pytest.raises(SystemExit, match="2 times"):
        texts = synthetic()
        texts["5438.js"] += pb.PATCHES[1][2]
        pb.patch(texts)


def test_the_wrong_input_file_is_refused(tmp_path):
    for fname, text in synthetic().items():
        (tmp_path / fname).write_text(text)
    with pytest.raises(SystemExit, match="not the upstream"):
        pb.main(str(tmp_path), str(tmp_path / "out"))


def test_bundles_revalidate_so_browsers_pick_up_the_patched_file():
    assert "location /bundles/ { expires -1; try_files $uri =404; }" in FRONT
