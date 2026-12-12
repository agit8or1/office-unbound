"""Chat without encryption keys (owner 2026-12-12: "chat is WAY too complicated with encryption keys, etc. it should just WORK"; chose:
end-to-end encryption off by default, optional per room). Two parts: the homeserver's well-known tells clients to create rooms and DMs
unencrypted (never force_disable: a user can still encrypt a room), and element-web 1.12.35-ou3 gates its three key prompts on the user
being in an encrypted room (blueprints/build/collab/element-web-ou3/patch_bundle.py)."""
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


def test_the_catalog_pins_the_patched_element_image():
    comp = yaml.safe_load((ROOT / "blueprints/catalog/components/chat.yaml").read_text())
    el = next(u for u in comp["artifacts"] if u["name"] == "element-web")
    assert el["version"] == "1.12.35-ou3"
    assert el["digest"] == "sha256:fd0dc51f30af8642490105d119400e228f01495f932261ecc40e311d1bd3c84d"


def test_the_image_layer_checks_both_the_upstream_and_the_patched_file():
    cf = (OU3 / "Containerfile").read_text()
    assert pb.UPSTREAM_SHA256 in cf
    assert "c7acfacbee52b7d7c09ca73b031d09a3b5d9ad05916d98e5faf48b7ebd8f515f" in cf
    assert "sha256:13210cdafd616799bc3673a7ac7c6cb11ea58ae201c5f369c5d08c2eaecb01a3" in (OU3 / "build.sh").read_text()


def synthetic():
    return "/*head*/" + "".join(old for _, old, _ in pb.PATCHES) + "/*tail*/"


def test_every_prompt_is_gated_on_an_encrypted_room():
    out = pb.patch(synthetic())
    gate = "isEncryptionEnabledInRoom(r.roomId)))).some(Boolean)"
    assert out.count(gate) == 3
    # 1: after sign-in, the security screens only when crypto exists AND the user is in an encrypted room
    assert "return!n||!(await Promise.all(e.getRooms()" in out
    assert out.index("this.onShowPostLoginScreen()") < out.index("COMPLETE_SECURITY")
    # 2: this device: no recovery/verify toast without an encrypted room
    assert 'this.setDeviceState("ok",e);return}' in out
    # 3: other devices: "unverified sign-in" toasts need cross-signing AND an encrypted room
    assert "s=await n.isCrossSigningReady()&&(await Promise.all(this.client.getRooms()" in out
    # nothing that could weaken encryption itself
    for bad in ("force_disable", "exportRoomKeys", "resetEncryption", "bootstrapSecretStorage"):
        assert bad not in out


@pytest.mark.parametrize("drop", range(3))
def test_a_different_bundle_is_refused(drop):
    text = synthetic().replace(pb.PATCHES[drop][1], "")
    with pytest.raises(SystemExit, match="anchor"):
        pb.patch(text)


def test_an_anchor_twice_is_refused():
    with pytest.raises(SystemExit, match="2 times"):
        pb.patch(synthetic() + pb.PATCHES[1][1])


def test_the_wrong_input_file_is_refused(tmp_path):
    src = tmp_path / "element-web-app.js"
    src.write_text(synthetic())
    with pytest.raises(SystemExit, match="not the upstream"):
        pb.main(str(src), str(tmp_path / "out.js"))


def test_bundles_revalidate_so_browsers_pick_up_the_patched_file():
    assert "location /bundles/ { expires -1; try_files $uri =404; }" in FRONT
