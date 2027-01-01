#!/bin/bash
# Local check of the ou3 patch: upstream vs patched Element, each signed in to a fake homeserver (mockhs.py, loopback only) once with
# only an unencrypted room and once in an encrypted room. Expected: upstream KEY-PROMPT twice; patched CHAT (plain) and KEY-PROMPT (enc).
# usage: run.sh <element-vX.tar.gz> <work dir>    (needs python3, node and Playwright's chromium; PLAYWRIGHT_MODULE may point at it)
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); TGZ=$1; W=$2; mkdir -p "$W/up" "$W/ou3"
tar -xzf "$TGZ" -C "$W/up" --strip-components=1; tar -xzf "$TGZ" -C "$W/ou3" --strip-components=1
B=$(python3 -I -c "import importlib.util as u,sys; s=u.spec_from_file_location('pb',sys.argv[1]); m=u.module_from_spec(s); s.loader.exec_module(m); print(m.BUNDLE_DIR)" "$HERE/../patch_bundle.py")
python3 -I "$HERE/../patch_bundle.py" "$W/up/bundles/$B" "$W/ou3/bundles/$B"
for d in up ou3; do python3 -I -c "import json,sys; p=sys.argv[1]; c=json.load(open(p+'/config.sample.json')); c['default_server_config']={'m.homeserver':{'base_url':'http://127.0.0.1:18900'}}; c['disable_guests']=True; c['setting_defaults']={'UIFeature.widgets':False}; json.dump(c,open(p+'/config.json','w'))" "$W/$d"; done
python3 -I -m http.server 18837 --bind 127.0.0.1 -d "$W/up" >/dev/null 2>&1 & A=$!
python3 -I -m http.server 18838 --bind 127.0.0.1 -d "$W/ou3" >/dev/null 2>&1 & C=$!
trap 'kill $A $C 2>/dev/null || true' EXIT
for c in "18837 plain upstream-plain" "18838 plain ou3-plain" "18837 enc upstream-enc" "18838 enc ou3-enc"; do
  set -- $c
  python3 -I "$HERE/mockhs.py" 18900 "$W/hs-$3.log" "$2" >/dev/null 2>&1 & M=$!; sleep 1
  node "$HERE/signin.mjs" "http://127.0.0.1:$1" "$3" "$W" || true
  kill $M; wait $M 2>/dev/null || true
done
