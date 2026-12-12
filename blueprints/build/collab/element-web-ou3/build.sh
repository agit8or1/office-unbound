#!/bin/bash
# Build ou/element-web:1.12.35-ou3 in the builder (ou-build1) as a layer on the pinned 1.12.35-ou2 image. Run as root in the builder with
# this directory copied to $CTX. Produces the patched bundle from the base image's own file, then builds and pushes to the loopback registry.
set -euo pipefail
CTX=${CTX:?}; REG=127.0.0.1:5000; BASE_DIGEST=sha256:13210cdafd616799bc3673a7ac7c6cb11ea58ae201c5f369c5d08c2eaecb01a3
F=usr/share/element-web/bundles/7876943a0990f027a631/element-web-app.js
W=$(mktemp -d); trap 'rm -rf "${W:?}"' EXIT
skopeo copy --src-tls-verify=false "docker://$REG/ou/element-web@$BASE_DIGEST" "oci:$W/base:x" >/dev/null
mkdir "$W/root"; for l in $(python3 -I -c "import json,sys; m=json.load(open(sys.argv[1]+'/index.json'))['manifests'][0]['digest'].split(':')[1]; print(' '.join(x['digest'].split(':')[1] for x in json.load(open(sys.argv[1]+'/blobs/sha256/'+m))['layers']))" "$W/base"); do
  tar -xzf "$W/base/blobs/sha256/$l" -C "$W/root" "$F" 2>/dev/null || true; done
python3 -I "$CTX/patch_bundle.py" "$W/root/$F" "$CTX/element-web-app.js"
chown -R imgbuild:imgbuild "$CTX"
su - imgbuild -c "cd $CTX && buildah bud --isolation chroot --storage-driver vfs --format docker --build-arg BASE_IMAGE=$REG/ou/element-web@$BASE_DIGEST --tls-verify=false -t ou-element-web:1.12.35-ou3 ."
su - imgbuild -c "buildah unshare skopeo copy --dest-tls-verify=false 'containers-storage:[vfs@/home/imgbuild/.local/share/containers/storage+/home/imgbuild/run]localhost/ou-element-web:1.12.35-ou3' docker://$REG/ou/element-web:1.12.35-ou3"
skopeo inspect --tls-verify=false --format '{{.Digest}}' "docker://$REG/ou/element-web:1.12.35-ou3"
