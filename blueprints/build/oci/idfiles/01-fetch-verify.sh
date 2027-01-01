#!/bin/bash
# Keycloak 26.8.3 and OpenCloud 9.1.2 release artifacts for the identity/files OCI images (root, builder ou-build1). Endpoints: github.com releases, repo1.maven.org (authorized).
#   Keycloak: the GitHub release tarball and the Maven Central keycloak-quarkus-dist tarball are the SAME bytes; both publish a sha1 (GitHub: .sha1 file, Maven: .sha1 and .sha256);
#             the build requires the two sha1 values to agree, the Maven .sha256 to match the bytes and the local pin.
#   OpenCloud: release asset opencloud-9.1.2-linux-amd64; the .sha256 file next to it and the sha256 digest GitHub's API reports for the asset must both match the bytes.
set -euo pipefail
W=${W:-/home/imgbuild/idfiles}; mkdir -p "$W"; cd "$W"
KC=26.8.3; OC=9.1.2   # Keycloak 26.8.3: CVE-2026-127227 / GHSA-rhfc-r2wr-85hh (Critical); OpenCloud 9.1.2: GHSA-wrv2-rmfx-j2jv, GHSA-wj8x-m9gv-8fw9
# Pinned SHA-256 digests from GitHub release asset metadata. Update with the versions.
KC_SHA256=93c1f35fe34d210332c54f16ce7feb6e01b4da456baa5d6700d18125b98e2641
OC_SHA256=463734af659bf802ac8ccd68767560189d86cf6d32bebe729ea60b1e14983768
curl -fsSL -o kc.tgz "https://repo1.maven.org/maven2/org/keycloak/keycloak-quarkus-dist/$KC/keycloak-quarkus-dist-$KC.tar.gz"
m256=$(curl -fsSL "https://repo1.maven.org/maven2/org/keycloak/keycloak-quarkus-dist/$KC/keycloak-quarkus-dist-$KC.tar.gz.sha256" | tr -d ' \n')
m1=$(curl -fsSL "https://repo1.maven.org/maven2/org/keycloak/keycloak-quarkus-dist/$KC/keycloak-quarkus-dist-$KC.tar.gz.sha1" | tr -d ' \n')
g1=$(curl -fsSL "https://github.com/keycloak/keycloak/releases/download/$KC/keycloak-$KC.tar.gz.sha1" | awk '{print $1}')
have256=$(sha256sum kc.tgz | awk '{print $1}'); have1=$(sha1sum kc.tgz | awk '{print $1}')
[ "$KC_SHA256" = "$have256" ] && [ "$m256" = "$have256" ] && [ "$m1" = "$have1" ] && [ "$g1" = "$have1" ] || { echo "REFUSED: keycloak checksums disagree (maven256=$m256 maven1=$m1 github1=$g1 have=$have256/$have1)" >&2; exit 4; }
echo "keycloak-$KC.tar.gz sha256 $have256 (Maven Central sha256 + sha1 and GitHub release sha1 agree)"
curl -fsSL -o opencloud "https://github.com/opencloud-eu/opencloud/releases/download/v$OC/opencloud-$OC-linux-amd64"
o256=$(curl -fsSL "https://github.com/opencloud-eu/opencloud/releases/download/v$OC/opencloud-$OC-linux-amd64.sha256" | awk '{print $1}')
metadata=$(curl -fsSL "https://api.github.com/repos/opencloud-eu/opencloud/releases/tags/v$OC")
api=$(python3 -c 'import json, sys
assets = json.load(sys.stdin)["assets"]
digest, = (a["digest"] for a in assets if a["name"] == sys.argv[1])
print(digest)' "opencloud-$OC-linux-amd64" <<< "$metadata")
oh=$(sha256sum opencloud | awk '{print $1}')
[ "$OC_SHA256" = "$oh" ] && [ "$o256" = "$oh" ] && [ "$api" = "sha256:$oh" ] || { echo "REFUSED: opencloud checksums disagree (file=$o256 api=$api have=$oh)" >&2; exit 4; }
echo "opencloud-$OC-linux-amd64 sha256 $oh (release .sha256 file and the GitHub asset digest agree)"
mkdir -p kc && tar -xzf kc.tgz -C kc --strip-components=1
chmod 0755 opencloud
chown -R imgbuild:imgbuild "$W"
