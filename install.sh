#!/usr/bin/env bash
# Office Unbound - copy-paste installer for the ICS (Infrastructure Control Server). On a fresh Ubuntu 24.04 or Debian 12 host:
#   curl -fsSL https://raw.githubusercontent.com/agit8or1/office-unbound/main/install.sh | sudo bash
# What it does:
#   * picks the newest release tag (vX.Y.Z; never a desktop-v* tag) unless --version vX.Y.Z (or OU_VERSION) is given,
#   * clones the repository into /usr/local/src/office-unbound and checks that tag out (detached),
#   * FRESH host: asks for (or with --yes accepts) the console address, allowed network, host name and admin user, then runs
#     ics/deploy/bootstrap.sh with them (bootstrap prints the console URL, the CA fingerprint and a one-time enrollment token),
#   * ICS already installed (/etc/office-unbound exists): in-place UPGRADE - backup (ics/deploy/backup/ics-backup.sh) then ics/deploy/install.sh.
#     It never uninstalls, purges or deletes data.
# Flags can be given after "bash -s --":  curl -fsSL .../install.sh | sudo bash -s -- --admin alice --yes
# Unknown flags are passed through to bootstrap.sh (fresh install only). --dry-run prints the plan and changes nothing.
set -euo pipefail
umask 022   # found 2026-12-11: run under umask 077 the clone and /opt were root-only and ics could not start; secrets set their own modes

REPO_URL="https://github.com/agit8or1/office-unbound.git"
SRC_DIR="/usr/local/src/office-unbound"
# Test-only overrides (unit tests in ics/tests/test_root_installer.py); none of them is needed or useful on a real host.
OS_RELEASE_FILE="${OU_OS_RELEASE:-/etc/os-release}"     # same override as bootstrap.sh
LS_REMOTE_FILE="${OU_LS_REMOTE_FILE:-}"                  # file with fake `git ls-remote --tags` output
ETC_DIR="${OU_TEST_ETC_DIR:-/etc/office-unbound}"        # "already installed" marker
BUILD_INFO="${OU_TEST_BUILD_INFO:-/opt/office-unbound/ics/BUILD_INFO.json}"
ROUTE_OUT="${OU_TEST_ROUTE:-}"                           # fake `ip -4 route show default` output
ADDR_OUT="${OU_TEST_ADDR:-}"                             # fake `ip -4 -o addr show dev IF scope global` output
HOST_OUT="${OU_TEST_HOSTNAME:-}"                         # fake `hostname -f` output
export LC_ALL=C

TAG="${OU_VERSION:-}"; LISTEN_IP=""; HOSTNAME_FQDN=""; ADMIN=""; ALLOW=(); PASS=()
YES=0; DRY=0; SKIP_TLS=0; STANDBY=0; ARTIFACTS=1

die() { echo "install: ERROR: $*" >&2; exit 1; }
log() { echo "install: $*"; }
q() { local out="" a; for a in "$@"; do out+="${out:+ }$(printf '%q' "$a")"; done; printf '%s' "$out"; }
run() { # run a command, or print it in --dry-run
  if [ "$DRY" = 1 ]; then echo "would run: $(q "$@")"; else log "running: $(q "$@")"; "$@"; fi
}

usage() {
cat <<'EOF'
usage: curl -fsSL https://raw.githubusercontent.com/agit8or1/office-unbound/main/install.sh | sudo bash [-s -- OPTIONS]
       sudo bash install.sh [OPTIONS]
  --listen-ip IP     console address (default: this host's address on the default route)
  --allow-cidr C     network allowed to reach the console; repeatable (default: that interface's IPv4 subnet)
  --hostname FQDN    console DNS name (default: hostname -f)
  --admin USER       first console administrator (default: the user who ran sudo, else "admin")
  --version vX.Y.Z   install this release tag (default: the newest vX.Y.Z tag; also OU_VERSION)
  --single-admin     you are the only administrator: you approve your own changes (default: a second person approves)
  --public-entry     your router forwards 80/443 from the internet to this host: deployments become reachable by their names, the console
                     stays reachable only from the --allow-cidr networks (default: no; docs/admin/alpha-install.md step 8)
  --no-artifacts     do not set up the artifact service or download the release's signed images and packages (about 4.5 GB; see
                     docs/admin/alpha-install.md step 4); default: set it up on the console address and import them
  --yes              accept the defaults without asking (needed when there is no terminal to ask on)
  --dry-run          print what would be run and change nothing (does not need root)
  -h, --help         this text
Any other option is passed to ics/deploy/bootstrap.sh unchanged (see docs/admin/installing-the-ics.md).
If the ICS is already installed (/etc/office-unbound exists) this upgrades it in place: backup, then ics/deploy/install.sh.
Source checkout: /usr/local/src/office-unbound
EOF
}

# Same platform rules as bootstrap.sh os_profile (keep them in sync).
os_supported() ( # subshell: os-release variables (VERSION, NAME, ...) must not leak into this script
  ID=""; VERSION_ID=""
  # shellcheck disable=SC1090
  # os-release; the path is a test seam
  # shellcheck source=/dev/null
  . "$OS_RELEASE_FILE" 2>/dev/null || exit 1
  case "${ID:-}:${VERSION_ID:-}" in ubuntu:24.04|debian:12) exit 0;; *) exit 1;; esac
)

# Newest release tag from `git ls-remote --tags` output on stdin: only vMAJOR.MINOR.PATCH (desktop-v*, rc and ^{} lines are ignored).
ics_active() { if [ -n "${OU_TEST_ICS_ACTIVE:-}" ]; then [ "$OU_TEST_ICS_ACTIVE" = 1 ]; else systemctl is-active --quiet ics 2>/dev/null; fi; }
newest_tag() { sed -n 's#^[0-9a-f]*[[:space:]]*refs/tags/\(v[0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)$#\1#p' | sort -V | tail -n 1; }
remote_tags() {
  if [ -n "$LS_REMOTE_FILE" ]; then cat "$LS_REMOTE_FILE"; return; fi
  command -v git >/dev/null || die "git is not installed (--dry-run does not install packages)"
  git ls-remote --tags --refs "$REPO_URL" 'v*' </dev/null
}

# Default console address and subnet from the local routing table only (no packet leaves the host).
detect_network() {
  local route dev src addr ip prefix
  route="${ROUTE_OUT:-$(ip -4 route show default 2>/dev/null || true)}"
  route="$(printf '%s\n' "$route" | sed -n '1p')"
  dev="$(printf '%s\n' "$route" | sed -n 's/.* dev \([^ ]*\).*/\1/p')"
  src="$(printf '%s\n' "$route" | sed -n 's/.* src \([0-9.]*\).*/\1/p')"
  [ -n "$dev" ] || return 0
  addr="${ADDR_OUT:-$(ip -4 -o addr show dev "$dev" scope global 2>/dev/null || true)}"
  # lines look like: "2: ens18    inet 192.0.2.10/24 brd 192.0.2.255 scope global ens18"
  local line cand=""
  while IFS= read -r line; do
    ip="$(printf '%s\n' "$line" | sed -n 's/.* inet \([0-9.]*\)\/\([0-9]*\).*/\1/p')"
    prefix="$(printf '%s\n' "$line" | sed -n 's/.* inet \([0-9.]*\)\/\([0-9]*\).*/\2/p')"
    [ -n "$ip" ] || continue
    if [ -z "$cand" ] || [ "$ip" = "$src" ]; then cand="$ip/$prefix"; fi
  done <<<"$addr"
  [ -n "$cand" ] || return 0
  DEF_IP="${cand%/*}"; DEF_CIDR="$(network_of "${cand%/*}" "${cand#*/}")"
}
network_of() { # network_of 192.0.2.10 24 -> 192.0.2.0/24
  local a b c d p="$2" n mask
  IFS=. read -r a b c d <<<"$1"
  [[ "$p" =~ ^[0-9]+$ ]] && [ "$p" -le 32 ] || return 0
  n=$(( (a << 24) | (b << 16) | (c << 8) | d ))
  if [ "$p" = 0 ]; then mask=0; else mask=$(( (0xFFFFFFFF << (32 - p)) & 0xFFFFFFFF )); fi
  n=$(( n & mask ))
  echo "$(( (n >> 24) & 255 )).$(( (n >> 16) & 255 )).$(( (n >> 8) & 255 )).$(( n & 255 ))/$p"
}

TTY=0
tty_ok() { [ "$TTY" = 1 ]; }
ask() { # ask VAR "Question" default
  local ans=""
  printf '%s [%s]: ' "$2" "$3" >/dev/tty
  IFS= read -r ans </dev/tty || ans=""
  printf -v "$1" '%s' "${ans:-$3}"
}

main() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --listen-ip) LISTEN_IP="${2:?--listen-ip needs a value}"; shift 2;;
      --allow-cidr) ALLOW+=("${2:?--allow-cidr needs a value}"); shift 2;;
      --hostname) HOSTNAME_FQDN="${2:?--hostname needs a value}"; shift 2;;
      --admin) ADMIN="${2:?--admin needs a value}"; shift 2;;
      --version) TAG="${2:?--version needs a value}"; shift 2;;
      --yes|-y) YES=1; shift;;
      --dry-run) DRY=1; shift;;
      --no-artifacts) ARTIFACTS=0; shift;;
      -h|--help) usage; exit 0;;
      --uninstall|--purge|--rebuild) die "$1 is not available through this installer (it never removes data); run ics/deploy/bootstrap.sh directly";;
      --skip-tls) SKIP_TLS=1; PASS+=("$1"); shift;;
      --standby-of) STANDBY=1; PASS+=("$1" "${2:?--standby-of needs a value}"); shift 2;;
      *) PASS+=("$1"); shift;;
    esac
  done

  [ "$DRY" = 1 ] || [ "$(id -u)" = 0 ] || die "run as root, e.g.: curl -fsSL https://raw.githubusercontent.com/agit8or1/office-unbound/main/install.sh | sudo bash"
  # shellcheck source=/dev/null
  os_supported || die "Ubuntu 24.04 or Debian 12 required (found $(. "$OS_RELEASE_FILE" 2>/dev/null; echo "${PRETTY_NAME:-unknown}"))"
  if ( exec </dev/tty ) 2>/dev/null; then TTY=1; fi

  # ---- prerequisites (git + ca-certificates, only if missing)
  local need=()
  command -v git >/dev/null || need+=(git)
  dpkg-query -W -f='${Status}' ca-certificates 2>/dev/null | grep -q 'install ok installed' || need+=(ca-certificates)
  if [ ${#need[@]} -gt 0 ]; then
    if [ "$DRY" = 1 ]; then echo "would install: ${need[*]}"
    else
      log "installing ${need[*]}"
      DEBIAN_FRONTEND=noninteractive apt-get update -q </dev/null
      DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends "${need[@]}" </dev/null
    fi
  fi

  # ---- release tag
  local tags
  tags="$(remote_tags)" || die "could not list release tags from $REPO_URL"
  if [ -n "$TAG" ]; then
    case "$TAG" in [0-9]*) TAG="v$TAG";; esac
    [[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "--version must look like v1.2.3 (got: $TAG)"
    printf '%s\n' "$tags" | grep -q "refs/tags/$TAG\$" || die "release $TAG does not exist in $REPO_URL"
  else
    TAG="$(printf '%s\n' "$tags" | newest_tag)"
    [ -n "$TAG" ] || die "no release tag (vX.Y.Z) found in $REPO_URL"
  fi
  log "release: $TAG"

  # ---- fresh install or upgrade?
  local mode=fresh installed=""
  # A first install that stopped half way (found 2026-12-11: the console never became ready) leaves $ETC_DIR behind; without the marker that
  # a finished fresh install writes, and with no running console, it is run again (bootstrap is idempotent and keeps existing keys and data).
  # Installs made before the marker existed have a running console and count as installed.
  if [ -d "$ETC_DIR" ] && [ ! -f "$ETC_DIR/install-complete" ] && ! ics_active; then
    log "an earlier install on this host did not finish (no running console): running the install again"
  elif [ -d "$ETC_DIR" ]; then
    mode=upgrade
    if dpkg-query -W -f='${Status}' ou-ics 2>/dev/null | grep -q 'install ok installed'; then
      die "this ICS was installed from the ou-ics package; upgrade it with apt (docs/admin/upgrades.md), not with this script"
    fi
    if [ -f "$BUILD_INFO" ]; then installed="$(sed -n 's/^ *"version": *"\([^"]*\)".*/\1/p' "$BUILD_INFO" | head -n 1)"; fi
    local target="${TAG#v}"
    if [ -n "$installed" ]; then
      [ "$installed" != "$target" ] || { log "version $installed is already installed; nothing to do"; exit 0; }
      [ "$(printf '%s\n%s\n' "$installed" "$target" | sort -V | tail -n 1)" = "$target" ] \
        || die "installed version $installed is newer than $TAG; downgrades are not supported"
    fi
    log "an ICS is already installed (${installed:-version unknown}): upgrading in place to $TAG (backup first; no data is removed)"
    [ ${#PASS[@]} = 0 ] && [ -z "$LISTEN_IP$HOSTNAME_FQDN$ADMIN" ] && [ ${#ALLOW[@]} = 0 ] \
      || log "note: install options are ignored on an upgrade; the existing configuration in $ETC_DIR is kept"
  fi

  # ---- fresh install: settings with defaults
  local args=()
  if [ "$mode" = fresh ]; then
    DEF_IP=""; DEF_CIDR=""
    if [ "$SKIP_TLS" = 0 ]; then detect_network; fi
    local def_host def_admin=""
    def_host="${HOST_OUT:-$(hostname -f 2>/dev/null || hostname 2>/dev/null || true)}"
    [[ "$def_host" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$ ]] || def_host=""
    # the first console administrator's name (a console account, not a system user): the person who ran sudo, else "admin" (run as root,
    # as on minimal Debian without sudo; found by the first fresh-machine run 2026-12-11)
    if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ] && [[ "$SUDO_USER" =~ ^[a-z0-9._-]{1,64}$ ]]; then def_admin="$SUDO_USER"; else def_admin="admin"; fi
    local def_allow="${ALLOW[*]:-$DEF_CIDR}"
    # Defaults apply only when someone can confirm them (a terminal) or accepted them up front (--yes);
    # piped without a terminal, every required value must be given as a flag.
    if [ "$YES" = 1 ] || tty_ok; then
      LISTEN_IP="${LISTEN_IP:-$DEF_IP}"; HOSTNAME_FQDN="${HOSTNAME_FQDN:-$def_host}"
      [ "$STANDBY" = 1 ] || ADMIN="${ADMIN:-$def_admin}"
    fi

    if [ "$YES" = 0 ] && tty_ok; then
      echo "Office Unbound $TAG will be installed on this host. Press Enter to accept a value in [brackets]." >/dev/tty
      local allow_in=""
      if [ "$SKIP_TLS" = 0 ]; then
        ask LISTEN_IP "Console IP address (on this host)" "$LISTEN_IP"
        ask allow_in "Network allowed to open the console (CIDR; several separated by spaces)" "$def_allow"
        read -r -a ALLOW <<<"$allow_in"
        ask HOSTNAME_FQDN "Console host name" "$HOSTNAME_FQDN"
      fi
      [ "$STANDBY" = 1 ] || ask ADMIN "First administrator user name" "$ADMIN"
      if [ "$STANDBY" = 0 ] && [[ " ${PASS[*]} " != *" --single-admin "* ]]; then
        local one=""
        ask one "Will you be the only administrator? yes = you approve your own changes; no = a second person approves each change (yes/no)" "no"
        case "$one" in y|Y|yes|YES) PASS+=(--single-admin);; esac
      fi
      if [ "$STANDBY" = 0 ] && [ "$SKIP_TLS" = 0 ] && [[ " ${PASS[*]} " != *" --public-entry "* ]]; then
        local pe=""
        ask pe "Does your router forward ports 80 and 443 from the internet to this host? yes = deployments become reachable from the internet by their names (the console stays on your network); no = not now (yes/no)" "no"
        case "$pe" in y|Y|yes|YES) PASS+=(--public-entry);; esac
      fi
    elif [ "$YES" = 1 ] && [ ${#ALLOW[@]} = 0 ] && [ -n "$DEF_CIDR" ]; then
      ALLOW=("$DEF_CIDR")
    fi
    [ "$ADMIN" != root ] || die "--admin root is not allowed; choose a personal user name"

    local missing=()
    if [ "$SKIP_TLS" = 0 ]; then
      [ -n "$LISTEN_IP" ] || missing+=("--listen-ip IP")
      [ ${#ALLOW[@]} -gt 0 ] || missing+=("--allow-cidr CIDR")
    fi
    [ "$STANDBY" = 1 ] || [ -n "$ADMIN" ] || missing+=("--admin USER")
    if [ ${#missing[@]} -gt 0 ]; then
      die "missing: ${missing[*]}. No terminal to ask on and no --yes (or no default could be detected); add --yes to accept the defaults, or pass them after 'bash -s --', e.g.
  curl -fsSL https://raw.githubusercontent.com/agit8or1/office-unbound/main/install.sh | sudo bash -s -- --listen-ip 192.0.2.10 --allow-cidr 192.0.2.0/24 --admin alice"
    fi
    if [ "$SKIP_TLS" = 0 ]; then
      args+=(--listen-ip "$LISTEN_IP")
      local c; for c in "${ALLOW[@]}"; do args+=(--allow-cidr "$c"); done
      [ -z "$HOSTNAME_FQDN" ] || args+=(--hostname "$HOSTNAME_FQDN")
    fi
    [ -z "$ADMIN" ] || args+=(--admin "$ADMIN")
    # the artifact service (ADR-0015): VMs install only signed packages and images from it. Its keys are the public keys in the checked-out
    # release (blueprints/build/keys); the network allowed to reach it is the console's own network plus the tenant network pool.
    if [ "$ARTIFACTS" = 1 ] && [ "$SKIP_TLS" = 0 ] && [ "$STANDBY" = 0 ]; then
      local k="$SRC_DIR/blueprints/build/keys"
      args+=(--artifacts-listen-ip "$LISTEN_IP")
      for c in "${ALLOW[@]}" 10.64.0.0/16; do args+=(--artifacts-allow-cidr "$c"); done
      args+=(--artifacts-channel-key "dev=$k/ou-release-dev.pub.asc" --artifacts-image-key "dev=$k/ou-image-dev.pub.pem")
    fi
    args+=("${PASS[@]}")
    if [ "$YES" = 0 ] && tty_ok && [ "$DRY" = 0 ]; then
      local go=""
      ask go "Install with: bootstrap.sh $(q "${args[@]}") - continue? (yes/no)" "yes"
      case "$go" in y|Y|yes|YES) ;; *) die "cancelled; nothing was installed";; esac
    fi
  fi

  # ---- source checkout
  if [ -d "$SRC_DIR/.git" ]; then
    if [ "$DRY" = 0 ]; then
      [ "$(git -C "$SRC_DIR" remote get-url origin 2>/dev/null)" = "$REPO_URL" ] || die "$SRC_DIR is not a clone of $REPO_URL; move it away and re-run"
    fi
    run git -C "$SRC_DIR" fetch --quiet --tags --force origin
  elif [ -e "$SRC_DIR" ] && [ -n "$(ls -A "$SRC_DIR" 2>/dev/null)" ]; then
    die "$SRC_DIR exists and is not a git checkout; move it away and re-run"
  else
    run install -d -m 0755 "$(dirname "$SRC_DIR")"
    run git clone --quiet "$REPO_URL" "$SRC_DIR"
  fi
  run git -C "$SRC_DIR" -c advice.detachedHead=false checkout --quiet --detach "refs/tags/$TAG"
  run chmod -R go-w,a+rX "$SRC_DIR"   # public source; repairs a clone made by an earlier run under umask 077

  # stdin is the piped script itself: give the child scripts the terminal (or nothing), never the pipe
  local child_in=/dev/null; if tty_ok; then child_in=/dev/tty; fi
  if [ "$mode" = upgrade ]; then
    run "$SRC_DIR/ics/deploy/backup/ics-backup.sh" <"$child_in"
    run sh "$SRC_DIR/ics/deploy/install.sh" <"$child_in"
    [ "$DRY" = 1 ] || log "upgraded to $TAG (the backup path is printed above)"
  else
    run "$SRC_DIR/ics/deploy/bootstrap.sh" "${args[@]}" <"$child_in"
    run touch "$ETC_DIR/install-complete"   # reached only when bootstrap succeeded (set -e)
  fi
  # the release's signed images and packages (PA-01): checked against the beta bundle key, then against the channel keys, then served to VMs.
  # A release without a bundle, or a failed download, never undoes the install: it says how to retry.
  if [ "$ARTIFACTS" = 1 ] && { [ "$DRY" = 1 ] || [ -x /usr/local/sbin/ou-artifact-publish ]; }; then
    local imp="$SRC_DIR/ics/deploy/artifacts/ou-bundle-import"
    if [ "$DRY" = 1 ]; then run "$imp" "${TAG#v}"
    elif ! run "$imp" "${TAG#v}"; then
      log "WARNING: the release's images and packages were not imported (see above). The console works; to deploy, retry later with:"
      log "  sudo $imp ${TAG#v}"
    fi
  fi
  [ "$DRY" = 0 ] || echo "dry run: plan=$mode release=$TAG source=$SRC_DIR (nothing was changed)"
}

main "$@"
exit 0
