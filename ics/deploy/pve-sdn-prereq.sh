#!/bin/bash
# Office Unbound - per-customer network isolation (P2.10): one-time Proxmox prerequisites. Run as root ON THE NODE (default pve06).
#
#   pve-sdn-prereq.sh            dry run (default): checks everything, prints every command it WOULD run, changes nothing
#   pve-sdn-prereq.sh --apply    makes the changes (idempotent: a second run changes nothing and says so)
#   pve-sdn-prereq.sh --undo     reverts what --apply did (zone only when no VNet is left in it)
#
# What --apply does (docs/admin/proxmox-sdn-isolation.md, part A):
#   1. SDN zone $ZONE (simple, --nodes $NODE only, ipam pve), applied with `pvesh set /cluster/sdn` (refused when foreign changes are pending)
#   2. roles OfficeUnboundSDN / OfficeUnboundSDNApply / OfficeUnboundSDNAudit and their ACLs for $PVE_USER and its token $PVE_TOKEN
#      (exactly ics/ics/providers/proxmox/privileges.py sdn_grants(); the ICS creates VNets, subnets and VNet firewalls itself, as plans)
#   3. datacenter firewall enable 1 with policy_in/policy_out ACCEPT - only after printing every datacenter, node and guest firewall rule
#      set that would become active, and STOPPING if there is any (cluster-wide switch; with ACCEPT policies other nodes are unaffected)
#   4. node firewall enable 1 + nftables 1 on $NODE only (proxmox-firewall: required for VNet firewalls), plus two input rules on $NODE:
#      customer VNets may ping their gateway, nothing else on the node itself (GUI, SSH, ...) is reachable from a customer VM
#   5. net.ipv4.ip_forward=1 on $NODE (/etc/sysctl.d/90-ou-sdn.conf)
#   6. the VNet guard (security review 9, R9-M1 / R9-M3): /usr/local/sbin/ou-sdn-guard, run at boot (before pve-guests) and every 2 minutes by
#      ou-sdn-guard.timer. Keyed on the INGRESS INTERFACE ouc* (every customer VNet, present and future), not on a source address:
#        - nothing from a customer VNet reaches the node itself over IPv4 or IPv6 (link-local included, any source address) except ICMP echo
#          to the gateway: nftables table inet ou_vnet_guard (input hook, priority -10, before proxmox-firewall); no IPv6 forwarding into or
#          out of a VNet; disable_ipv6=1 on every ouc* bridge
#        - guest traffic to $NOSNAT (the ICS, which routes $SUPERNET back through this node) keeps its source address: iptables nat
#          POSTROUTING RETURN rules (comment ou-nosnat) ahead of the SDN's own SNAT rules
#      After enforcing and verifying, the guard publishes an inert, DISABLED node firewall rule whose comment is the attestation
#      `ou:guard:v1 iface-prefix=ouc pool=<SUPERNET> nosnat=<addresses>`; it deletes that marker whenever enforcing or verifying fails. The
#      ICS reads it (network.vnet.ensure refuses without it, network.isolation.verify reports drift).   --print-guard prints the guard.
# Overrides (environment): NODE ZONE SUPERNET PVE_USER PVE_TOKEN NOSNAT. Never prints secrets (none are used).
set -euo pipefail

NODE=${NODE:-pve06}
ZONE=${ZONE:-oucust}
SUPERNET=${SUPERNET:-10.64.0.0/16}
PVE_USER=${PVE_USER:-officeunbound@pam}
PVE_TOKEN=${PVE_TOKEN:-officeunbound@pam!ics}
STATE=/root/ou-sdn-prereq.state.json
SYSCTL=/etc/sysctl.d/90-ou-sdn.conf
PVE_ETC=${PVE_ETC:-/etc/pve}   # the cluster file system (pmxcfs); overridable for tests only
NOSNAT=${NOSNAT:-192.168.22.167}   # IPv4 addresses that route $SUPERNET back through this node (the ICS): no SNAT towards them (R9-M3)
GUARD=/usr/local/sbin/ou-sdn-guard
GUARD_CONF=/etc/ou-sdn-guard.conf
GUARD_UNIT=/etc/systemd/system/ou-sdn-guard.service
GUARD_TIMER=/etc/systemd/system/ou-sdn-guard.timer
# role -> privileges ; then path:role:propagate  (keep in sync with privileges.py SDN_ROLES / sdn_grants; a test compares them)
ROLES="OfficeUnboundSDN=SDN.Allocate,SDN.Audit,SDN.Use OfficeUnboundSDNApply=SDN.Allocate OfficeUnboundSDNAudit=SDN.Audit"
ACLS="/sdn/zones/$ZONE:OfficeUnboundSDN:1 /sdn:OfficeUnboundSDNApply:0 /sdn:OfficeUnboundSDNAudit:1"

MODE=dry
case "${1:-}" in
  "") ;;
  --apply) MODE=apply ;;
  --undo) MODE=undo ;;
  --dry-run) ;;
  --print-guard) MODE=print ;;
  *) echo "usage: $0 [--dry-run|--apply|--undo|--print-guard]" >&2; exit 2 ;;
esac

# ---------------------------------------------------------------------------------------------------- the VNet guard (installed by step 6)
guard_script() { cat <<'GUARD_EOF'
#!/bin/bash
# ou-sdn-guard - installed by pve-sdn-prereq.sh (Office Unbound P2.10; security review 9: R9-M1, R9-M3). Do not edit: re-run that script.
#   ou-sdn-guard apply    enforce (idempotent), verify, then publish the attestation marker the ICS reads; any failure removes the marker
#   ou-sdn-guard check    read-only: verify (exit 1 when anything is missing)
#   ou-sdn-guard remove   remove the nftables table, the SNAT exemptions and the marker (pve-sdn-prereq.sh --undo)
# For every interface named ouc* (the customer VNets, present and future; matched by INGRESS INTERFACE, so neither IPv6 link-local nor a
# spoofed IPv4 source gets around it):
#   * nothing reaches the node itself except ICMP echo (ping the gateway) and replies to connections the node opened: table inet
#     ou_vnet_guard, input hook, priority -10 (runs before proxmox-firewall; a drop in any base chain is final). IPv6 is never forwarded
#     into or out of a VNet. disable_ipv6=1 on every ouc* interface (no link-local address on the gateway at all).
#   * guest traffic to $NOSNAT keeps its source address: iptables nat POSTROUTING `-s $SUPERNET -d <addr>/32 -j RETURN` (comment
#     ou-nosnat) at the TOP of the chain. PVE SDN renders a simple-zone subnet's `snat 1` as a post-up
#     `iptables -t nat -A POSTROUTING -s <subnet> -o <uplink> -j SNAT --to-source <node address>` in /etc/network/interfaces.d/sdn on every
#     SDN apply (appended, so ours stay ahead); the order is re-checked on every run, and any snat/masquerade statement OUTSIDE the
#     iptables `ip nat` table (which a RETURN there would not cover) fails the check.
set -euo pipefail
CONF=${OU_SDN_GUARD_CONF:-/etc/ou-sdn-guard.conf}
SYSNET=${OU_SYSNET:-/sys/class/net}
# shellcheck disable=SC1090
. "$CONF"   # NODE SUPERNET NOSNAT
TABLE=ou_vnet_guard
MARK="ou:guard:v1 iface-prefix=ouc pool=$SUPERNET nosnat=$(echo $NOSNAT | tr ' ' ',')"

ruleset() { cat <<EOF
add table inet $TABLE
delete table inet $TABLE
table inet $TABLE {
	chain input {
		type filter hook input priority -10; policy accept;
		iifname "ouc*" ct state established,related accept
		iifname "ouc*" icmp type echo-request accept
		iifname "ouc*" counter drop
	}
	chain forward {
		type filter hook forward priority -10; policy accept;
		iifname "ouc*" meta nfproto ipv6 counter drop
		oifname "ouc*" meta nfproto ipv6 counter drop
	}
}
EOF
}
nosnat_rule() { echo "-s $SUPERNET -d $1/32 -m comment --comment ou-nosnat -j RETURN"; }
nat_lines() { iptables -w -t nat -S POSTROUTING; }
have_nosnat() { nat_lines | grep -- '--comment ou-nosnat' | sort || true; }
want_nosnat() { for d in $NOSNAT; do echo "-A POSTROUTING $(nosnat_rule "$d")"; done | sort; }
order_ok() { nat_lines | awk '/--comment ou-nosnat/ { if (snat) bad = 1 } / -j (SNAT|MASQUERADE)/ { snat = 1 } END { exit bad }'; }
foreign_snat() { nft list ruleset | awk '/^table / { t = $2 " " $3 } / (snat|masquerade)( |;|$)/ && t != "ip nat" { print t ": " $0 }'; }
marker_rules() {   # "ok" when exactly our marker is present (disabled); otherwise the positions of every ou:guard: rule, highest first
  pvesh get "/nodes/$NODE/firewall/rules" --output-format json | python3 -c '
import json, sys
m = sys.argv[1]
r = [x for x in json.load(sys.stdin) if str(x.get("comment", "")).startswith("ou:guard:")]
if len(r) == 1 and r[0]["comment"] == m and str(r[0].get("enable", 0)) == "0":
    print("ok")
else:
    print(" ".join(str(x["pos"]) for x in sorted(r, key=lambda x: -int(x["pos"]))))' "$1"
}
marker_del() { local pos; for pos in $(marker_rules "-"); do pvesh delete "/nodes/$NODE/firewall/rules/$pos"; done; }
marker_set() {
  local cur pos
  cur=$(marker_rules "$MARK")
  [ "$cur" = ok ] && return 0
  for pos in $cur; do pvesh delete "/nodes/$NODE/firewall/rules/$pos"; done
  # inert even if someone enables it: loopback to loopback, tcp/9 (and PVE never filters loopback)
  pvesh create "/nodes/$NODE/firewall/rules" --type in --action ACCEPT --source 127.0.0.1 --dest 127.0.0.1 --proto tcp --dport 9 --enable 0 \
    --comment "$MARK"
}
verify() {
  local bad=0 f
  nft list chain inet $TABLE input 2>/dev/null | grep -q 'iifname "ouc\*".* drop' || { echo "MISSING: nftables input guard (table inet $TABLE)"; bad=1; }
  [ "$(nft list chain inet $TABLE forward 2>/dev/null | grep -c 'nfproto ipv6.* drop')" = 2 ] || { echo "MISSING: IPv6 forward guard"; bad=1; }
  [ "$(have_nosnat)" = "$(want_nosnat)" ] || { echo "MISSING: SNAT exemptions for: $NOSNAT"; bad=1; }
  order_ok || { echo "WRONG ORDER: an SNAT rule precedes an ou-nosnat exemption in nat POSTROUTING"; bad=1; }
  f=$(foreign_snat)
  [ -z "$f" ] || { echo "UNCOVERED SNAT outside the iptables nat table (the exemption would not apply):"; echo "$f"; bad=1; }
  return $bad
}

case "${1:-check}" in
  apply)
    rc=0
    ruleset | nft -f - || rc=1
    for i in "$SYSNET"/ouc*; do [ -e "$i" ] || continue; sysctl -qw "net.ipv6.conf.${i##*/}.disable_ipv6=1" || rc=1; done
    if [ "$(have_nosnat)" != "$(want_nosnat)" ] || ! order_ok; then
      # shellcheck disable=SC2086
      have_nosnat | sed 's/^-A /-D /' | while read -r l; do iptables -w -t nat $l; done || rc=1
      # shellcheck disable=SC2046
      for d in $NOSNAT; do iptables -w -t nat -I POSTROUTING 1 $(nosnat_rule "$d") || rc=1; done
    fi
    if [ $rc = 0 ] && verify; then marker_set; echo "ou-sdn-guard: enforced and verified ($MARK)"
    else marker_del || true; echo "ou-sdn-guard: NOT enforced; attestation marker removed" >&2; exit 1; fi ;;
  check)
    verify || exit 1
    [ "$(marker_rules "$MARK")" = ok ] || { echo "MISSING: attestation marker (run: ou-sdn-guard apply)"; exit 1; }
    echo "ou-sdn-guard: ok ($MARK)" ;;
  remove)
    nft delete table inet $TABLE 2>/dev/null || true
    # shellcheck disable=SC2086
    have_nosnat | sed 's/^-A /-D /' | while read -r l; do iptables -w -t nat $l; done || true
    marker_del
    echo "ou-sdn-guard: removed" ;;
  *) echo "usage: ou-sdn-guard apply|check|remove" >&2; exit 2 ;;
esac
GUARD_EOF
}
guard_unit() { cat <<'EOF'
[Unit]
Description=Office Unbound: customer VNet guard (no node access from VNets over IPv4/IPv6, no SNAT towards the ICS)
Wants=pve-cluster.service
After=pve-cluster.service networking.service pve-firewall.service proxmox-firewall.service
Before=pve-guests.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/ou-sdn-guard apply

[Install]
WantedBy=multi-user.target
EOF
}
guard_timer() { cat <<'EOF'
[Unit]
Description=Office Unbound: re-apply and re-verify the customer VNet guard every 2 minutes (SDN reloads, manual changes)

[Timer]
OnBootSec=2min
OnUnitActiveSec=2min

[Install]
WantedBy=timers.target
EOF
}
[ "$MODE" = print ] && { guard_script; exit 0; }

die() { echo "STOP: $*" >&2; exit 1; }
say() { echo "== $*"; }
CHANGED=0
run() {   # every mutation goes through here
  CHANGED=1
  if [ "$MODE" = dry ]; then printf '[dry-run]'; printf ' %q' "$@"; echo; else printf '+'; printf ' %q' "$@"; echo; "$@"; fi
}
pj() { pvesh get "$@" --output-format json 2>/dev/null; }
py() { python3 -c "$1" "${@:2}"; }

# ---------------------------------------------------------------------------------------------------- pre-flight (read-only)
[ "$(id -u)" = 0 ] || die "run as root"
[ "$(hostname -s)" = "$NODE" ] || die "run this on $NODE (this is $(hostname -s)); set NODE=... to target another node"
command -v pvesh >/dev/null && command -v pveum >/dev/null || die "not a Proxmox VE node"
major=$(pveversion | sed -n 's#^pve-manager/\([0-9]*\)\..*#\1#p')
[ "${major:-0}" -ge 9 ] || die "Proxmox VE 9 required (VNet firewall), found: $(pveversion)"
[[ "$ZONE" =~ ^[a-z][a-z0-9]{1,7}$ ]] || die "zone id must be 2-8 lowercase letters/digits"
py 'import ipaddress,sys; n=ipaddress.ip_network(sys.argv[1]); assert n.is_private and n.prefixlen<=22' "$SUPERNET" 2>/dev/null || die "SUPERNET must be a private /22 or larger"
py 'import ipaddress,sys; n=ipaddress.ip_network(sys.argv[1]); a=[ipaddress.IPv4Address(x) for x in sys.argv[2].split()]; assert a and all(x not in n and not x.is_loopback for x in a)' "$SUPERNET" "$NOSNAT" 2>/dev/null \
  || die "NOSNAT must list IPv4 addresses outside $SUPERNET (the ICS), separated by spaces"
pvesh usage /cluster/sdn/vnets/x/firewall/options --command set >/dev/null 2>&1 || die "this PVE has no VNet firewall API"
say "mode: $MODE  node: $NODE  zone: $ZONE  pool: $SUPERNET  user: $PVE_USER  token: $PVE_TOKEN  no SNAT towards: $NOSNAT"

ou_node_rules() { pj "/nodes/$NODE/firewall/rules" | py 'import json,sys; print(sum(1 for r in json.load(sys.stdin) if str(r.get("comment","")).startswith("ou:vnet-to-host-")))'; }

check_rules() {   # every firewall rule set that enabling the datacenter firewall would activate; stop if any exists
  local found=0 out
  out=$(pj /cluster/firewall/rules | py 'import json,sys; [print(" ", r) for r in json.load(sys.stdin)]')
  [ -z "$out" ] || { echo "datacenter rules:"; echo "$out"; found=1; }
  out=$(pj /cluster/firewall/groups | py 'import json,sys; [print(" ", g.get("group")) for g in json.load(sys.stdin)]')
  [ -z "$out" ] || echo "security groups (inactive unless a rule references them):"$'\n'"$out"
  for n in $(pj /nodes | py 'import json,sys; print(*[x["node"] for x in json.load(sys.stdin)])'); do
    out=$(pj "/nodes/$n/firewall/rules" | py 'import json,sys; [print(" ", r) for r in json.load(sys.stdin) if not str(r.get("comment","")).startswith("ou:")]' || true)
    [ -z "$out" ] || { echo "node $n rules:"; echo "$out"; found=1; }
  done
  # guests whose own firewall is enabled (options enable=1) start filtering when the datacenter firewall goes on. Read from the cluster
  # file system in one pass ($PVE_ETC/firewall/<vmid>.fw, section [OPTIONS], "enable: 1"): one API call per guest took longer than the
  # ICS's dry-run limit on a cluster with many guests (0.13.40, found live). A guest without a .fw file has its firewall off.
  out=$(pj /cluster/resources --type vm | py '
import json, os, re, sys
d = sys.argv[1]
for x in json.load(sys.stdin):
    if x.get("template") == 1 or "vmid" not in x:
        continue
    try:
        txt = open(os.path.join(d, "%d.fw" % int(x["vmid"])), encoding="utf-8", errors="replace").read()
    except OSError:
        continue
    sec = None
    for ln in txt.splitlines():
        ln = ln.strip()
        if ln.startswith("["):
            sec = ln.upper()
        elif sec == "[OPTIONS]" and re.match(r"enable\s*:\s*1\b", ln):
            print("guest %s/%s on %s has its firewall enabled" % (x.get("type"), x["vmid"], x.get("node")))
            break' "$PVE_ETC/firewall") || { echo "could not list the cluster's guests (pvesh get /cluster/resources)"; return 1; }
  [ -z "$out" ] || { echo "$out"; found=1; }
  return $found
}

# ---------------------------------------------------------------------------------------------------- undo
if [ "$MODE" = undo ]; then
  say "undo: VNet guard (ou-sdn-guard)"
  if [ -e "$GUARD_TIMER" ] || [ -e "$GUARD_UNIT" ]; then run systemctl disable --now ou-sdn-guard.timer ou-sdn-guard.service; fi
  [ -x "$GUARD" ] && run "$GUARD" remove
  gone=0
  for f in "$GUARD_TIMER" "$GUARD_UNIT" "$GUARD" "$GUARD_CONF"; do [ -e "$f" ] && { run rm -f "$f"; gone=1; }; done
  [ "$gone" = 0 ] || run systemctl daemon-reload
  say "undo: node $NODE input rules created by this script"
  for pos in $(pj "/nodes/$NODE/firewall/rules" | py 'import json,sys; print(*sorted([r["pos"] for r in json.load(sys.stdin) if str(r.get("comment","")).startswith("ou:")], reverse=True))'); do
    run pvesh delete "/nodes/$NODE/firewall/rules/$pos"
  done
  say "undo: firewall switches (restored from $STATE when present)"
  if [ -f "$STATE" ]; then
    dc=$(py 'import json,sys; s=json.load(open(sys.argv[1]))["datacenter"]; print(" ".join(f"--{k} {s[k]}" for k in ("enable","policy_in","policy_out") if k in s) or "-")' "$STATE")
    dcdel=$(py 'import json,sys; s=json.load(open(sys.argv[1]))["datacenter"]; print(",".join(k for k in ("enable","policy_in","policy_out") if k not in s))' "$STATE")
    nd=$(py 'import json,sys; s=json.load(open(sys.argv[1]))["node"]; print(" ".join(f"--{k} {s[k]}" for k in ("enable","nftables") if k in s) or "-")' "$STATE")
    nddel=$(py 'import json,sys; s=json.load(open(sys.argv[1]))["node"]; print(",".join(k for k in ("enable","nftables") if k not in s))' "$STATE")
    # shellcheck disable=SC2086
    [ "$nd" = - ] || run pvesh set "/nodes/$NODE/firewall/options" $nd
    [ -z "$nddel" ] || run pvesh set "/nodes/$NODE/firewall/options" --delete "$nddel"
    # shellcheck disable=SC2086
    [ "$dc" = - ] || run pvesh set /cluster/firewall/options $dc
    [ -z "$dcdel" ] || run pvesh set /cluster/firewall/options --delete "$dcdel"
  else
    echo "no $STATE: firewall options left as they are (set them back by hand: pvesh set /cluster/firewall/options ...)"
  fi
  say "undo: ACLs and roles"
  for a in $ACLS; do IFS=: read -r path role prop <<<"$a"
    for who in "--users $PVE_USER" "--tokens $PVE_TOKEN"; do
      # shellcheck disable=SC2086
      pveum acl list --output-format json | py 'import json,sys; p,r,u=sys.argv[1:4]; sys.exit(0 if any(x["path"]==p and x["roleid"]==r and x["ugid"]==u for x in json.load(sys.stdin)) else 1)' \
        "$path" "$role" "${who#* }" && run pveum acl delete "$path" $who --roles "$role"
    done
  done
  for r in $ROLES; do role=${r%%=*}
    pveum role list --output-format json | py 'import json,sys; sys.exit(0 if any(x["roleid"]==sys.argv[1] for x in json.load(sys.stdin)) else 1)' "$role" && run pveum role delete "$role"
  done
  say "undo: SDN zone $ZONE"
  if pj "/cluster/sdn/zones/$ZONE" >/dev/null; then
    left=$(pj /cluster/sdn/vnets | py 'import json,sys; print(*[v["vnet"] for v in json.load(sys.stdin) if v.get("zone")==sys.argv[1]])' "$ZONE")
    if [ -n "$left" ]; then echo "zone $ZONE still has VNets ($left): kept. Move or destroy their deployments first."
    else run pvesh delete "/cluster/sdn/zones/$ZONE"; run pvesh set /cluster/sdn; fi
  fi
  [ -f "$SYSCTL" ] && { run rm -f "$SYSCTL"; echo "net.ipv4.ip_forward stays at its running value until reboot (PVE SDN gateways need it while VNets exist)"; }
  [ "$MODE" = dry ] || rm -f "$STATE"
  say "undo done"
  exit 0
fi

# ---------------------------------------------------------------------------------------------------- 1. SDN zone
say "1. SDN zone $ZONE"
if z=$(pj "/cluster/sdn/zones/$ZONE"); then
  py 'import json,sys; z=json.load(sys.stdin); ok=z.get("type")=="simple" and z.get("nodes")==sys.argv[1] and z.get("ipam","pve")=="pve"; print("zone ok" if ok else f"zone differs: {z}"); sys.exit(0 if ok else 1)' "$NODE" <<<"$z" \
    || die "zone $ZONE exists with other settings; fix or remove it by hand (nothing changed)"
else
  pending=$(pj /cluster/sdn/zones --pending 1 | py 'import json,sys; print(*[z["zone"] for z in json.load(sys.stdin) if z.get("state")])'
            pj /cluster/sdn/vnets --pending 1 | py 'import json,sys; print(*[v["vnet"] for v in json.load(sys.stdin) if v.get("state")])')
  [ -z "${pending// /}" ] || die "SDN changes by someone else are pending ($pending): apply or discard them first"
  run pvesh create /cluster/sdn/zones --zone "$ZONE" --type simple --nodes "$NODE" --ipam pve
  run pvesh set /cluster/sdn
fi

# ---------------------------------------------------------------------------------------------------- 2. roles + ACLs
say "2. roles and ACLs"
for r in $ROLES; do role=${r%%=*} privs=${r#*=}
  have=$(pveum role list --output-format json | py 'import json,sys; m=[x for x in json.load(sys.stdin) if x["roleid"]==sys.argv[1]]; print(",".join(sorted(m[0]["privs"].split(","))) if m else "-")' "$role")
  if [ "$have" = - ]; then run pveum role add "$role" --privs "$privs"
  elif [ "$have" != "$privs" ]; then echo "role $role has [$have]"; run pveum role modify "$role" --privs "$privs"
  else echo "role $role ok"; fi
done
pveum user list --output-format json | py 'import json,sys; sys.exit(0 if any(u["userid"]==sys.argv[1] for u in json.load(sys.stdin)) else 1)' "$PVE_USER" || die "user $PVE_USER does not exist"
for a in $ACLS; do IFS=: read -r path role prop <<<"$a"
  for who in "--users $PVE_USER" "--tokens $PVE_TOKEN"; do
    # shellcheck disable=SC2086  # $who is two words on purpose: the option and its value
    if pveum acl list --output-format json | py 'import json,sys; p,r,u,pr=sys.argv[1:5]; sys.exit(0 if any(x["path"]==p and x["roleid"]==r and x["ugid"]==u and str(x.get("propagate",1))==pr for x in json.load(sys.stdin)) else 1)' \
         "$path" "$role" "${who#* }" "$prop"; then echo "acl $path $role ${who#* } ok"
    else run pveum acl modify "$path" $who --roles "$role" --propagate "$prop"; fi
  done
done

# ---------------------------------------------------------------------------------------------------- 3. datacenter firewall
say "3. datacenter firewall"
dcopt=$(pj /cluster/firewall/options || echo '{}')
ndopt=$(pj "/nodes/$NODE/firewall/options" || echo '{}')
if py 'import json,sys; o=json.loads(sys.argv[1]); sys.exit(0 if str(o.get("enable"))=="1" and o.get("policy_in")=="ACCEPT" and o.get("policy_out")=="ACCEPT" else 1)' "$dcopt"; then
  echo "datacenter firewall ok (enabled, policy_in/out ACCEPT)"
else
  echo "current datacenter options: $dcopt"
  check_rules || die "rules above would become active when the datacenter firewall is enabled; review them, then re-run (nothing changed in this step)"
  if [ "$MODE" = apply ] && [ ! -f "$STATE" ]; then
    py 'import json,sys; json.dump({"datacenter": json.loads(sys.argv[1]), "node": json.loads(sys.argv[2])}, open(sys.argv[3], "w"))' "$dcopt" "$ndopt" "$STATE"
    chmod 600 "$STATE"; echo "previous options saved to $STATE (used by --undo)"
  fi
  run pvesh set /cluster/firewall/options --enable 1 --policy_in ACCEPT --policy_out ACCEPT
fi

# ---------------------------------------------------------------------------------------------------- 4. node firewall + nftables (this node only)
say "4. node firewall on $NODE"
if py 'import json,sys; o=json.loads(sys.argv[1]); sys.exit(0 if str(o.get("enable"))=="1" and str(o.get("nftables"))=="1" else 1)' "$ndopt"; then
  echo "node firewall ok (enabled, nftables)"
else
  if [ "$MODE" = apply ] && [ ! -f "$STATE" ]; then
    py 'import json,sys; json.dump({"datacenter": json.loads(sys.argv[1]), "node": json.loads(sys.argv[2])}, open(sys.argv[3], "w"))' "$dcopt" "$ndopt" "$STATE"
    chmod 600 "$STATE"
  fi
  run pvesh set "/nodes/$NODE/firewall/options" --enable 1 --nftables 1
fi
# customer VMs -> this node: ICMP to the gateway only. A new rule is inserted at position 0, so the DROP is created first.
if [ "$(ou_node_rules)" = 2 ]; then echo "node input rules ok"
else
  for pos in $(pj "/nodes/$NODE/firewall/rules" | py 'import json,sys; print(*sorted([r["pos"] for r in json.load(sys.stdin) if str(r.get("comment","")).startswith("ou:vnet-to-host-")], reverse=True))'); do
    run pvesh delete "/nodes/$NODE/firewall/rules/$pos"
  done
  run pvesh create "/nodes/$NODE/firewall/rules" --type in --action DROP --source "$SUPERNET" --enable 1 --comment "ou:vnet-to-host-deny"
  run pvesh create "/nodes/$NODE/firewall/rules" --type in --action ACCEPT --source "$SUPERNET" --proto icmp --enable 1 --comment "ou:vnet-to-host-icmp"
fi
systemctl is-enabled proxmox-firewall >/dev/null 2>&1 || echo "WARNING: proxmox-firewall (nftables backend) is not enabled: apt install proxmox-firewall"

# ---------------------------------------------------------------------------------------------------- 5. IP forwarding
say "5. net.ipv4.ip_forward"
if [ -f "$SYSCTL" ] && grep -qx 'net.ipv4.ip_forward = 1' "$SYSCTL" && [ "$(sysctl -n net.ipv4.ip_forward)" = 1 ]; then echo "ip_forward ok"
else
  if [ "$MODE" = dry ]; then echo "[dry-run] write $SYSCTL: net.ipv4.ip_forward = 1"; CHANGED=1
  else echo 'net.ipv4.ip_forward = 1' > "$SYSCTL"; CHANGED=1; fi
  run sysctl -p "$SYSCTL"
fi

# ---------------------------------------------------------------------------------------------------- 6. VNet guard (R9-M1, R9-M3)
say "6. VNet guard on $NODE (interface ouc*: no node access over IPv4/IPv6; no SNAT towards $NOSNAT)"
GCHANGED=0
install_file() {   # <path> <mode> <content>: written only when it differs (atomic rename)
  if [ -f "$1" ] && [ "$(cat "$1")" = "$3" ]; then echo "$1 ok"; return 0; fi
  CHANGED=1; GCHANGED=1
  if [ "$MODE" = dry ]; then echo "[dry-run] write $1 (mode $2, $(printf '%s\n' "$3" | wc -l) lines)"
  else printf '%s\n' "$3" > "$1.ou-tmp"; chmod "$2" "$1.ou-tmp"; mv -f "$1.ou-tmp" "$1"; echo "+ wrote $1"; fi
}
install_file "$GUARD_CONF" 0644 "$(printf 'NODE=%q\nSUPERNET=%q\nNOSNAT=%q' "$NODE" "$SUPERNET" "$NOSNAT")"
install_file "$GUARD" 0755 "$(guard_script)"
install_file "$GUARD_UNIT" 0644 "$(guard_unit)"
install_file "$GUARD_TIMER" 0644 "$(guard_timer)"
if [ "$GCHANGED" = 1 ] || ! systemctl is-enabled ou-sdn-guard.timer >/dev/null 2>&1 || ! systemctl is-enabled ou-sdn-guard.service >/dev/null 2>&1; then
  run systemctl daemon-reload
  run systemctl enable ou-sdn-guard.service ou-sdn-guard.timer
  run systemctl restart ou-sdn-guard.timer
fi
if [ "$GCHANGED" = 0 ] && "$GUARD" check >/dev/null 2>&1; then echo "VNet guard ok (enforced, attestation marker present)"
else run "$GUARD" apply; fi

# ---------------------------------------------------------------------------------------------------- verification (read-only)
say "verification"
[ "$MODE" = dry ] || {
  "$GUARD" check || true
  pveum user token permissions "$PVE_USER" "${PVE_TOKEN#*!}" --path "/sdn/zones/$ZONE" || true
  pveum user token permissions "$PVE_USER" "${PVE_TOKEN#*!}" --path /sdn || true
}
if [ "$CHANGED" = 0 ]; then say "nothing to change: already in the required state"
elif [ "$MODE" = dry ]; then say "dry run: nothing changed. Re-run with --apply."
else say "applied. Next: ICS steps (docs/admin/proxmox-sdn-isolation.md part B)"; fi
