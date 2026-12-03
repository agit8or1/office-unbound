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
# Overrides (environment): NODE ZONE SUPERNET PVE_USER PVE_TOKEN. Never prints secrets (none are used).
set -euo pipefail

NODE=${NODE:-pve06}
ZONE=${ZONE:-oucust}
SUPERNET=${SUPERNET:-10.64.0.0/16}
PVE_USER=${PVE_USER:-officeunbound@pam}
PVE_TOKEN=${PVE_TOKEN:-officeunbound@pam!ics}
STATE=/root/ou-sdn-prereq.state.json
SYSCTL=/etc/sysctl.d/90-ou-sdn.conf
# role -> privileges ; then path:role:propagate  (keep in sync with privileges.py SDN_ROLES / sdn_grants; a test compares them)
ROLES="OfficeUnboundSDN=SDN.Allocate,SDN.Audit,SDN.Use OfficeUnboundSDNApply=SDN.Allocate OfficeUnboundSDNAudit=SDN.Audit"
ACLS="/sdn/zones/$ZONE:OfficeUnboundSDN:1 /sdn:OfficeUnboundSDNApply:0 /sdn:OfficeUnboundSDNAudit:1"

MODE=dry
case "${1:-}" in
  "") ;;
  --apply) MODE=apply ;;
  --undo) MODE=undo ;;
  --dry-run) ;;
  *) echo "usage: $0 [--dry-run|--apply|--undo]" >&2; exit 2 ;;
esac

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
pvesh usage /cluster/sdn/vnets/x/firewall/options --command set >/dev/null 2>&1 || die "this PVE has no VNet firewall API"
say "mode: $MODE  node: $NODE  zone: $ZONE  pool: $SUPERNET  user: $PVE_USER  token: $PVE_TOKEN"

ou_node_rules() { pj "/nodes/$NODE/firewall/rules" | py 'import json,sys; print(sum(1 for r in json.load(sys.stdin) if str(r.get("comment","")).startswith("ou:")))'; }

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
  # guests whose own firewall is enabled (options enable=1) start filtering when the datacenter firewall goes on
  while read -r n t id; do
    [ -n "$id" ] || continue
    en=$(pj "/nodes/$n/$t/$id/firewall/options" | py 'import json,sys; print(json.load(sys.stdin).get("enable",0))' || echo 0)
    [ "$en" = 1 ] && { echo "guest $t/$id on $n has its firewall enabled"; found=1; }
  done < <(pj /cluster/resources --type vm | py 'import json,sys; [print(x["node"], x["type"], x["vmid"]) for x in json.load(sys.stdin) if x.get("template")!=1]')
  return $found
}

# ---------------------------------------------------------------------------------------------------- undo
if [ "$MODE" = undo ]; then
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
    if pveum acl list --output-format json | py 'import json,sys; p,r,u,pr=sys.argv[1:5]; sys.exit(0 if any(x["path"]==p and x["roleid"]==r and x["ugid"]==u and str(x.get("propagate",1))==pr for x in json.load(sys.stdin)) else 1)' \
         "$path" "$role" "${who#* }" "$prop"; then echo "acl $path $role ${who#* } ok"
    # shellcheck disable=SC2086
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
  for pos in $(pj "/nodes/$NODE/firewall/rules" | py 'import json,sys; print(*sorted([r["pos"] for r in json.load(sys.stdin) if str(r.get("comment","")).startswith("ou:")], reverse=True))'); do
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

# ---------------------------------------------------------------------------------------------------- verification (read-only)
say "verification"
[ "$MODE" = dry ] || {
  pveum user token permissions "$PVE_USER" "${PVE_TOKEN#*!}" --path "/sdn/zones/$ZONE" || true
  pveum user token permissions "$PVE_USER" "${PVE_TOKEN#*!}" --path /sdn || true
}
if [ "$CHANGED" = 0 ]; then say "nothing to change: already in the required state"
elif [ "$MODE" = dry ]; then say "dry run: nothing changed. Re-run with --apply."
else say "applied. Next: ICS steps (docs/admin/proxmox-sdn-isolation.md part B)"; fi
