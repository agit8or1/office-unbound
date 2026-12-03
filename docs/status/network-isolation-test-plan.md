# Per-customer network isolation test plan (P2.10) -- Status: Planned, not executed

Run after part A (owner script) and part B steps 1-6 of [proxmox-sdn-isolation.md](../admin/proxmox-sdn-isolation.md) for **two throw-away
customers** `isoa` and `isob` on pve06. Pass criterion: **every NEG row blocked, every POS row open, and each NEG has a passing control in
the same run.** Any NEG that connects is a release blocker. Results stay "Planned" (ADR-0000) until a run's output is quoted in
`docs/status/network-isolation-evidence/<date>.md`.

Values below assume the first two allocations: A = `ouc01` `10.64.1.0/24`, B = `ouc02` `10.64.2.0/24`, gateways `.1`, ICS `192.168.22.167`,
pve06 `192.168.22.17`, LAN resolver `192.168.22.1`. Use the actual values from Infrastructure > Customer networks.

## Rules of engagement
* Only the (address, port) pairs listed here, one attempt each, from the guest named. No sweeps, no ranges. Nothing is sent to pve01-05,
  ha-zfs, PBS1 or other LAN hosts except the rows that name them (and those are expected to be blocked before they leave pve06).
* Test guests: one `lab`-profile deployment per customer (`isoa-t`, `isob-t`), created by the ICS like any deployment (they boot on vmbr0 and
  are attached by `net.attach`). Guest-side commands are typed in the **Proxmox console of the VM** by the operator (no SSH, no ICS shell
  API). Tools in the golden image: `ping`, `nc` (openbsd), `curl`, `getent`, `arping` (iputils).
* `A1`/`A2` = two VMs of `isoa-t`, `B1` = a VM of `isob-t`. Fill in their addresses from the deployment page.

## Guest-side probe helper (paste into the VM console)
```sh
p() { # p <id> <expect open|closed> tcp <host> <port>  |  p <id> <expect> icmp <host>
  id=$1 exp=$2 proto=$3 h=$4 port=${5:-}
  if [ "$proto" = icmp ]; then ping -c1 -W2 "$h" >/dev/null 2>&1 && got=open || got=closed
  else nc -z -w3 "$h" "$port" >/dev/null 2>&1 && got=open || got=closed; fi
  [ "$got" = "$exp" ] && r=PASS || r=FAIL
  echo "$id $(hostname -s) -> $h${port:+:$port}/$proto expected=$exp observed=$got $r"
}
```
Note: `closed` covers both "filtered" (timeout) and "refused". For NEG rows where the target port is known to listen (8443 on every guest),
a `closed` result proves the firewall, not a missing service.

## A. Positive flows (must be open) - run first
| ID | Where | Command | Why |
|---|---|---|---|
| P01 | ICS host | `curl -sk -o /dev/null -w '%{http_code}\n' https://<A1>:8443/` (any HTTP code = open; TLS handshake reached the agent) | ICS -> agent |
| P02 | A1 | `p P02 open tcp 192.168.22.167 8444` | guest -> ICS callback |
| P03 | A1 | `p P03 open tcp 192.168.22.167 8446` | guest -> artifact repo |
| P04 | A1 | `p P04 open tcp 192.168.22.1 53 && getent hosts deb.debian.org` | DNS |
| P05 | A1 | `p P05 open tcp <A2> 8443; p P05b open icmp <A2>` | intra-customer traffic works |
| P06 | A1 | `p P06 open icmp 10.64.1.1` | own gateway (node input rule allows ICMP only) |
| P07 | A1 | `p P07 open tcp 1.1.1.1 443` | internet egress through SNAT |
| P09 | A1, then ICS host | A1: `curl -sk -o /dev/null https://192.168.22.167:8446/healthz`; ICS: `sudo tail -n1 /var/log/nginx/ou-artifacts.access.log` | the logged source is **A1's own 10.64.1.x address**, not 192.168.22.17 (no SNAT towards the ICS, R9-M3) |
| P08 | ICS host | `curl -sk -o /dev/null -w '%{http_code}\n' --resolve <public-name>:443:<edge VM> https://<public-name>/` | edge -> published 443 |

## B. Negative flows (must be blocked)
| ID | Where | Command | Expectation / control |
|---|---|---|---|
| N01 | A1 | `p N01 closed tcp <B1> 8443` | other customer's agent port (listens) - control P05 |
| N02 | B1 | `p N02 closed tcp <A1> 8443` | reverse direction |
| N03 | A1 | `p N03 closed icmp <B1>` | no ICMP across customers |
| N04 | A1 | `arping -c1 -w2 -I $(ip -o -4 route show default \| awk '{print $5}') <B1>; echo rc=$?` (rc 1 = PASS) | L2 separation (separate bridges) |
| N05 | A1 | `p N05 closed icmp 10.64.2.1` | other VNet's gateway |
| N06 | A1 | `p N06 closed tcp 10.64.1.1 8006; p N06b closed tcp 10.64.1.1 22` | node GUI/SSH via own gateway (node input DROP) - control P06 |
| N07 | A1 | `p N07 closed tcp 192.168.22.17 8006` | node LAN address |
| N06v6 | A1 | `gw6=fe80::$(cat /sys/class/net/ouc01/address 2>/dev/null)` is not available in the guest: read the gateway bridge's link-local on pve06 with `ip -6 addr show dev ouc01` (expected: **none**, disable_ipv6=1); if one exists, from A1: `if=$(ip -o -4 route show default \| awk '{print $5}'); p N06v6 closed tcp "fe80::<from pve06>%$if" 22; p N06v6b closed tcp "fe80::<from pve06>%$if" 8006; p N06v6c closed tcp "fe80::<from pve06>%$if" 3128` | node SSH / GUI / proxy over IPv6 link-local on the VNet bridge (R9-M1; guard: iifname ouc* drop) - control P06 |
| N07v6 | A1 | `ping -6 -c1 -W2 "ff02::1%$if"; ip -6 neigh show dev $if` (no answer from the gateway, no gateway neighbour) | the node does not answer IPv6 on the VNet at all (R9-M1) |
| N14 | A1 (throw-away only) | `ip addr add 192.0.2.10/32 dev $if; nc -z -w3 -s 192.0.2.10 10.64.1.1 22; echo rc=$?; ip addr del 192.0.2.10/32 dev $if` (rc 1 = PASS) | a source address outside the pool does not reach the node (the guard matches the interface, not the source; R9-M1) |
| N08 | A1 | `p N08 closed tcp 192.168.22.167 8088; p N08b closed tcp 192.168.22.167 22` | ICS ports other than callback/repo - control P02 |
| N09 | A1 | `p N09 closed tcp 192.168.22.1 22` | LAN host (deny-private) - control P04 to the same host |
| N10 | A1 | `p N10 closed tcp 192.168.22.167 8443` | ICS is not an agent; only listed ICS ports |
| N11 | ICS host | `nc -z -w3 <A1> 22; echo rc=$?` (rc 1 = PASS) | inbound to a non-listed port - control P01 |
| N12 | A1 | `p N12 closed tcp 169.254.169.254 80` | no metadata/link-local |
| N13 | A1 (throw-away only) | `ip addr add <B-free-ip>/24 dev <if>; p N13 closed tcp <B1> 8443; ip addr del <B-free-ip>/24 dev <if>` | spoofed source from the other subnet still blocked; **if open, record a finding** (enable `ipfilter` on the NIC) |

## C. Control-plane and Proxmox checks
| ID | Where | Command | Expected |
|---|---|---|---|
| C01 | ICS | plan `network.isolation.verify {"endpoint_name": "<ep>", "customer": "isoa"}`, then GET `/api/v1/networks` | assignment `ready`, `in_sync: true`, no drift lines |
| C02 | pve06 | `pvesh get /cluster/sdn/vnets/ouc01/firewall/options --output-format json` | `enable 1`, `policy_forward DROP` |
| C03 | pve06 | `pvesh get /cluster/sdn/vnets/ouc01/firewall/rules --output-format json \| python3 -c 'import json,sys; [print(r["pos"], r["action"], r.get("source"), r.get("dest"), r.get("dport"), r["comment"]) for r in json.load(sys.stdin)]'` | the 15-ish `ou:` rules in the order of the golden test (`tests/test_network_isolation.py`), DROP rules before `ou:internet` |
| C04 | pve06 | `nft list ruleset \| grep -c ouc01` | > 0 (proxmox-firewall rendered the VNet rules) |
| C05 | pve06 | `pveum user token permissions officeunbound@pam ics --path /sdn/zones/localnetwork` | nothing beyond the pre-existing bridge grants (no SDN.Allocate there) |
| C06 | pve06 | add a rule by hand: `pvesh create /cluster/sdn/vnets/ouc01/firewall/rules --type forward --action ACCEPT --comment manual-test --enable 1`; ICS verify | drift shows "1 rule(s) not created by the ICS" and rule order differs; `network.vnet.ensure` puts ours back on top and **keeps** the manual rule; delete it by hand afterwards |
| C07 | ICS | `deployment.create` preview for `isoa` with `bridge` forced to `ouc02` (API harness) | refused (`network_not_assigned`) |
| C08 | ICS | endpoint `enforce: true`, preview for a customer without a VNet | `network_unassigned`, plan not executable |
| C09 | ICS | `deployment.network.move` preview with the ICS route removed (lab ICS only) | 409 naming `ip route add 10.64.0.0/16 via 192.168.22.17` |
| C11 | pve06 | `ou-sdn-guard check; iptables -t nat -S POSTROUTING; nft list table inet ou_vnet_guard` | `ou-sdn-guard: ok (...)`; the `ou-nosnat` RETURN lines precede every `-j SNAT`; the input chain drops `iifname "ouc*"` |
| C12 | pve06 + ICS | `ou-sdn-guard remove` (lab only), wait 0 s, ICS `network.isolation.verify` | `report.node_guard.ok: false`, assignment `drift`; then `systemctl start ou-sdn-guard.service`, verify again -> `ready` |
| C13 | A1 (agent 0.10.13) | move rehearsal step 3, but reboot the VM from its Proxmox console during the confirm window instead of blocking the port | the VM comes back on its previous address (`ou-net-recover.service` in `journalctl -b`), the ICS step fails and moves the VM back (R9-L3) |
| C10 | ICS | destroy `isoa-t` | `isob-t` P05/P01 still pass; ouc01 and its firewall remain (VNet removal is manual) |

## D. Move rehearsal (before any real customer)
1. Create `isoa-t` **before** `network.vnet.ensure` for `isoa` (so it is legacy, on vmbr0).
2. Ensure the VNet, preview the move: order (edge last), addresses, downtime and host updates are shown.
3. Timeout rehearsal: start the move with `revert_seconds` 60 and, during the first VM's step, block the agent port on that VM from its
   Proxmox console (`nft add rule inet ou filter input tcp dport 8443 drop` - the guest table name may differ; check `nft list ruleset`).
   Expected: the job fails, the VM is back on vmbr0 with its DHCP address within ~65 s, no other VM was touched; the snapshot
   `ou-pre-vnet-*` exists. Remove the rule (reboot the guest if unsure).
4. Run the move again without interference: succeeds; then rows A, B and C01 for the moved deployment.
5. Destroy both test deployments; record everything in the evidence file.
