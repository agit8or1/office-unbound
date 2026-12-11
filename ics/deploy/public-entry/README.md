# Public entry on the ICS host (single public IP, router forwards 80/443 here)

Installed on the ICS host on 2026-11-20 at the owner's request ("route by subdomain ... maybe use a proxy"); see docs/status/host-changes.md.

* `ou-public-sni.conf` -> `/etc/nginx/ou-public-sni.conf` (included from nginx.conf, main context; needs `libnginx-mod-stream`):
  443 routed by TLS server name **without decrypting**: deployment names pass through to their gateway/mail VM; any other name (or none)
  reaches the ICS console only from LAN/VPN (`geo`, the router's own address counts as outside); every other connection is closed.
  The real client address travels with the PROXY protocol, so the console's allow-list in `ics.conf` still applies.
* `ou-public-http.conf` -> `/etc/nginx/sites-available/` (enabled): port 80 for deployment names only (HTTPS redirect, ACME HTTP-01).
* `ics-admin-fw.nft` -> `/etc/office-unbound/ics-admin-fw.nft`: 80/443 accepted; nginx decides.
* `ics.conf` (console): listens on `127.0.0.1:4443 ssl http2 proxy_protocol` with `set_real_ip_from 127.0.0.1; real_ip_header proxy_protocol;`.

Since 0.13.64 no deployment is written into these files by hand: each deployment's names come from three generated files in
`/etc/nginx/ou-public.d/` that the main files include (see "Publishing a deployment" below; ADR-0018 G1, PA-03).

## Management access: who may reach the console under its public name (0.7.1)

`ou-console-public.conf` (console under its public name) takes its access rule from `include /etc/nginx/ou-console-access.conf;`. Settings ->
Network & domains -> "Management access (this console)" sets it with the typed action `settings.management.update` (needs approval, audited):

| Mode | File written |
|---|---|
| Public | `allow all;` |
| LAN/VPN only | `allow 192.168.22.0/24;` `allow 10.0.0.0/8;` (or the listed ranges) then `deny all;` |
| Allow list | `allow <range>;` per listed range (max 32; `0.0.0.0/0` and `::/0` refused) then `deny all;` |

The bare-IP console (`ics.conf`, LAN/VPN only) is not touched. Client addresses arrive through the PROXY protocol, so `allow`/`deny` see the real
address. The LAN address of the console keeps working from the LAN whatever is chosen here, which is the way back in after a lock-out.

The console service never runs anything as root (its sandbox: `NoNewPrivileges=true`, no capabilities). It hands the rendered file to
**`ou-console-access.socket`** (`/run/ou-console-access.sock`, owned by root, group `ics`, mode 0660, one connection at a time); systemd starts
`ou-console-access@.service` as root for each connection with the socket as stdin/stdout, and the helper (`python3 -I`, fixed paths, run from the
root-owned install `/opt/office-unbound/ics/deploy/public-entry/ou-console-access`; logic in `ics/ics/console_access_core.py`) answers one line,
`OK ...` or `ERROR ...`. The setting is stored only after `OK`. The helper:

* reads at most 8 KiB; every line must be a comment, `allow <IPv4/IPv6 range>;`, `allow all;` or `deny all;` (anything else, or no allow/deny line,
  is refused before any file is touched);
* keeps the current file as `ou-console-access.conf.prev`, writes `.new`, renames it into place, runs `/usr/sbin/nginx -t -q`;
* if nginx refuses it, puts the previous file back (nginx is not reloaded); otherwise runs `systemctl reload nginx.service`.

`install.sh` installs and enables the socket. By hand, with the same checks:
`printf 'allow 192.168.22.0/24;\nallow 10.0.0.0/8;\ndeny all;\n' | sudo python3 -I /opt/office-unbound/ics/deploy/public-entry/ou-console-access apply`
(the setting shown in the console then does not reflect the file).

## Gateway address after a move onto a tenant network (0.13.61)

`deployment.network.move` gives the gateway VM a new address (10.64.N.x). Right after that VM moved, the step `public.entry:<gateway VM>`
points this host's public entry at it, with the same pattern as the access helper above: **`ou-public-route.socket`**
(`/run/ou-public-route.sock`, root, group `ics`, 0660, one connection at a time) starts `ou-public-route@.service` as root, which runs
`ou-public-route set --socket` (logic in `ics/ics/public_route_core.py`). The request is one line, `<deployment> <IPv4>`. The helper:

* accepts only a deployment name and a plain IPv4 address inside a range listed in `/etc/office-unbound/public-route.allow` (root-owned;
  install.sh creates it with the private ranges `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`; this host's own addresses and loopback
  are always refused);
* changes only lines that END with `# ou-gateway:<deployment>`, and in them only the address of `proxy_pass <ip>:<port>`, in
  `/etc/nginx/ou-public-sni.conf` and `/etc/nginx/sites-available/ou-public-http.conf` (tag the gateway's `proxy_pass` lines once, as in the
  examples here);
* keeps `.prev` copies, renames the new files into place, runs `nginx -t`; on failure puts both files back and does not reload; otherwise
  reloads nginx. No tagged line: answers `OK skipped` and changes nothing.

## Publishing a deployment (0.13.64)

The last step of `deployment.create` is `public.publish:<gateway VM>`: the console sends `publish <deployment> <gateway IPv4> <names...>`
(the names are exactly those of the gateway's certificate) to the same helper, which writes:

| File | Content |
|---|---|
| `/etc/nginx/ou-public.d/<deployment>.map` | each name -> `127.0.0.1:<port>` (included inside the SNI `map`) |
| `/etc/nginx/ou-public.d/<deployment>.stream` | the second hop `127.0.0.1:<port>` -> gateway `:443`, tagged `# ou-gateway:<deployment>` (included in `stream`) |
| `/etc/nginx/ou-public.d/<deployment>.http` | port 80 for the names -> gateway `:80`, same listen address as the main port-80 file, tagged |

The port is the lowest free one in 4460-4499 and stays with the deployment. A later move (`set`) rewrites the tagged lines here too.
`deployment.destroy` starts with `public.unpublish:<gateway VM>` (`unpublish <deployment>`: the three files are removed). The helper refuses
names already routed by the main files (the console's own name, a deployment still written by hand) or by another deployment's files, refuses
addresses outside the allow file and this host's own addresses, keeps `.prev` copies, runs `nginx -t` and restores on failure. Without the
three include lines in the main files it answers `OK skipped` and nothing changes. Publishing is best effort: a refusal is written to the
deployment job's log and never fails the deployment.

Main files (the examples here are already in this form):

```nginx
# ou-public-sni.conf, inside   map $ssl_preread_server_name $ou_public { hostnames; ... }
include /etc/nginx/ou-public.d/*.map;
# ou-public-sni.conf, inside   stream { ... }
include /etc/nginx/ou-public.d/*.stream;
# ou-public-http.conf (http context)
include /etc/nginx/ou-public.d/*.http;
```

A host that has a deployment written by hand: remove its names from the map, its second-hop `server` and its port-80 `server`, add the three
include lines, then publish it once as root (one line; the helper validates it as above):
`printf 'publish <deployment> <gateway IPv4> <name> <name> ...\n' | sudo python3 -I /opt/office-unbound/ics/deploy/public-entry/ou-public-route set`
