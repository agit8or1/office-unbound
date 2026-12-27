# Install guide (alpha and beta): from an empty host to people signing in

**Since 0.14.0 "Nimbus" (2026-12-12) Office Unbound is an invite-only beta.** The steps below are unchanged; the beta adds no new
install step. What the beta does not cover yet: [Known limitations](known-limitations.md#beta-scope-0140).

**Office Unbound 0.10.0 "Juniper" is an alpha.** What that means (ADR-0011 section 9):

* You can install it from the release tag by following this page, and it deploys the full stack (sign-in, portal, mail with webmail,
  calendar and contacts, files, documents) onto your own Proxmox VE node, reachable from the internet with a trusted certificate.
* Features, data formats and the deployment layout may still change between 0.x releases. **Do not put production data in it**:
  an upgrade can require rebuilding a deployment, and rebuilding a deployment today starts it empty (see [Known limitations](known-limitations.md)).
* It has been run end to end on one reference installation (one ICS host, one Proxmox node, one public IP). Each step below names where it
  was run; read [Known limitations](known-limitations.md) before you start.

Terms (plan, approval, job, deployment, gateway) are in the [Glossary](glossary.md).

## What you need

| Item | Notes |
|---|---|
| ICS host | Ubuntu 24.04 (Debian 12 also installs), fixed IP, root, internet access. 2 vCPU, 4 GB RAM, 40 GB disk is enough for the controller. A VM on the same Proxmox works (the reference ICS is VM 126, outside the deployment pool). |
| Proxmox VE | One node (PVE 9.2 tested) with a storage for VM disks and a directory storage (`local`) for image imports, and a bridge the VMs can use (`vmbr0` tested). Each deployment uses 3 VMs; every VM gets at least 8 vCPU, 8 GB RAM and 40 GB disk. |
| A domain | DNS you can edit. The deployment uses `app.`, `auth.`, `cloud.`, `office.`, `mail.` and `autodiscover.` under it, plus `chat.`, `matrix.` and `mas.` when the deployment includes chat (shown by the console). |
| One public IPv4 address | Your router forwards TCP 80 and 443 to the ICS host. The ICS routes each name to the right VM without decrypting it. Mail (25/587/993) forwarding is listed by the console. |
| Signed images and packages | The golden VM image and the packages are signed by the release pipeline and served by the ICS's artifact service. **Read "Step 4" first**: there is no public download yet. |

## 1. Install the ICS (about 5 minutes)
Paste this on the ICS host:
```
curl -fsSL https://raw.githubusercontent.com/agit8or1/office-unbound/main/install.sh | sudo bash
```
It installs the newest release, suggests the console IP, allowed network, host name and admin name, and asks you to confirm them.
Prefer to read it first? Download, inspect, run:
```
curl -fsSLO https://raw.githubusercontent.com/agit8or1/office-unbound/main/install.sh
less install.sh && sudo bash install.sh
```
Without a terminal (automation), give the values as flags or accept the suggestions with `--yes`:
`... | sudo bash -s -- --listen-ip <ICS IP> --allow-cidr <network> --hostname <name> --admin <user>`.
The copy-paste installer has been run end to end on fresh Ubuntu 24.04 and Debian 12 machines, including the download of the signed
images and packages from GitHub ([ics-installer-results.md](../status/ics-installer-results.md)). If an install stops half way, run the same
command again: it notices the unfinished install and completes it. The manual method, for reference:
```
sudo apt-get install -y git
git clone --branch <release tag, e.g. v0.13.58> https://github.com/agit8or1/office-unbound.git && cd office-unbound
sudo ics/deploy/bootstrap.sh --listen-ip <ICS IP> --allow-cidr <your admin network, e.g. 192.168.22.0/24> \
     --hostname <console name, e.g. console.example.com> --admin <your user name>
```
The summary ends with the console URL, the certificate authority's SHA-256 and a one-time enrollment token. All flags are described in
[Installing the ICS](installing-the-ics.md). Run on two fresh Ubuntu machines and a fresh Debian 12 VM ([ics-installer-results.md](../status/ics-installer-results.md)).

## 2. One administrator? Switch to single-admin approvals
Every change is a plan that someone approves. With one person, answer **yes** to the installer's "Will you be the only administrator?"
(or add `--single-admin`). On an installed console: set `ICS_APPROVAL_MODE=single_admin` in `/etc/office-unbound/ics.env` and
`sudo systemctl restart ics`. You then approve your own plans; each is still recorded in the audit log ([ADR-0017](../adr/0017-single-admin-approval-mode.md)).
The reference installation runs this way. With two or more people, leave the default (two-person rule).

## 3. Trust the console and sign in
Compare the printed SHA-256 with `sudo openssl x509 -in /etc/office-unbound/tls/ca.crt -noout -fingerprint -sha256`, import
`/etc/office-unbound/tls/ca.crt` into your workstation's trust store, open `https://<ICS IP>/`, enter the token, choose a password and confirm
an authenticator (TOTP) code. Details: [Quick start](quick-start.md) steps 2-3.

## 4. Images and packages (automatic since 0.13.65)
Deployments install only signed artifacts: the golden VM image (with the node agent), the `ou-*` packages and the container images, served by
the ICS's artifact service over its own TLS port ([ADR-0015](../adr/0015-artifact-distribution.md)). The copy-paste installer sets that service
up on the console address and downloads the release's **bundle** from its GitHub release (about 4.5 GB): the bundle's manifest must carry the
signature of the project's **beta** release-bundle key (public key and fingerprint in `blueprints/build/keys/ou-release-beta.*`; replaced by
the production key after the key ceremony), every file must match it, and the packages and images are checked again against their own channel
keys before VMs can see them. It also fills in the golden-image trust settings.

* Skipped it (`--no-artifacts`), or the download failed? Run `sudo /usr/local/src/office-unbound/ics/deploy/artifacts/ou-bundle-import <version>`.
* Manual installs: add `--artifacts-listen-ip <console ip> --artifacts-channel-key dev=<tree>/blueprints/build/keys/ou-release-dev.pub.asc
  --artifacts-image-key dev=<tree>/blueprints/build/keys/ou-image-dev.pub.pem` to `bootstrap.sh`, then run the import above.
* Building the artifacts yourself instead: [RELEASING.md](../RELEASING.md), [ADR-0008](../adr/0008-build-release-pipeline.md).

## 5. Connect Proxmox
On the Overview page choose **Start guided setup**: node address, its certificate fingerprint (read on the node:
`openssl x509 -in /etc/pve/local/pve-ssl.pem -noout -fingerprint -sha256`), then sign in to Proxmox once; the ICS creates its own restricted
access and shows every change before it is saved. Approve the plan under **Approvals**. Details: [Connecting Proxmox](connecting-proxmox.md).
Run on the reference node (pve06).

## 6. Import the golden image
**Administration > Images**: choose the node, the release (for example `ubuntu-24.04-20261122`, version 14) and its SHA-256 from the signed
manifest, the import storage (`local`) and the target storage. Approve. The ICS verifies the signature and the hash, then creates the template
`ou-tpl-ubuntu-2404-v14`.

## 7. Deploy
**Deployments > New deployment**: customer, domain, size (the reference deployment uses the custom layout: identity + gateway, files + Office,
mail), node, storage and bridge. Review the plan (every VM, disk and step is listed) and approve. A deployment takes about 8 minutes and ends
with its health checks green. Run repeatedly on the reference node (officeunbound .. officeunbound7, 2026-11-20 to 2026-11-23).

## 8. Make it reachable from the internet
1. **Administration > Network & domains** lists the DNS records and router port forwards the deployment needs. Create the DNS records (all public
   names point to your public IP) and the forwards (80 and 443 to the ICS host, mail ports as listed).
2. On the ICS host, the public entry: answer **yes** to the installer's "Does your router forward ports 80 and 443 ..." (or add
   `--public-entry`; on an installed console re-run `bootstrap.sh` with your original options plus `--public-entry`). It installs the SNI
   router on 443 (deployment names pass to their gateway VM without decrypting), port 80 for their redirects and certificates, moves the
   console behind it (still reachable only from your allowed networks) and opens 80/443 in the console's firewall. Files you wrote yourself
   are left alone. The manual way is in the [public-entry README](../../ics/deploy/public-entry/README.md).
3. Nothing to edit per deployment (since 0.13.64): the last step of creating a deployment publishes its names on this public entry
   (`/etc/nginx/ou-public.d/`, checked with `nginx -t`), moving it onto a tenant network follows the gateway, and destroying it removes them.
   The job log shows the result ("published: ..."); if the step reports "NOT updated", the reason is there. The deployment's **DNS** tab
   shows the same under *Public entry*; after fixing the cause, **Publish again** retries it (an approved job, since 0.14.7).
4. The same page's **Run checks** button proves which machine answers each name from outside.

## 9. Public certificate
**Administration > Network & domains**, section *Public certificates*: run **Test (staging)** first (proves every name validates from the
internet without counting against Let's Encrypt limits), then **Get certificates**. The gateway then serves a Let's Encrypt certificate for all names and renews it itself.
Since 0.9.4 the ICS keeps an encrypted copy, and a rebuilt deployment with the same names gets it back instead of ordering a new one (Let's
Encrypt allows 5 certificates for the same names per week). Run on officeunbound7, 2026-11-23: all six names verify; on its rebuild as officeunbound8 the same certificate came back without a new order.

## 10. Add people and sign in
On the deployment's page, **People**: add administrators and users (each gets a password you hand over). They sign in at `https://app.<domain>/`:
the portal opens Mail, Calendar, Contacts, Files and new documents with one sign-in. Mail apps: the deployment page lists the server settings.

## 11. Look after it
* Back up the controller before every upgrade: `sudo ics/deploy/backup/ics-backup.sh` ([Backup and restore](backup-and-restore.md)).
* Upgrade the ICS: run the same one-liner again (`curl -fsSL https://raw.githubusercontent.com/agit8or1/office-unbound/main/install.sh | sudo bash`); on an installed ICS it takes a backup and then
  upgrades in place to the newest release. Manually: check out the next release tag and run `sudo ics/deploy/install.sh` (or the same
  `bootstrap.sh` command). Migrations run automatically ([Upgrades](upgrades.md)).
* Health, incidents and alerts: [Day-2 operations](day-2-operations.md).

If a step fails, the job page shows the error in plain words; [Troubleshooting](troubleshooting.md) lists the known ones. Please report
problems as GitHub issues (security problems privately, see [SECURITY.md](../../SECURITY.md)).
