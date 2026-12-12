# Users and access

Two separate populations: **ICS operators** (people who run the control plane) and **customer users** (mail/files/SSO accounts of a customer stack).
Evidence: [ics/README.md](../../ics/README.md), [user-lifecycle-results.md](../status/user-lifecycle-results.md), [portal-results.md](../status/portal-results.md).

## ICS operators
Local accounts, argon2id password + mandatory TOTP, server-side sessions (max 10 per user, `auth/logout-all`), independent of any customer IdP. Roles: viewer < operator < approver < admin.

**Invite a user** (admin): plan `user.invite` (viewer/operator: low risk; approver/admin: **high**, two approvers, mandatory justification). The invite has no password or TOTP and cannot log in.
A host operator then issues the one-time token out of band:
```
cd /opt/office-unbound/ics && sudo -u ics .venv/bin/python -m ics.cli issue-enrollment --username <name>
```
The person enrolls (own password, TOTP) as described in [installing-the-ics.md](installing-the-ics.md). Tokens last 24 h, single use, stored hashed.

**Privileged-role workflow:** approver/admin accounts and any role change (`user.set_role`) are high risk. Rules: nobody targets their own account; the last active admin is protected; the target cannot decide the plan;
an approver created or elevated by the requester cannot decide that requester's plans. Other actions: `user.disable` / `user.enable` (high for approver/admin targets), `user.revoke_sessions`, `user.revoke_invite`.
The Users page and `GET access-policy` show the effective rules.

**Lockout / recovery:** `ics.cli unlock --username X` clears login throttling; `issue-enrollment` resets password, TOTP and sessions.

**Console:** **Administration > Users & roles** (admin) has the directory, invitations and roles; disabling, role changes and invites there create the same plans. Evidence: [ui-verification-main.md](../status/ui-verification-main.md) (invitation, disable and privileged-account flows checked end to end; the Users page overflows horizontally on narrow screens).

**Break-glass disable:** if an operator account must be shut off and the approval workflow cannot be used (no second approver available, compromised approver), root on the ICS host runs
```
cd /opt/office-unbound/ics && sudo -u ics .venv/bin/python -m ics.cli disable-user --username <name> --reason "<at least 10 characters>"
```
It refuses the last active admin, deletes the account's sessions, and records `user.disabled.break_glass` (actor `cli`, with your reason). Re-enable through the normal `user.enable` plan. Evidence: host-changes.md (used on the lab controller); [ics/README.md](../../ics/README.md).

**Break-glass:** anyone with root on the ICS host (or `sudo -u ics`) can create accounts and read keys through the CLI. This is by design (ADR-0002), is audited as actor `cli`, and cannot be prevented. Restrict host root accordingly.
**Production contains no demo accounts.** The lab demo accounts (`lab-op`, `lab-ap1`, `lab-ap2`) were disabled with the break-glass command and then purged from the production lab controller; a fresh install has none. See [Installing the ICS](installing-the-ics.md#production-contains-no-sample-data). Do not create throwaway accounts on a real controller.
Not implemented: password change endpoint, session listing UI (**Planned**).

## Customer users (one stack: LDAP + Keycloak + OpenCloud + Gromox)
Register the stack once with `idm.stack.register` (high). The ICS uses narrow service identities: LDAP `cn=svc-ics` (write under `ou=people`, member add/remove on existing groups, cannot read passwords),
Keycloak client `ou-ics` (`manage-users`, `view-users`, `query-clients`), and node-agent runbooks for Gromox/OpenCloud. Lab setup: `ics/scripts/lab_user_lifecycle.py setup`.

| Action | Risk | Effect |
|---|---|---|
| `idm.user.create` | normal | LDAP entry + groups, Gromox mailbox sync, OpenCloud visibility check, one-time enrollment token. Immutable id = LDAP `entryUUID` |
| `idm.user.update_groups` | normal; high for privileged groups | Entitlement change re-syncs Gromox; removal ends the Keycloak session |
| `idm.user.disable` | normal | LDAP lock, Keycloak disable + logout + offline-token revoke, Gromox suspend + mailbox quarantine, then VERIFY probing every path |
| `idm.user.enable` | normal | Unlock/reactivate; old password replaced; new one-time enrollment issued |
| `idm.user.delete` | high | Only after disable; LDAP + Keycloak removed; **mailbox data retained** (no purge action) |
| `idm.reconcile` | low | Read-only drift report across the four systems; never auto-repairs |

There is **no initial password**. Only the plan's requester can reveal the enrollment token (once, `POST identity/enrollments/{plan_id}/reveal`); the user redeems it with `POST identity/enroll` and chooses their own password.

**Measured revocation (lab, same session):** every probed path refused within about 5 s of the LDAP lock (Keycloak password login 0.1 s, refresh tokens 2 s, IMAP/EWS/ActiveSync 2 s, OpenCloud tokens 4-5 s). The ICS VERIFY step fails the job loudly if any path stays valid (target <= 60 s); the user remains disabled.

### Known revocation gaps of the lab stack actions (do not rely on these)
These apply to the `idm.*` lab stack actions above (the deployment People panel is described in the next section).
- **OpenCloud app tokens**: `idm.user.disable` revokes them (lifecycle-gaps-results.md section 1); a person who is already locked out-of-band cannot be resolved, so nothing can be revoked until they are enabled again.
- **ActiveSync remote wipe** is experimental and off (`ICS_EXPERIMENTAL=remote-wipe`); see [known-limitations.md](known-limitations.md).
- An LDAP lock alone does **not** end Keycloak SSO/offline tokens (>420 s measured, KI-2). Always deprovision through the ICS action, which revokes in Keycloak.
- The user portal ends its sessions through OpenID Connect back-channel logout (portal 0.5.17, identity configuration revision 4): Keycloak
  POSTs a signed logout token to `https://portal.<domain>/backchannel-logout` when a person's Keycloak session ends (ICS deprovisioning,
  sign-out in another app, "Sign out everywhere else") and the portal drops the matching sessions at once. Code and tests only; not yet
  measured live, so treat the earlier 5-minute window ([portal-results.md](../status/portal-results.md)) as the worst case until it is.

### Forgotten passwords (P3.5)
Deployments with groupware offer *Forgot password?* on the sign-in page (Keycloak's own reset-credentials flow: same answer whether the
account exists, single-use link that expires, Keycloak brute-force protection unchanged). The realm sends mail as `noreply@<domain>`
through the groupware VM's Postfix on port 25 with STARTTLS, no credentials; the message can only reach mailboxes of the deployment.
Rolled out by a `deployment.change` once the identity VM runs node agent 0.10.12 (feature `smtp`); with an older agent, or without
groupware, the link stays hidden and the administrator one-time link remains the way to reset a password.
- Mailbox purge/export is **Planned**; deleted users' mailboxes stay on disk. A kept mailbox can be **retired** (moved aside, never
  erased) so its address can be reused: see "Kept mailboxes" below.

## People of a deployment: lock, delete and what they revoke (P1.8, node agent 0.10.12)
The deployment's **People** panel (console, Deployment > People) uses the typed actions `directory.account.set` (normal), `directory.account.lock`
(normal) and `directory.account.delete` (high). Since node agent 0.10.12 a **lock** and a **delete** also end the person's access on the other
services, in this order:

| Step (job result `revocation`) | When | What it does | Product interface used |
|---|---|---|---|
| `files.app_tokens` | before the directory lock | deletes every OpenCloud app token of the person (OpenCloud resolves only unlocked people) | OpenCloud auth-app: a 300 s temporary token minted with `opencloud auth-app create` inside the files container, then the person's own `GET/DELETE /auth-app/tokens` on the VM's loopback proxy |
| directory lock (`cfg.ldap_lock`) | always, never skipped | ppolicy lock: no new password sign-in anywhere | OpenLDAP |
| `signin.sessions` | after the lock | ends every Keycloak session and revokes every consent (offline/refresh tokens): OpenCloud web, desktop and mobile apps, portal, webmail SSO, chat, the desktop app | Keycloak admin REST API on the identity VM (`users/{id}/logout`, `users/{id}/consents/{client}`); fails when a session survives |
| `mail.sessions` | after the lock | closes the person's open IMAP sessions and ends their hanging ActiveSync Ping/Sync requests | gromox-event `USER-KICK` (gromox patch 0002, in every Office Unbound gromox build; the job fails when gromox-imap does not log the kick); grommunio-sync's own ping-tracking signal (a newer request entry makes a running request end within about 30-60 s) |
| `chat.sessions` | after the lock (node agent 0.10.30) | locks the person's chat account and finishes every chat session: a chat app on a phone or computer keeps its own session at the chat sign-in service after the Keycloak session that started it is gone, so `signin.sessions` alone can miss it; the session list is read again and the step fails if one remains | Matrix Authentication Service admin API on the chat VM's loopback (`users/{id}/lock`, `compat-sessions` and `oauth2-sessions` `/{id}/finish`) with the ICS's own admin client |

A **delete** runs the same steps, locking first, and then removes the directory entry (the mailbox content is kept). Its chat step is
`chat.close`: after the sessions end, the chat account is **closed** (deactivated, irreversible), so someone later given the same user name
never inherits the old chat identity; adding such a person reports their chat account as failed with that reason.
**Unlock** changes the directory and gives a locked chat account back (`chat.unlock`); ended sessions stay ended, the person signs in again.
A closed chat account is never given back.

How to read the result:
- `skipped` with a reason: the deployment has no such VM, or its agent is older than 0.10.12 (0.10.30 for `chat.sessions`). Update the node agent (`deployment.change`
  after the catalog pin `0.10.12-ou31`); the lock itself still happened.
- `failed`: the job is marked **failed** after all steps ran; the person **is** locked (or deleted), and the audit event
  `deployment.account_locked` / `deployment.account_deleted` lists every step. Fix the cause and run the lock again (every step is idempotent).
- OpenCloud app tokens: the Files component as deployed does **not** run OpenCloud's app-token service (`opencloud.env` sets neither
  `OC_ADD_RUN_SERVICES=auth-app` nor `PROXY_ENABLE_APP_AUTH=true`), so no app token can exist and the step reports
  `app_tokens_enabled: false`. The revoke path runs only where an operator enabled app tokens.
- Already-issued Keycloak *access* tokens stay cryptographically valid up to their lifetime (5 min) for a service that checks them offline;
  OpenCloud refuses them within seconds because it re-resolves the (now locked) person in the directory.
- Not covered: POP3 (not deployed), already running EWS streaming and MAPI/HTTP notification waits (they end at their own timeout;
  every new request is refused after the lock); the up-to-60 s Gromox credential cache for a fresh IMAP login.

### Kept mailboxes: giving a deleted person's user name to someone new (node agent 0.10.15)
A delete keeps the person's mailbox, and that mailbox still holds the address: adding a new person with the same user name is refused
("still has the mailbox of a deleted account"; nothing is created). **People > Kept mailboxes** lists the mailboxes whose address no person
in the directory has any more (read live on the mail VM; `GET /api/v1/deployments/{slug}/mailboxes/kept`, administrators only).
**Retire** is the action `directory.mailbox.retire {deployment, username}`: **high risk**, administrators only. It is refused while a
person has the address (checked when the plan is made, when the job runs, and on the mail VM itself against the directory). On the mail VM
(`cfg.gw_retire`) the mailbox is set to deleted (no delivery, no sign-in), its cached store is dropped (midb, exmdb), the store directory moves
to `/var/lib/gromox/retired/<address>-<time>` (root-only) and the mailbox row is renamed `<name>+retired-<time>@<domain>`.
**Nothing is erased**, but the content can no longer be opened from any app; a new person with the address gets an empty mailbox. The
audit event `deployment.mailbox_retired` names where the content was kept. Erasing or exporting retired content is not offered yet.

### ActiveSync devices and remote wipe (separate, never automatic)
**Devices** next to a person lists their ActiveSync phones and tablets (read live on the mail VM: device id, last sync, wipe state and
the device's acknowledgements; `GET /api/v1/deployments/{slug}/people/{username}/devices`, administrators only). A **remote wipe** is the
separate action `directory.account.wipe_devices {deployment, username, devices}`: **high risk** (two approvers, or the single administrator
in `single_admin` mode), administrators only, for **named** devices only. When the plan is made the device list is read again: a device that is
not the person's, or a mail VM that cannot deliver a wipe, refuses the plan. A lock or delete never wipes.

- Remote wipe is **experimental and off** unless the host owner sets `ICS_EXPERIMENTAL=remote-wipe` (the same switch as the lab
  `idm.user.disable wipe_devices`); see [known-limitations.md](known-limitations.md).
- The mail VM must serve the wipe contract: groupware configuration revision 5 with node agent 0.10.12 installs `ou-wipe-api` (the subset
  of grommunio-admin-api that grommunio-sync calls, on `[::1]:8080` behind a URL token, own database account limited to the device tables)
  and turns ActiveSync **provisioning** on (`PROVISIONING`, `LOOSE_PROVISIONING`: devices that send no policy key keep working and can never
  be wiped). Apply it with `deployment.change`. Until then the device list says why a wipe is unavailable.
- **Order:** request the wipe **before** locking the person. A device receives it only at its next connection while the person can still
  sign in; lock after the device acknowledged it (the device list shows `wipe delivered` / `wiped acknowledged`).
- An acknowledgement is the device's own statement, not proof of erasure; what a device erases is decided by the device (on some phones the
  whole phone, including a personally owned one). Tested only with a scripted ActiveSync client, never with a real phone.

### Who receives postmaster@ and DMARC reports (set it once per deployment)

Bounces ("mailbox is full", "no such user") are sent from `postmaster@<mail domain>`, and the DMARC record the console proposes sends
aggregate reports to the same address (`rua=mailto:postmaster@<mail domain>`). A new deployment has **no** mailbox for it, so replies and
DMARC reports to it are refused. Give the address to a person: deployment > **Mail and storage** > the person > **Other addresses**, add
`postmaster@<mail domain>` (and `abuse@<mail domain>` if you publish it) and save (`directory.account.set_aliases`, approval as usual).
Group addresses cannot take these names (reserved); a person's other addresses can. Not yet exercised live (mail delivery tests are out of
the beta scope).

## Customers, scoping and external approval links
Moved to [Customers and approvals](customers-and-approvals.md).
