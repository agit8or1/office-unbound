# ADR-0023: The portal dashboard reads the person's calendar through token exchange and a read-only reader in the webmail package

Status: **Accepted: IMPLEMENTED (0.13.18)** (2026-11-29). Owner request 2026-11-29 "fix the portal Today and Upcoming meetings cards"; owner choice of
token exchange over widening the portal's login token (same day). Builds on ADR-0004 (identity), the groupware reader contract in
`docs/design/design-system.md` ("Portal") and the gromox bearer patch (`blueprints/build/gromox/patches/0001-authmgr-bearer-claims.patch`).
Status words: ADR-0000.

## Problem
The portal's Today and Upcoming meetings cards were built against a reader contract, but no reader existed: every deployment showed
"Not on the dashboard yet". gromox opens a mailbox for a bearer token only through zcore `mapi_logon_token`, and our patch requires the
token's `aud` to contain `ou-webmail`. The portal's login token carries `account` only. DAV, IMAP, EWS and ActiveSync take passwords only.

## Decision
1. **Token exchange (Keycloak 26 standard token exchange, RFC 8693).** The `ou-portal` client gets `standard.token.exchange.enabled` and an
   **optional** client scope `ou-mail-reader` whose only mapper adds the `ou-webmail` audience to access tokens. For each dashboard read
   the portal exchanges the signed-in person's access token (`audience=ou-webmail`, `scope=ou-mail-reader`) for a 5-minute token without a
   refresh token, keeps it in the server-side session until 30 s before expiry, and never sends it to the browser. The login token never
   carries the webmail audience, so a leaked portal token cannot open a mailbox. Only deployments with mail get the attribute and scope.
2. **Reader in the webmail package** (`ou-grommunio-web` 5.2-ou9, `debian/ou-reader/ou-summary.php`, served by the existing `/web/*.php`
   location at `https://<mail>/web/ou-summary.php`). `GET ?from=&to=` (ISO 8601 with offset, at most 32 days) with `Authorization: Bearer`.
   It logs on with `mapi_logon_token` (the caller's own token, never a service account), reads the calendar with the same restriction and
   recurrence expansion as grommunio-web's calendar, and the inbox items needing attention (meeting requests, flagged, important unread, 14
   days). Read-only: no write call, no session, no cookie; anything but GET is refused; `Cache-Control: no-store`. The answer names the
   token's mailbox; the portal refuses an answer for any other mailbox (unchanged).
3. **Portal 0.5.7** derives the reader URL from the webmail URL (`PORTAL_GROUPWARE_READER_URL` overrides, `off` disables). A 404 (older
   webmail) shows "Not on the dashboard yet"; a refused exchange or reader error shows "Not available right now". It never falls back to
   the login token.
4. **Realm, in place.** The scope is created by `cfg.keycloak_realm` (agent 0.10.5: creates missing client scopes and their missing mappers by
   name, attaches listed scopes; additive, never deletes), not by the import file: an import that lists client scopes replaces Keycloak's
   built-in ones. Identity configuration revision 3 makes an in-place change run it.

## Evidence (lab, 2026-11-29)
Keycloak 26.8.2 (ou-id1) and gromox with `bearer_audience=ou-webmail` (ou-gw1): the realm the ICS generates imports with the scope missing
(built-in scopes kept), the agent's reconcile creates and attaches it and is idempotent, the portal's login token has `aud: account`, the
exchanged token `aud: ou-webmail`, 300 s, no refresh token; the webmail client cannot exchange; gromox accepts the exchanged token and
refuses the login token; the reader returns the person's events with weekly recurrences expanded and refuses no token, a login token and
a window without an offset. Tests: `ics/tests/test_portal_reader.py`, `portal/tests/test_dashboard.py`.

## Consequences
- Rollout needs agent 0.10.5 on the identity VM, webmail 5.2-ou9 on the mail VM and portal 0.5.7: one in-place change.
- Join links (0.13.19, webmail 5.2-ou10): the reader takes the first https link to a known meeting service (Teams, Zoom, Google Meet, Webex,
  Jitsi, Whereby, GoTo, Chime, BlueJeans) or to a host under the person's own mail domain, from the location, else the first 32 KB of
  the body; links with a user name, another port or plain http are never used. Lab-proven 2026-11-30 (Teams link in the body, own-domain
  link in the location, other links ignored).
