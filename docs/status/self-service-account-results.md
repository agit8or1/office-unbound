# Self-service account: live results (roadmap P3.5)

**Where:** northstar-demo (`app.demo.officeunbound.com`, portal 0.5.13, Keycloak realm `ou`), 2026-12-01 17:27–17:32 UTC.
**How:** headless Chromium (Playwright) driving the real portal and sign-in pages with verified TLS against the deployment CA; IMAP checked
from the ICS with Python `imaplib` over verified TLS (`mail.demo.officeunbound.com:993`). Seeded demo people only. No password or two-step
secret was printed or committed; the temporary values lived in 0600 scratch files that were shredded afterwards.

| Check | Person | Result |
|---|---|---|
| `/account` loads: profile, sign-in and security, sessions | marcus.oyelaran | **PASS**: "Your account", 5 editable profile fields (first, last, display name, phone, mobile), user name and e-mail read-only, password and two-step entries, 12 sign-ins listed |
| Profile save | marcus.oyelaran | **PASS**: phone set → `?flash=saved`, value still there after a reload; reverted to empty → `?flash=saved`, empty again |
| Password change from the portal | priya.raghunathan | **PASS**: `/account/password` → Keycloak "Update password" → `?flash=password` "Your password is changed…". IMAP: new password **accepted**, old password **refused** |
| Password changed back | priya.raghunathan | **PASS**: original password accepted by IMAP again, temporary one refused |
| Two-step setup from the portal | tomas.brandvik | **PASS**: `/account/two-step` → setup page with the secret → code accepted → `?flash=two-step`, portal shows "On" |
| Sign-in with two-step | tomas.brandvik | **PASS**: a new browser is asked for a code after the password; a fresh code signs in. (A code from the same 30-second window as the setup is refused: replay protection, expected) |
| Two-step removal (self-service) | tomas.brandvik | **PASS**: the portal's "signing in" link → sign-in service account page → Delete → "Confirm deletion" → portal shows "Off"; a new sign-in needs no code |
| "Sign out everywhere else" | marcus.oyelaran | **PASS with a finding**: sign-ins 14 → 1 (`?flash=ended`) |

## Finding: another browser's portal session outlived "Sign out everywhere else"

The sign-in service ended the other sessions at once, but a second browser's **portal** session stayed usable: it loaded `/account` at
+1 s … +244 s and was sent to sign-in only at **+274 s**, when its access token expired and could not be refreshed. The portal holds its
own server-side sessions and had no way to learn that the sign-in session ended.

**Fix (portal 0.5.14, unreleased):** after the sign-in service accepts "Sign out everywhere else", the portal also drops the same
person's other portal sessions at once (`Store.drop_others`, test `test_ending_other_sessions_ends_the_portals_own_other_sessions_at_once`).
Sessions ended elsewhere (an administrator disabling the person, the sign-in service's own device page) still end at the next token
refresh, at most the access-token lifetime (~5 minutes); a back-channel logout endpoint for the portal would close that too (not built).

## Not covered here

- Forgotten-password e-mail on the sign-in page: not built (the sign-in service does not send mail).
- Two-step for the desktop/mobile mail and file-sync apps: those use app passwords/tokens and are not part of this check.
