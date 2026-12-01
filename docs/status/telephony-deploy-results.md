# Telephony deployed by the ICS: lab rehearsal results (2026-11-30)

Status: **integrated in the lab (rehearsal of the ICS-rendered configuration with the signed image)**. Not yet verified on a deployment:
the next step is a telephony VM on the demo deployment through a normal approved change (roadmap P6.3).

## What is deployed

One image, `ou/pbx` (`blueprints/build/oci/pbx`), four units chosen by a command word, all on the host network bound to 127.0.0.1
except the media ports:

| Unit | User | What it does | Writable volumes |
|---|---|---|---|
| asterisk | 10061 | Asterisk 22.12.0 (`ou-asterisk 22.12.0-ou2+noble1`, our signed build), PJSIP over WebSocket on 127.0.0.1:8088, media UDP 10000-10200 | ctl (control socket), spool (voicemail), db |
| helper | 10061 | the only writer of the PBX configuration: reads the directory (read-only bind account), allocates extensions, issues and revokes credentials, re-syncs every 30 s | site, state, ctl, sock |
| phone | 10050 | the browser phone page; Keycloak sign-in (client `ou-phone`, PKCE, back-channel logout); asks the helper for the signed-in person's own credential only | sock (to reach the helper) |
| web | 10062 | nginx: one loopback origin for the page and `/ws` | none |

Who gets a phone: every member of the directory group `mail-users` that is not locked. Built-in accounts (`ou-*`) never do. Extensions
(1001 upwards) are allocated by the helper and kept while the person exists. The directory's `telephoneNumber` is **not** used: people
edit it themselves in the portal profile, so it must not decide who rings where.

## Results

Lab machine `ou-cfg1`, the configuration rendered by `configure.telephony_runbooks` (the code the ICS runs), the image fetched from the ICS
artifact service by digest (every blob re-hashed), units started with the agent's confinement (read-only root, `--cap-drop ALL`,
`no-new-privileges`, memory limits). Two made-up people replaced the directory (the lab has none for this domain). Browsers: Playwright
Chromium with a fake microphone, the same JsSIP bundle the phone page ships, through a localhost forward to the web front.

| Check | Result |
|---|---|
| Asterisk starts ("Asterisk Ready"), HTTP/WebSocket bound to 127.0.0.1:8088 only | PASS |
| The helper renders endpoints for two people (extensions 1001, 1002) and Asterisk loads them | PASS |
| `/ws` through the web front upgrades to a WebSocket (HTTP 101) | PASS |
| Both browser phones register with their one-time credentials | PASS |
| Alice calls Bob's extension, Bob answers: ICE connected, audio both ways (about 22 KB / 18 KB in 8 s) | PASS |
| Echo test (600): ICE connected, audio returned | PASS |
| Helper socket: the phone app's user (10050) is served; another user (10062) gets `forbidden` (SO_PEERCRED across containers) | PASS |
| A person leaving the organisation: next sync drops their extension and endpoint and ends their registration | PASS |

## Defects found and fixed

1. **`ou-asterisk` did not install on Ubuntu 24.04** (runner smoke test: `/usr/lib/systemd/system/...dpkg-new: No such file`): the
   systemd unit was under `/lib`, which merged-`/usr` systems refuse when the directory does not exist. Now under `/usr/lib`
   (`ou2`); the runner's install test passes. The first noble build also could not prefetch (cache directory outside the source tree for
   the unprivileged build user): fixed in the recipe.
2. **The helper ignored SIGTERM** (PID 1 of its container): every stop waited for podman's SIGKILL. It now shuts down on SIGTERM
   (image `22.12.0-ou2-i2`, `sha256:a174502e0d97a96ff62da67e16031966cfdc96be377d6d8d0b2f963a1c1b0fde`, runner scan pass, dev-signed).


## Live check on the demo deployment (2026-12-01, ICS 0.13.25)

Telephony installed by the ICS on northstar-demo through approved in-place changes (VM `phone` added; final change plan 0916b8d4, job
45d32a93, revision 14). Automated browser run from the ICS host (Playwright Chromium with a fake microphone, TLS verified against the demo CA
through a private NSS store; script kept outside the repository):

| Check | Result |
|---|---|
| `phone.demo…/healthz` through the edge; `/` redirects to sign-in | 200; 302 to `/login` |
| Two demo people sign in with Keycloak (client `ou-phone`, real directory) and register: extensions 1012 and 1002 | PASS |
| 1012 calls 1002, 1002 answers: ICE connected, audio both ways (about 23-24 KB each way in 8 s) | PASS |
| Hang-up ends the call on the other side | PASS |
| Phone app, Asterisk logs readable in the console's diagnostics (agent 0.10.8) | PASS |

Defects found on the way and fixed: install order (nginx after its configuration, 0.13.23), the phone app looking for its page in the
spike's directory and never starting (0.13.24). Still not covered: voicemail on the deployment, more than two people, the PBX state backup.

## Limits

- The Keycloak sign-in of the phone page and the real directory were not part of the rehearsal (lab); they are exercised on the demo
  deployment. The phone app's sign-in code is the reviewed spike code (security review 4 M10/M11) with configuration from the environment.
- No outside line (no PSTN trunk); emergency numbers are trapped. Browser phone only: no desk phones or phone apps (SIP over TLS) yet.
- No TURN relay: people behind networks that block UDP 10000-10200 cannot send audio.
- 2 simultaneous calls tested; no load test. Voicemail recording and retrieval were not exercised in this run.
- Backup of the PBX state volumes is planned, not drilled.
