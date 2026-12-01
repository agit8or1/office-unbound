# Meetings (Jitsi) deployed by the ICS: lab rehearsal results (2026-11-30)

Status: **integrated in the lab (rehearsal of the ICS-rendered configuration)**. Not yet verified on a deployment: the next step is a
meetings VM on the demo deployment through a normal approved change (roadmap P6.2).

## What was run

The four meetings containers from the catalog's pinned, dev-signed images (fetched from the ICS artifact service by digest, every blob
re-hashed), started the way the agent runs them: host network, read-only root, `--cap-drop ALL`, `no-new-privileges`, the catalog's
memory limits, configuration mounted read-only. The configuration was rendered by `configure.meetings_runbooks` (the code the ICS runs)
for a plan with a meetings VM and no public IPv4. Lab machine `ou-cfg1`; browsers: Playwright Chromium on the ICS host with fake
camera/microphone. Lab test data only (made-up names, random secrets that were thrown away).

Two settings differ from a deployment, only because the lab has no TLS front: the browser reached the web front through a localhost
forward (`ws://localhost:18080` instead of `wss://meet.<domain>`; browsers expose camera and microphone only to secure origins), and the
videobridge's WebSocket domain matched it.

## Results

| Check | Result |
|---|---|
| Prosody, Jicofo, videobridge, web front start and report healthy (container health checks, `/about/health` of Jicofo and the bridge) | PASS |
| Jicofo and the bridge sign in with the accounts the ICS writes (`ouauth/accounts/*.dat`) | PASS |
| A guest alone (no token) cannot start a meeting: "Waiting for a moderator" | PASS |
| A signed-in person with the portal's 2-minute join token (`portal/app/meet.py`) starts the meeting and is moderator | PASS |
| A guest joins the running meeting; both see each other (2 members) | PASS |
| Media path: ICE completed for both participants on the bridge's UDP 10000, DTLS started | PASS |
| An expired token is refused by Prosody (`Not acceptable by exp`) | PASS (observed) |

## Defects found and fixed (all would have broken meetings on every deployment)

1. **Web front did not start the app** (`interfaceConfig is not defined`): Jitsi's `index.html` pulls `config.js` and
   `interface_config.js` in through nginx server-side includes, and our image's nginx had `ssi` off. New image
   `ou/jitsi-web:1.0.9442-ou2` = the vetted `1.0.9442` image plus the corrected nginx template (one layer, no package change):
   `sha256:2d3bd6059b2cfdacd5e159a45a3513f103b585ce355ae719d7344199d3891cd7`, runner scan pass (231 vulnerability ids, max CVSS 9.8:
   the unchanged base), dev-signed, published, pinned in the catalog. The full-build template (`blueprints/build/oci/jitsi/web`) carries
   the same fix.
2. **Conference requests answered `service-unavailable`**: the `focus.<meet>` proxy component only forwards to Jicofo once it is
   subscribed to `focus@ouauth`'s presence (the Jitsi packages run `prosodyctl mod_roster_command subscribe`). The ICS now writes that
   roster entry (`ouauth/roster/focus.dat`).
3. **Guests refused** (`token_verification`: "Room name cannot be matched"): the guest host is allow-listed on the meeting rooms
   (`token_verification_allowlist`), and `token_verification_require_token_for_moderation` keeps room settings to token holders. Only
   token holders create rooms (Jicofo JWT authentication).
4. **Bridge never used on a private-only deployment**: the bridge's health check requires a non-private address
   (`require-valid-address`); without a public IPv4 in Network settings it is now off, with one it stays on (and the NAT mapping is set).
5. **Jicofo had no health endpoint** (`/about/health` 404, container permanently unhealthy): `jicofo.health.enabled = true`.


## Live check on the demo deployment (2026-12-01, ICS 0.13.25)

Meetings installed by the ICS on northstar-demo through approved in-place changes (VM `meet` added; final change plan 0916b8d4, job
45d32a93, revision 14). Automated browser run from the ICS host (Playwright Chromium, fake camera and microphone, TLS verified against the
demo CA through a private NSS store; script kept outside the repository):

| Check | Result |
|---|---|
| `meet.demo…/config.js` and `/http-bind` through the edge | 200, 200 |
| Two demo people (Marcus Oyelaran, Avery Lindqvist) open the same room through the portal (`/meet/<room>`); the portal signs them in and issues the join token | PASS (token present, Jitsi pre-join, joined) |
| Both in the conference, 2 participants, both moderators (people of the organisation) | PASS |
| Media through the videobridge in 10 s: ICE connected; received audio about 21 KB and video about 400 KB per person | PASS |
| Container logs readable in the console's diagnostics (agent 0.10.8: jvb) | PASS |

Defects found on the way and fixed: install order (nginx after its configuration, 0.13.23), the portal refusing the stored meeting secret
(0.13.25, agent 0.10.8). Still not covered: participants from the public internet, guests through the lobby, quality measurements.

## Limits

- No public-internet participants yet (the demo is internal); run on a deployment through approved changes since 2026-12-01 (above).
- Cameras off in the automated run (pre-join skipped); audio/video quality was not measured.
- One bridge, no TURN server: participants behind restrictive firewalls that block UDP 10000 cannot send media (known limitation).
