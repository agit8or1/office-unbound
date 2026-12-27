# PHP security on groupware nodes

Office Unbound's groupware VM runs PHP-FPM for webmail (grommunio-web), ActiveSync (grommunio-sync), calendars and contacts
(grommunio-dav) and the MAPI extension (`ou-gromox-php-mapi`). No other component, image or VM uses PHP. The ICS itself has no PHP,
and none is installed there to run these checks.

This page covers what the console shows, how existing deployments get a PHP security fix, and how the security baseline is
maintained. Roadmap item P2.21; owner brief 2026-12-22.

## 1. What is enforced

| Where | What |
|---|---|
| Catalog (`blueprints/catalog/components/groupware.yaml`) | Every `php8.3-*` package the groupware needs is a **floor** pin on the distribution archive: `common cli fpm opcache readline gd intl mbstring xml curl zip sqlite3 soap`, at least `8.3.6-0ubuntu0.24.04.15` (USN-9888-1). The node installs the archive's current security revision, never an older one. All 13 packages go in **one apt transaction**, because the extensions require `php8.3-common`'s exact version. `php-redis` and `php-common` come from other source packages and are not held to the PHP revision. Office Unbound's own packages (`ou-gromox`, `ou-gromox-php-mapi`, `ou-grommunio-*`) stay exact, signed pins. |
| Baseline (`blueprints/catalog/security/php.yaml`) | The minimum package revision per distribution release (Ubuntu 24.04 and 22.04, Debian 12 and 13), the upstream minimums (8.2.37, 8.3.38, 8.4.29, 8.5.14, 8.6.1), the advisories, the CVEs and the support dates. Versions are compared with dpkg's rules, never with `php -v`. |
| New deployments | After the groupware is healthy, the step `security.verify` asks the node for its PHP report. A RED result, or no verifiable result, **fails the job**: the deployment is not published and does not go into service. |
| Upgrades and rollouts | The same step runs after every groupware upgrade (`security.verify:<vm>:groupware:upgrade`). A failure stops the job, and a rollout halts. |
| Rollback | `security.record:<vm>:groupware:rollback` records the result but **does not fail**, so availability comes first. A snapshot with older PHP shows up as RED in the console and in the monitoring alerts until the next upgrade fixes it. |
| Daily | Each groupware node has a `php_security` monitoring check, run every 24 h. It opens an incident and sends notifications like any other check, and one RED result is enough to change its state. |

The node agent (0.10.34 or later) reports with the read-only runbook `pkg.security_status` (profile `php`). The report covers:

- installed and candidate revisions;
- the origin of each (distribution archive, Office Unbound repository, or unknown);
- the age of the package lists;
- whether the apt sources and the pinned signing keys are unchanged;
- each PHP-FPM unit: state, configuration test, pools, sockets, and the processes still running a binary replaced on disk;
- the php-mapi ABI against what the installed PHP provides.

The runbook never runs `apt update`, never installs, restarts or downloads anything, and takes no package names, paths or commands
from the request.

## 2. Status in the console

Open **Deployments**, choose the deployment, then the **Security** tab. It shows one row per node: host and component, OS, PHP
branch, installed, required and available revision, last check and last remediation. Click a row to see its issues, the
recommended actions, the CVEs, php-mapi compatibility and the last 10 results.

| Status | Meaning |
|---|---|
| GREEN | Verified and patched. |
| YELLOW | A newer security revision is available, support ends within 120 days, the package lists are more than 7 days old (offline node or mirror), the baseline is more than 30 days old, or an extension or pool is missing. |
| RED | A package is below the floor; or PHP-FPM processes still run the replaced binary (restart pending); or packages are half-installed; or PHP comes from an untrusted source (the Office Unbound repository, an unknown origin, a third-party branch); or the apt sources or keys changed; or the php-mapi ABI does not match; or support has ended. |
| GRAY | Unable to verify: the agent is unreachable or older than 0.10.34, the report is unreadable, or the OS has no baseline. |
| N/A | PHP is not required on this node. |

What you can do there:

- **Check security now** (operator): runs the read-only check on every groupware node and records the result. It is audited as
  `deployment.security_check`.
- **Preview remediation** (operator): shows the in-place change to the current reviewed catalog, with its steps, downtime and
  snapshots.
- **Request approval to apply now** (operator): submits that change as `deployment.change`, with the usual approval, snapshot and
  maintenance-window rules. To schedule it instead, or to roll it out across patch rings, create a rollout on the **Rollouts** page
  (see [upgrades](upgrades.md#4-patch-rings-and-staged-rollouts-across-deployments)).
- **Retry failed remediation:** submit the same change again. Steps that already succeeded are kept.
- **View history:** the last 10 results per node are on the row, and the full history is under **Checks**.

Viewers can read the tab. Customer-scoped operators see only their own customers' deployments, and other deployments return 404.
Nothing in the tab gives package-manager or shell access to a node.

## 3. Upgrading an existing deployment (the exact procedure)

A deployment created before this baseline has older PHP and no `php8.3-*` names on its agent's allowlist. The procedure:

1. **Install the ICS release that contains the baseline** (0.14.6 or later) as described in [ics-upgrade-approval.md](ics-upgrade-approval.md).
   - The release must also publish node agent `0.10.34-ou53` to the channel the deployments use; this is a release-checklist step.
2. **Open the deployment's Security tab** and choose **Check security now**.
   - Before the upgrade, the node is GRAY, because its agent is older than 0.10.34.
3. **Choose Preview remediation.** The change contains, for the groupware VM:
   - `vm.snapshot`;
   - `agent.update`: agent 0.10.34, then the allowlist grows by the `php8.3-*` names through `cfg.agent_allow`, which only adds names;
   - `comp.upgrade:<vm>:groupware`: the groupware install re-runs, its PHP transaction upgrades PHP to the archive's security revision, and `cfg.gromox` re-applies the configuration and reloads PHP-FPM;
   - `health.verify`;
   - `security.verify`.

   No Office Unbound package has to change for this to happen: the new catalog artifacts are what change the component.
4. **Apply it.** Either:
   - **Request approval to apply now**, which needs the override for the PHP-FPM restart outside a window; or
   - schedule it as a rollout in a maintenance window, canary ring first.

   Approve it under **Approvals**.
5. **Check the result.** The job ends with `security.verify ... GREEN patched (PHP 8.3 8.3.6-0ubuntu0.24.04.15 …)`, and the Security
   tab shows GREEN.
   - **If the step failed**, its message names the cause and the fix: the mirror does not yet carry the fixed revision, a package
     is half-installed (run **Diagnostics → Finish interrupted package installs**, then retry), or php-mapi is incompatible.
   - **The services keep running in every case**: the VM was snapshotted first, and **Roll back** on the Activity tab returns to it.

Only PHP-FPM restarts. Postfix, gromox and MariaDB keep running, so mail delivery and IMAP are not interrupted. Webmail, ActiveSync
and DAV pause for the PHP-FPM restart. Patch rings, maintenance windows and halt-on-failure are the rollout's own rules.

The PHP branch is never changed automatically. A different branch (for example 8.4 on Ubuntu 24.04) needs php-mapi rebuilt for its
ABI first (`blueprints/build/gromox`), then a reviewed catalog change. The check reports a third-party branch as RED.

## 4. Recovery and rollback

- **Interrupted upgrade:** the report shows packages that are not fully installed as RED. Finish them with **Diagnostics → Finish
  interrupted package installs** (`pkg.repair`, which only runs `dpkg --configure -a`), then submit the change again so that
  `security.verify` re-validates the node.
- **Rollback:** the rollback restores service even when the snapshot has older PHP. The `security.record` step logs
  `NOT COMPLIANT after the rollback … remediation required`. The daily check stays RED and alerts until an upgrade applies the fix.
- **Old binaries running** (`restart pending`): the packages are patched but PHP-FPM was not reloaded. Re-applying the change
  reloads it.

## 5. Keeping the baseline current

The baseline is data in Git and changes only through a reviewed commit. No node, and no ICS, fetches advisories or receives
commands from it.

- **Weekly:** the `php-baseline` job of `quality-weekly.yml` runs `scripts/php_baseline_check.py`. It reads the Ubuntu and Debian
  security pockets (bounded timeouts, three attempts) and compares them with the baseline and the catalog floors.

  | State | Meaning |
  |---|---|
  | PASS | All floors equal the archive. |
  | WARNING | The archive has a newer revision, or the baseline is older than 30 days. |
  | FAIL | A floor is newer than the archive, or the catalog differs from the baseline. |
  | UNAVAILABLE | The archive could not be read. |

- **When a new PHP advisory appears:**
  1. Read the vendor advisories (php.net, the Ubuntu USN, the Debian DSA or DLA).
  2. Raise `min_revision`, `advisories`, `cves` and `reviewed` in `php.yaml`, and the `php8.3-*` versions in `groupware.yaml`.
  3. Run `python3 scripts/php_baseline_check.py` and `cd ics && .venv/bin/pytest tests/test_php_security.py`.
  4. Release, then roll out as in section 3.
- **Offline or air-gapped:** `--offline DIR` reads saved `Packages` files instead.

  Nodes need no Internet access for the check itself, because it uses the package lists their last install fetched. A node whose
  lists are more than 7 days old is YELLOW (whether a newer update exists is unknown), but a revision below the floor is RED
  either way.

Verified for the 2026-12-22 baseline:

- **Vendor pages:** php.net news of 2026-12-16 and 2026-12-17, ChangeLog-8, USN-9888-1 (21 Dec 2026) and DLA-4993-1.
- **Archive indexes:** `noble-security` (main and universe), `jammy`, `bookworm-security` and `trixie-security`.
- **Support dates:** the dates in `php.yaml` were not re-fetched; re-check them at the next review.
