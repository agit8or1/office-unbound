# Stalwart Community pilot (P1.20)

Gromox remains authoritative. No DNS, mail routing or mailbox changes are made.
Use only approved, disposable lab instances. Maintain one instance per deployment,
with dedicated disks, credentials and network policy. A matching inventory cannot
prove isolation. Do not share the same server between customers.

## Preview and monitoring

Disabled by default. On an approved lab controller only, include stalwart in the
ICS_EXPERIMENTAL list and restart the API and worker. Disable checks before
removing the flag. The offline tools run independently of the controller.

An administrator can request GET /api/v1/tenants/{tenant_id}/stalwart/preview?deployment={slug}.
The applied plan supplies the primary domain. Domain creation is available only as an internal reconciliation function with an injected transport. It has no live job binding.
Never give the monitoring token create permissions.

After an instance is approved and populated, use the normal check.create plan and
approval flow. Set kind to stalwart_inventory, bind customer_id explicitly, set
name to a unique check name and supply an instance-specific sysDomainGet bearer
token through the secret password field. Keep secrets out of URLs and config.
Use a verified fingerprint obtained separately or a ca_pem trust anchor.
Example config with placeholders follows.

    {"host":"mail.example.org","port":443,"domains":["example.org","example.net"],
     "fingerprint_sha256":"<verified leaf SHA-256>"}

Include every alias. Test with an unexpected alias, inspect incident open and
recovery, then disable the check and revoke its token before lab teardown.
The worker only reads inventory. No automatic remediation is needed.

## Offline recovery

From ics/ in the project environment, use a dedicated per-customer 32-byte random
binary key file (mode 0600), backed up separately. Never reuse the controller key.
Use trusted private local directories and a flat export of regular .eml files only.
Use stable UUIDs for the customer and mailbox. Limit each message to 128 MiB.
Use a different new output path each time. Keep snapshots on protected storage.

    python -m ics.mail_snapshot capture CUSTOMER_UUID MAILBOX_UUID KEY EXPORT_DIR SNAPSHOT
    python -m ics.mail_snapshot verify CUSTOMER_UUID MAILBOX_UUID KEY SNAPSHOT
    python -m ics.mail_snapshot restore CUSTOMER_UUID MAILBOX_UUID KEY SNAPSHOT NEW_DIR

Restore writes plaintext into a new private directory. Compare message hashes and
counts before any separate import. Original folder names, flags and filenames are
not preserved. File sizes and message counts remain visible. This is neither
continuous journaling nor immutable retention. No live import or deletion is provided.

## Release gates

Verify pinned source, licenses and dependency inventory before adoption. Exercise
provisioning via audited jobs, deny cross-customer access, test delegated roles,
branding, filtering, quota behavior, archive retention, restore and failure recovery.
Test real Outlook, ActiveSync, calendars, shared mailboxes, Autodiscover, inbound and
outbound delivery. Measure failover, storage and load before considering cutover.
