# Website copy: Download and Alpha testing (PA-80)

Paste-ready text for officeunbound.com, written 2026-12-11 for release 0.13.69. Every claim below has evidence in this repository (linked
at the end); do not add claims that are not listed there. The owner publishes; nothing here is published automatically.

---

## Page: Download

### Install Office Unbound (alpha)

Office Unbound runs on your own hardware: a small control server (the console) and a Proxmox VE node for your organisation's apps.

**You need**
- A fresh Ubuntu 24.04 or Debian 12 machine for the console (2 CPU, 4 GB RAM, 40 GB disk; a VM is fine)
- A Proxmox VE node with room for three VMs per organisation
- A domain whose DNS you can edit, and one public IPv4 address (your router forwards ports 80 and 443 to the console)

**Install the console** - paste this on the console machine:

```
curl -fsSL https://raw.githubusercontent.com/agit8or1/office-unbound/main/install.sh | sudo bash
```

It asks a few questions with suggested answers, installs the newest release, and downloads the signed VM image, packages and container
images (about 4.5 GB). Every file is checked against the release signature before it is used. At the end it prints three steps: trust the
console's certificate, open the sign-in link, choose your password and two-step code.

Want to read the script first? `curl -fsSLO https://raw.githubusercontent.com/agit8or1/office-unbound/main/install.sh`, then `less install.sh`.

**Then**, in the console: connect Proxmox (guided), import the VM image, create your organisation's deployment, add people.
Full guide: [Alpha install guide](https://github.com/agit8or1/office-unbound/blob/main/docs/admin/alpha-install.md).

**Free and open source.** No licence fees, no user limits.

---

## Page: Alpha testing

### Office Unbound is in alpha

We are inviting a small number of testers before the beta. Please read this first.

**What works today** (each verified on our reference installation)
- Sign-in with two-step verification, one sign-in for every app
- The portal: today's meetings, mail that needs you, recent files
- Mail, calendar and contacts in the browser and in mail apps (IMAP, SMTP, CalDAV, CardDAV)
- Files with sharing, and Word, Excel and PowerPoint documents edited together in the browser
- End-to-end encrypted chat, meetings in the browser, and calls between colleagues in the browser
- A console that creates, changes and upgrades an organisation's servers on your Proxmox, with an approval step and an audit log for every change

**What to expect**
- **Do not put production data in it.** An upgrade may still need a deployment to be rebuilt.
- Release files are signed with a clearly labelled **beta key**; the production key follows before the beta.
- Not yet tested: real Outlook and phone clients, Windows and Mac desktop apps, mail to and from the internet end to end.
- No outside phone line and no emergency calls.
- One organisation per installation is the supported setup; several organisations on shared hardware is experimental.
- The full, current list: [Known limitations](https://github.com/agit8or1/office-unbound/blob/main/docs/admin/known-limitations.md).

**Found a problem?**
- In the console: Administration > System > **Download diagnostic report** (passwords and tokens are removed; read it before sharing).
- Open an issue: [github.com/agit8or1/office-unbound/issues](https://github.com/agit8or1/office-unbound/issues) (templates for bugs and
  install problems).
- Security problems: report privately through GitHub's
  [private vulnerability reporting](https://github.com/agit8or1/office-unbound/security/advisories/new), never in a public issue.

**Progress** is published with every release: [progress in detail](https://github.com/agit8or1/office-unbound#progress-in-detail)
and the [roadmap](https://github.com/agit8or1/office-unbound/blob/main/ROADMAP.md).

---

## Evidence for each claim (do not publish this section)

| Claim | Evidence |
|---|---|
| One-line install on fresh Ubuntu 24.04 / Debian 12, downloads and verifies the signed artifacts | docs/status/ics-installer-results.md |
| Beta key, production key later | docs/status/PUBLIC-ALPHA-READINESS.md (PA-01, OA-7) |
| Apps "verified on the reference installation" | README.md feature table (status Alpha), docs/status/BETA-REPORT.md |
| Approval and audit for every change | docs/adr/0017-single-admin-approval-mode.md, ics/ics/audit.py tests |
| Not tested: Outlook, phones, desktop apps, internet mail | docs/admin/known-limitations.md, PA-40, PA-82 |
| Multi-organisation experimental | PA-20, ics/ics/experimental.py |
| Diagnostic report redacts secrets | ics/tests/test_diagreport.py |
| Hardware sizes | docs/admin/alpha-install.md "What you need" |
