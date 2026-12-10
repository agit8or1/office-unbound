# From a new customer to a working workplace

How an administrator or MSP deploys an organisation with the ICS, and how much of each step has been proven. Status words follow
[ADR-0000](../adr/0000-status-values.md). Step-by-step instructions: [deploying a customer](../admin/deploying-a-customer.md) and the
[alpha install guide](../admin/alpha-install.md).

**Real deployment** below means: done through the console onto the reference installation's Proxmox VE node (pve06), for the
deployments `officeunbound8` and `northstar-demo` and the clean-room beta candidates. **Lab only** means automated tests or lab machines.

| # | Step | What happens | Proven where | Evidence |
|---|---|---|---|---|
| 1 | **Create the customer (tenant)** | A tenant in the console; the organisation's own portal admins come later | Real deployment | [customers and approvals](../admin/customers-and-approvals.md), [org-admin-results.md](../status/org-admin-results.md) |
| 2 | **Choose a blueprint** | The *Deploy* wizard: deployment type (evaluation, one organisation, several customers, custom), names, domain, sizing | Real deployment | [multi-vm-deploy-results.md](../status/multi-vm-deploy-results.md) |
| 3 | **Review the proposed infrastructure** | The plan lists the VMs, sizes, node, ordered steps, estimated duration and warnings; nothing is created yet | Real deployment | [deploying a customer](../admin/deploying-a-customer.md#2-review-the-plan) |
| 4 | **Approve** | One approval in single-administrator mode (the reference installation); two different approvers in the default mode | Single admin: real deployment. Two-person rule: lab only (automated tests) | [ADR-0017](../adr/0017-single-admin-approval-mode.md) |
| 5 | **Monitor the job** | VMs cloned from the signed golden image, agent enrolled, components installed by digest, health checks registered and run | Real deployment | [groupware-deploy-results.md](../status/groupware-deploy-results.md), [clean-room-beta-candidate-results.md](../status/clean-room-beta-candidate-results.md) |
| 6 | **Working workplace** | People sign in at the portal with one sign-in; mail, calendar, contacts, files and documents work; certificate from Let's Encrypt | Real deployment | [live-acceptance-demo-results.md](../status/live-acceptance-demo-results.md), [certificates](../admin/known-limitations.md#deployments) |
| + | Chat, meetings, phone added later | Added to a running deployment by an in-place change, without rebuilding | Real deployment (the demo) | [in-place-upgrade-results.md](../status/in-place-upgrade-results.md), [meetings-results.md](../status/meetings-results.md) |
| + | Per-customer network isolation | SDN network per customer, default deny | Lab only; wizard dry-run tested, not applied | [proxmox-sdn-isolation.md](../admin/proxmox-sdn-isolation.md) |
| + | Several customers side by side on real Proxmox | | Lab only (two isolated stacks) | [tenant-isolation-results.md](../status/tenant-isolation-results.md) |

What is still manual: the public entry (the ICS host's name-to-gateway map) is edited by hand, DNS records are created by you, and the
signed release artifacts are not publicly downloadable yet ([known limitations](../admin/known-limitations.md#installing)).

| | |
|---|---|
| <img src="../assets/screenshots/console/desktop-deploy-light.png" alt="New deployment wizard, step 1 of 5: deployment type cards (evaluation, production for one organisation, MSP with several customers, custom), customer, environment name and domain fields, and an estimated-size panel"> **1–2. The Deploy wizard** (five steps, ending in plan review). | <img src="../assets/screenshots/console/desktop-plan-preview-light.png" alt="Approvals page with pending plans and one plan's review panel"> **3–4. Review and approve** the plan. |
| <img src="../assets/screenshots/console/desktop-jobs-light.png" alt="Jobs page listing completed jobs with action, target, status, created time and duration"> **5. Follow the job.** | <img src="../assets/screenshots/demo/portal-home-1440-light.png" alt="The deployed organisation's portal home page for a signed-in demo person"> **6. The organisation's portal**, live on the demo deployment. |

Console images: e2e lab data. Portal image: the demo deployment with fictional data ([capture notes](../assets/screenshots/README.md)).
A longer walk through with every screen: [administrator walkthrough](walkthrough-administrator.md).
