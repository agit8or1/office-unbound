# Capacity forecasts: live results (P5.2)

Release 0.13.33 (tag `v0.13.33`, 497ae90a), installed on the production ICS on 2026-12-03 (`host-changes.md`).

## 2026-12-03: forecasts from pve06's recorded history

`GET /api/v1/capacity/forecast` (30-day window, threshold 90 %) returned 4 forecasts, computed only from the metric samples the
collectors already record:

| Resource | Name | Days to 90 % | Fit (r²) |
|---|---|---|---|
| node memory | pve06 | 50.9 | 0.847 |
| storage | PVE06-Storage | 236.2 | 0.968 |
| node root disk | pve06 | 1043.5 | 0.543 |
| node CPU | pve06 | 1178.8 | 0.003 (noise; never alerts) |

Guest disks give no forecast: Proxmox reports no disk usage for these VMs, and the ICS does not guess.

## 2026-12-03: forecast check → incident

A `check.create` plan (c1649965, job 7d214b73, low risk) added the infra check `agit8or1-capacity-forecast`: rule `capacity_forecast`,
any resource, threshold 90 %, warning within 60 days, critical within 14 days, minimum fit r² 0.5, hourly. Its first run (14:45 UTC)
reported **warning**: "memory of pve06 reaches 90% in 49 d (now 52.8%, fit r2 0.862)", and the existing check → incident path opened
incident 72459018 (`agit8or1-capacity-forecast: warning`, open).

Not yet shown live: the critical horizon, a notification sent for this incident, and a recommendation acted on.
