<script setup lang="ts">
// Overview (ADR-0022): is everything working, what needs attention, what is deployed, what to do next. Four summary cards; the rest
// (charts, health matrix, guest distribution) sits behind "Infrastructure details" and loads only when opened.
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { get, type Check, type Incident, type Job, type Plan, type Ready } from '../api'
import { hasRole, useLoad } from '../store'
import { ago } from '../format'
import { actionName, targetOf } from '../actions'
import { attention, overall, unresolvedFailures } from '../overview'
import { DEPLOY_ACTIVE, infraHealth, isDown, isUp, loadDeployments, loadInfra, runningGuests, tryGet, type Infra, type MaintenanceWindow } from '../infra'
import { hasPath } from '../router'
import HealthMatrix from '../components/HealthMatrix.vue'
import UtilizationPanel from '../components/UtilizationPanel.vue'
import DeploymentList, { type DepApps } from '../components/DeploymentList.vue'
import Card from '../ui/Card.vue'
import StatCard from '../ui/StatCard.vue'
import StatusBadge from '../ui/StatusBadge.vue'
import PageHeader from '../ui/PageHeader.vue'
import Button from '../ui/Button.vue'
import Skeleton from '../ui/Skeleton.vue'
import Icon from '../ui/Icon.vue'
import type { IconName } from '../ui/icons'
import { guestVisibilityNote } from './providers/nextSteps'

const EMPTY: Infra = { clusters: [], nodes: [], storage: [], networks: [], guests: [], connected: false, missing: true }
// polling: health-related reads every 30 s, inventory and deployments every minute (the old page polled eight reads every 15 s)
const infra = useLoad(loadInfra, 60000)
const checks = useLoad(() => get<Check[]>('checks'), 30000)
const incidents = useLoad(() => get<Incident[]>('incidents?status=active&limit=100'), 30000)
const jobs = useLoad(() => get<Job[]>('jobs?limit=100'), 30000)
const plans = useLoad(() => get<Plan[]>('plans?limit=300'), 30000)
const deployments = useLoad(loadDeployments, 60000)
const apps = useLoad(() => get<DepApps[]>('dashboard/apps'), 60000)
const windows = useLoad(async () => (await tryGet<MaintenanceWindow[]>('maintenance', [])).data, 120000)
const ready = useLoad(async () => { const r = await fetch('/readyz', { credentials: 'same-origin' }); try { return (await r.json()) as Ready } catch { return null } }, 60000)
const summary = useLoad(async () => (await tryGet<{ guest_visibility?: string; guest_visibility_limited?: { endpoint_id: string; name: string }[] } | null>('infra/summary', null)).data, 120000)
const visNote = computed(() => guestVisibilityNote(summary.data.value))

const now = ref(Date.now())
let tick: number | undefined
onMounted(() => { tick = window.setInterval(() => { now.value = Date.now() }, 30000) })
onUnmounted(() => clearInterval(tick))

const i = computed(() => infra.data.value ?? EMPTY)
const loaded = computed(() => infra.data.value !== null && checks.data.value !== null || !!checks.error.value)
const healthLoaded = computed(() => checks.data.value !== null && incidents.data.value !== null)
const notReady = computed(() => ready.data.value && !ready.data.value.ready ? Object.entries(ready.data.value.checks).filter(([, v]) => !v.ok).map(([k]) => k) : [])
const liveDeps = computed(() => (deployments.data.value?.data ?? []).filter((d) => d.status !== 'destroyed'))
const loadErrors = computed(() => [
  checks.error.value && 'health checks', incidents.error.value && 'incidents', jobs.error.value && 'jobs', infra.error.value && 'infrastructure inventory',
].filter((x): x is string => !!x))

const items = computed(() => attention({
  now: now.value, incidents: incidents.data.value, checks: checks.data.value, jobs: jobs.data.value, plans: plans.data.value,
  deployments: liveDeps.value, apps: apps.data.value, nodes: i.value.nodes, windows: windows.data.value, notReady: notReady.value, loadErrors: loadErrors.value,
}))
const health = computed(() => overall(items.value, healthLoaded.value))
const attnShown = ref(6)

// infrastructure card: nodes online of total, clusters and guests as the subtitle
const nodesUp = computed(() => i.value.nodes.filter((n) => isUp(n.status)).length)
const vms = computed(() => i.value.guests.filter((g) => g.kind === 'vm'))
const lxc = computed(() => i.value.guests.filter((g) => g.kind === 'lxc'))
const infraTone = computed(() => !i.value.connected ? 'idle' : i.value.nodes.some((n) => isDown(n.status)) || i.value.clusters.some((c) => isDown(c.status)) ? 'bad' : 'ok')
const infraSub = computed(() => !i.value.connected ? 'No cluster connected'
  : `${i.value.clusters.length} cluster${i.value.clusters.length === 1 ? '' : 's'} · ${runningGuests(vms.value).length} of ${vms.value.length} VMs and ${runningGuests(lxc.value).length} of ${lxc.value.length} containers running${visNote.value ? ' (Office Unbound guests only)' : ''}`)

// deployments card: total live deployments; in progress and failed are separate numbers, never "active"
const inProgress = computed(() => liveDeps.value.filter((d) => DEPLOY_ACTIVE.includes(d.status)))
const failedDeps = computed(() => liveDeps.value.filter((d) => d.status === 'failed'))
const depSub = computed(() => deployments.data.value?.state !== 'ok' ? 'Not available' : !liveDeps.value.length ? 'None yet'
  : [inProgress.value.length && `${inProgress.value.length} in progress`, failedDeps.value.length && `${failedDeps.value.length} failed`].filter(Boolean).join(' · ') || 'None in progress')
const crit = computed(() => items.value.filter((x) => x.sev === 'critical').length)
const attnSub = computed(() => !items.value.length ? 'Nothing waiting on you' : [crit.value && `${crit.value} critical`, items.value.filter((x) => x.sev === 'warning').length && `${items.value.filter((x) => x.sev === 'warning').length} warning`,
  items.value.filter((x) => x.sev === 'info').length && `${items.value.filter((x) => x.sev === 'info').length} to review`].filter(Boolean).join(' · '))

// recent activity: finished and running jobs plus approval decisions, in plain language, each linked to its record
const planById = computed(() => new Map((plans.data.value ?? []).map((p) => [p.id, p])))
const activity = computed(() => {
  const out: { id: string; at: string; s: string; text: string; to: string; tech: string }[] = []
  for (const j of (jobs.data.value ?? []).slice(0, 20)) {
    const t = planById.value.get(j.plan_id) ? targetOf(planById.value.get(j.plan_id)!.params) : null
    const verb = j.status === 'succeeded' ? 'completed' : j.status === 'failed' ? 'failed' : j.status === 'running' ? 'running' : 'queued'
    out.push({ id: 'j' + j.id, at: j.finished_at ?? j.started_at ?? j.created_at, s: j.status, text: `${actionName(j.action)}${t ? ` (${t})` : ''} ${verb}`, to: `/jobs/${j.id}`, tech: j.action })
  }
  for (const p of (plans.data.value ?? []).filter((p) => p.decided_at && p.status !== 'pending_approval').slice(0, 20))
    out.push({ id: 'p' + p.id, at: p.decided_at!, s: p.status, text: `${actionName(p.action)} ${p.status === 'rejected' ? 'rejected' : 'approved'}${p.decided_by_username ? ' by ' + p.decided_by_username : ''}`, to: `/plans/${p.id}`, tech: p.action })
  return out.sort((a, b) => +new Date(b.at) - +new Date(a.at)).slice(0, 8)
})
const failedOpen = computed(() => unresolvedFailures(jobs.data.value ?? [], planById.value, now.value).length)

// quick actions: only what the role can do, and what is worth doing now
const pending = computed(() => (plans.data.value ?? []).filter((p) => p.status === 'pending_approval').length)
interface Quick { label: string; to: string; icon: IconName; primary?: boolean }
const quick = computed<Quick[]>(() => {
  const q: Quick[] = []
  if (hasRole('operator') && hasPath('/deployments/new')) q.push({ label: 'New deployment', to: '/deployments/new', icon: 'plus', primary: true })
  if (hasRole('admin')) q.push({ label: 'Connect infrastructure', to: '/infrastructure/providers/proxmox/connect', icon: 'plug' })
  q.push({ label: pending.value ? `Review approvals (${pending.value})` : 'Review approvals', to: '/plans', icon: 'shield' },
    { label: 'View incidents', to: '/incidents', icon: 'bell' }, { label: 'Manage tenants', to: '/tenants', icon: 'users' })
  return q
})

// infrastructure details: loaded only when opened
const details = ref(false)
const scopes = computed(() => i.value.nodes.filter((n) => n.raw.managed !== false).map((n) => ({ scope: 'node', id: n.id, name: n.name })))
const activeJobs = computed(() => (jobs.data.value ?? []).filter((j) => j.status === 'running' || j.status === 'queued').length)
const counts = computed(() => [
  { label: 'Clusters', v: i.value.clusters.length, to: '/infrastructure/clusters' },
  { label: 'Nodes online', v: `${nodesUp.value} / ${i.value.nodes.length}`, to: '/infrastructure/nodes' },
  { label: 'Virtual machines running', v: `${runningGuests(vms.value).length} / ${vms.value.length}`, to: '/infrastructure/vms' },
  { label: 'Containers running', v: `${runningGuests(lxc.value).length} / ${lxc.value.length}`, to: '/infrastructure/containers' },
  { label: 'Storage pools', v: i.value.storage.length, to: '/infrastructure/storage' },
  { label: 'Jobs running or queued', v: activeJobs.value, to: '/jobs' },
  { label: 'Maintenance windows', v: (windows.data.value ?? []).filter((w) => w.active || +new Date(w.starts_at) > now.value).length, to: '/maintenance' },
])
const ih = computed(() => infraHealth(i.value, (checks.data.value ?? []).filter((c) => c.state === 'critical').length, (checks.data.value ?? []).filter((c) => c.state === 'warning').length, (incidents.data.value ?? []).length))
const refresh = () => { for (const l of [infra, checks, incidents, jobs, plans, deployments, apps, windows, ready, summary]) void l.reload() }
const SEV_TONE = { critical: 'failed', warning: 'warning', info: 'info' } as const
const SEV_TEXT = { critical: 'Critical', warning: 'Warning', info: 'Review' } as const
</script>
<template>
  <div class="page">
    <PageHeader title="Overview" :sub="health.text === 'Healthy' ? 'Everything is running. Nothing needs your attention.' : 'What needs your attention, what is deployed, and what happened recently.'"
                help="Every number is read from connected clusters, health checks, jobs and plans. A read that fails is shown as unknown, never as healthy.">
      <template #actions><Button size="sm" icon="refresh" @click="refresh">Refresh</Button></template>
    </PageHeader>

    <section class="statgrid" aria-label="Status summary">
      <StatCard label="Overall health" :value="health.text" :sub="health.sub" icon="shield" :to="items.length ? items[0].to : '/checks'" :tone="health.tone" :loading="!loaded" />
      <StatCard label="Infrastructure" :value="i.connected ? nodesUp : 'Not connected'" :of="i.connected ? i.nodes.length + ' nodes online' : undefined" :sub="infraSub" icon="server"
                :tone="infraTone" to="/monitoring/infrastructure" :loading="!loaded" />
      <StatCard label="Deployments" :value="deployments.data.value?.state === 'ok' ? liveDeps.length : '-'" :sub="depSub" icon="rocket"
                :tone="failedDeps.length ? 'bad' : inProgress.length ? 'info' : liveDeps.length ? 'ok' : 'idle'" to="/deployments" :loading="!deployments.data.value" />
      <StatCard label="Needs attention" :value="items.length" :sub="attnSub" icon="bell" :tone="crit ? 'bad' : items.length ? 'warn' : 'ok'"
                :to="items.length ? items[0].to : '/incidents'" :loading="!loaded" />
    </section>

    <section v-if="loaded && !i.connected" class="card nextstep" aria-labelledby="ns-t">
      <span class="ns-ico"><Icon name="cluster" /></span>
      <div><h2 id="ns-t">Connect your first Proxmox cluster</h2><p class="muted">Sign in to Proxmox once and tick exactly what Office Unbound may use; it sets up its own restricted access. You see every change before anything is saved.</p></div>
      <Button variant="primary" icon="plus" to="/infrastructure/providers/proxmox/connect">Start guided setup</Button>
    </section>
    <section v-else-if="loaded && deployments.data.value && !liveDeps.length && hasPath('/deployments/new')" class="card nextstep" aria-labelledby="ns-t">
      <span class="ns-ico"><Icon name="rocket" /></span>
      <div><h2 id="ns-t">Deploy Office Unbound</h2><p class="muted">Your cluster is connected. Pick a size; Office Unbound shows exactly what it will create and runs it after approval.</p></div>
      <Button variant="primary" icon="plus" to="/deployments/new">Start deployment wizard</Button>
    </section>

    <div class="ov">
      <div class="ov-main">
        <Card title="Needs attention" class="attn" data-testid="attention">
          <template v-if="items.length" #actions><span class="muted small">Most urgent first</span></template>
          <Skeleton v-if="!loaded" />
          <p v-else-if="!items.length" class="allclear"><Icon name="check" />All clear. Every monitored service is healthy and nothing is waiting for you.</p>
          <ul v-else class="attnlist">
            <li v-for="x in items.slice(0, attnShown)" :key="x.kind + x.to + x.title" :class="x.sev">
              <StatusBadge :s="SEV_TONE[x.sev]" :text="SEV_TEXT[x.sev]" />
              <div class="at"><router-link :to="x.to">{{ x.title }}</router-link><span v-if="x.detail" class="muted small">{{ x.detail }}</span></div>
            </li>
          </ul>
          <button v-if="items.length > attnShown" type="button" class="btn sm ghost" @click="attnShown = items.length">Show {{ items.length - attnShown }} more</button>
          <p v-if="visNote" class="muted small vis-note" data-testid="guest-visibility-note"><Icon name="info" />{{ visNote.text }} <router-link :to="visNote.to">Manage access</router-link></p>
        </Card>

        <Card v-if="liveDeps.length || apps.data.value?.length" title="Deployments" :hint="liveDeps.length > 1 ? 'Worst health first. Expand a row for its apps and services.' : undefined">
          <template #actions><router-link to="/deployments" class="small">All deployments</router-link></template>
          <DeploymentList :deployments="deployments.data.value?.data ?? []" :apps="apps.data.value" :now="now" />
        </Card>
      </div>

      <div class="ov-side">
        <Card title="Quick actions" class="quick">
          <div class="qa">
            <Button v-for="q in quick" :key="q.to" :to="q.to" :icon="q.icon" size="sm" :variant="q.primary ? 'primary' : 'secondary'">{{ q.label }}</Button>
          </div>
        </Card>
        <Card title="Recent activity">
          <template #actions><router-link :to="failedOpen ? { path: '/jobs', query: { status: 'failed' } } : '/jobs'" class="small">{{ failedOpen ? 'Failed jobs' : 'All jobs' }}</router-link></template>
          <ul v-if="activity.length" class="feed">
            <li v-for="a in activity" :key="a.id"><StatusBadge :s="a.s" :text="a.s === 'succeeded' ? 'Completed' : undefined" /><router-link class="t" :to="a.to" :title="a.tech">{{ a.text }}</router-link><span class="w">{{ ago(a.at, now) }}</span></li>
          </ul>
          <p v-else-if="jobs.data.value" class="muted small">No activity yet. Changes appear here once a plan is approved.</p>
          <Skeleton v-else />
        </Card>
      </div>
    </div>

    <details class="card ovdetails" @toggle="details = ($event.target as HTMLDetailsElement).open">
      <summary><span>Infrastructure details</span><span class="muted small">{{ ih.text }} · utilization, health matrix and counts</span></summary>
      <template v-if="details">
        <dl class="counts">
          <div v-for="c in counts" :key="c.label"><dt>{{ c.label }}</dt><dd><router-link :to="c.to">{{ c.v }}</router-link></dd></div>
        </dl>
        <UtilizationPanel v-if="i.connected" :scopes="scopes" :connected="i.connected" />
        <HealthMatrix :infra="i" :checks="checks.data.value ?? []" />
      </template>
    </details>
  </div>
</template>
<style scoped>
.ov { display: grid; grid-template-columns: minmax(0, 1fr) minmax(300px, 360px); gap: 20px; align-items: start; }
.ov-main, .ov-side { display: flex; flex-direction: column; gap: 20px; min-width: 0; }
.attnlist { list-style: none; margin: 0; padding: 0; }
.attnlist li { display: grid; grid-template-columns: 92px minmax(0, 1fr); gap: 12px; align-items: start; padding: 10px 0; border-top: 1px solid var(--line); }
.attnlist li:first-child { border-top: 0; padding-top: 2px; }
.attnlist .badge { justify-self: start; margin-top: 1px; }
.at { display: flex; flex-direction: column; min-width: 0; } .at a { color: var(--ink); font-weight: 500; overflow-wrap: anywhere; }
.qa { display: flex; flex-wrap: wrap; gap: 8px; }
.vis-note { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin: 12px 0 0; }
.vis-note svg { width: 16px; height: 16px; flex: none; }
.ovdetails { padding: 0; }
.ovdetails > summary { display: flex; gap: 12px; align-items: baseline; flex-wrap: wrap; padding: 14px 16px; font-size: 15px; list-style-position: inside; }
.ovdetails[open] > summary { border-bottom: 1px solid var(--line); }
.ovdetails > :not(summary) { margin: 16px; }
.counts { display: grid; grid-template-columns: repeat(auto-fill, minmax(170px, 1fr)); gap: 12px 20px; }
.counts dt { color: var(--muted); font-size: 12.5px; } .counts dd { margin: 2px 0 0; font-size: 18px; font-weight: 600; font-variant-numeric: tabular-nums; }
.counts a { color: var(--ink); text-decoration: none; }
.nextstep { display: grid; grid-template-columns: auto minmax(0, 1fr) auto; gap: 16px; align-items: center; }
.nextstep p { margin: 4px 0 0; max-width: 75ch; }
.ns-ico { width: 40px; height: 40px; border-radius: 50%; background: var(--teal-soft); color: var(--teal); display: grid; place-items: center; }
.ns-ico svg { width: 20px; height: 20px; }
@media (max-width: 860px) { .nextstep { grid-template-columns: minmax(0, 1fr); } .ns-ico { display: none; } }
@media (max-width: 1100px) { .ov { grid-template-columns: minmax(0, 1fr); } }
</style>
