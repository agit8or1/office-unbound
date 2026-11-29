<script setup lang="ts">
// Jobs (ADR-0022): an activity center instead of a raw table. Status views, search and filters (kept in the URL), sortable columns,
// paging, and a details drawer (deep link /jobs/<id>). Job ids and action identifiers stay available in the drawer, copyable.
import { computed, onUnmounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { get, type Job, type Plan } from '../api'
import { fmtTime, hasRole, useLoad } from '../store'
import { ago } from '../format'
import { actionName, targetOf } from '../actions'
import { apply, counts, fmtDuration, durationMs, fromQuery, toQuery, toRows, type Filters, type SortKey, type View } from '../jobs'
import { copyText } from './admin/users/users'
import { toast } from '../ui/toast'
import ErrorBox from '../components/ErrorBox.vue'
import Pre from '../components/Pre.vue'
import PageHeader from '../ui/PageHeader.vue'
import EmptyState from '../ui/EmptyState.vue'
import Skeleton from '../ui/Skeleton.vue'
import Button from '../ui/Button.vue'
import StatusBadge from '../ui/StatusBadge.vue'
import TechText from '../ui/TechText.vue'
import Drawer from '../ui/Drawer.vue'
import Icon from '../ui/Icon.vue'

const route = useRoute()
const router = useRouter()
const jobs = useLoad(() => get<Job[]>('jobs?limit=500'), 15000)
const plans = useLoad(() => get<Plan[]>('plans?limit=500&include_archived=true'), 30000)
const now = ref(Date.now())
const tick = window.setInterval(() => { now.value = Date.now() }, 15000)
onUnmounted(() => clearInterval(tick))

const f = computed<Filters>(() => fromQuery(route.query))
function setF(patch: Partial<Filters>) {
  page.value = 0
  void router.replace({ path: route.path, query: toQuery({ ...f.value, ...patch }) })
}
const planMap = computed(() => new Map((plans.data.value ?? []).map((p) => [p.id, p])))
const rows = computed(() => toRows(jobs.data.value ?? [], planMap.value, now.value))
const c = computed(() => counts(rows.value))
const shown = computed(() => apply(rows.value, f.value, now.value))
const actions = computed(() => [...new Set(rows.value.map((r) => r.job.action))].map((a) => ({ a, n: actionName(a) })).sort((x, y) => x.n.localeCompare(y.n)))
const targets = computed(() => [...new Set(rows.value.map((r) => r.target).filter((t): t is string => !!t))].sort())
const VIEWS: { v: View; label: string }[] = [{ v: 'all', label: 'All jobs' }, { v: 'running', label: 'Running' }, { v: 'queued', label: 'Queued' }, { v: 'failed', label: 'Failed' }, { v: 'succeeded', label: 'Completed' }]
const filtered = computed(() => !!(f.value.q || f.value.action || f.value.target || f.value.range !== 'all'))

const PAGE = 25
const page = ref(0)
const pages = computed(() => Math.max(1, Math.ceil(shown.value.length / PAGE)))
const pageRows = computed(() => shown.value.slice(page.value * PAGE, page.value * PAGE + PAGE))
watch(pages, (n) => { if (page.value >= n) page.value = n - 1 })

function sortBy(k: SortKey) { setF({ sort: k, dir: f.value.sort === k && f.value.dir === 'desc' ? 'asc' : 'desc' }) }
const ariaSort = (k: SortKey) => (f.value.sort === k ? (f.value.dir === 'asc' ? 'ascending' : 'descending') : 'none')

// details drawer: /jobs/<uuid>, keeping the list's filters in the URL
const selId = computed(() => { const id = String(route.params.id ?? ''); return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id) ? id : '' })
const open = (id: string) => void router.push({ path: '/jobs/' + id, query: route.query })
const close = () => void router.push({ path: '/jobs', query: route.query })
const sel = useLoad(async () => (selId.value ? get<Job>(`jobs/${selId.value}`) : null), 5000)
const selPlan = ref<Plan | null>(null)
watch(selId, () => { void sel.reload(); selPlan.value = null })
watch(() => sel.data.value?.plan_id, async (pid) => {
  if (!pid) return
  selPlan.value = planMap.value.get(pid) ?? null
  if (!selPlan.value) { try { selPlan.value = await get<Plan>(`plans/${pid}`) } catch { selPlan.value = null } }
}, { immediate: true })
const errText = computed(() => { const e = sel.data.value?.error; return e == null ? null : typeof e === 'string' ? e : (e as { message?: string }).message ?? JSON.stringify(e) })
async function copy(v: string, what: string) { toast((await copyText(v)) ? `${what} copied` : `Could not copy the ${what.toLowerCase()}`, 'info', 2500) }
const canAudit = hasRole('approver')
</script>
<template>
  <div class="page">
    <PageHeader title="Jobs" sub="Every approved change as it runs. Select a job to see its timeline, approval and result."
                help="A job is created when a plan is approved. It runs once and records its result; a failed job is never re-run on its own.">
      <template #actions><Button size="sm" icon="refresh" :loading="jobs.loading.value" @click="jobs.reload(); plans.reload()">Refresh</Button></template>
    </PageHeader>

    <div class="viewtabs" role="tablist" aria-label="Job status">
      <button v-for="v in VIEWS" :key="v.v" type="button" role="tab" :aria-selected="f.view === v.v" :class="{ bad: v.v === 'failed' && c.failed }" @click="setF({ view: v.v })">
        {{ v.label }}<span class="n">{{ c[v.v] }}</span></button>
    </div>

    <div class="filters" role="search" aria-label="Filter jobs">
      <label class="fsearch"><span class="sr">Search jobs</span><Icon name="search" /><input type="search" :value="f.q" placeholder="Search action, target or job ID" @input="setF({ q: ($event.target as HTMLInputElement).value })" /></label>
      <label><span class="sr">Action</span><select :value="f.action" @change="setF({ action: ($event.target as HTMLSelectElement).value })">
        <option value="">All actions</option><option v-for="a in actions" :key="a.a" :value="a.a">{{ a.n }}</option></select></label>
      <label v-if="targets.length"><span class="sr">Target</span><select :value="f.target" @change="setF({ target: ($event.target as HTMLSelectElement).value })">
        <option value="">All targets</option><option v-for="t in targets" :key="t" :value="t">{{ t }}</option></select></label>
      <label><span class="sr">Time range</span><select :value="f.range" @change="setF({ range: ($event.target as HTMLSelectElement).value as Filters['range'] })">
        <option value="all">Any time</option><option value="24h">Last 24 hours</option><option value="7d">Last 7 days</option><option value="30d">Last 30 days</option></select></label>
      <button v-if="filtered" type="button" class="btn sm ghost" @click="setF({ q: '', action: '', target: '', range: 'all' })">Clear filters</button>
    </div>

    <ErrorBox :error="jobs.error.value" />
    <Skeleton v-if="!jobs.data.value && !jobs.error.value" />
    <section v-else-if="jobs.data.value" class="card flush">
      <div v-if="pageRows.length" class="tablewrap" tabindex="0" role="region" aria-label="Jobs">
        <table class="jobs">
          <thead><tr>
            <th scope="col" :aria-sort="ariaSort('action')"><button type="button" class="th" @click="sortBy('action')">Action</button></th>
            <th scope="col">Target</th>
            <th scope="col" :aria-sort="ariaSort('status')"><button type="button" class="th" @click="sortBy('status')">Status</button></th>
            <th scope="col" :aria-sort="ariaSort('created')"><button type="button" class="th" @click="sortBy('created')">Created</button></th>
            <th scope="col" class="num" :aria-sort="ariaSort('duration')"><button type="button" class="th" @click="sortBy('duration')">Duration</button></th>
          </tr></thead>
          <tbody>
            <tr v-for="r in pageRows" :key="r.job.id" class="click" :class="{ sel: r.job.id === selId, failed: r.job.status === 'failed' }" @click="open(r.job.id)">
              <td><a :href="'#/jobs/' + r.job.id" class="jname" @click.prevent.stop="open(r.job.id)">{{ r.name }}</a></td>
              <td><span v-if="r.target" class="wrap">{{ r.target }}</span><span v-else class="faint">-</span></td>
              <td><StatusBadge :s="r.job.status" :text="r.job.status === 'succeeded' ? 'Completed' : undefined" /></td>
              <td class="nowrap" :title="fmtTime(r.job.created_at)">{{ ago(r.job.created_at, now) }}</td>
              <td class="num nowrap">{{ fmtDuration(r.durationMs) }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <EmptyState v-else-if="!rows.length" icon="list" title="No jobs yet" text="Jobs appear here once a plan is approved and starts running." />
      <EmptyState v-else compact icon="search" title="No jobs match these filters" text="Change the status view or clear the filters." />
      <div v-if="pages > 1" class="row pager">
        <Button size="sm" :disabled="page === 0" @click="page--">Previous</Button>
        <span class="muted small">{{ page * PAGE + 1 }}–{{ Math.min(shown.length, page * PAGE + PAGE) }} of {{ shown.length }}</span>
        <Button size="sm" :disabled="page >= pages - 1" @click="page++">Next</Button>
      </div>
      <p v-if="jobs.data.value.length >= 500" class="muted small pager">Showing the 500 most recent jobs. Older jobs are in the audit log.</p>
    </section>

    <Drawer v-if="selId" :title="sel.data.value ? actionName(sel.data.value.action) : 'Job'" @close="close">
      <ErrorBox :error="sel.error.value" />
      <Skeleton v-if="!sel.data.value && !sel.error.value" />
      <template v-if="sel.data.value">
        <div class="jd-status"><StatusBadge :s="sel.data.value.status" :text="sel.data.value.status === 'succeeded' ? 'Completed' : undefined" />
          <span v-if="selPlan && targetOf(selPlan.params)" class="muted">on <b>{{ targetOf(selPlan.params) }}</b></span></div>
        <div v-if="errText" class="alert bad" role="alert"><Icon name="alert" /><div class="grow"><b>What went wrong</b><div><TechText :text="errText" /></div></div></div>

        <h3>Timeline</h3>
        <ol class="timeline">
          <li v-if="selPlan"><span>Requested{{ selPlan.requested_by_username ? ' by ' + selPlan.requested_by_username : '' }}</span><time>{{ fmtTime(selPlan.created_at) }}</time></li>
          <li v-if="selPlan?.decided_at"><span>{{ selPlan.status === 'rejected' ? 'Rejected' : 'Approved' }}{{ (selPlan.approvers?.length ? selPlan.approvers.join(', ') : selPlan.decided_by_username) ? ' by ' + (selPlan.approvers?.length ? selPlan.approvers.join(', ') : selPlan.decided_by_username) : '' }}</span><time>{{ fmtTime(selPlan.decided_at) }}</time></li>
          <li><span>Queued</span><time>{{ fmtTime(sel.data.value.created_at) }}</time></li>
          <li v-if="sel.data.value.started_at"><span>Started</span><time>{{ fmtTime(sel.data.value.started_at) }}</time></li>
          <li v-if="sel.data.value.finished_at" :class="sel.data.value.status"><span>{{ sel.data.value.status === 'failed' ? 'Failed' : 'Finished' }} after {{ fmtDuration(durationMs(sel.data.value, now)) }}</span><time>{{ fmtTime(sel.data.value.finished_at) }}</time></li>
          <li v-else-if="sel.data.value.status === 'running'" class="running"><span>Running for {{ fmtDuration(durationMs(sel.data.value, now)) }}</span></li>
        </ol>

        <h3>Result</h3>
        <Pre v-if="sel.data.value.result" :v="sel.data.value.result" /><p v-else class="muted">No result recorded{{ sel.data.value.status === 'running' || sel.data.value.status === 'queued' ? ' yet' : '' }}.</p>

        <details class="techbox">
          <summary>Technical details</summary>
          <dl class="kv">
            <dt>Action identifier</dt><dd class="mono">{{ sel.data.value.action }}</dd>
            <dt>Job ID</dt><dd><span class="mono wrap">{{ sel.data.value.id }}</span> <button type="button" class="iconbtn cp" aria-label="Copy job ID" title="Copy job ID" @click="copy(sel.data.value.id, 'Job ID')"><Icon name="copy" /></button></dd>
            <dt>Plan</dt><dd><router-link :to="'/plans/' + sel.data.value.plan_id" class="mono wrap">{{ sel.data.value.plan_id }}</router-link></dd>
            <template v-if="selPlan"><dt>Risk</dt><dd>{{ selPlan.risk }}</dd><dt>Parameters hash</dt><dd class="mono wrap">{{ selPlan.params_hash ?? '-' }}</dd></template>
            <template v-if="errText"><dt>Raw error</dt><dd><Pre :v="sel.data.value.error" /></dd></template>
          </dl>
          <p v-if="canAudit" class="small"><router-link :to="{ path: '/audit', query: { q: sel.data.value.id } }">Audit events for this job</router-link></p>
        </details>
      </template>
    </Drawer>
  </div>
</template>
<style scoped>
.viewtabs { display: flex; gap: 2px; border-bottom: 1px solid var(--line); overflow-x: auto; }
.viewtabs button { flex: none; border: 0; border-bottom: 2px solid transparent; border-radius: 0; background: transparent; min-height: 40px; padding: 0 14px; color: var(--muted); font-weight: 500; display: inline-flex; gap: 8px; }
.viewtabs button:hover { color: var(--text); background: transparent; }
.viewtabs button[aria-selected=true] { color: var(--ink); border-bottom-color: var(--teal); font-weight: 600; }
.viewtabs .n { font-size: 12px; font-variant-numeric: tabular-nums; color: var(--muted); background: var(--sunken); border-radius: 999px; padding: 0 7px; line-height: 18px; }
.viewtabs button.bad .n { background: var(--bad-bg); color: var(--bad); font-weight: 600; }
.filters { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }
.filters label { flex-direction: row; font-weight: 400; }
.filters select { width: auto; min-width: 150px; }
.fsearch { position: relative; flex: 1 1 260px; max-width: 380px; }
.fsearch svg { position: absolute; left: 10px; top: 50%; transform: translateY(-50%); width: 16px; height: 16px; color: var(--muted); }
.fsearch input { padding-left: 34px !important; }
.th { border: 0; background: transparent; padding: 0; min-height: 0; font: inherit; color: inherit; cursor: pointer; }
.th:hover { background: transparent; color: var(--ink); }
th[aria-sort=ascending] .th::after { content: " ↑"; } th[aria-sort=descending] .th::after { content: " ↓"; }
.jobs td { font-size: var(--fs-table); vertical-align: middle; }
.jname { color: var(--ink); font-weight: 500; text-decoration: none !important; }
tr.failed td:first-child { box-shadow: inset 3px 0 0 var(--bad); }
.jd-status { display: flex; gap: 10px; align-items: center; margin-bottom: 14px; }
.timeline { list-style: none; margin: 0; padding: 0 0 0 14px; border-left: 2px solid var(--line); display: flex; flex-direction: column; gap: 10px; }
.timeline li { display: flex; justify-content: space-between; gap: 12px; position: relative; font-size: 13.5px; }
.timeline li::before { content: ""; position: absolute; left: -20px; top: 6px; width: 10px; height: 10px; border-radius: 50%; background: var(--line-strong); }
.timeline li.failed::before { background: var(--bad); } .timeline li.succeeded::before { background: var(--ok); } .timeline li.running::before { background: var(--info); }
.timeline time { color: var(--muted); font-size: 12.5px; white-space: nowrap; }
.techbox { margin-top: 18px; border-top: 1px solid var(--line); padding-top: 10px; }
.techbox .kv { margin-top: 10px; }
.cp { width: 28px; height: 28px; display: inline-grid; vertical-align: middle; } .cp svg { width: 15px; height: 15px; }
</style>
