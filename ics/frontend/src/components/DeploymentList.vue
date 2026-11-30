<script setup lang="ts">
// Overview deployment list (ADR-0022): one compact row per deployment, worst health first; a row expands into its apps and services.
// Replaces the per-deployment app cards, so the overview stays usable with hundreds of deployments.
import { computed, ref } from 'vue'
import { hasRole } from '../store'
import { dur } from '../overview'
import type { Deployment } from '../infra'
import StatusBadge from '../ui/StatusBadge.vue'
import Icon from '../ui/Icon.vue'

export interface AppTile { id: string; title: string; url: string; description: string; status: string }
export interface DepApps { deployment: string; status: string; domain: string | null; portal: string | null; apps: AppTile[]
  services: { id: string; title: string; status: string; checks: number; failing: string[] }[]; health: string; last_check_at?: string | null; certificate_uncovered?: string[] }
const props = defineProps<{ deployments: Deployment[]; apps: DepApps[] | null; now: number; limit?: number }>()

const TONE: Record<string, string> = { ok: 'ok', warning: 'warning', critical: 'failed', unknown: 'idle' }
const LABEL: Record<string, string> = { ok: 'Healthy', warning: 'Degraded', critical: 'Down', unknown: 'No data yet' }
const RANK: Record<string, number> = { critical: 0, warning: 1, unknown: 2, ok: 3 }
const STALE_MS = 15 * 60000

const q = ref('')
const open = ref<string | null>(null)
const showAll = ref(false)
const byId = computed(() => new Map((props.apps ?? []).map((a) => [a.deployment, a])))
const rows = computed(() => props.deployments.filter((d) => d.status !== 'destroyed').map((d) => {
  const a = byId.value.get(d.id)
  // a deployment that is still being built has no health of its own yet: show its status instead of "No data"
  const health = a ? a.health : 'unknown'
  return { d, a, health }
}).sort((x, y) => (RANK[x.health] ?? 2) - (RANK[y.health] ?? 2) || x.d.name.localeCompare(y.d.name)))
const filtered = computed(() => {
  const s = q.value.trim().toLowerCase()
  return s ? rows.value.filter((r) => `${r.d.name} ${r.a?.domain ?? ''}`.toLowerCase().includes(s)) : rows.value
})
const lim = computed(() => props.limit ?? 8)
const shown = computed(() => (showAll.value || q.value ? filtered.value : filtered.value.slice(0, lim.value)))
const svcLine = (a: DepApps | undefined) => {
  if (!a || !a.services.length) return null
  const ok = a.services.filter((s) => s.status === 'ok').length
  return ok === a.services.length ? `All ${ok} services healthy` : `${ok} of ${a.services.length} services healthy`
}
const checked = (a: DepApps | undefined) => {
  if (!a?.last_check_at) return { text: 'Not checked yet', stale: false }
  const age = props.now - +new Date(a.last_check_at)
  return { text: `Checked ${dur(age)} ago`, stale: age > STALE_MS }
}
const isOp = hasRole('operator')
</script>
<template>
  <div class="deplist" data-testid="deployment-list">
    <div v-if="rows.length > lim" class="dl-filter"><input v-model="q" type="search" :placeholder="`Filter ${rows.length} deployments`" aria-label="Filter deployments" /></div>
    <ul class="dl" aria-label="Deployments">
      <li v-for="r in shown" :key="r.d.id" class="dl-row" :class="{ open: open === r.d.id }">
        <div class="dl-main">
          <button type="button" class="iconbtn dl-x" :aria-expanded="open === r.d.id" :aria-controls="'dl-' + r.d.id" :aria-label="(open === r.d.id ? 'Hide' : 'Show') + ' services of ' + r.d.name"
                  @click="open = open === r.d.id ? null : r.d.id"><Icon name="chevron" /></button>
          <div class="dl-name"><router-link :to="'/deployments/' + encodeURIComponent(r.d.id)"><b>{{ r.d.name }}</b></router-link>
            <span class="muted small">{{ r.a?.domain ?? (r.d.profile ? r.d.profile + ' profile' : '') }}</span></div>
          <div class="dl-health">
            <StatusBadge v-if="r.a" :s="TONE[r.health] ?? 'idle'" :text="LABEL[r.health] ?? r.health" />
            <StatusBadge v-else :s="r.d.status" />
          </div>
          <div class="dl-svc small">
            <span v-if="svcLine(r.a)">{{ svcLine(r.a) }}</span><span v-else class="muted">No service checks yet</span>
            <span v-if="r.a" class="muted" :class="{ stale: checked(r.a).stale }" :title="r.a.last_check_at ?? undefined">{{ checked(r.a).text }}{{ checked(r.a).stale ? ' (stale)' : '' }}</span>
          </div>
          <div class="dl-act">
            <a v-if="r.a?.portal" class="btn sm ghost" :href="r.a.portal" target="_blank" rel="noopener noreferrer" :title="'Open the user portal of ' + r.d.name + ' (new tab)'">Portal<Icon name="external" /></a>
            <router-link class="btn sm" :to="'/deployments/' + encodeURIComponent(r.d.id)">Manage</router-link>
          </div>
        </div>
        <div v-if="open === r.d.id" :id="'dl-' + r.d.id" class="dl-more">
          <div v-if="r.a?.apps.length" class="dl-apps">
            <a v-for="a in r.a.apps" :key="a.id" class="dl-app" :href="r.a.portal ?? a.url" target="_blank" rel="noopener noreferrer" :title="a.description + ' (through the portal)'">
              <span>{{ a.title }}</span><StatusBadge :s="TONE[a.status] ?? 'idle'" :text="LABEL[a.status] ?? a.status" /></a>
          </div>
          <div v-if="r.a?.services.length" class="dl-svcs"><span class="muted small">Services</span>
            <router-link v-for="s in r.a.services" :key="s.id" to="/checks" :title="s.failing.length ? 'Failing: ' + s.failing.join(', ') : s.checks + ' checks passing'">
              <StatusBadge :s="TONE[s.status] ?? 'idle'" :text="s.title" /></router-link>
          </div>
          <p v-if="!r.a" class="muted small">Apps and services appear here once the deployment has been created ({{ r.d.status }}).</p>
          <div class="row dl-links">
            <router-link v-if="isOp" :to="{ path: '/deployments/' + r.d.id, query: { section: 'people' } }" data-testid="apps-dashboard-people">Manage users</router-link>
            <router-link to="/checks">Service health</router-link>
            <router-link :to="{ path: '/jobs', query: { q: r.d.id } }">Recent activity</router-link>
            <a v-if="r.a?.portal" :href="r.a.portal.replace(/\/?$/, '/') + 'admin'" target="_blank" rel="noopener noreferrer">Organization administration<Icon name="external" class="ext" /></a>
          </div>
        </div>
      </li>
      <li v-if="!shown.length" class="dl-empty muted">{{ q ? 'No deployment matches "' + q + '".' : 'No deployments yet.' }}</li>
    </ul>
    <p v-if="!q && filtered.length > lim" class="dl-foot">
      <button type="button" class="btn sm ghost" @click="showAll = !showAll">{{ showAll ? 'Show fewer' : `Show all ${filtered.length}` }}</button>
      <router-link to="/deployments" class="small">Open the deployments page</router-link>
    </p>
  </div>
</template>
<style scoped>
.dl-filter { padding: 0 0 10px; } .dl-filter input { max-width: 320px; }
.dl { list-style: none; margin: 0; padding: 0; }
.dl-row { border-top: 1px solid var(--line); } .dl-row:first-child { border-top: 0; }
.dl-main { display: grid; grid-template-columns: 32px minmax(160px, 1.4fr) minmax(110px, auto) minmax(160px, 1.3fr) auto; gap: 12px; align-items: center; padding: 10px 0; }
.dl-x svg { width: 14px; height: 14px; transition: transform .15s; } .dl-row.open .dl-x svg { transform: rotate(90deg); }
.dl-name { display: flex; flex-direction: column; min-width: 0; } .dl-name a, .dl-name span { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.dl-name a { color: var(--ink); }
.dl-svc { display: flex; flex-direction: column; gap: 1px; min-width: 0; } .dl-svc .stale { color: var(--warn); }
.dl-act { display: flex; gap: 6px; justify-content: flex-end; } .dl-act svg { width: 14px; height: 14px; }
.dl-more { padding: 2px 0 14px 44px; display: flex; flex-direction: column; gap: 12px; }
.dl-apps { display: flex; flex-wrap: wrap; gap: 8px; }
.dl-app { display: inline-flex; align-items: center; gap: 10px; padding: 6px 10px; border-radius: var(--radius-sm); background: var(--surface2); color: var(--ink); text-decoration: none !important; }
.dl-app:hover { background: var(--sel); }
.dl-svcs { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; } .dl-svcs a { text-decoration: none !important; }
.dl-links { gap: 18px; font-size: 13px; } .dl-links .ext { width: 13px; height: 13px; margin-left: 3px; vertical-align: -2px; }
.dl-empty { padding: 14px 0; }
.dl-foot { display: flex; gap: 14px; align-items: center; margin: 8px 0 0; }
@media (max-width: 860px) {
  .dl-main { grid-template-columns: 32px minmax(0, 1fr) auto; }
  .dl-svc { grid-column: 2 / -1; } .dl-act { grid-column: 2 / -1; justify-content: flex-start; }
  .dl-more { padding-left: 0; }
}
</style>
