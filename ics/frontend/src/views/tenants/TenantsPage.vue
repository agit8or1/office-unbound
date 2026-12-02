<script setup lang="ts">
// ADR-0021 + roadmap P4.2: Administration > Tenants is the multi-tenant control center: every tenant in the administrator's scope with
// its health, open alerts, approvals waiting, the versions its deployments run and its people, worst first; "Switch to tenant" opens
// the tenant's own view (audited). One tenant (single-tenant installation) opens directly.
import { computed, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import { hasRole, useLoad } from '../../store'
import PageHeader from '../../ui/PageHeader.vue'
import Card from '../../ui/Card.vue'
import EmptyState from '../../ui/EmptyState.vue'
import StatusBadge from '../../ui/StatusBadge.vue'
import StatCard from '../../ui/StatCard.vue'
import Button from '../../ui/Button.vue'
import ErrorBox from '../../components/ErrorBox.vue'
import { MODE_LABEL, type Tenant } from './tenants'
import { attention, byAttention, contextPath, ctxApi, enterTenant, usersText, type ControlCenter } from './context'
import { toast } from '../../ui/toast'

const router = useRouter()
const live = ref(false)
const cc = useLoad<ControlCenter>(() => ctxApi.controlCenter(live.value), 60000)
watch(() => cc.data.value, (d) => {
  if (d && d.mode === 'single' && d.tenants.length === 1) void router.replace(`/tenants/${d.tenants[0].id}`)
})
const rows = computed(() => [...(cc.data.value?.tenants ?? [])].sort(byAttention))
const filter = ref<'all' | 'attention'>('all')
const shown = computed(() => (filter.value === 'all' ? rows.value : rows.value.filter((t) => attention(t).length)))
const tot = computed(() => cc.data.value?.totals)
const counting = ref(false)
async function countUsers() {
  counting.value = true
  live.value = true
  try { await cc.reload() } finally { live.value = false; counting.value = false }
}
const switching = ref('')
async function switchTo(id: string) {
  switching.value = id
  try { await enterTenant(id); void router.push(contextPath(id)) } catch (e) { toast(e instanceof Error ? e.message : String(e), 'bad') } finally { switching.value = '' }
}
const versionText = (t: ControlCenter['tenants'][number]) => {
  const v = t.versions.filter((x) => x.catalog)
  if (!v.length) return 'Not deployed yet'
  const cats = [...new Set(v.map((x) => x.catalog))]
  return cats.join(', ') + (t.update_available ? ' (update available)' : '')
}
const mode = (m: string) => MODE_LABEL[m as Tenant['provisioning_mode']] ?? m
</script>
<template>
  <div class="page">
    <PageHeader title="Tenants" sub="Every organisation this installation serves: health, alerts, versions and people at a glance"
                help="A tenant has its own deployments, domains, users and tenant admins. Switch to a tenant to see and do what its own administrators do in their portal; every change is still approved here and recorded in the audit log. Platform administrators (Administration > Platform administrators) run the installation itself.">
      <template #actions>
        <Button v-if="hasRole('admin')" size="sm" variant="ghost" :loading="counting" data-testid="count-users" @click="countUsers">Count people now</Button>
      </template>
    </PageHeader>
    <ErrorBox :error="cc.error.value" />
    <p v-if="!cc.data.value && !cc.error.value" class="muted" role="status">Loading tenants…</p>
    <template v-else-if="cc.data.value && cc.data.value.tenants.length">
      <section v-if="tot" class="statgrid ccstats" aria-label="All tenants">
        <StatCard label="Tenants" :value="tot.tenants" :sub="tot.deployments + ' deployments'" icon="users" tone="info" to="/deployments" />
        <StatCard label="Needs attention" :value="tot.unhealthy" :of="tot.tenants" :sub="tot.alerts ? tot.alerts + ' open alerts' : 'no open alerts'" icon="bell" :tone="tot.unhealthy || tot.alerts ? 'bad' : 'ok'" to="/incidents" />
        <StatCard label="Waiting for approval" :value="tot.pending_approvals" :sub="tot.pending_approvals ? 'across tenants' : 'nothing waiting'" icon="shield" :tone="tot.pending_approvals ? 'warn' : 'ok'" to="/plans" />
        <StatCard label="Updates" :value="tot.updates" :sub="tot.updates ? 'tenants behind the current release' : 'all current'" icon="refresh" :tone="tot.updates ? 'warn' : 'ok'" to="/releases" />
      </section>
      <div class="ccfilter" role="group" aria-label="Show">
        <button type="button" class="btn sm" :class="{ ghost: filter !== 'all' }" :aria-pressed="filter === 'all'" @click="filter = 'all'">All</button>
        <button type="button" class="btn sm" :class="{ ghost: filter !== 'attention' }" :aria-pressed="filter === 'attention'" @click="filter = 'attention'">Needs attention</button>
      </div>
      <Card flush>
        <div class="tablewrap" tabindex="0" role="region" aria-label="Tenants">
          <table class="dense">
            <thead><tr><th scope="col">Tenant</th><th scope="col">Health</th><th scope="col">Needs attention</th><th scope="col">Deployments</th>
              <th scope="col">Version</th><th scope="col">People</th><th scope="col">Changes</th><th scope="col"><span class="sr">Actions</span></th></tr></thead>
            <tbody>
              <tr v-for="t in shown" :key="t.id" :data-testid="'cc-' + t.slug">
                <th scope="row"><router-link :to="`/tenants/${t.id}`">{{ t.name }}</router-link>
                  <StatusBadge v-if="t.disabled" s="disabled" text="Disabled" />
                  <div v-if="t.domains.length" class="muted small mono">{{ t.domains.join(', ') }}</div></th>
                <td><StatusBadge :s="t.health.status" :text="t.health.checks ? undefined : 'No checks'" />
                  <div v-if="t.health.checks" class="muted small">{{ t.health.checks - t.health.failing }} / {{ t.health.checks }} checks passing</div></td>
                <td><ul v-if="attention(t).length" class="att"><li v-for="a in attention(t)" :key="a.text" :class="a.tone">{{ a.text }}</li></ul>
                  <span v-else class="muted">All clear</span></td>
                <td>{{ t.deployments.total }}<span v-if="t.deployments.in_progress" class="muted small"> ({{ t.deployments.in_progress }} in progress)</span></td>
                <td class="small">{{ versionText(t) }}</td>
                <td class="small">{{ usersText(t.users, t.deployments.total) }}</td>
                <td class="muted small">{{ mode(t.provisioning_mode) }}</td>
                <td class="act"><Button size="sm" variant="ghost" :loading="switching === t.id" :data-testid="'switch-' + t.slug" @click="switchTo(t.id)">Switch to tenant</Button></td>
              </tr>
            </tbody>
          </table>
          <p v-if="!shown.length" class="muted pad">Nothing needs attention.</p>
        </div>
      </Card>
      <p class="muted small">People are counted from each deployment's directory when it was last read<span v-if="hasRole('admin')"> ("Count people now" reads them all)</span>. Checked {{ new Date(cc.data.value.checked_at).toLocaleTimeString() }}.</p>
    </template>
    <EmptyState v-else-if="cc.data.value" title="No tenants in your scope" text="Ask an administrator with access to all tenants to add you to one." icon="users" />
  </div>
</template>
<style scoped>
.ccstats { margin-bottom: 14px; }
.ccfilter { display: flex; gap: 6px; margin: 0 0 10px; }
.att { list-style: none; margin: 0; padding: 0; font-size: 12.5px; }
.att .bad { color: var(--bad, #b42318); font-weight: 600; } .att .warn { color: var(--warn, #b54708); } .att .info { color: var(--muted); }
.act { text-align: right; white-space: nowrap; }
.pad { padding: 12px 16px; }
</style>
