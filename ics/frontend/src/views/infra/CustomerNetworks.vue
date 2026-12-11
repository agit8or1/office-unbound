<script setup lang="ts">
// P2.10: per-customer network isolation. Every change (endpoint settings, VNet ensure, isolation verify, moving a deployment onto its VNet)
// is a typed plan reviewed through Approvals; this page shows assignments, their state and drift, and offers the next plan for each tenant.
import { computed, ref } from 'vue'
import { ApiError, get, post, type PlanCreated } from '../../api'
import { fmtTime, hasRole, useLoad } from '../../store'
import { submittedApprovalText } from '../../approvals'
import { toast } from '../../ui/toast'
import Drawer from '../../ui/Drawer.vue'
import { downtimeMinutes, ensurePlan, movePlan, nextStep, verifyPlan, type Candidate, type MovePreview } from './netplans'
import PageHeader from '../../ui/PageHeader.vue'
import Card from '../../ui/Card.vue'
import DataTable from '../../ui/DataTable.vue'
import StatusBadge from '../../ui/StatusBadge.vue'
import EmptyState from '../../ui/EmptyState.vue'
import Skeleton from '../../ui/Skeleton.vue'
import Button from '../../ui/Button.vue'
import ErrorBox from '../../components/ErrorBox.vue'
import NetworkHowTo from './NetworkHowTo.vue'

interface Route { ok: boolean; needed?: string | null; route?: { dest: string; via: string | null } | null }
interface Endpoint {
  flows?: { route_via?: string; ics_ip?: string }
  endpoint_id: string; endpoint: string; zone: string; enforce: boolean; supernet?: string; bootstrap_bridge?: string
  privileges?: { ok: boolean; missing?: { path: string; privileges: string[] }[] } | null; privileges_checked_at?: string | null; host_route?: Route
}
interface Dep { slug: string; status: string; on_vnet: boolean }
interface Assignment {
  id: string; customer: string; customer_name: string; endpoint: string | null; zone: string; vnet: string; subnet: string; gateway: string
  state: string; in_sync: boolean | null; drift: string[]; last_verified_at: string | null; deployments: Dep[]
}
interface Networks { endpoints: Endpoint[]; assignments: Assignment[]; candidates?: Candidate[] }

const net = useLoad(() => get<Networks>('networks'), 30000)
const epCols = [{ key: 'endpoint', label: 'Cluster' }, { key: 'zone', label: 'SDN zone' }, { key: 'supernet', label: 'Address pool' },
  { key: 'enforce', label: 'New customers' }, { key: 'privileges', label: 'SDN privileges' }, { key: 'route', label: 'Route from this console' }]
const cols = [{ key: 'customer', label: 'Tenant' }, { key: 'vnet', label: 'VNet' }, { key: 'subnet', label: 'Subnet' }, { key: 'state', label: 'State' },
  { key: 'drift', label: 'Drift' }, { key: 'deployments', label: 'Deployments' }, { key: 'last_verified_at', label: 'Last verified' },
  { key: 'next', label: 'Next step' }]
const candCols = [{ key: 'customer', label: 'Tenant' }, { key: 'endpoint', label: 'Cluster' }, { key: 'deployments', label: 'Deployments' },
  { key: 'next', label: 'Next step' }]
const isAdmin = hasRole('admin')
const howto = computed(() => {
  const d = net.data.value
  const deps = (d?.assignments ?? []).flatMap((a) => a.deployments)
  return { endpoint: d?.endpoints[0] ?? null, networks: d?.assignments.length ?? 0, onNetwork: deps.filter((x) => x.on_vnet).length,
    deployments: deps.length + (d?.candidates ?? []).reduce((n, c) => n + c.deployments.length, 0) }
})
const busy = ref<string | null>(null)
const moving = ref<MovePreview | null>(null)

const errText = (e: unknown) => (e instanceof ApiError ? e.message : String(e))
async function submit(key: string, body: { action: string; params: Record<string, unknown> }, done: string) {
  busy.value = key
  try {
    const c = await post<PlanCreated>('plans', body)
    toast(c.status === 'approved' ? done : submittedApprovalText(c), 'ok')
    net.reload()
    return true
  } catch (e) {
    toast(errText(e), 'bad', 10000)
    return false
  } finally { busy.value = null }
}
const ensure = (endpoint: string, customer: string) =>
  submit(`ensure:${customer}`, ensurePlan(endpoint, customer), `VNet plan for ${customer} approved; it runs as a job.`)
const verify = (endpoint: string, customer: string) =>
  submit(`verify:${customer}`, verifyPlan(endpoint, customer), `Isolation check for ${customer} approved; it runs as a job.`)
async function previewMove(slug: string) {
  busy.value = `move:${slug}`
  try { moving.value = await post<MovePreview>(`deployments/${encodeURIComponent(slug)}/network/move/preview`, {}) }
  catch (e) { toast(`${slug}: ${errText(e)}`, 'bad', 12000) }
  finally { busy.value = null }
}
async function confirmMove() {
  if (!moving.value) return
  if (await submit(`confirm:${moving.value.deployment_id}`, movePlan(moving.value), `Move of ${moving.value.deployment_id} approved; it runs as a job.`)) moving.value = null
}
</script>
<template>
  <div class="page">
    <PageHeader title="Customer networks" sub="Each tenant's VMs on their own isolated virtual network, with a default-deny firewall between tenants."
      help="Changes are typed plans: configure the cluster's network settings, ensure a tenant's VNet, verify isolation, or move a deployment onto its VNet. Review them under Approvals.">
      <template #actions>
        <router-link v-if="isAdmin" class="wz-btn primary" data-testid="iso-start" to="/infrastructure/customer-networks/isolate">Isolate a tenant</router-link>
        <router-link class="wz-btn" to="/infrastructure/customer-networks/setup">Prepare the node</router-link>
        <Button size="sm" icon="refresh" :loading="net.loading.value" @click="net.reload()">Refresh</Button>
      </template>
    </PageHeader>
    <ErrorBox :error="net.error.value" />
    <Skeleton v-if="!net.data.value && !net.error.value" />
    <template v-else-if="net.data.value">
      <NetworkHowTo v-bind="howto" />
      <Card title="Clusters" flush>
        <EmptyState v-if="!net.data.value.endpoints.length" icon="network" title="Network isolation is not configured"
          text="Use Set up network isolation: it saves the cluster's network settings and prepares the Proxmox node for you." />
        <DataTable v-else :cols="epCols" :rows="net.data.value.endpoints" :row-key="(e: Endpoint) => e.endpoint_id">
          <template #cell-supernet="{ row }"><span class="mono">{{ row.supernet ?? '-' }}</span></template>
          <template #cell-enforce="{ row }">{{ row.enforce ? 'Isolated (required)' : 'Isolated when assigned' }}</template>
          <template #cell-privileges="{ row }">
            <StatusBadge v-if="row.privileges" :s="row.privileges.ok ? 'ok' : 'blocked'" :text="row.privileges.ok ? 'granted' : 'missing'" />
            <span v-else class="muted">not checked</span>
            <div v-for="m in row.privileges?.missing ?? []" :key="m.path" class="muted mono">{{ m.path }}: {{ m.privileges.join(', ') }}</div>
          </template>
          <template #cell-route="{ row }">
            <template v-if="row.host_route">
              <StatusBadge :s="row.host_route.ok ? 'ok' : 'blocked'" :text="row.host_route.ok ? 'present' : 'missing'" />
              <div v-if="!row.host_route.ok && row.host_route.needed" class="muted mono">{{ row.host_route.needed }}</div>
            </template>
            <span v-else class="muted">-</span>
          </template>
        </DataTable>
      </Card>
      <Card v-if="net.data.value.candidates?.length" title="Tenants without a VNet" flush>
        <DataTable :cols="candCols" :rows="net.data.value.candidates" :row-key="(c: Candidate) => c.endpoint + '/' + c.customer">
          <template #cell-customer="{ row }">{{ row.customer_name }}<div class="muted mono">{{ row.customer }}</div></template>
          <template #cell-deployments="{ row }">{{ row.deployments.join(', ') }}</template>
          <template #cell-next="{ row }">
            <Button v-if="isAdmin" size="sm" icon="network" :loading="busy === 'ensure:' + row.customer" @click="ensure(row.endpoint, row.customer)">Create VNet</Button>
            <span v-else class="muted">an admin creates the VNet</span>
          </template>
        </DataTable>
      </Card>
      <Card title="Tenant VNets" flush>
        <EmptyState v-if="!net.data.value.assignments.length" icon="network" title="No tenant has a VNet yet"
          text="A VNet is allocated and created by the network.vnet.ensure plan for a tenant." />
        <DataTable v-else :cols="cols" :rows="net.data.value.assignments" :row-key="(a: Assignment) => a.id">
          <template #cell-customer="{ row }">{{ row.customer_name }}<div class="muted">{{ row.endpoint ?? '' }}</div></template>
          <template #cell-vnet="{ row }"><span class="mono">{{ row.zone }}/{{ row.vnet }}</span></template>
          <template #cell-subnet="{ row }"><span class="mono">{{ row.subnet }}</span><div class="muted mono">gw {{ row.gateway }}</div></template>
          <template #cell-state="{ row }"><StatusBadge :s="row.state" /></template>
          <template #cell-drift="{ row }">
            <span v-if="row.in_sync === true" class="muted">in sync</span>
            <span v-else-if="!row.drift.length" class="muted">-</span>
            <div v-for="d in row.drift" :key="d">{{ d }}</div>
          </template>
          <template #cell-deployments="{ row }">
            <span v-if="!row.deployments.length" class="muted">none</span>
            <div v-for="d in row.deployments" :key="d.slug"><a :href="'#/deployments/' + d.slug">{{ d.slug }}</a>
              <span class="muted"> {{ d.on_vnet ? 'on VNet' : 'not moved yet' }}</span></div>
          </template>
          <template #cell-last_verified_at="{ row }">{{ row.last_verified_at ? fmtTime(row.last_verified_at) : 'never' }}</template>
          <template #cell-next="{ row }">
            <template v-if="!isAdmin"><span class="muted">admin only</span></template>
            <template v-else-if="row.endpoint && nextStep(row) === 'ensure'">
              <Button size="sm" :loading="busy === 'ensure:' + row.customer" @click="ensure(row.endpoint, row.customer)">{{ row.state === 'drift' ? 'Repair VNet' : 'Create VNet' }}</Button>
            </template>
            <template v-else-if="row.endpoint && nextStep(row) === 'verify'">
              <Button size="sm" :loading="busy === 'verify:' + row.customer" @click="verify(row.endpoint, row.customer)">Verify isolation</Button>
            </template>
            <template v-else-if="nextStep(row) === 'move'">
              <div v-for="d in row.deployments.filter((x: Dep) => !x.on_vnet)" :key="d.slug">
                <Button size="sm" :loading="busy === 'move:' + d.slug" @click="previewMove(d.slug)">Move {{ d.slug }}…</Button>
              </div>
              <Button v-if="row.endpoint" size="sm" variant="ghost" :loading="busy === 'verify:' + row.customer"
                @click="verify(row.endpoint, row.customer)">Verify again</Button>
            </template>
            <template v-else-if="row.endpoint">
              <Button size="sm" variant="ghost" :loading="busy === 'verify:' + row.customer" @click="verify(row.endpoint, row.customer)">Verify again</Button>
            </template>
          </template>
        </DataTable>
      </Card>
    </template>
    <Drawer v-if="moving" :title="'Move ' + moving.deployment_id + ' onto ' + moving.vnet" @close="moving = null">
      <p>Each VM moves to <span class="mono">{{ moving.vnet }}</span> ({{ moving.subnet }}) in this order, the gateway last. Expect about
        <strong>{{ downtimeMinutes(moving) }} minutes</strong> of service interruption.</p>
      <p class="muted">{{ moving.downtime.note }}</p>
      <table class="mv">
        <thead><tr><th>#</th><th>VM</th><th>New address</th><th>Interruption (worst case)</th></tr></thead>
        <tbody>
          <tr v-for="n in moving.order" :key="n">
            <td>{{ moving.downtime.per_vm[n]?.order }}</td><td>{{ n }}<span v-if="moving.downtime.per_vm[n]?.gateway" class="muted"> (gateway)</span></td>
            <td class="mono">{{ moving.addresses[n] }}</td>
            <td>~{{ moving.downtime.per_vm[n]?.estimated_seconds }} s ({{ moving.downtime.per_vm[n]?.worst_case_seconds }} s)</td>
          </tr>
        </tbody>
      </table>
      <h3>If something goes wrong</h3>
      <ul><li v-for="r in moving.rollback" :key="r">{{ r }}</li></ul>
      <template v-if="moving.host_updates.length">
        <h3>Public web and mail traffic</h3>
        <ul><li v-for="h in moving.host_updates" :key="h">{{ h }}</li></ul>
      </template>
      <div class="row-actions">
        <Button variant="primary" :loading="busy === 'confirm:' + moving.deployment_id" @click="confirmMove">Submit the move for approval</Button>
        <Button variant="ghost" @click="moving = null">Cancel</Button>
      </div>
    </Drawer>
  </div>
</template>
<style scoped>
.mv { width: 100%; border-collapse: collapse; margin: 8px 0 16px; font-size: 13px; }
.mv th, .mv td { text-align: left; padding: 4px 8px 4px 0; border-bottom: 1px solid var(--border, #ddd); }
.row-actions { display: flex; gap: 8px; margin-top: 16px; flex-wrap: wrap; }
h3 { font-size: 14px; margin: 16px 0 4px; }
</style>
