<script setup lang="ts">
// P2.10: per-customer network isolation. Read-only: every change (endpoint settings, VNet ensure, isolation verify, moving a deployment onto
// its VNet) is a typed plan reviewed through Approvals; this page shows assignments, their state and the last drift found.
import { get } from '../../api'
import { fmtTime, useLoad } from '../../store'
import PageHeader from '../../ui/PageHeader.vue'
import Card from '../../ui/Card.vue'
import DataTable from '../../ui/DataTable.vue'
import StatusBadge from '../../ui/StatusBadge.vue'
import EmptyState from '../../ui/EmptyState.vue'
import Skeleton from '../../ui/Skeleton.vue'
import Button from '../../ui/Button.vue'
import ErrorBox from '../../components/ErrorBox.vue'

interface Route { ok: boolean; needed?: string | null; route?: { dest: string; via: string | null } | null }
interface Endpoint {
  endpoint_id: string; endpoint: string; zone: string; enforce: boolean; supernet?: string; bootstrap_bridge?: string
  privileges?: { ok: boolean; missing?: { path: string; privileges: string[] }[] } | null; privileges_checked_at?: string | null; host_route?: Route
}
interface Dep { slug: string; status: string; on_vnet: boolean }
interface Assignment {
  id: string; customer: string; customer_name: string; endpoint: string | null; zone: string; vnet: string; subnet: string; gateway: string
  state: string; in_sync: boolean | null; drift: string[]; last_verified_at: string | null; deployments: Dep[]
}
interface Networks { endpoints: Endpoint[]; assignments: Assignment[] }

const net = useLoad(() => get<Networks>('networks'), 30000)
const epCols = [{ key: 'endpoint', label: 'Cluster' }, { key: 'zone', label: 'SDN zone' }, { key: 'supernet', label: 'Address pool' },
  { key: 'enforce', label: 'New customers' }, { key: 'privileges', label: 'SDN privileges' }, { key: 'route', label: 'Route from this console' }]
const cols = [{ key: 'customer', label: 'Tenant' }, { key: 'vnet', label: 'VNet' }, { key: 'subnet', label: 'Subnet' }, { key: 'state', label: 'State' },
  { key: 'drift', label: 'Drift' }, { key: 'deployments', label: 'Deployments' }, { key: 'last_verified_at', label: 'Last verified' }]
</script>
<template>
  <div class="page">
    <PageHeader title="Customer networks" sub="Each tenant's VMs on their own isolated virtual network, with a default-deny firewall between tenants."
      help="Changes are typed plans: configure the cluster's network settings, ensure a tenant's VNet, verify isolation, or move a deployment onto its VNet. Review them under Approvals.">
      <template #actions>
        <router-link class="wz-btn primary" to="/infrastructure/customer-networks/setup">Set up network isolation</router-link>
        <Button size="sm" icon="refresh" :loading="net.loading.value" @click="net.reload()">Refresh</Button>
      </template>
    </PageHeader>
    <ErrorBox :error="net.error.value" />
    <Skeleton v-if="!net.data.value && !net.error.value" />
    <template v-else-if="net.data.value">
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
        </DataTable>
      </Card>
    </template>
  </div>
</template>
