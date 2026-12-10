<script setup lang="ts">
import { computed, ref } from 'vue'
import { useLoad } from '../store'
import { ago } from '../format'
import { loadDeployments, splitDeployments, type Deployment } from '../infra'
import { hasPath } from '../router'
import PageHeader from '../ui/PageHeader.vue'
import Card from '../ui/Card.vue'
import DataTable from '../ui/DataTable.vue'
import StatusBadge from '../ui/StatusBadge.vue'
import EmptyState from '../ui/EmptyState.vue'
import Button from '../ui/Button.vue'
import Skeleton from '../ui/Skeleton.vue'
import ErrorBox from '../components/ErrorBox.vue'
import RunPanel from './providers/RunPanel.vue'
import { useRun } from './providers/run'
import { hasRole } from '../store'

const dep = useLoad(loadDeployments, 15000)
const cols = [{ key: 'name', label: 'Environment' }, { key: 'profile', label: 'Profile' }, { key: 'status', label: 'Status' }, { key: 'updated', label: 'Updated' }]
const canNew = () => hasPath('/deployments/new')
// owner 2026-11-21: "it isnt showing any deployments": live ones first (newest change first); destroyed ones are history, behind a toggle
const showGone = ref(false)
const isGone = (d: Deployment) => d.status === 'destroyed'
const split = computed(() => splitDeployments(dep.data.value?.data ?? []))
const live = computed(() => split.value.live)
const gone = computed(() => split.value.gone)
const rows = computed(() => (showGone.value ? [...live.value, ...gone.value] : live.value))
const cols2 = [...cols, { key: 'people', label: 'People' }]  // a header with text (axe: empty-table-header)
// owner 2026-12-10 "remove old deployments": deployment.forget removes a destroyed deployment's records (events, revisions, job steps); the audit
// log keeps everything. Administrators only, through the normal approval.
const forgetting = ref<Deployment | null>(null)
const run = useRun()
function askForget(d: Deployment) { run.reset(); forgetting.value = d }
async function forget() {
  const d = forgetting.value
  if (!d) return
  const j = await run.start('deployment.forget', { deployment_id: d.id, confirm: d.id })
  if (j?.status === 'succeeded') { forgetting.value = null; void dep.reload() }
}
</script>
<template>
  <div class="page">
    <PageHeader title="Deployments" sub="Customer environments managed by Office Unbound, with their desired and actual state." help="A deployment is a set of VMs, containers and services created from a profile and managed as one unit.">
      <template #actions><Button v-if="canNew()" variant="primary" icon="plus" to="/deployments/new">New deployment</Button></template>
    </PageHeader>
    <ErrorBox :error="dep.error.value" />
    <Skeleton v-if="!dep.data.value && !dep.error.value" />
    <Card v-else-if="dep.data.value" flush>
      <EmptyState v-if="!dep.data.value.data.length" icon="rocket" title="No deployments yet" :text="canNew() ? 'Create your first environment from a profile. You will review a plan and its capacity impact before anything runs.' : 'Environments you deploy appear here with their status, resources and change history.'">
        <Button v-if="canNew()" variant="primary" icon="plus" to="/deployments/new">New deployment</Button>
      </EmptyState>
      <template v-else>
        <EmptyState v-if="!live.length && !showGone" compact title="No live deployments" text="Every deployment listed here has been destroyed." />
        <DataTable v-if="rows.length" :cols="cols2" :rows="rows" :row-key="(d: Deployment) => d.id" :href="(d: Deployment) => '/deployments/' + d.id">
          <template #cell-status="{ row }"><StatusBadge :s="row.status" /></template>
          <template #cell-updated="{ row }">{{ ago(row.updated ?? row.created) }}</template>
          <template #cell-people="{ row }"><router-link v-if="!isGone(row)" :to="{ path: '/deployments/' + row.id, query: { section: 'people' } }" class="small" @click.stop>People</router-link>
            <button v-else-if="hasRole('admin')" type="button" class="dp-forget small" :data-testid="'dep-forget-' + row.name" :aria-label="'Remove ' + row.name + ' from the list'" @click.stop.prevent="askForget(row)">Remove</button></template>
        </DataTable>
        <div v-if="forgetting" class="dp-confirm" role="region" aria-label="Remove a destroyed deployment" data-testid="dep-forget-panel">
          <p><strong>Remove {{ forgetting.name }} from the console?</strong> Its events, revisions, job steps and stored records are deleted and its
            name can be used again. The audit log keeps every event. Nothing on Proxmox is touched. This cannot be undone.</p>
          <p class="row"><Button size="sm" variant="danger" :loading="run.busy.value" data-testid="dep-forget-go" @click="forget">Request removal</Button>
            <Button size="sm" variant="ghost" @click="forgetting = null; run.reset()">Cancel</Button></p>
          <RunPanel :run="run" what="removal" />
        </div>
        <p v-if="gone.length" class="dp-gone"><Button size="sm" variant="ghost" data-testid="dep-show-gone" @click="showGone = !showGone">{{ showGone ? 'Hide' : 'Show' }} {{ gone.length }} destroyed</Button></p>
      </template>
    </Card>
  </div>
</template>
<style scoped>
.dp-gone { padding: 6px 12px 10px; margin: 0; }
.dp-forget { background: none; border: 0; padding: 0; color: var(--link, var(--accent)); text-decoration: underline; cursor: pointer; }
.dp-confirm { margin: 8px 12px; padding: 12px; border: 1px solid var(--line, #d8d2c6); border-radius: 8px; }
.dp-confirm .row { display: flex; gap: 8px; flex-wrap: wrap; }
</style>
