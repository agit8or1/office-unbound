<script setup lang="ts">
// Capacity trends and forecasts (roadmap P5.2): computed by the ICS from the metric history it already records; nothing here polls a cluster.
import { computed, ref, watch } from 'vue'
import { ApiError, get, post, type PlanCreated } from '../api'
import { hasRole, useLoad } from '../store'
import { submittedApprovalText } from '../approvals'
import { RESOURCE_LABELS, alertPlan, amount, chartSeries, forecastText, growthText, statusText, type Forecast, type ForecastResponse,
  type SeriesResponse } from '../capacity'
import PageHeader from '../ui/PageHeader.vue'
import Card from '../ui/Card.vue'
import DataTable from '../ui/DataTable.vue'
import StatusBadge from '../ui/StatusBadge.vue'
import StatCard from '../ui/StatCard.vue'
import EmptyState from '../ui/EmptyState.vue'
import Skeleton from '../ui/Skeleton.vue'
import Segmented from '../ui/Segmented.vue'
import Button from '../ui/Button.vue'
import LineChart from '../charts/LineChart.vue'
import ErrorBox from '../components/ErrorBox.vue'

const windowDays = ref('30')
const horizon = ref('30')
const resource = ref('all')
const data = useLoad(() => get<ForecastResponse>(`capacity/forecast?window_days=${windowDays.value}&warn_days=${horizon.value}&crit_days=${Math.min(7, Number(horizon.value))}`), 300000)
watch([windowDays, horizon], () => data.reload())
const rows = computed(() => (data.data.value?.items ?? []).filter((x) => resource.value === 'all' || x.resource === resource.value))
const key = (f: Forecast) => f.resource + ':' + f.scope_id
const sel = ref<Forecast | null>(null)
const series = ref<SeriesResponse | null>(null)
const serr = ref<ApiError | null>(null)
async function pick(f: Forecast) {
  sel.value = f; series.value = null; serr.value = null
  try { series.value = await get<SeriesResponse>(`capacity/series?resource=${f.resource}&id=${f.scope_id}&window_days=${windowDays.value}`) }
  catch (e) { serr.value = e as ApiError }
}
const tone = (s: Forecast['status']) => (s === 'critical' ? 'critical' : s === 'warning' ? 'warning' : s === 'ok' || s === 'not_growing' ? 'ok' : 'unknown')
const cols = [{ key: 'name', label: 'Resource' }, { key: 'resource', label: 'Kind' }, { key: 'endpoint', label: 'Cluster' }, { key: 'status', label: 'Outlook' },
  { key: 'forecast', label: 'Forecast' }, { key: 'usage', label: 'Now' }, { key: 'growth', label: 'Trend' }, { key: 'confidence', label: 'Fit' }]
const clusters = computed(() => [...new Map((data.data.value?.items ?? []).map((x) => [x.endpoint_id, x.endpoint])).entries()])
const alertMsg = ref<Record<string, string>>({})
const alertErr = ref<ApiError | null>(null)
async function addAlert(id: string, name: string) {
  alertErr.value = null
  try {
    const c = await post<PlanCreated>('plans', alertPlan(id, name, Number(horizon.value), Math.min(7, Number(horizon.value))))
    alertMsg.value = { ...alertMsg.value, [id]: c.status === 'approved' ? 'Forecast alert created.' : submittedApprovalText(c) }
  } catch (e) { alertErr.value = e as ApiError }
}
</script>
<template>
  <div class="page">
    <PageHeader title="Capacity" sub="Where storage, memory, CPU and disks are heading, and when they cross the line."
                help="Trends are least-squares lines through the hourly history the console already records (no extra polling of your clusters). A forecast needs at least 24 hours of history; a weak fit is shown as such.">
      <template #actions><Button size="sm" icon="refresh" :loading="data.loading.value" @click="data.reload()">Refresh</Button></template>
    </PageHeader>
    <ErrorBox :error="data.error.value" />
    <div class="cap-filters">
      <Segmented v-model="windowDays" label="History window" :options="[{ value: '7', label: '7 days' }, { value: '30', label: '30 days' }]" />
      <Segmented v-model="horizon" label="Warn horizon" :options="[{ value: '14', label: 'Warn 14 d' }, { value: '30', label: 'Warn 30 d' }, { value: '90', label: 'Warn 90 d' }]" />
      <Segmented v-model="resource" label="Kind" :options="[{ value: 'all', label: 'All' }, ...Object.entries(RESOURCE_LABELS).map(([value, label]) => ({ value, label }))]" />
    </div>
    <Skeleton v-if="!data.data.value && !data.error.value" />
    <template v-else-if="data.data.value">
      <div class="grid cols-2">
        <StatCard to="/capacity" label="Soon (7 days)" :value="data.data.value.summary.critical" :tone="data.data.value.summary.critical ? 'bad' : 'ok'" />
        <StatCard to="/capacity" label="Within the horizon" :value="data.data.value.summary.warning" :tone="data.data.value.summary.warning ? 'warn' : 'ok'" />
        <StatCard to="/capacity" label="Fine or not growing" :value="data.data.value.summary.ok + data.data.value.summary.not_growing" tone="ok" />
        <StatCard to="/capacity" label="Too little history" :value="data.data.value.summary.insufficient" />
      </div>
      <Card v-if="sel" :title="RESOURCE_LABELS[sel.resource] + ': ' + sel.name" data-testid="cap-detail">
        <p><StatusBadge :s="tone(sel.status)" :text="statusText(sel.status)" /> {{ forecastText(sel) }}.
          Now {{ amount(sel.current, sel.unit) }} of {{ amount(sel.capacity, sel.unit) }}<template v-if="sel.pct !== null"> ({{ sel.pct }} %)</template>, trend {{ growthText(sel) }},
          fit r² {{ sel.r2 ?? '-' }} ({{ sel.confidence }}), {{ sel.samples }} samples over {{ sel.history_hours }} h.</p>
        <p v-if="sel.recommendation" class="cap-rec" role="note">{{ sel.recommendation }} <a v-if="sel.deployment" :href="'#/deployments/' + sel.deployment">Open deployment</a></p>
        <ErrorBox :error="serr" />
        <LineChart v-if="series" :series="chartSeries(series)" :range-ms="Number(windowDays) * 86400000" :fmt="(v: number) => amount(v, sel!.unit)"
                   :y-max="sel.capacity ?? undefined" />
      </Card>
      <Card flush>
        <EmptyState v-if="!rows.length" compact icon="activity" title="Nothing to forecast yet"
                    text="Forecasts appear once a connected cluster has recorded metrics for a day." />
        <DataTable v-else :cols="cols" :rows="rows" :row-key="key" :selected="sel ? key(sel) : undefined" dense>
          <template #cell-name="{ row }"><button type="button" class="cap-link" @click="pick(row)">{{ row.name }}</button><span v-if="row.node && row.resource !== 'storage' && !row.resource.startsWith('node_')" class="muted small"> on {{ row.node }}</span></template>
          <template #cell-resource="{ row }">{{ RESOURCE_LABELS[row.resource as keyof typeof RESOURCE_LABELS] }}</template>
          <template #cell-status="{ row }"><StatusBadge :s="tone(row.status)" :text="statusText(row.status)" /></template>
          <template #cell-forecast="{ row }"><span class="small">{{ forecastText(row) }}</span></template>
          <template #cell-usage="{ row }">{{ row.pct !== null ? row.pct + ' %' : amount(row.current, row.unit) }}</template>
          <template #cell-growth="{ row }">{{ growthText(row) }}</template>
          <template #cell-confidence="{ row }">{{ row.confidence }}</template>
        </DataTable>
      </Card>
      <Card v-if="hasRole('operator') && clusters.length" title="Forecast alerts" hint="An alert rule per cluster that raises an incident when a forecast enters the horizon (checked hourly, from recorded history).">
        <ErrorBox :error="alertErr" />
        <ul class="cap-alerts">
          <li v-for="[id, name] in clusters" :key="id">{{ name }} <Button size="sm" @click="addAlert(id, name)">Add forecast alert</Button>
            <span v-if="alertMsg[id]" class="small muted" role="status"> {{ alertMsg[id] }}</span></li>
        </ul>
      </Card>
    </template>
  </div>
</template>
<style scoped>
.cap-filters { display: flex; gap: 12px; flex-wrap: wrap; margin-bottom: 12px }
.cap-rec { padding: 8px 10px; border-left: 3px solid var(--warn, #c80) }
.cap-link { background: none; border: 0; padding: 0; color: var(--accent, #36c); cursor: pointer; font: inherit; text-decoration: underline }
.cap-alerts { list-style: none; padding: 0; display: flex; flex-direction: column; gap: 6px }
</style>
