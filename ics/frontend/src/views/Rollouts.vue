<script setup lang="ts">
// Patch rings and staged rollouts (roadmap P5.1). Everything here is a typed plan: patch_ring.set, rollout.create / pause / resume / abort.
// The rollout starts each ring's deployment.change plans itself; they show up in Jobs and, when they need a decision, in Approvals.
import { computed, reactive, ref, watch } from 'vue'
import { ApiError, get, post, type PlanCreated } from '../api'
import { fmtTime, hasRole, route, useLoad } from '../store'
import { submittedApprovalText } from '../approvals'
import { RING_HELP, RING_LABELS, byRing, changesText, controls, createParams, formProblem, ringLabel, stateLine, targetText,
  type RingDeployment, type RolloutDetail, type RolloutForm, type RolloutPreview, type RolloutSummary } from '../rollouts'
import PageHeader from '../ui/PageHeader.vue'
import Card from '../ui/Card.vue'
import DataTable from '../ui/DataTable.vue'
import StatusBadge from '../ui/StatusBadge.vue'
import EmptyState from '../ui/EmptyState.vue'
import Skeleton from '../ui/Skeleton.vue'
import Button from '../ui/Button.vue'
import Drawer from '../ui/Drawer.vue'
import Field from '../ui/Field.vue'
import ErrorBox from '../components/ErrorBox.vue'

const rings = useLoad(() => get<{ deployments: RingDeployment[] }>('patch-rings'), 60000)
const list = useLoad(() => get<RolloutSummary[]>('rollouts'), 15000)
const selId = computed(() => (route.value.page === 'rollouts' && route.value.arg ? route.value.arg.split('/')[0] : null))
const detail = useLoad(() => (selId.value ? get<RolloutDetail>(`rollouts/${selId.value}`) : Promise.resolve(null)), 10000)
watch(selId, () => detail.reload())

const isAdmin = computed(() => hasRole('admin'))
const isOperator = computed(() => hasRole('operator'))

// ---- ring assignment ----
const ringBusy = ref<string | null>(null)
const ringMsg = ref<{ slug: string; text: string; plan?: string } | null>(null)
const ringErr = ref<ApiError | null>(null)
async function setRing(d: RingDeployment, ring: number) {
  ringBusy.value = d.slug; ringErr.value = null; ringMsg.value = null
  try {
    const c = await post<PlanCreated>('plans', { action: 'patch_ring.set', params: { deployment_id: d.slug, ring } })
    ringMsg.value = { slug: d.slug, text: c.status === 'approved' ? `Moving ${d.slug} to the ${ringLabel(ring).toLowerCase()} ring.` : submittedApprovalText(c), plan: c.plan_id }
    setTimeout(() => rings.reload(), 2500)
  } catch (e) { ringErr.value = e as ApiError } finally { ringBusy.value = null }
}
const ringCols = [{ key: 'slug', label: 'Deployment' }, { key: 'status', label: 'State' }, { key: 'patch_ring', label: 'Patch ring' }, { key: 'current_revision', label: 'Revision', num: true }]

// ---- new rollout ----
const open = ref(false)
const form = reactive<RolloutForm>({ name: '', soakMinutes: 60, healthMinutes: 30, maxParallel: 1, override: false })
const change = reactive({ kind: 'release' as 'release' | 'component', component: '', enabled: true })
const pv = ref<RolloutPreview | null>(null)
const pvBusy = ref(false)
const err = ref<ApiError | null>(null)
const created = ref<PlanCreated | null>(null)
const changes = computed<Record<string, unknown>>(() => (change.kind === 'component' && change.component.trim() ? { optional: { [change.component.trim()]: change.enabled } } : {}))
function startNew() { open.value = true; pv.value = null; created.value = null; err.value = null; form.name = '' }
async function doPreview() {
  pvBusy.value = true; err.value = null; pv.value = null
  try { pv.value = await post<RolloutPreview>('rollouts/preview', { changes: changes.value, ...(form.override ? { maintenance: 'override' } : {}) }) }
  catch (e) { err.value = e as ApiError } finally { pvBusy.value = false }
}
watch([changes, () => form.override], () => { pv.value = null })
const problem = computed(() => formProblem(pv.value, form))
const subBusy = ref(false)
async function submit() {
  if (!pv.value || problem.value) return
  subBusy.value = true; err.value = null
  try { created.value = await post<PlanCreated>('plans', { action: 'rollout.create', params: createParams(pv.value, form) }); list.reload() }
  catch (e) { err.value = e as ApiError } finally { subBusy.value = false }
}
async function approveOwn() {
  if (!created.value) return
  try { await post(`plans/${created.value.plan_id}/approve`); created.value = { ...created.value, status: 'approved' }; setTimeout(() => list.reload(), 2000) }
  catch (e) { err.value = e as ApiError }
}

// ---- controls ----
const ctlBusy = ref(false)
const ctlErr = ref<ApiError | null>(null)
const ctlMsg = ref('')
const CTL_TEXT = { pause: 'Pause', resume: 'Resume', abort: 'Abort' } as const
async function control(kind: 'pause' | 'resume' | 'abort') {
  if (!detail.data.value) return
  ctlBusy.value = true; ctlErr.value = null; ctlMsg.value = ''
  try {
    const c = await post<PlanCreated>('plans', { action: `rollout.${kind}`, params: { rollout_id: detail.data.value.id } })
    ctlMsg.value = c.status === 'approved' ? `${CTL_TEXT[kind]} requested; it takes effect within seconds.` : `${CTL_TEXT[kind]} is a decision: ${submittedApprovalText(c)}`
    setTimeout(() => { detail.reload(); list.reload() }, 2500)
  } catch (e) { ctlErr.value = e as ApiError } finally { ctlBusy.value = false }
}
const listCols = [{ key: 'name', label: 'Rollout' }, { key: 'status', label: 'State' }, { key: 'progress', label: 'Progress' }, { key: 'created_at', label: 'Started' }, { key: 'created_by_name', label: 'By' }]
const tCols = [{ key: 'slug', label: 'Deployment' }, { key: 'ring', label: 'Ring' }, { key: 'status', label: 'State' }, { key: 'message', label: 'Details' }, { key: 'links', label: '' }]
</script>
<template>
  <div class="page">
    <PageHeader title="Rollouts" sub="Patch rings and staged updates across deployments: canary first, then the next ring once it is healthy."
                help="A rollout applies one in-place change to every selected deployment, ring by ring. Each deployment's change is a normal plan and job; it is approved by the rollout's approval only when it is exactly the change that was approved. A failed change or health check halts the rollout.">
      <template #actions>
        <Button size="sm" icon="refresh" :loading="list.loading.value" @click="list.reload(); rings.reload()">Refresh</Button>
        <Button v-if="isAdmin" size="sm" variant="primary" icon="plus" data-testid="new-rollout" @click="startNew">New rollout</Button>
      </template>
    </PageHeader>
    <ErrorBox :error="list.error.value" />

    <Card v-if="selId" :title="detail.data.value ? 'Rollout: ' + detail.data.value.name : 'Rollout'" data-testid="rollout-detail">
      <ErrorBox :error="detail.error.value" />
      <Skeleton v-if="!detail.data.value && !detail.error.value" />
      <template v-else-if="detail.data.value">
        <p><StatusBadge :s="detail.data.value.status" /> {{ stateLine({ ...detail.data.value, done: detail.data.value.rings.reduce((a, r) => a + r.done, 0), total: detail.data.value.targets.length }) }}</p>
        <p class="muted small">Change: {{ changesText(detail.data.value.changes) }}. Soak {{ Math.round(detail.data.value.soak_seconds / 60) }} min per ring, health timeout
          {{ Math.round(detail.data.value.health_timeout_seconds / 60) }} min, {{ detail.data.value.max_parallel }} at a time, {{ detail.data.value.risk }} risk.</p>
        <ul class="ro-rings">
          <li v-for="g in detail.data.value.rings" :key="g.ring" :class="{ cur: g.ring === detail.data.value.current_ring }">
            <b>{{ ringLabel(g.ring) }}</b> {{ g.done }}/{{ g.total }}<span v-if="g.failed" class="badge bad">{{ g.failed }} failed</span>
          </li>
        </ul>
        <DataTable :cols="tCols" :rows="detail.data.value.targets" :row-key="(t) => t.slug" dense>
          <template #cell-ring="{ row }">{{ ringLabel(row.ring) }}</template>
          <template #cell-status="{ row }"><StatusBadge :s="row.status" :text="targetText(row.status)" /></template>
          <template #cell-message="{ row }"><span class="small">{{ row.message ?? '' }}</span></template>
          <template #cell-links="{ row }">
            <a v-if="row.plan_id" :href="'#/plans/' + row.plan_id">Plan</a><template v-if="row.job_id"> · <a :href="'#/jobs/' + row.job_id">Job</a></template>
          </template>
        </DataTable>
        <div v-if="isAdmin && controls(detail.data.value.status).length" class="row-actions">
          <Button v-for="c in controls(detail.data.value.status)" :key="c" size="sm" :variant="c === 'abort' ? 'danger' : 'secondary'" :loading="ctlBusy"
                  :data-testid="'ctl-' + c" @click="control(c)">{{ CTL_TEXT[c] }}</Button>
        </div>
        <p v-if="ctlMsg" class="muted small" role="status">{{ ctlMsg }}</p>
        <ErrorBox :error="ctlErr" />
      </template>
    </Card>

    <Card title="Rollouts" flush>
      <Skeleton v-if="!list.data.value && !list.error.value" />
      <EmptyState v-else-if="list.data.value && !list.data.value.length" compact icon="refresh" title="No rollouts yet"
                  text="Start one to update your deployments ring by ring after an Office Unbound update." />
      <DataTable v-else-if="list.data.value" :cols="listCols" :rows="list.data.value" :row-key="(r) => r.id" :href="(r) => '/rollouts/' + r.id" :selected="selId ?? undefined">
        <template #cell-status="{ row }"><StatusBadge :s="row.status" /></template>
        <template #cell-progress="{ row }"><span class="small">{{ stateLine(row) }}</span></template>
        <template #cell-created_at="{ row }">{{ fmtTime(row.created_at) }}</template>
      </DataTable>
    </Card>

    <Card title="Patch rings" hint="Lower rings are updated first. New deployments start in the broad ring." data-testid="rings">
      <ul class="muted small ro-help"><li v-for="(t, r) in RING_HELP" :key="r"><b>{{ RING_LABELS[Number(r)] }}:</b> {{ t }}</li></ul>
      <ErrorBox :error="rings.error.value || ringErr" />
      <p v-if="ringMsg" class="small" role="status">{{ ringMsg.text }} <a v-if="ringMsg.plan" :href="'#/plans/' + ringMsg.plan">Plan</a></p>
      <EmptyState v-if="rings.data.value && !rings.data.value.deployments.length" compact title="No deployments" />
      <DataTable v-else-if="rings.data.value" :cols="ringCols" :rows="rings.data.value.deployments" :row-key="(d) => d.slug" dense>
        <template #cell-status="{ row }"><StatusBadge :s="row.status" /></template>
        <template #cell-patch_ring="{ row }">
          <select v-if="isOperator" :value="row.patch_ring" :disabled="ringBusy === row.slug" :aria-label="'Patch ring of ' + row.slug"
                  @change="setRing(row, Number(($event.target as HTMLSelectElement).value))">
            <option v-for="r in [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]" :key="r" :value="r">{{ ringLabel(r) }}</option>
          </select>
          <template v-else>{{ ringLabel(row.patch_ring) }}</template>
        </template>
      </DataTable>
    </Card>

    <Drawer v-if="open" title="New rollout" @close="open = false">
      <div class="ro-form">
        <Field label="Name" for="ro-name"><input id="ro-name" v-model="form.name" maxlength="80" placeholder="e.g. December update" /></Field>
        <Field label="Change" help="The same change is planned for every deployment. 'Current release' brings each one to the app versions, configuration and node agents this console ships.">
          <select v-model="change.kind" aria-label="Change"><option value="release">Current release</option><option value="component">Turn an optional component on or off</option></select>
        </Field>
        <template v-if="change.kind === 'component'">
          <Field label="Component" for="ro-comp"><input id="ro-comp" v-model="change.component" placeholder="e.g. office" /></Field>
          <label class="chk"><input v-model="change.enabled" type="checkbox" /> Enabled</label>
        </template>
        <label class="chk"><input v-model="form.override" type="checkbox" /> Allow disruptive steps (maintenance override, high risk)</label>
        <Button :loading="pvBusy" data-testid="ro-preview" @click="doPreview">Preview</Button>
        <ErrorBox :error="err" />
        <template v-if="pv">
          <p class="small"><b>{{ pv.targets.length }}</b> deployment(s) change, {{ pv.unchanged.length }} already up to date, {{ pv.blocked.length }} cannot be included. Risk: {{ pv.risk }}.</p>
          <div v-for="g in byRing(pv.targets)" :key="g.ring" class="ro-ring">
            <h3>{{ g.label }} ring</h3>
            <ul class="small"><li v-for="t in g.rows" :key="t.deployment_id"><b>{{ t.deployment_id }}</b>: +{{ t.summary.added }} ~{{ t.summary.changed }} -{{ t.summary.removed }},
              {{ t.steps }} steps<span v-if="t.downtime_seconds">, about {{ Math.ceil(t.downtime_seconds / 60) }} min downtime</span><span v-if="t.needs_maintenance" class="badge warn">disruptive</span></li></ul>
          </div>
          <ul v-if="pv.blocked.length" class="small"><li v-for="b in pv.blocked" :key="b.deployment_id">{{ b.deployment_id }}: {{ b.reason }}</li></ul>
          <Field label="Soak time per ring (minutes)" for="ro-soak"><input id="ro-soak" v-model.number="form.soakMinutes" type="number" min="0" max="10080" /></Field>
          <Field label="Health timeout (minutes)" for="ro-ht"><input id="ro-ht" v-model.number="form.healthMinutes" type="number" min="1" max="1440" /></Field>
          <Field label="Deployments changed at the same time" for="ro-par"><input id="ro-par" v-model.number="form.maxParallel" type="number" min="1" max="20" /></Field>
          <p v-if="problem" class="muted small" role="status">{{ problem }}</p>
          <Button variant="primary" :disabled="!!problem || !!created" :loading="subBusy" data-testid="ro-submit" @click="submit">Propose rollout</Button>
        </template>
        <template v-if="created">
          <p class="small" role="status">Rollout proposed. {{ submittedApprovalText(created) || 'Approved.' }} <a :href="'#/plans/' + created.plan_id">Open in Approvals</a></p>
          <Button v-if="created.self_approval && created.status === 'pending_approval'" variant="primary" @click="approveOwn">Approve and start</Button>
        </template>
      </div>
    </Drawer>
  </div>
</template>
<style scoped>
.ro-rings { display: flex; gap: 16px; list-style: none; padding: 0; flex-wrap: wrap }
.ro-rings li { padding: 4px 8px; border-radius: 6px; border: 1px solid var(--border, #ccc) }
.ro-rings li.cur { border-color: var(--accent, #36c) }
.ro-help { margin: 0 0 8px; padding-left: 18px }
.ro-form { display: flex; flex-direction: column; gap: 10px; padding: 12px 16px }
.ro-ring h3 { margin: 6px 0 2px; font-size: 14px }
.row-actions { display: flex; gap: 8px; margin-top: 10px }
.chk { display: flex; gap: 6px; align-items: center }
</style>
