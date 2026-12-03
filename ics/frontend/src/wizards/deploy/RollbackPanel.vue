<script setup lang="ts">
// Revision history of one deployment with "Roll back to revision N" for the one revision the server says is eligible (deployment.rollback).
// Shows the per-VM plan from the read-only preview first; the rollback is a high-risk plan in the normal approval flow.
import { computed, onMounted, ref } from 'vue'
import { Banner, fmtDuration } from '../kit'
import '../kit/kit.css'
import '../../views/providers/providers.css'
import RunPanel from '../../views/providers/RunPanel.vue'
import { useRun } from '../../views/providers/run'
import { fmtTime, hasRole } from '../../store'
import { buttonLabel, canRollBack, rollbackApi, rollbackParams, vmRows, type RollbackPreview } from './rollback'
type Row = Record<string, unknown>
const props = defineProps<{ slug: string; revisions: Row[] }>()
const emit = defineEmits<{ (e: 'done'): void }>()
const p = ref<RollbackPreview | null>(null)
const error = ref('')
const open = ref(false)
const confirm = ref(false)
const run = useRun()
const rows = computed(() => vmRows(p.value))
const revs = computed(() => [...props.revisions].reverse())
async function load() {
  error.value = ''
  try { p.value = await rollbackApi.preview(props.slug) } catch (e) { p.value = null; error.value = e instanceof Error ? e.message : String(e) }
}
onMounted(load)
async function submit() {
  if (!p.value || !canRollBack(p.value) || !confirm.value) return
  const j = await run.start('deployment.rollback', rollbackParams(p.value))
  if (j) { emit('done'); void load() }
}
const s = (v: unknown) => (v === undefined || v === null || v === '' ? '-' : String(v))
</script>

<template>
  <section class="wz dw-rollback wz-card" aria-labelledby="rb-h" data-testid="deployment-revisions">
    <h2 id="rb-h">Revisions</h2>
    <p class="muted small">Every applied change is a revision. The change applied last can be undone by restoring the snapshots taken right before it.</p>
    <div class="wz-table-wrap"><table>
      <thead><tr><th>Revision</th><th>Kind</th><th>Status</th><th>Applied</th><th></th></tr></thead>
      <tbody><tr v-for="r in revs" :key="s(r.revision) + s(r.plan_hash)">
        <td>{{ s(r.revision) }}</td><td>{{ s(r.kind) }}</td><td>{{ s(r.status) }}</td><td>{{ r.applied_at ? fmtTime(String(r.applied_at)) : '-' }}</td>
        <td><button v-if="hasRole('admin') && canRollBack(p) && p?.target_revision === r.revision" type="button" class="wz-btn" data-testid="rollback-open"
                    @click="open = true">{{ buttonLabel(p) }}</button></td>
      </tr></tbody>
    </table></div>
    <p v-if="p && !p.eligible && p.reason" class="small muted" data-testid="rollback-reason">Rollback not available: {{ p.reason }}</p>
    <Banner v-if="error" kind="bad" title="Could not check rollback">{{ error }}</Banner>
    <template v-if="open && p && canRollBack(p)">
      <h3>{{ buttonLabel(p) }} (from revision {{ p.current_revision }})</h3>
      <p class="small">The VMs are restored one after the other. Each first gets a fresh safety snapshot, then its pre-change snapshot is restored, it is
        started again, and its health checks must pass before the next VM starts. If a VM fails, the rollback stops there.</p>
      <div class="wz-table-wrap"><table>
        <thead><tr><th>VM</th><th>Snapshot restored</th><th>Taken</th><th>Downtime</th><th>Health checks</th></tr></thead>
        <tbody><tr v-for="x in rows" :key="x.name"><td class="mono">{{ x.name }}</td><td class="mono">{{ x.snapshot }}</td><td>{{ fmtTime(x.taken) }}</td>
          <td>{{ fmtDuration(x.downtime) }}</td><td>{{ x.checks }}</td></tr></tbody>
      </table></div>
      <p v-if="p.kept_agent_only?.length" class="muted">Not rolled back (only their node agent was updated): {{ p.kept_agent_only.join(', ') }}.</p>
      <Banner kind="warn" title="Data written since the snapshot is lost">{{ p.data_loss }} Expected downtime in total: {{ fmtDuration(p.downtime_seconds ?? 0) }}.</Banner>
      <label class="wz-choice mt"><input v-model="confirm" type="checkbox" data-testid="rollback-confirm" /> <span>I understand that changes made on these VMs since the snapshot are lost.</span></label>
      <div class="wz-row mt">
        <button type="button" class="wz-btn primary" data-testid="rollback-submit" :disabled="!confirm || run.busy.value || !!run.created.value" @click="submit">Submit rollback for approval</button>
        <button type="button" class="wz-btn" :disabled="run.busy.value" @click="open = false; confirm = false">Cancel</button>
      </div>
      <RunPanel v-if="run.created.value || run.error.value" :run="run" what="Deployment rollback" />
    </template>
  </section>
</template>

<style>
.dw-rollback { max-width: none; margin: 0; width: 100%; }
</style>
