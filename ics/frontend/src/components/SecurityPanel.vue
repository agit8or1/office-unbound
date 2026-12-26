<script setup lang="ts">
// Security (roadmap P2.21, owner brief 2026-12-22): PHP security compliance of this deployment's nodes against the reviewed baseline
// (blueprints/catalog/security/php.yaml). Checking is read-only on the node; applying the update is the ordinary approved in-place change to
// the current catalog (or a rollout across patch rings), with its snapshot, maintenance window and the security step that fails the job
// when PHP is still vulnerable afterwards. Nothing here gives package or shell access to a node.
import { computed, ref } from 'vue'
import { get, post, type ApiError } from '../api'
import { useLoad, hasRole } from '../store'
import { ago } from '../format'
import Card from '../ui/Card.vue'
import Button from '../ui/Button.vue'
import StatusBadge from '../ui/StatusBadge.vue'
import ErrorBox from './ErrorBox.vue'
import RunPanel from '../views/providers/RunPanel.vue'
import { useRun } from '../views/providers/run'
import { actions, applyParams, secBadge, secLabel, type SecRemediation, type SecStatusResponse } from '../security'

const props = defineProps<{ slug: string }>()
const enc = encodeURIComponent(props.slug)
const err = ref<ApiError | null>(null)
const st = useLoad(async () => { try { return await get<SecStatusResponse>(`deployments/${enc}/security`) } catch (e) { err.value = e as ApiError; return null } }, 60000)
const nodes = computed(() => st.data.value?.nodes ?? [])
const shown = computed(() => nodes.value.filter((n) => n.applies))
const others = computed(() => nodes.value.filter((n) => !n.applies))
const checking = ref(false)
const open = ref<string | null>(null)
async function checkNow() {
  checking.value = true; err.value = null
  try { await post(`deployments/${enc}/security/check`); await st.reload() } catch (e) { err.value = e as ApiError } finally { checking.value = false }
}
const rem = ref<SecRemediation | null>(null)
const previewing = ref(false)
const override = ref(false)
async function preview() {
  previewing.value = true; err.value = null
  try { rem.value = await get<SecRemediation>(`deployments/${enc}/security/remediation`) } catch (e) { err.value = e as ApiError; rem.value = null } finally { previewing.value = false }
}
const run = useRun()
const params = computed(() => (rem.value ? applyParams(rem.value, override.value) : null))
async function apply() {
  if (!params.value) return
  await run.start('deployment.change', params.value)
  await st.reload()
}
</script>
<template>
  <Card title="Security" hint="PHP security of the groupware nodes (webmail, ActiveSync, calendar and contacts), checked daily against the reviewed advisories" flush data-testid="security-panel">
    <ErrorBox :error="err" />
    <div class="pad sec-head">
      <StatusBadge v-if="st.data.value" :s="secBadge(st.data.value.status)" :text="secLabel(st.data.value.status)" data-testid="sec-overall" />
      <span v-if="st.data.value" class="muted small">Baseline reviewed {{ st.data.value.baseline.reviewed }} ·
        <template v-for="(a, i) in st.data.value.baseline.advisories" :key="a.id"><a :href="a.url" target="_blank" rel="noopener noreferrer">{{ a.id }}</a><span v-if="i < st.data.value.baseline.advisories.length - 1">, </span></template>
        <span v-if="st.data.value.patch_ring !== null"> · patch ring {{ st.data.value.patch_ring }}</span></span>
      <span class="grow" />
      <Button v-if="hasRole('operator')" size="sm" variant="secondary" :loading="checking" data-testid="sec-check" @click="checkNow">Check security now</Button>
      <Button v-if="hasRole('operator')" size="sm" variant="secondary" :loading="previewing" data-testid="sec-preview" @click="preview">Preview remediation</Button>
    </div>
    <p v-if="st.data.value && !shown.length" class="muted small pad" data-testid="sec-none">No node of this deployment runs PHP.</p>
    <div v-if="shown.length" class="tablewrap">
      <table class="dense sectable">
        <thead><tr><th>Node</th><th>Status</th><th>OS · PHP</th><th>Installed</th><th>Required</th><th>Available</th><th>Last check</th><th>Last remediation</th></tr></thead>
        <tbody>
          <template v-for="n in shown" :key="n.vm">
            <tr :data-testid="`sec-row-${n.vm}`" class="clickable" @click="open = open === n.vm ? null : n.vm">
              <td class="mono">{{ n.vm }}<div class="muted small">{{ n.components.join(', ') }}</div></td>
              <td><StatusBadge :s="secBadge(n.status)" :text="secLabel(n.status)" /><div v-if="n.result?.pending_restart" class="small bad">restart pending</div></td>
              <td class="small">{{ n.result?.os ?? '-' }}<br>{{ n.result?.branch ? 'PHP ' + n.result.branch : '' }}</td>
              <td class="mono small">{{ n.result?.installed ?? '-' }}</td>
              <td class="mono small">{{ n.result?.required ?? '-' }}</td>
              <td class="mono small">{{ n.result?.available ?? 'none newer' }}</td>
              <td class="small">{{ n.last_checked ? ago(n.last_checked) : 'never' }}</td>
              <td class="small">{{ n.last_remediation ? n.last_remediation.status + (n.last_remediation.at ? ' · ' + ago(n.last_remediation.at) : '') : '-' }}</td>
            </tr>
            <tr v-if="open === n.vm" class="detail"><td colspan="8">
              <p v-if="!n.capable" class="small">This node's agent cannot report yet: it needs node agent 0.10.34 or later (the next deployment upgrade installs it).</p>
              <ul v-if="n.result?.issues.length" class="small issues">
                <li v-for="(i, k) in n.result.issues" :key="k"><StatusBadge :s="secBadge(i.severity)" :text="i.severity === 'na' ? 'N/A' : i.severity.toUpperCase()" /> {{ i.message }}</li>
              </ul>
              <p v-if="actions(n.result).length" class="small"><strong>Recommended:</strong> {{ actions(n.result).join(' ') }}</p>
              <p v-if="n.result?.cves.length" class="small">Fixes {{ n.result.cves.length }} CVEs: <span class="mono">{{ n.result.cves.join(', ') }}</span></p>
              <p v-if="n.result?.mapi" class="small">php-mapi {{ n.result.mapi.installed }}: {{ n.result.mapi.compatible ? 'compatible with this PHP' : 'NOT compatible with this PHP' }}</p>
              <p class="small"><strong>History</strong></p>
              <ul class="small hist"><li v-for="(h, k) in n.history" :key="k">{{ ago(h.at) }} · {{ h.message }}</li><li v-if="!n.history.length">No checks yet.</li></ul>
            </td></tr>
          </template>
        </tbody>
      </table>
    </div>
    <p v-if="others.length" class="muted small pad">N/A (PHP not required): {{ others.map((n) => n.vm).join(', ') }}</p>
    <div v-if="rem" class="pad" data-testid="sec-remediation">
      <p class="small"><strong>Remediation:</strong> the in-place change to the current reviewed catalog. Each node is snapshotted first; PHP-FPM
        restarts (about {{ rem.downtime_seconds ?? 0 }} s of webmail/ActiveSync/DAV downtime, mail delivery keeps running); the job fails and a rollout stops if PHP is still vulnerable afterwards.</p>
      <ul class="small"><li v-for="x in rem.nodes" :key="x.vm">{{ x.vm }}: {{ x.packages.length ? x.packages.join(', ') + ' to ' + (x.available ?? x.required) : 'no package below the floor' }}</li></ul>
      <p v-if="!rem.executable" class="muted small" data-testid="sec-nothing">{{ rem.reason }}</p>
      <template v-else>
        <ul class="small mono"><li v-for="s in rem.steps" :key="s.key">{{ s.key }}{{ s.disruptive ? ' (disruptive)' : '' }}</li></ul>
        <label v-if="rem.requires_maintenance" class="small"><input v-model="override" type="checkbox"> Apply outside a maintenance window (the plan becomes high risk and needs approval)</label>
        <p class="small">To schedule it in a maintenance window or across patch rings, create a rollout on the <router-link to="/rollouts">Rollouts</router-link> page.</p>
        <Button v-if="hasRole('operator')" size="sm" :disabled="!params" :loading="run.busy.value" data-testid="sec-apply" @click="apply">Request approval to apply now</Button>
        <RunPanel v-if="run.created.value" :run="run" what="PHP security update" />
      </template>
    </div>
  </Card>
</template>
<style scoped>
.pad { padding: 4px 16px 12px; }
.sec-head { display: flex; flex-wrap: wrap; gap: 8px 12px; align-items: center; }
.grow { flex: 1; }
.tablewrap { overflow-x: auto; }
table.sectable { width: 100%; min-width: 760px; }
tr.clickable { cursor: pointer; }
tr.detail td { background: var(--surface-2, transparent); }
.issues, .hist { margin: 4px 0; padding-left: 18px; }
.bad { color: var(--bad, #b42318); }
</style>
