<script setup lang="ts">
// ADR-0021 §2a: the DNS checker for one deployment's domain. Read-only; names come from the deployment's plan on the server.
import { computed, ref } from 'vue'
import Button from '../../ui/Button.vue'
import StatusBadge from '../../ui/StatusBadge.vue'
import ErrorBox from '../../components/ErrorBox.vue'
import { ApiError } from '../../api'
import { DNS_GROUPS, dnsClip, dnsLong, dnsTone, dnsZoneText, tenantsApi, type DnsResult } from './tenants'

// tenant: the tenant page's checker; without it (deployment page) the deployment's own endpoint answers
const props = defineProps<{ tenant?: string; deployment: string; domain: string | null }>()
const res = ref<DnsResult | null>(null)
const err = ref<ApiError | null>(null)
const busy = ref(false)
const copied = ref('')
async function run(refresh: boolean) {
  busy.value = true
  try { res.value = props.tenant ? await tenantsApi.dns(props.tenant, props.deployment, refresh) : await tenantsApi.deploymentDns(props.deployment, refresh); err.value = null }
  catch (e) { err.value = e instanceof ApiError ? e : new ApiError(0, String(e)) }
  finally { busy.value = false }
}
const groups = computed(() => DNS_GROUPS.map((g) => ({ g, rows: (res.value?.rows ?? []).filter((r) => r.group === g) })).filter((x) => x.rows.length))
const needsWork = computed(() => (res.value?.rows ?? []).filter((r) => r.required && (r.status === 'missing' || r.status === 'differs')).length)
async function copy(t: string) {
  try { await navigator.clipboard.writeText(t); copied.value = t; setTimeout(() => { if (copied.value === t) copied.value = '' }, 2000) } catch { /* no clipboard: the value stays selectable */ }
}
const zone = computed(() => dnsZoneText(res.value?.rows ?? []))
const when = (s: string | null) => (s ? new Date(s).toLocaleString() : '')
</script>
<template>
  <div class="dnscheck">
    <div class="row between">
      <p class="muted small">Checks every record <strong class="mono">{{ domain ?? res?.domain ?? "the domain" }}</strong> needs for this deployment, from this server.</p>
      <div class="row">
        <Button size="sm" :loading="busy" data-testid="dns-check" @click="run(!!res)">{{ res ? 'Check again' : 'Check DNS' }}</Button>
      </div>
    </div>
    <ErrorBox :error="err" />
    <p v-if="res && !res.available" class="muted" role="status">{{ res.reason }}</p>
    <template v-if="res && res.available">
      <p class="small" role="status">
        <span v-if="needsWork">{{ needsWork }} required {{ needsWork === 1 ? 'record needs' : 'records need' }} attention.</span>
        <span v-else>Every required record is in place.</span>
        <span class="muted"> Checked {{ when(res.checked_at) }}{{ res.cached ? ' (kept from the last check)' : '' }}.</span>
      </p>
      <details v-if="zone" class="allrecs" data-testid="dns-all" open>
        <summary class="small"><strong>Add these records at your DNS provider</strong> (all at once; most providers accept this zone-file form in their import box)</summary>
        <pre class="mono small">{{ zone }}</pre>
        <Button size="sm" variant="secondary" data-testid="dns-copy-all" @click="copy(zone)">{{ copied === zone ? 'Copied' : 'Copy all' }}</Button>
      </details>
      <section v-for="x in groups" :key="x.g" class="dnsgroup">
        <h3>{{ x.g }}</h3>
        <div class="tablewrap" tabindex="0" role="region" :aria-label="x.g + ' records'">
          <table class="dense dnstable">
            <colgroup><col class="c-rec"><col class="c-type"><col class="c-exp"><col class="c-found"><col class="c-status"></colgroup>
            <thead><tr><th scope="col">Record</th><th scope="col">Type</th><th scope="col">Should be</th><th scope="col">Found</th><th scope="col">Status</th></tr></thead>
            <tbody>
              <tr v-for="r in x.rows" :key="r.type + r.name">
                <th scope="row"><span class="mono">{{ r.name }}</span><div class="muted small">{{ r.why }}</div></th>
                <td class="type mono" data-label="Type">{{ r.type }}</td>
                <td data-label="Should be"><div class="val">
                  <span class="mono" :title="dnsLong(r.expected) ? r.expected : undefined">{{ dnsClip(r.expected) }}</span>
                  <button v-if="r.status !== 'ok' && r.status !== 'not_available' && r.expected !== '-'" type="button" class="linkbtn small"
                          :aria-label="'Copy the value for ' + r.name" @click="copy(r.expected)">{{ copied === r.expected ? 'Copied' : 'Copy' }}</button>
                  <details v-if="dnsLong(r.expected)" class="full"><summary class="small">Show all {{ r.expected.length }} characters</summary>
                    <code class="mono">{{ r.expected }}</code></details>
                </div></td>
                <td data-label="Found"><div class="val">
                  <template v-if="r.found.length">
                    <template v-for="(f, i) in r.found" :key="i">
                      <span class="mono" :title="dnsLong(f) ? f : undefined">{{ dnsClip(f) }}</span>
                      <details v-if="dnsLong(f)" class="full"><summary class="small">Show all {{ f.length }} characters</summary><code class="mono">{{ f }}</code></details>
                    </template>
                  </template>
                  <span v-else class="muted">Nothing</span>
                  <div v-if="r.how" class="muted small">{{ r.how }}</div>
                </div></td>
                <td data-label="Status"><StatusBadge :s="dnsTone(r).s" :text="dnsTone(r).text" /></td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>
      <p v-if="res.note" class="muted small">{{ res.note }}</p>
    </template>
  </div>
</template>
<style scoped>
.between { justify-content: space-between; flex-wrap: wrap; gap: 8px; }
.allrecs pre { white-space: pre-wrap; overflow-wrap: anywhere; padding: 8px; border-radius: 6px; background: var(--surface-2, rgba(127,127,127,.08)); }
.dnsgroup h3 { font-size: 14px; font-weight: 600; margin: 16px 0 6px; }
/* fixed columns: a long value can never squeeze its neighbours or push Found and Status out of view */
.dnstable { table-layout: fixed; width: 100%; }
.dnstable .c-rec { width: 30%; }
.dnstable .c-type { width: 76px; }
.dnstable .c-exp { width: 26%; }
.dnstable .c-found { width: auto; }
.dnstable .c-status { width: 168px; }
.dnstable th, .dnstable td { white-space: normal; overflow-wrap: anywhere; vertical-align: top; }
.dnstable th[scope="row"] { font-weight: 400; }
.dnstable .mono { overflow-wrap: anywhere; }
.dnstable td.type { white-space: nowrap; overflow-wrap: normal; }
.val { display: flex; flex-direction: column; align-items: flex-start; gap: 2px; min-width: 0; max-width: 100%; }
.val > * { max-width: 100%; }
.val > .mono + .linkbtn { padding: 0; }
.full summary { cursor: pointer; color: var(--link, var(--accent)); }
.full code { display: block; margin-top: 4px; padding: 6px 8px; max-height: 9em; overflow: auto; font-size: 12px; line-height: 1.45;
  word-break: break-all; white-space: pre-wrap; background: var(--surface-2, rgba(127, 127, 127, .08)); border-radius: 6px; }
.linkbtn { background: none; border: 0; color: var(--link, var(--accent)); cursor: pointer; padding: 0 0 0 6px; text-decoration: underline; }
/* phones and narrow panels: each record is a card (no sideways scrolling) */
@media (max-width: 760px) {
  .dnstable, .dnstable tbody, .dnstable tr, .dnstable th[scope="row"], .dnstable td { display: block; width: 100%; }
  .dnstable colgroup, .dnstable thead { display: none; }
  .dnstable tr { padding: 10px 0; border-bottom: 1px solid var(--line, #d8d2c6); }
  .dnstable td, .dnstable th[scope="row"] { border: 0; padding: 3px 0; }
  .dnstable td { display: grid; grid-template-columns: 74px minmax(0, 1fr); gap: 8px; align-items: baseline; }
  .dnstable td > * { justify-self: start; }
  .dnstable td::before { content: attr(data-label); font-size: 12px; font-weight: 600; color: var(--muted, #566070); }
}
</style>
