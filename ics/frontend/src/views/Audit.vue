<script setup lang="ts">
import { computed, ref } from 'vue'
import { useRoute } from 'vue-router'
import { ApiError, get, type AuditEvent, type ChainResult } from '../api'
import { fmtTime, pretty, useLoad } from '../store'
import ErrorBox from '../components/ErrorBox.vue'
import PageHeader from '../ui/PageHeader.vue'
import EmptyState from '../ui/EmptyState.vue'
import Skeleton from '../ui/Skeleton.vue'
import Segmented from '../ui/Segmented.vue'
import Button from '../ui/Button.vue'

// The API only supports `limit` (max 500), newest first; pages are cut client-side from that window.
const PAGE = 25
const window_ = ref(200)
const log = useLoad(() => get<AuditEvent[]>(`audit?limit=${window_.value}`))
const page = ref(0)
// search within the loaded window (?q= deep link, e.g. from a job's details): action, actor, resource, ids and details text
const q = ref(typeof useRoute().query.q === 'string' ? String(useRoute().query.q) : '')
const matching = computed(() => {
  const s = q.value.trim().toLowerCase()
  const all = log.data.value ?? []
  return s ? all.filter((a) => `${a.action} ${a.actor_name ?? ''} ${a.resource ?? ''} ${a.resource_id ?? ''} ${a.id} ${JSON.stringify(a.details ?? {})}`.toLowerCase().includes(s)) : all
})
const rows = computed(() => matching.value.slice(page.value * PAGE, page.value * PAGE + PAGE))
const pages = computed(() => Math.max(1, Math.ceil(matching.value.length / PAGE)))
const open = ref<number | null>(null)

const chain = ref<ChainResult | null>(null), cerr = ref<ApiError | null>(null), verifying = ref(false)
async function verify() {
  verifying.value = true; cerr.value = null
  try { chain.value = await get<ChainResult>('audit/verify') } catch (e) { cerr.value = e as ApiError } finally { verifying.value = false }
}
async function setWindow(n: number) { window_.value = n; page.value = 0; await log.reload() }
</script>
<template>
  <div class="page">
    <PageHeader title="Audit log" sub="Tamper-evident record of every sign-in, plan, approval and change." help="Entries are hash-chained. Verify chain checks the whole log for gaps or edits.">
      <template #actions>
        <Button size="sm" icon="refresh" @click="log.reload()">Refresh</Button>
        <Button variant="primary" size="sm" icon="shield" :loading="verifying" @click="verify">{{ verifying ? 'Verifying…' : 'Verify chain' }}</Button>
      </template>
    </PageHeader>
    <ErrorBox :error="cerr" />
    <div v-if="chain" class="alert" :class="chain.ok ? 'ok' : 'bad'" role="status">
      <strong>{{ chain.ok ? 'Chain intact' : 'Chain problems found' }}</strong>: {{ chain.checked }} entries checked, MACs {{ chain.mac_checked ? 'checked' : 'not checked' }},
      {{ chain.legacy_unauthenticated }} legacy unauthenticated. Head <span class="mono">{{ chain.head.slice(0, 16) }}…</span>
      <ul v-if="chain.problems.length" class="plain"><li v-for="p in chain.problems" :key="p.seq + p.kind">#{{ p.seq }} {{ p.kind }}: {{ p.detail }}</li></ul>
    </div>
    <ErrorBox :error="log.error.value" />
    <div class="row"><label class="inline grow"><span class="sr">Search the audit log</span>
      <input v-model="q" type="search" placeholder="Search action, actor, resource or ID in the loaded entries" style="max-width: 420px" @input="page = 0" /></label>
      <span v-if="q" class="muted small">{{ matching.length }} of {{ log.data.value?.length ?? 0 }} loaded entries match</span></div>
    <section class="card flush">
      <div class="scroll" tabindex="0" role="region" aria-label="Scrollable table">
        <table v-if="rows.length">
          <thead><tr><th>Seq</th><th>Time</th><th>Action</th><th>Actor</th><th>IP</th><th>Resource</th><th><span class="sr">Details</span></th></tr></thead>
          <tbody>
            <template v-for="a in rows" :key="a.seq">
              <tr>
                <td class="num">{{ a.seq }}</td><td>{{ fmtTime(a.at) }}</td><td class="mono">{{ a.action }}</td><td>{{ a.actor_name ?? '-' }}</td>
                <td class="mono">{{ a.ip ?? '-' }}</td><td class="mono">{{ a.resource ? a.resource + ' ' + (a.resource_id ?? '').slice(0, 8) : '-' }}</td>
                <td><button class="ghost" :aria-expanded="open === a.seq" @click="open = open === a.seq ? null : a.seq">Details</button></td>
              </tr>
              <tr v-if="open === a.seq"><td colspan="7"><pre class="code" tabindex="0">{{ pretty({ id: a.id, hash: a.hash, details: a.details }) }}</pre></td></tr>
            </template>
          </tbody>
        </table>
        <EmptyState v-else-if="log.data.value" icon="file" :title="q ? 'No loaded entry matches' : 'No audit entries'" :text="q ? 'Widen the window below to search further back.' : undefined" />
      </div>
      <div class="row pager">
        <button class="ghost" :disabled="page === 0" @click="page--">Newer</button>
        <span>Page {{ page + 1 }} of {{ pages }}</span>
        <button class="ghost" :disabled="page + 1 >= pages" @click="page++">Older</button>
        <label class="inline">Window
          <select :value="window_" @change="setWindow(Number(($event.target as HTMLSelectElement).value))">
            <option :value="100">latest 100</option><option :value="200">latest 200</option><option :value="500">latest 500</option>
          </select></label>
        <span class="muted small">Chain verification covers the whole log, not just this window.</span>
      </div>
    </section>
  </div>
</template>
