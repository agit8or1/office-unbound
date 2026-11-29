<script setup lang="ts">
// Global search and quick navigation. Opened from the header search button, Ctrl+K or Cmd+K. Records load lazily when the palette
// opens (cached for a minute) from the same scoped reads the pages use; a read the role may not make simply contributes nothing.
import { computed, nextTick, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import { get, type Incident, type Job, type Plan } from '../api'
import { hasRole } from '../store'
import { hasPath } from '../router'
import { prefs } from '../prefs'
import { actionName } from '../actions'
import { loadDeployments, loadInfra } from '../infra'
import { KIND_LABEL, rank, recentHits, staticHits, type Hit } from '../search'
import Icon from '../ui/Icon.vue'

const props = defineProps<{ open: boolean; current: string }>()
const emit = defineEmits<{ close: [] }>()
const router = useRouter()
const q = ref('')
const idx = ref(0)
const input = ref<HTMLInputElement | null>(null)
const records = ref<Hit[]>([])
const loading = ref(false)
let loadedAt = 0

const safe = async <T,>(p: Promise<T>, empty: T): Promise<T> => { try { return await p } catch { return empty } }
async function loadRecords() {
  if (Date.now() - loadedAt < 60000) return
  loading.value = true
  const [deps, tenants, eps, infra, jobs, incs, plans] = await Promise.all([
    safe(loadDeployments().then((r) => r.data), []),
    safe(get<{ tenants: { id: string; name: string; slug?: string }[] }>('tenants').then((r) => r.tenants ?? []), []),
    safe(get<{ id: string; name: string; display_name?: string | null }[]>('endpoints'), []),
    safe(loadInfra(), null),
    safe(get<Job[]>('jobs?limit=50'), []),
    safe(get<Incident[]>('incidents?status=active&limit=50'), []),
    safe(get<Plan[]>('plans?status=pending_approval'), []),
  ])
  const out: Hit[] = []
  for (const d of deps) out.push({ kind: 'deployment', title: d.name, sub: d.status, to: `/deployments/${encodeURIComponent(d.id)}`, icon: 'rocket', words: d.id })
  for (const t of tenants) out.push({ kind: 'tenant', title: t.name, to: `/tenants/${encodeURIComponent(t.id)}`, icon: 'users', words: t.slug })
  for (const e of eps) out.push({ kind: 'connection', title: e.display_name || e.name, to: `/infrastructure/providers/${encodeURIComponent(e.id)}`, icon: 'plug', words: e.name })
  if (infra) {
    const add = (kind: Hit['kind'], path: string, icon: Hit['icon'], list: { id: string; name: string; status: string }[]) =>
      list.forEach((r) => out.push({ kind, title: r.name, sub: r.status, to: `/infrastructure/${path}/${encodeURIComponent(r.id)}`, icon, words: r.id }))
    add('cluster', 'clusters', 'cluster', infra.clusters)
    add('node', 'nodes', 'server', infra.nodes)
    add('vm', 'vms', 'vm', infra.guests.filter((g) => g.kind === 'vm'))
    add('container', 'containers', 'box', infra.guests.filter((g) => g.kind === 'lxc'))
  }
  for (const i of incs) out.push({ kind: 'incident', title: i.title, sub: i.severity, to: `/incidents/${i.id}`, icon: 'bell', words: i.check_name })
  for (const p of plans) out.push({ kind: 'approval', title: actionName(p.action), sub: 'waiting for approval', to: `/plans/${p.id}`, icon: 'shield', words: `${p.action} ${p.id}` })
  for (const j of jobs) out.push({ kind: 'job', title: actionName(j.action), sub: j.status, to: `/jobs/${j.id}`, icon: 'list', words: `${j.action} ${j.id}` })
  records.value = out
  loadedAt = Date.now()
  loading.value = false
}

const hits = computed(() => rank([...recentHits(prefs.recent, props.current), ...staticHits(hasRole, hasPath), ...records.value], q.value))
watch(hits, () => { idx.value = 0 })
watch(() => props.open, async (o) => {
  if (!o) return
  q.value = ''; idx.value = 0
  await nextTick(); input.value?.focus()
  void loadRecords()
})

function go(h: Hit | undefined) { if (!h) return; emit('close'); void router.push(h.to) }
function onKey(e: KeyboardEvent) {
  if (e.key === 'ArrowDown') { e.preventDefault(); idx.value = Math.min(idx.value + 1, hits.value.length - 1); scrollIdx() }
  else if (e.key === 'ArrowUp') { e.preventDefault(); idx.value = Math.max(idx.value - 1, 0); scrollIdx() }
  else if (e.key === 'Enter') { e.preventDefault(); go(hits.value[idx.value]) }
  else if (e.key === 'Escape') { e.preventDefault(); emit('close') }
}
async function scrollIdx() { await nextTick(); document.getElementById(`cp-opt-${idx.value}`)?.scrollIntoView({ block: 'nearest' }) }
const header = (i: number) => i === 0 || hits.value[i - 1].kind !== hits.value[i].kind
</script>
<template>
  <div v-if="open" class="overlay center-ov cp-ov" @mousedown.self="emit('close')">
    <div class="cp" role="dialog" aria-modal="true" aria-label="Search and go to">
      <div class="cp-in"><Icon name="search" />
        <input ref="input" v-model="q" type="text" role="combobox" aria-expanded="true" aria-controls="cp-list" aria-autocomplete="list"
               :aria-activedescendant="hits.length ? `cp-opt-${idx}` : undefined" placeholder="Search pages, deployments, tenants, VMs, jobs…" aria-label="Search" @keydown="onKey" />
        <kbd>Esc</kbd>
      </div>
      <ul id="cp-list" class="cp-list" role="listbox" aria-label="Results">
        <template v-for="(h, i) in hits" :key="h.kind + h.to">
          <li v-if="header(i)" class="cp-h" role="presentation">{{ KIND_LABEL[h.kind] }}</li>
          <li :id="`cp-opt-${i}`" role="option" :aria-selected="i === idx" class="cp-o" :class="{ on: i === idx }" @mousemove="idx = i" @click="go(h)">
            <Icon :name="h.icon" /><span class="cp-t">{{ h.title }}</span><span v-if="h.sub" class="cp-s">{{ h.sub }}</span>
          </li>
        </template>
        <li v-if="!hits.length" class="cp-empty" role="presentation">{{ loading ? 'Searching…' : q ? 'Nothing you can open matches "' + q + '".' : 'Type to search.' }}</li>
      </ul>
      <p class="cp-foot"><span><kbd>↑</kbd><kbd>↓</kbd> move</span><span><kbd>Enter</kbd> open</span><span v-if="loading">Loading records…</span></p>
    </div>
  </div>
</template>
