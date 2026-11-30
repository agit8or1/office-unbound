<script setup lang="ts">
import type { Store } from '../store'
import type { Service, SyncState } from '../api'
import { STATE_LABEL } from '../api'
import Icon from '../Icon.vue'
const props = defineProps<{ store: Store }>()
const s = props.store.s
const quick: { service: Service; label: string; icon: string }[] = [
  { service: 'files', label: 'Files', icon: 'files' },
  { service: 'chat', label: 'Chat', icon: 'chat' },
  { service: 'mail', label: 'Mail', icon: 'mail' },
  { service: 'calendar', label: 'Calendar', icon: 'calendar' },
  { service: 'portal', label: 'Portal', icon: 'home' },
]
const SYNC_LABEL: Record<SyncState, string> = {
  unavailable: 'Not available', idle: 'Up to date', syncing: 'Syncing…', held: 'Waiting for you', waiting: 'Paused', error: 'Problem',
}
function when(t: number | null | undefined): string {
  return t ? new Date(t * 1000).toLocaleString() : 'not yet'
}
function approve(id: string, plan: string) {
  props.store.simple({ type: 'approve_plan', account_id: id, plan_id: plan })
}
function keep(id: string, plan: string) {
  props.store.simple({ type: 'reject_plan', account_id: id, plan_id: plan })
}
function open(id: string, service: Service) {
  props.store.simple({ type: 'open_service', account_id: id, service })
}
</script>
<template>
  <section>
    <header class="pagehead"><h1>Home</h1></header>
    <article v-for="a in s.accounts" :key="a.id" class="card">
      <div class="cardhead">
        <div>
          <h2>{{ a.deployment }}</h2>
          <div class="muted">{{ a.label }}</div>
        </div>
        <span class="badge" :class="a.state">{{ STATE_LABEL[a.state] }}</span>
      </div>
      <p v-if="a.detail && a.state !== 'signed_in'" class="muted">{{ a.detail }}</p>
      <div class="quick">
        <button v-for="q in quick.filter((q) => a.services.includes(q.service))" :key="q.service" type="button"
                :disabled="a.state === 'signed_out'" @click="open(a.id, q.service)" :title="`Open ${q.label} in the browser`">
          <Icon :name="q.icon" /> {{ q.label }} <Icon name="external" class="ext" />
        </button>
      </div>
    </article>
    <article class="card" data-test="sync">
      <h2>File sync</h2>
      <template v-for="a in s.accounts.filter((x) => x.id)" :key="'sync-' + a.id">
        <div v-if="a.sync" class="sync">
          <div class="cardhead">
            <div>
              <div><b>{{ a.deployment }}</b> <span class="badge" :class="'sync-' + a.sync.state">{{ SYNC_LABEL[a.sync.state] }}</span></div>
              <div class="muted mono small">{{ a.sync.folder }}</div>
            </div>
          </div>
          <p class="muted small">Last synced: {{ when(a.sync.last_synced) }}<template v-if="a.sync.detail"> · {{ a.sync.detail }}</template></p>
          <div v-if="a.held && a.held.plan_id" class="held" role="alert">
            <p><b>Sync is paused to protect your files.</b> {{ a.held.reason }}
              ({{ a.held.deletes }} to delete, {{ a.held.overwrites }} to overwrite).</p>
            <button type="button" class="danger" @click="approve(a.id, a.held.plan_id)">Apply these changes</button>
            <button type="button" @click="keep(a.id, a.held.plan_id)">Keep my files as they are</button>
          </div>
        </div>
        <p v-else-if="a.state === 'signed_in'" class="muted">{{ a.deployment }}: sync starts in a moment.</p>
      </template>
      <p v-if="!s.accounts.some((x) => x.sync)" class="muted small">Your files sync to a folder named “Office Unbound - &lt;your domain&gt;”
        in your user folder. If this build has no sync engine, open Files in the browser.</p>
    </article>
  </section>
</template>
