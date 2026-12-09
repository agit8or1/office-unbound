<script setup lang="ts">
import type { Store } from '../store'
import type { Service } from '../api'
import { STATE_LABEL } from '../api'
import Icon from '../Icon.vue'
import SyncStatus from './SyncStatus.vue'
const props = defineProps<{ store: Store }>()
const s = props.store.s
const quick: { service: Service; label: string; icon: string }[] = [
  { service: 'files', label: 'Files', icon: 'files' },
  { service: 'mail', label: 'Mail', icon: 'mail' },
  { service: 'calendar', label: 'Calendar', icon: 'calendar' },
  { service: 'meetings', label: 'Meetings', icon: 'meetings' },
  { service: 'chat', label: 'Chat', icon: 'chat' },
  { service: 'portal', label: 'Portal', icon: 'home' },
]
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
      <button v-if="a.state === 'signed_out'" type="button" class="primary" @click="store.signInAgain(a.id)">Sign in again</button>
      <div class="quick">
        <button v-for="q in quick.filter((q) => a.services.includes(q.service))" :key="q.service" type="button"
                :disabled="a.state === 'signed_out'" @click="store.openWindow(a.id, q.service)" :title="`Open ${q.label} in a window`">
          <Icon :name="q.icon" /> {{ q.label }}
        </button>
      </div>
    </article>
    <p v-if="s.notice" class="muted" role="status">{{ s.notice }}</p>
    <p v-if="s.error" class="bad" role="alert">{{ s.error }}</p>
    <article class="card" data-test="sync">
      <h2>File sync</h2>
      <SyncStatus v-for="a in s.accounts" :key="'sync-' + a.id" :store="store" :account="a" />
      <p v-if="!s.accounts.some((x) => x.sync)" class="muted small">Your files sync to a folder named “Office Unbound - &lt;your domain&gt;”
        in your user folder.</p>
    </article>
  </section>
</template>
