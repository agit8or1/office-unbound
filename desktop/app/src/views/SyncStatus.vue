<script setup lang="ts">
// One account's folder sync: state, folder, last sync, and the data-safety hold (approve / keep). Used on Home and Files.
import type { Store } from '../store'
import type { AccountStatus, SyncState } from '../api'
const props = defineProps<{ store: Store; account: AccountStatus; folderButton?: boolean }>()
const SYNC_LABEL: Record<SyncState, string> = {
  unavailable: 'Not available', idle: 'Up to date', syncing: 'Syncing…', held: 'Waiting for you', waiting: 'Paused', error: 'Problem',
}
function when(t: number | null | undefined): string {
  return t ? new Date(t * 1000).toLocaleString() : 'not yet'
}
function approve(plan: string) {
  props.store.simple({ type: 'approve_plan', account_id: props.account.id, plan_id: plan })
}
function keep(plan: string) {
  props.store.simple({ type: 'reject_plan', account_id: props.account.id, plan_id: plan })
}
</script>
<template>
  <div v-if="account.sync" class="sync">
    <div class="cardhead">
      <div>
        <div><b>{{ account.deployment }}</b> <span class="badge" :class="'sync-' + account.sync.state">{{ SYNC_LABEL[account.sync.state] }}</span></div>
        <div class="muted mono small">{{ account.sync.folder }}</div>
      </div>
      <button v-if="folderButton" type="button" @click="store.simple({ type: 'open_sync_folder', account_id: account.id })">Open sync folder</button>
    </div>
    <p class="muted small">Last synced: {{ when(account.sync.last_synced) }}<template v-if="account.sync.detail"> · {{ account.sync.detail }}</template></p>
    <div v-if="account.held && account.held.plan_id" class="held" role="alert">
      <p><b>Sync is paused to protect your files.</b> {{ account.held.reason }}
        ({{ account.held.deletes }} to delete, {{ account.held.overwrites }} to overwrite).</p>
      <button type="button" class="danger" @click="approve(account.held.plan_id)">Apply these changes</button>
      <button type="button" @click="keep(account.held.plan_id)">Keep my files as they are</button>
    </div>
  </div>
  <p v-else-if="account.state === 'signed_in'" class="muted">{{ account.deployment }}: sync starts in a moment.</p>
  <p v-else class="muted">{{ account.deployment }}: sync resumes when this account is signed in.</p>
</template>
