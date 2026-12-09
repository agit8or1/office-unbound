<script setup lang="ts">
// Files: folder sync status per account (the agent syncs with its bundled engine) and the Files web app in an app window.
import type { Store } from '../store'
import Icon from '../Icon.vue'
import SyncStatus from './SyncStatus.vue'
const props = defineProps<{ store: Store }>()
const s = props.store.s
</script>
<template>
  <section>
    <header class="pagehead"><h1>Files</h1></header>
    <p class="muted">Your files sync to a folder on this computer and stay available offline. Files On-Demand and a drive letter
      are not available yet.</p>
    <article v-for="a in s.accounts" :key="a.id" class="card" data-test="files-account">
      <SyncStatus :store="store" :account="a" :folder-button="true" />
      <div class="row">
        <button type="button" class="primary" :disabled="a.state === 'signed_out'" @click="store.openWindow(a.id, 'files')">Open Files</button>
        <button type="button" class="link" :disabled="a.state === 'signed_out'" title="Open in your web browser instead"
                @click="store.simple({ type: 'open_service', account_id: a.id, service: 'files' })">Open in browser <Icon name="external" /></button>
      </div>
    </article>
    <p v-if="s.error" class="bad" role="alert">{{ s.error }}</p>
  </section>
</template>
