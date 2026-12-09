<script setup lang="ts">
// A service page (Mail, Calendar, Contacts, Meetings): opens the service in an app window; the browser is a secondary option.
import { computed } from 'vue'
import type { Store } from '../store'
import type { Service } from '../api'
import Icon from '../Icon.vue'
const props = defineProps<{ store: Store; title: string; service: Service; note: string }>()
const s = props.store.s
const accounts = computed(() => s.accounts.filter((a) => a.services.includes(props.service)))
</script>
<template>
  <section>
    <header class="pagehead"><h1>{{ title }}</h1></header>
    <p class="muted">{{ note }}</p>
    <div v-if="accounts.length" class="list">
      <div v-for="a in accounts" :key="a.id" class="rowbtn">
        <span><strong>{{ a.deployment }}</strong> <span class="muted">{{ a.label }}</span></span>
        <span class="actions">
          <button type="button" class="primary" :disabled="a.state === 'signed_out'" @click="store.openWindow(a.id, service)">Open {{ title }}</button>
          <button type="button" class="link" :disabled="a.state === 'signed_out'" title="Open in your web browser instead"
                  @click="store.simple({ type: 'open_service', account_id: a.id, service })">Open in browser <Icon name="external" /></button>
        </span>
      </div>
    </div>
    <p v-else class="muted">None of your accounts has {{ title.toLowerCase() }}.</p>
    <p class="muted small">{{ title }} opens in its own window with your Office Unbound sign-in. If that window asks you to sign in,
      use “Sign in again” on Home once; afterwards every window shares it.</p>
    <p v-if="s.error" class="bad" role="alert">{{ s.error }}</p>
  </section>
</template>
