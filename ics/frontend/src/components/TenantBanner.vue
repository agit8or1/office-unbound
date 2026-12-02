<script setup lang="ts">
// ADR-0021 §3: persistent notice while a platform administrator acts in a tenant, with "Exit tenant". Presentation only: the server
// checks scope and role on every request; exiting writes tenant.switch_out.
import { useRouter } from 'vue-router'
import Icon from '../ui/Icon.vue'
import { exitTenant, tenantCtx } from '../views/tenants/context'

const router = useRouter()
async function exit() {
  const id = await exitTenant()
  void router.push(id ? `/tenants/${id}` : '/tenants')
}
</script>
<template>
  <div v-if="tenantCtx.active" class="alert tctx-banner" role="status" data-testid="tenant-banner">
    <Icon name="users" />
    <p class="grow">You are acting in <b>{{ tenantCtx.active.name }}</b> as a platform administrator<span v-if="tenantCtx.active.readOnly"> (read only)</span>.</p>
    <button type="button" class="btn sm" data-testid="exit-tenant" @click="exit">Exit tenant</button>
  </div>
</template>
<style scoped>
.tctx-banner { border-radius: 0; margin: 0; border-bottom: 1px solid var(--line); display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
.tctx-banner p { margin: 0; min-width: 12em; }
</style>
