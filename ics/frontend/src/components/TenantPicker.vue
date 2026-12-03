<script setup lang="ts">
// ADR-0021 §4: the top-bar tenant picker. Multi-tenant installations only; it lists the tenants in the administrator's scope (the same
// scoped read as the Tenants page). Picking one enters its context (audited server-side); "All tenants" leaves it.
import { onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { tenantsApi, type Tenant } from '../views/tenants/tenants'
import { contextPath, enterTenant, exitTenant, tenantCtx } from '../views/tenants/context'
import { toast } from '../ui/toast'

const router = useRouter()
const tenants = ref<Tenant[]>([])
const show = ref(false)
onMounted(async () => {
  try {
    const r = await tenantsApi.list()
    tenants.value = r.tenants
    show.value = r.mode !== 'single' && r.tenants.length > 0
  } catch { show.value = false }   // the picker is a shortcut; the Tenants page reports errors
})
async function pick(e: Event) {
  const id = (e.target as HTMLSelectElement).value
  if (!id) { const was = await exitTenant(); void router.push(was ? `/tenants/${was}` : '/tenants'); return }
  try { await enterTenant(id); void router.push(contextPath(id)) } catch (err) { toast(err instanceof Error ? err.message : String(err), 'bad') }
}
</script>
<template>
  <label v-if="show" class="tpick" data-testid="tenant-picker">
    <span class="sr">Tenant</span>
    <select :value="tenantCtx.active?.id ?? ''" aria-label="Switch to tenant" @change="pick">
      <option value="">All tenants</option>
      <option v-for="t in tenants" :key="t.id" :value="t.id">{{ t.name }}</option>
    </select>
  </label>
</template>
<style scoped>
.tpick select { max-width: 14em; height: 34px; min-height: 34px; padding: 0 8px; background: var(--bar-2); color: var(--bar-text); border-color: var(--bar-line); }
.tpick select option { background: var(--surface); color: var(--text); }
@media (max-width: 520px) { .tpick select { max-width: 8.5em; } }
</style>
