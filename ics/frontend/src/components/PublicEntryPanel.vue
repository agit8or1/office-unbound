<script setup lang="ts">
// Public entry (P2.20): this console server routes the deployment's public names (webmail, sign-in, chat, ...) to its gateway VM. A new
// deployment publishes them as its last step, best effort; when that was refused (for example no grant on this host yet) this card says why
// and "Publish again" retries through the same root helper, as the approved action deployment.public.publish. No hand edit of nginx.
import { computed, ref } from 'vue'
import { get, type ApiError } from '../api'
import { useLoad, hasRole } from '../store'
import { ago } from '../format'
import Button from '../ui/Button.vue'
import StatusBadge from '../ui/StatusBadge.vue'
import ErrorBox from './ErrorBox.vue'
import RunPanel from '../views/providers/RunPanel.vue'
import { useRun } from '../views/providers/run'
import { publicEntrySummary, publishParams, type PublicEntryStatus } from './publicEntry'

const props = defineProps<{ slug: string }>()
const err = ref<ApiError | null>(null)
const st = useLoad(async () => {
  try { return await get<PublicEntryStatus>(`deployments/${encodeURIComponent(props.slug)}/public-entry`) } catch (e) { err.value = e as ApiError; return null }
}, 60000)
const sum = computed(() => publicEntrySummary(st.data.value))
const params = computed(() => publishParams(st.data.value))
const run = useRun()
async function publish() {
  if (!params.value) return
  await run.start('deployment.public.publish', params.value)
  await st.reload()
}
</script>
<template>
  <div class="pe" data-testid="public-entry">
    <ErrorBox :error="err" />
    <div class="head">
      <strong>Public entry</strong>
      <StatusBadge :s="sum.badge" :text="sum.label" data-testid="pe-status" />
      <span class="muted small">{{ sum.text }}<template v-if="st.data.value?.last"> · {{ ago(st.data.value.last.at) }}</template></span>
      <span class="grow" />
      <Button v-if="hasRole('operator') && st.data.value?.names.length" size="sm" variant="secondary" :disabled="!params" :loading="run.busy.value"
              :title="st.data.value?.reason || undefined" data-testid="pe-publish" @click="publish">Publish again</Button>
    </div>
    <p v-if="st.data.value?.names.length" class="small mono names">{{ st.data.value.names.join(' · ') }}</p>
    <p v-if="st.data.value && !st.data.value.can_publish && st.data.value.names.length" class="muted small" data-testid="pe-reason">{{ st.data.value.reason }}</p>
    <RunPanel v-if="run.created.value" :run="run" what="publish of the public names" />
  </div>
</template>
<style scoped>
.pe { padding: 4px 0 12px; border-bottom: 1px solid var(--border, transparent); margin-bottom: 12px; }
.head { display: flex; flex-wrap: wrap; gap: 8px 12px; align-items: center; }
.grow { flex: 1; }
.names { margin: 6px 0 0; overflow-wrap: anywhere; }
</style>
