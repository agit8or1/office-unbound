<script setup lang="ts">
// Colour and logo of one deployment (roadmap P4.2), shown in its portal and apps. One typed, audited action (directory.branding.set);
// the logo is checked here and again on the server: PNG, JPEG or WebP under 200 KB (SVG is not accepted).
import { computed, ref, watch } from 'vue'
import { get, type ApiError } from '../api'
import { useLoad } from '../store'
import Card from '../ui/Card.vue'
import Button from '../ui/Button.vue'
import ErrorBox from './ErrorBox.vue'
import RunPanel from '../views/providers/RunPanel.vue'
import { useRun } from '../views/providers/run'
import { tenantSubmitter } from '../views/tenants/context'
import { HEX, MAX_LOGO, contrastWithWhite, sniffLogo, toBase64, type Branding } from './groups'

const props = defineProps<{ slug: string; tenant?: string; readOnly?: string | null }>()
const enc = encodeURIComponent(props.slug)
const err = ref<ApiError | null>(null)
const data = useLoad(async () => { try { err.value = null; return await get<Branding>(`deployments/${enc}/branding`) } catch (e) { err.value = e as ApiError; return null } }, 0)
const b = computed(() => data.data.value)
const logoUrl = computed(() => (b.value?.has_logo ? `/api/v1/deployments/${enc}/branding/logo?v=${b.value.logo_sha256 ?? ''}` : null))

const useColour = ref(false)
const colour = ref('#1f6feb')
watch(b, (v) => { useColour.value = !!v?.accent; if (v?.accent) colour.value = v.accent }, { immediate: true })
const colourProblem = computed(() => {
  if (!useColour.value) return null
  if (!HEX.test(colour.value)) return 'Enter a colour like #1f6feb.'
  if (contrastWithWhite(colour.value) < 4.5) return 'That colour is too light: white text on buttons would be hard to read. Pick a darker shade.'
  return null
})

const logo = ref<{ b64: string; type: string; size: number; preview: string } | null>(null)
const removeLogo = ref(false)
const logoProblem = ref('')
async function pickLogo(e: Event) {
  const f = (e.target as HTMLInputElement).files?.[0]
  logo.value = null; logoProblem.value = ''
  if (!f) return
  if (f.size > MAX_LOGO) { logoProblem.value = 'The logo is too large. Use a file under 200 KB.'; return }
  const bytes = new Uint8Array(await f.arrayBuffer())
  const type = sniffLogo(bytes)
  if (!type) { logoProblem.value = 'Use a PNG, JPEG or WebP image (SVG is not accepted).'; return }
  const b64 = toBase64(bytes)
  logo.value = { b64, type, size: bytes.length, preview: `data:${type};base64,${b64}` }
  removeLogo.value = false
}
const changed = computed(() => !!b.value && ((useColour.value ? colour.value.toLowerCase() : null) !== (b.value.accent ?? null) || !!logo.value || removeLogo.value))
const run = useRun(props.tenant ? tenantSubmitter(props.tenant) : undefined)
async function save() {
  if (!changed.value || colourProblem.value || logoProblem.value) return
  await run.start('directory.branding.set', { deployment: props.slug, accent: useColour.value ? colour.value.toLowerCase() : null,
    ...(logo.value ? { logo: logo.value.b64 } : {}), ...(removeLogo.value ? { remove_logo: true } : {}) })
  logo.value = null; removeLogo.value = false
  void data.reload()
}
</script>
<template>
  <Card title="Colour and logo" hint="Shown in this organisation's portal and apps" data-testid="branding-panel">
    <ErrorBox :error="err" />
    <template v-if="b">
      <div class="bp-now">
        <span class="bp-swatch" :style="{ background: b.accent ?? 'var(--accent, #1f6feb)' }" aria-hidden="true"></span>
        <span>{{ b.accent ? 'Colour ' + b.accent : 'Standard colour' }}</span>
        <img v-if="logoUrl" :src="logoUrl" alt="Current logo" class="bp-logo">
        <span v-else class="muted small">No logo</span>
      </div>
      <p v-if="readOnly" class="muted small">{{ readOnly }}</p>
      <form v-else class="bp-form" @submit.prevent="save">
        <label class="small"><input v-model="useColour" type="checkbox" data-testid="branding-use-colour"> Use our own colour</label>
        <label v-if="useColour" class="small bp-colour">Colour
          <input v-model="colour" type="color" aria-label="Pick a colour">
          <input v-model.trim="colour" maxlength="7" data-testid="branding-colour"></label>
        <label class="small">New logo (PNG, JPEG or WebP, under 200 KB)<input type="file" accept="image/png,image/jpeg,image/webp" data-testid="branding-logo" @change="pickLogo"></label>
        <img v-if="logo" :src="logo.preview" alt="New logo" class="bp-logo">
        <label v-if="b.has_logo && !logo" class="small"><input v-model="removeLogo" type="checkbox"> Remove the logo</label>
        <p v-if="colourProblem || logoProblem" class="small bad-text" role="alert">{{ colourProblem || logoProblem }}</p>
        <div><Button size="sm" type="submit" :disabled="!changed || !!colourProblem || !!logoProblem" :loading="run.busy.value" data-testid="branding-save">Save</Button></div>
        <p class="muted small">The change needs approval and is recorded in the audit log. The portal shows it within a minute after it is done.</p>
      </form>
    </template>
    <RunPanel v-if="run.created.value" :run="run" what="Changing the colour and logo" />
  </Card>
</template>
<style scoped>
.bp-now { display: flex; align-items: center; gap: 10px; margin-bottom: 10px; }
.bp-swatch { width: 22px; height: 22px; border-radius: 6px; border: 1px solid var(--line); display: inline-block; }
.bp-logo { max-height: 40px; max-width: 160px; }
.bp-form { display: grid; gap: 8px; justify-items: start; }
.bp-form label { display: grid; gap: 2px; } .bp-colour { grid-auto-flow: column; align-items: center; gap: 6px; } .bp-colour input[maxlength] { width: 6em; }
.bp-form p { margin: 0; }
.bad-text { color: var(--bad, #b42318); }
</style>
