<script setup lang="ts">
// Network isolation setup (P2.10): Connect > Review > Apply (owner 2026-12-04: "WAY too long"; it had 8 steps). Connect = cluster (only
// asked when there is more than one), network settings (only when missing, prefilled), login and host key on one screen. Review runs the
// node check and the dry run by itself. The safeguards are unchanged: pinned host key, approved dry run re-checked byte for byte, login destroyed.
// Office Unbound prepares the Proxmox node itself (SDN zone, roles for its own token, firewall, IP forwarding, the VNet guard) by running its
// shipped script over an administrator's SSH session: first a read-only dry run you review, then exactly that, after approval. The SSH
// credential is destroyed when the job ends. Office Unbound's own node identity is not widened (it can still only read and narrow).
import { computed, onBeforeUnmount, reactive, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { get } from '../../api'
import type { Endpoint } from '../../api'
import { Banner, CodeBlock, Field, HelpNote, WizardShell, useWizard, type Errors, type StepDef } from '../../wizards/kit'
import RunPanel from '../providers/RunPanel.vue'
import { useRun } from '../providers/run'
import { msg } from '../providers/api'
import { FP_RE, newForm, newSshSecrets, sameFingerprint, sshApi, validateForm, wipeSsh, type SshSessionView } from '../providers/ssh'
import { configureParams, connectBlocker, newSettings, prepareParams, previewParams, summarize, validateSettings, type SdnPrepareOut, type SdnPreviewOut } from './netsetup'
import '../providers/providers.css'
import NetworkHowTo from './NetworkHowTo.vue'

interface NetEp { endpoint_id: string; endpoint: string; zone: string; supernet?: string }
const route = useRoute()
const endpoints = ref<Endpoint[]>([])
const configured = ref<NetEp[]>([])
const epId = ref<string>((route.query.endpoint as string | undefined) ?? '')
const ep = computed(() => endpoints.value.find((e) => e.id === epId.value) ?? null)
const isConfigured = computed(() => configured.value.some((c) => c.endpoint_id === epId.value))
const settings = reactive(newSettings())
const settingsErr = computed(() => validateSettings(settings))
const form = reactive(newForm())
const secrets = newSshSecrets()
const secretTick = ref(0)
const sess = ref<SshSessionView | null>(null)
const typed = ref('')
const proxyTyped = ref('')
const discovered = ref<{ node: string | null; apiNeedsConfirm: boolean; explanation: string; seen: string } | null>(null)
const preview = ref<SdnPreviewOut | null>(null)
const done = ref<SdnPrepareOut | null>(null)
const busy = ref(false)
const failure = ref('')
const showErr = ref(false)
const run = useRun()
const { busy: runBusy, created: runCreated, view: runView } = run
let sessionLive = false

async function load() {
  try {
    const [eps, nets] = await Promise.all([get<Endpoint[]>('endpoints'), get<{ endpoints: NetEp[] }>('networks')])
    endpoints.value = eps
    configured.value = nets.endpoints
    if (!epId.value && endpoints.value.length === 1) epId.value = endpoints.value[0].id
    if (ep.value && !form.host) form.host = (ep.value.scope.allowed_nodes[0] ?? '')
  } catch (e) { failure.value = msg(e) }
}
void load()
onBeforeUnmount(() => {
  wipeSsh(secrets)
  if (sessionLive && sess.value) void sshApi.cancel(sess.value.id).catch(() => undefined)
})

const blocker = computed(() => connectBlocker({ cluster: !!ep.value, configured: isConfigured.value, session: sess.value }))
const reviewed = computed(() => !!discovered.value && !(discovered.value.apiNeedsConfirm && sess.value?.api_proxy !== 'confirmed') && !!preview.value?.ready)
const steps: StepDef<unknown>[] = [
  { id: 'connect', title: 'Connect', validate: (): Errors => (blocker.value ? { connect: blocker.value } : {}) },
  { id: 'review', title: 'Review', validate: (): Errors => (reviewed.value ? {} : { review: preview.value && !preview.value.ready ? 'The check stopped: fix the reason shown, then check again.' : 'Wait for the check to finish.' }) },
  { id: 'apply', title: 'Apply', validate: (): Errors => (done.value ? {} : { apply: 'Apply to continue.' }) },
  { id: 'done', title: 'Done' },
]
const w = useWizard(steps, {} as unknown)
const id = computed(() => w.current.value.id)
const errs = computed(() => w.m.errors)
const shellSteps = steps.map((x) => ({ id: x.id, title: x.title }))
const fieldErr = computed(() => validateForm(form, secrets))
const fpOk = computed(() => FP_RE.test(typed.value.trim()))
const summary = computed(() => (preview.value ? summarize(preview.value.dry_run.output) : null))

async function guarded<T>(fn: () => Promise<T>): Promise<T | undefined> {
  failure.value = ''; busy.value = true
  try { return await fn() } catch (e) { failure.value = msg(e) } finally { busy.value = false }
}
async function saveSettings() {
  showErr.value = true
  if (Object.keys(settingsErr.value).length || !ep.value) return
  const j = await run.start('network.endpoint.configure', configureParams(ep.value.name, settings))
  if (j?.status === 'succeeded') await load()
}
async function store() {
  showErr.value = true
  if (Object.keys(fieldErr.value).length) return
  const v = await guarded(() => sshApi.create(form, secrets))
  wipeSsh(secrets); secretTick.value++
  if (v) { sess.value = v; sessionLive = true; await fetchKey() }
}
async function fetchKey() {
  if (!sess.value) return
  const v = await guarded(() => sshApi.hostkey(sess.value!.id))
  if (v) sess.value = v
}
async function confirmKey() {
  if (!sess.value) return
  const v = await guarded(() => sshApi.confirm(sess.value!.id, typed.value.trim()))
  if (v) { sess.value = v; typed.value = '' }
}
async function cancelSession() {
  if (!sess.value) return
  await guarded(() => sshApi.cancel(sess.value!.id))
  sessionLive = false; sess.value = null; typed.value = ''; discovered.value = null; preview.value = null
}
async function runDiscover() {
  const j = await run.start('provider.ssh.discover', { ssh_session_id: sess.value!.id })
  if (j?.status === 'succeeded') {
    const r = j.result as { overview: { connected_node: string | null }; api_certificate: { needs_confirmation: boolean; explanation: string; seen_leaf: string } }
    discovered.value = { node: r.overview.connected_node, apiNeedsConfirm: r.api_certificate.needs_confirmation, explanation: r.api_certificate.explanation, seen: r.api_certificate.seen_leaf }
    if (sess.value) sess.value = await sshApi.get(sess.value.id)
  }
}
async function confirmProxy() {
  if (!sess.value) return
  const v = await guarded(() => sshApi.confirmProxy(sess.value!.id, proxyTyped.value.trim()))
  if (v) { sess.value = v; proxyTyped.value = '' }
}
async function runDry() {
  const j = await run.start('provider.ssh.sdn_preview', previewParams(sess.value!.id, epId.value))
  if (j?.status === 'succeeded') preview.value = j.result as SdnPreviewOut
}
/** Review: the node check, then the dry run, by themselves (both read-only, on the quick lane). */
async function runReview() {
  if (!sess.value) return
  discovered.value = null; preview.value = null
  await runDiscover()
  const d = discovered.value as { apiNeedsConfirm: boolean } | null
  if (!d || (d.apiNeedsConfirm && sess.value?.api_proxy !== 'confirmed')) return
  await runDry()
}
// each step shows its own run: the dry run's finished job must not hide Apply's button (the 8-step wizard had that bug)
watch(id, (v) => {
  if (runBusy.value) return
  if (v === 'apply' && !done.value) run.reset()
  if (v === 'review' && !preview.value) void runReview()
})
async function confirmProxyAndContinue() {
  await confirmProxy()
  if (sess.value?.api_proxy === 'confirmed') await runDry()
}
async function runApply() {
  const j = await run.start('provider.ssh.sdn_prepare', prepareParams(sess.value!.id, epId.value, preview.value!))
  sessionLive = false                                   // the job wipes the credential whatever its outcome
  if (j?.status === 'succeeded') done.value = j.result as SdnPrepareOut
}
</script>

<template>
  <div class="pv-wiz">
    <WizardShell title="Set up network isolation"
      subtitle="Gives each tenant its own isolated network. Log in once, review the changes, apply."
      :steps="shellSteps" :index="w.m.index" :reached="w.m.reached" :hide-next="id === 'done'" :busy="busy || runBusy"
      @next="w.next()" @back="w.back()" @goto="w.goto($event)">

      <div v-if="id === 'connect'" :key="'connect-' + secretTick">
        <NetworkHowTo compact />
        <h2>Connect to your Proxmox node</h2>
        <fieldset v-if="endpoints.length > 1" class="wz-field"><legend>Cluster</legend>
          <label v-for="e in endpoints" :key="e.id"><input type="radio" name="ep" :checked="epId === e.id" @change="epId = e.id; form.host = e.scope.allowed_nodes[0] ?? ''" />
            {{ e.display_name || e.name }} <span class="muted small">{{ e.base_url }}</span></label>
        </fieldset>
        <p v-if="!endpoints.length" class="muted">No cluster is connected yet.</p>

        <template v-if="ep && !isConfigured">
          <p>First, save this cluster's network settings. They are filled in from this server; you only approve them.</p>
          <HelpNote title="See or change the settings">
            <div class="wz-grid">
              <Field label="SDN zone" :error="showErr ? settingsErr.zone : ''"><template #default="{ id: i }"><input :id="i" v-model="settings.zone" /></template></Field>
              <Field label="Address pool for tenant networks" :error="showErr ? settingsErr.supernet : ''"><template #default="{ id: i }"><input :id="i" v-model="settings.supernet" class="mono" /></template></Field>
              <Field label="Existing bridge (VMs stay here until moved)" :error="showErr ? settingsErr.bootstrapBridge : ''"><template #default="{ id: i }"><input :id="i" v-model="settings.bootstrapBridge" /></template></Field>
              <Field label="This server's address" :error="showErr ? settingsErr.icsIp : ''"><template #default="{ id: i }"><input :id="i" v-model="settings.flows.icsIp" class="mono" /></template></Field>
              <Field label="Ports on this server VMs may open" hint="Never a console port." :error="showErr ? settingsErr.callbackPorts : ''"><template #default="{ id: i }"><input :id="i" v-model="settings.flows.callbackPorts" class="mono" /></template></Field>
              <Field label="DNS servers" :error="showErr ? settingsErr.dns : ''"><template #default="{ id: i }"><input :id="i" v-model="settings.flows.dns" class="mono" /></template></Field>
              <Field label="Time servers" optional :error="showErr ? settingsErr.ntp : ''"><template #default="{ id: i }"><input :id="i" v-model="settings.flows.ntp" class="mono" /></template></Field>
              <Field label="Public TCP ports besides 80/443" :error="showErr ? settingsErr.publishedTcp : ''"><template #default="{ id: i }"><input :id="i" v-model="settings.flows.publishedTcp" class="mono" /></template></Field>
              <Field label="Public UDP ports" :error="showErr ? settingsErr.publishedUdp : ''"><template #default="{ id: i }"><input :id="i" v-model="settings.flows.publishedUdp" class="mono" /></template></Field>
              <Field label="Proxmox node address (route to the pool)" optional :error="showErr ? settingsErr.routeVia : ''"><template #default="{ id: i }"><input :id="i" v-model="settings.flows.routeVia" class="mono" /></template></Field>
            </div>
          </HelpNote>
          <button v-if="!runCreated || runView?.phase === 'failed'" type="button" class="wz-btn primary" :disabled="runBusy" @click="saveSettings">Save settings</button>
          <RunPanel :run="run" what="Saving the network settings" />
        </template>

        <template v-else-if="ep && !sess">
          <div class="wz-grid">
            <Field label="Node address" :error="showErr ? fieldErr.host : ''"><template #default="{ id: i }"><input :id="i" v-model="form.host" autocomplete="off" /></template></Field>
            <Field label="User" hint="root, or a user with passwordless sudo." :error="showErr ? fieldErr.username : ''"><template #default="{ id: i }"><input :id="i" v-model="form.username" autocomplete="off" /></template></Field>
            <Field v-if="form.auth === 'password'" label="Password" :error="showErr ? fieldErr.password : ''"><template #default="{ id: i }"><input :id="i" v-model="secrets.password" type="password" autocomplete="off" /></template></Field>
            <Field v-else label="Private key" :error="showErr ? fieldErr.privateKey : ''"><template #default="{ id: i }"><textarea :id="i" v-model="secrets.privateKey" rows="5" spellcheck="false" autocomplete="off"></textarea></template></Field>
          </div>
          <HelpNote title="More options">
            <Field label="SSH port" :error="showErr ? fieldErr.port : ''"><template #default="{ id: i }"><input :id="i" v-model.number="form.port" type="number" min="1" max="65535" /></template></Field>
            <fieldset class="wz-field"><legend>Authentication</legend>
              <label><input type="radio" name="ns-auth" :checked="form.auth === 'password'" @change="form.auth = 'password'" /> Password</label>
              <label><input type="radio" name="ns-auth" :checked="form.auth === 'key'" @change="form.auth = 'key'" /> Private key</label>
            </fieldset>
            <Field v-if="form.auth === 'key'" label="Passphrase" optional><template #default="{ id: i }"><input :id="i" v-model="secrets.passphrase" type="password" autocomplete="off" /></template></Field>
            <Field label="API address if different from the SSH address" optional :hint="'This cluster\'s API: ' + (ep?.base_url ?? '')" :error="showErr ? fieldErr.apiUrl : ''"><template #default="{ id: i }"><input :id="i" v-model="form.apiUrl" placeholder="https://pve.example.net:8006" /></template></Field>
          </HelpNote>
          <div class="wz-row"><button type="button" class="wz-btn primary" :disabled="busy" @click="store">Log in</button></div>
          <p class="muted small">Your login is kept encrypted, never shown again, and destroyed after use, on cancel, or after 30 minutes.</p>
        </template>

        <template v-else-if="sess">
          <template v-if="sess.state !== 'pinned'">
            <p v-if="sess.hostkey_candidate">Make sure this is your node: on its own console run the command below and check that it prints the same fingerprint.</p>
            <CodeBlock v-if="sess.hostkey_candidate" :lines="[sess.hostkey_verify_command ?? '']" label="verify command" />
            <p v-if="sess.hostkey_candidate" class="pv-fp mono" data-test="fingerprint">{{ sess.hostkey_candidate }}</p>
            <Field v-if="sess.hostkey_candidate" label="Paste the fingerprint from the node's console" :error="typed && !fpOk ? 'Looks like SHA256:xxxxxxxx...' : ''">
              <template #default="{ id: i }"><input :id="i" v-model="typed" class="mono" autocomplete="off" spellcheck="false" /></template>
            </Field>
            <button v-if="sess.hostkey_candidate" type="button" class="wz-btn primary" :disabled="busy || !sameFingerprint(typed, sess.hostkey_candidate)" @click="confirmKey">Confirm</button>
            <button v-else type="button" class="wz-btn" :disabled="busy" @click="fetchKey">Fetch the host key</button>
          </template>
          <Banner v-else kind="ok" title="Connected">Logged in to {{ form.host || 'the node' }}; host key confirmed. Continue to review the changes. <button type="button" class="wz-btn" @click="cancelSession">Start over</button></Banner>
        </template>
        <Banner v-if="failure" kind="bad">{{ failure }}</Banner>
        <p v-if="errs.connect" class="err" role="alert">{{ errs.connect }}</p>
      </div>

      <div v-else-if="id === 'review'">
        <h2>Review the changes</h2>
        <p class="muted">Office Unbound checks the node and does a dry run of its script. Nothing changes on the node in this step.</p>
        <RunPanel :run="run" :what="preview ? 'Dry run on the node' : 'Checking the node'" />
        <template v-if="discovered?.apiNeedsConfirm && sess?.api_proxy !== 'confirmed'">
          <Banner kind="warn" title="Something sits in front of the API">{{ discovered.explanation }}</Banner>
          <p class="mono small">{{ discovered.seen }}</p>
          <Field label="Type that certificate fingerprint to confirm"><template #default="{ id: i }"><input :id="i" v-model="proxyTyped" class="mono" autocomplete="off" /></template></Field>
          <button type="button" class="wz-btn primary" :disabled="busy || !proxyTyped.trim()" @click="confirmProxyAndContinue">Continue</button>
        </template>
        <template v-if="preview && summary">
          <Banner v-if="summary.stop" kind="bad" title="Stopped: needs you first">{{ summary.stop }}</Banner>
          <Banner v-else-if="summary.nothing" kind="ok" title="Nothing to change">The node is already prepared.</Banner>
          <Banner v-else kind="info" title="Ready">{{ summary.changes.length }} change(s) on {{ preview.node }}. Continue to apply them.</Banner>
          <CodeBlock v-if="summary.changes.length" :lines="summary.changes" label="changes" />
          <HelpNote title="Details">
            <dl class="wz-dl">
              <dt>Node</dt><dd>{{ preview.node }}</dd>
              <dt>Settings</dt><dd class="mono small">{{ Object.entries(preview.settings).map(([k, v]) => `${k}=${v}`).join('  ') }}</dd>
              <dt>Script</dt><dd class="mono small">sha256 {{ preview.script_sha256 }}</dd>
            </dl>
            <pre class="mono small">{{ preview.dry_run.output }}</pre>
          </HelpNote>
        </template>
        <button v-if="!runBusy && (!preview || !preview.ready)" type="button" class="wz-btn" @click="runReview">Check again</button>
        <p v-if="errs.review" class="err" role="alert">{{ errs.review }}</p>
      </div>

      <div v-else-if="id === 'apply'">
        <h2>Apply</h2>
        <p class="muted">Makes exactly the changes you reviewed on {{ preview?.node }}. If anything on the node changed since the review, nothing is applied. Your login is destroyed afterwards.</p>
        <button v-if="!runCreated || runView?.phase === 'failed'" type="button" class="wz-btn primary" :disabled="runBusy" @click="runApply">Apply</button>
        <RunPanel :run="run" what="Preparing the node" />
        <p v-if="errs.apply" class="err" role="alert">{{ errs.apply }}</p>
      </div>

      <div v-else class="pv-done">
        <div class="pv-bigcheck" aria-hidden="true">&#10003;</div>
        <h2>The node is prepared</h2>
        <p class="muted">Your login has been destroyed. {{ done?.verification?.ok ? 'The VNet guard and the SDN permissions were confirmed through the Proxmox API.' : '' }}</p>
        <HelpNote v-if="done" title="Output"><pre class="mono small">{{ done.output }}</pre></HelpNote>
        <p>Next: give a tenant its own network and move its deployment onto it.</p>
        <router-link class="wz-btn primary" data-testid="setup-next-isolate" to="/infrastructure/customer-networks/isolate">Continue: isolate a tenant</router-link>
      </div>
    </WizardShell>
  </div>
</template>
