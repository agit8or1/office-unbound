<script setup lang="ts">
// Network isolation setup (P2.10): Cluster > Settings > Connect > Host key > Discover > Dry run > Apply > Done.
// Office Unbound prepares the Proxmox node itself (SDN zone, roles for its own token, firewall, IP forwarding, the VNet guard) by running its
// shipped script over an administrator's SSH session: first a read-only dry run you review, then exactly that, after approval. The SSH
// credential is destroyed when the job ends. Office Unbound's own node identity is not widened (it can still only read and narrow).
import { computed, onBeforeUnmount, reactive, ref } from 'vue'
import { useRoute } from 'vue-router'
import { get } from '../../api'
import type { Endpoint } from '../../api'
import { Banner, CodeBlock, Field, HelpNote, WizardShell, useWizard, type Errors, type StepDef } from '../../wizards/kit'
import RunPanel from '../providers/RunPanel.vue'
import { useRun } from '../providers/run'
import { msg } from '../providers/api'
import { FP_RE, newForm, newSshSecrets, sameFingerprint, sshApi, validateForm, wipeSsh, type SshSessionView } from '../providers/ssh'
import { configureParams, newSettings, prepareParams, previewParams, summarize, validateSettings, type SdnPrepareOut, type SdnPreviewOut } from './netsetup'
import '../providers/providers.css'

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

const steps: StepDef<unknown>[] = [
  { id: 'cluster', title: 'Cluster', validate: (): Errors => (ep.value ? {} : { cluster: 'Choose the cluster.' }) },
  { id: 'settings', title: 'Settings', validate: (): Errors => (isConfigured.value ? {} : { settings: 'Save the network settings first (they need approval).' }) },
  { id: 'connect', title: 'Connect', validate: (): Errors => (sess.value ? {} : { connect: 'Store the connection first.' }) },
  { id: 'hostkey', title: 'Host key', validate: (): Errors => (sess.value?.state === 'pinned' ? {} : { hostkey: 'Confirm the host key first.' }) },
  { id: 'discover', title: 'Discover', validate: (): Errors => (discovered.value && !(discovered.value.apiNeedsConfirm && sess.value?.api_proxy !== 'confirmed') ? {} : { discover: 'Run discovery to continue.' }) },
  { id: 'dryrun', title: 'Dry run', validate: (): Errors => (preview.value?.ready ? {} : { dryrun: preview.value ? 'The dry run stopped: fix the reason shown, then run it again.' : 'Run the dry run first.' }) },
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
async function runApply() {
  const j = await run.start('provider.ssh.sdn_prepare', prepareParams(sess.value!.id, epId.value, preview.value!))
  sessionLive = false                                   // the job wipes the credential whatever its outcome
  if (j?.status === 'succeeded') done.value = j.result as SdnPrepareOut
}
</script>

<template>
  <div class="pv-wiz">
    <WizardShell title="Set up network isolation"
      subtitle="Office Unbound prepares your Proxmox node so each tenant can get its own isolated network. You log in once; it shows you a dry run of every change, runs exactly that after approval, and destroys your login."
      :steps="shellSteps" :index="w.m.index" :reached="w.m.reached" :hide-next="id === 'done'" :busy="busy || runBusy"
      @next="w.next()" @back="w.back()" @goto="w.goto($event)">

      <div v-if="id === 'cluster'">
        <h2>Which cluster?</h2>
        <fieldset class="wz-field"><legend>Cluster</legend>
          <label v-for="e in endpoints" :key="e.id"><input type="radio" name="ep" :checked="epId === e.id" @change="epId = e.id; form.host = e.scope.allowed_nodes[0] ?? ''" />
            {{ e.display_name || e.name }} <span class="muted small">{{ e.base_url }}, nodes {{ e.scope.allowed_nodes.join(', ') || 'all' }}</span></label>
          <p v-if="!endpoints.length" class="muted">No cluster is connected yet.</p>
        </fieldset>
        <Banner v-if="failure" kind="bad">{{ failure }}</Banner>
        <p v-if="errs.cluster" class="err" role="alert">{{ errs.cluster }}</p>
      </div>

      <div v-else-if="id === 'settings'">
        <h2>Network settings for {{ ep?.display_name || ep?.name }}</h2>
        <Banner v-if="isConfigured" kind="ok" title="Saved">This cluster already has network settings. Continue to prepare the node.</Banner>
        <template v-else>
          <p class="muted">What tenant networks may reach outside themselves. Nothing changes on the cluster here; saving needs approval.</p>
          <div class="wz-grid">
            <Field label="SDN zone" :error="showErr ? settingsErr.zone : ''"><template #default="{ id: i }"><input :id="i" v-model="settings.zone" /></template></Field>
            <Field label="Address pool for tenant networks" :error="showErr ? settingsErr.supernet : ''"><template #default="{ id: i }"><input :id="i" v-model="settings.supernet" class="mono" /></template></Field>
            <Field label="Existing bridge (VMs stay here until moved)" :error="showErr ? settingsErr.bootstrapBridge : ''"><template #default="{ id: i }"><input :id="i" v-model="settings.bootstrapBridge" /></template></Field>
            <Field label="This server's address" hint="As the cluster and the VMs see it." :error="showErr ? settingsErr.icsIp : ''"><template #default="{ id: i }"><input :id="i" v-model="settings.flows.icsIp" class="mono" /></template></Field>
            <Field label="Ports on this server VMs may open" hint="Setup callback and package service. Never a console port." :error="showErr ? settingsErr.callbackPorts : ''"><template #default="{ id: i }"><input :id="i" v-model="settings.flows.callbackPorts" class="mono" /></template></Field>
            <Field label="DNS servers" :error="showErr ? settingsErr.dns : ''"><template #default="{ id: i }"><input :id="i" v-model="settings.flows.dns" class="mono" /></template></Field>
            <Field label="Time servers" optional :error="showErr ? settingsErr.ntp : ''"><template #default="{ id: i }"><input :id="i" v-model="settings.flows.ntp" class="mono" /></template></Field>
            <Field label="Public TCP ports besides 80/443" hint="Mail: 25, 465, 587, 993." :error="showErr ? settingsErr.publishedTcp : ''"><template #default="{ id: i }"><input :id="i" v-model="settings.flows.publishedTcp" class="mono" /></template></Field>
            <Field label="Public UDP ports" hint="Meetings media: 10000." :error="showErr ? settingsErr.publishedUdp : ''"><template #default="{ id: i }"><input :id="i" v-model="settings.flows.publishedUdp" class="mono" /></template></Field>
            <Field label="Proxmox node address (route to the pool)" optional :error="showErr ? settingsErr.routeVia : ''"><template #default="{ id: i }"><input :id="i" v-model="settings.flows.routeVia" class="mono" /></template></Field>
          </div>
          <button v-if="!runCreated || runView?.phase === 'failed'" type="button" class="wz-btn primary" :disabled="runBusy" @click="saveSettings">Save settings (needs approval)</button>
          <RunPanel :run="run" what="Saving the network settings" />
        </template>
        <p v-if="errs.settings" class="err" role="alert">{{ errs.settings }}</p>
      </div>

      <div v-else-if="id === 'connect'" :key="'connect-' + secretTick">
        <h2>Log in to the Proxmox node once</h2>
        <Banner v-if="sess" kind="ok" title="Stored">The login is in the vault, never shown again, and destroyed after use, on cancel, or after 30 minutes. <button type="button" class="wz-btn" @click="cancelSession">Start over</button></Banner>
        <div v-else class="wz-grid">
          <Field label="Node host name or IP" :error="showErr ? fieldErr.host : ''"><template #default="{ id: i }"><input :id="i" v-model="form.host" autocomplete="off" /></template></Field>
          <Field label="SSH port" :error="showErr ? fieldErr.port : ''"><template #default="{ id: i }"><input :id="i" v-model.number="form.port" type="number" min="1" max="65535" /></template></Field>
          <Field label="User" hint="root, or a user that can run sudo without a password prompt." :error="showErr ? fieldErr.username : ''"><template #default="{ id: i }"><input :id="i" v-model="form.username" autocomplete="off" /></template></Field>
          <fieldset class="wz-field"><legend>Authentication</legend>
            <label><input type="radio" name="ns-auth" :checked="form.auth === 'password'" @change="form.auth = 'password'" /> Password</label>
            <label><input type="radio" name="ns-auth" :checked="form.auth === 'key'" @change="form.auth = 'key'" /> Private key</label>
          </fieldset>
          <Field v-if="form.auth === 'password'" label="Password" :error="showErr ? fieldErr.password : ''"><template #default="{ id: i }"><input :id="i" v-model="secrets.password" type="password" autocomplete="off" /></template></Field>
          <template v-else>
            <Field label="Private key" :error="showErr ? fieldErr.privateKey : ''"><template #default="{ id: i }"><textarea :id="i" v-model="secrets.privateKey" rows="5" spellcheck="false" autocomplete="off"></textarea></template></Field>
            <Field label="Passphrase" optional><template #default="{ id: i }"><input :id="i" v-model="secrets.passphrase" type="password" autocomplete="off" /></template></Field>
          </template>
          <HelpNote title="Optional">
            <Field label="API address if different from the SSH address" optional :hint="'This cluster\'s API: ' + (ep?.base_url ?? '')" :error="showErr ? fieldErr.apiUrl : ''"><template #default="{ id: i }"><input :id="i" v-model="form.apiUrl" placeholder="https://pve.example.net:8006" /></template></Field>
          </HelpNote>
          <div class="wz-row"><button type="button" class="wz-btn primary" :disabled="busy" @click="store">Store and fetch the host key</button></div>
        </div>
        <Banner v-if="failure" kind="bad">{{ failure }}</Banner>
        <p v-if="errs.connect" class="err" role="alert">{{ errs.connect }}</p>
      </div>

      <div v-else-if="id === 'hostkey'">
        <h2>Is this really your node?</h2>
        <template v-if="sess?.hostkey_candidate">
          <p>Nothing runs until you confirm the host key. On the node's own console run:</p>
          <CodeBlock :lines="[sess.hostkey_verify_command ?? '']" label="verify command" />
          <p class="pv-fp mono" data-test="fingerprint">{{ sess.hostkey_candidate }}</p>
          <Field label="Type or paste the fingerprint to confirm" :error="typed && !fpOk ? 'Looks like SHA256:xxxxxxxx...' : ''">
            <template #default="{ id: i }"><input :id="i" v-model="typed" class="mono" autocomplete="off" spellcheck="false" :disabled="sess.state === 'pinned'" /></template>
          </Field>
          <button v-if="sess.state !== 'pinned'" type="button" class="wz-btn primary" :disabled="busy || !sameFingerprint(typed, sess.hostkey_candidate)" @click="confirmKey">The fingerprints are identical: pin it</button>
          <Banner v-else kind="ok" title="Pinned">A different host key later stops everything.</Banner>
        </template>
        <button v-else type="button" class="wz-btn" :disabled="busy" @click="fetchKey">Fetch the host key</button>
        <Banner v-if="failure" kind="bad">{{ failure }}</Banner>
        <p v-if="errs.hostkey" class="err" role="alert">{{ errs.hostkey }}</p>
      </div>

      <div v-else-if="id === 'discover'">
        <h2>Check the node</h2>
        <p class="muted">Read-only. Confirms which node this login reaches and cross-checks its API certificate.</p>
        <button type="button" class="wz-btn primary" :disabled="runBusy" @click="runDiscover">{{ discovered ? 'Run again' : 'Discover' }}</button>
        <RunPanel :run="run" what="Reading the node" />
        <template v-if="discovered">
          <Banner kind="ok" title="Connected node">{{ discovered.node }}</Banner>
          <template v-if="discovered.apiNeedsConfirm">
            <Banner kind="warn" title="Something sits in front of the API">{{ discovered.explanation }}</Banner>
            <p class="mono small">{{ discovered.seen }}</p>
            <Field label="Type that certificate fingerprint to confirm"><template #default="{ id: i }"><input :id="i" v-model="proxyTyped" class="mono" autocomplete="off" :disabled="sess?.api_proxy === 'confirmed'" /></template></Field>
            <button v-if="sess?.api_proxy !== 'confirmed'" type="button" class="wz-btn primary" :disabled="busy || !proxyTyped.trim()" @click="confirmProxy">Continue</button>
          </template>
        </template>
        <Banner v-if="failure" kind="bad">{{ failure }}</Banner>
        <p v-if="errs.discover" class="err" role="alert">{{ errs.discover }}</p>
      </div>

      <div v-else-if="id === 'dryrun'">
        <h2>Dry run: what would change</h2>
        <p class="muted">Runs Office Unbound's node script in read-only mode. It changes nothing and stops by itself if something needs you first (for example firewall rules elsewhere in the cluster that turning the firewall on would activate).</p>
        <button type="button" class="wz-btn primary" :disabled="runBusy" @click="runDry">{{ preview ? 'Run the dry run again' : 'Run the dry run' }}</button>
        <RunPanel :run="run" what="Dry run on the node" />
        <template v-if="preview && summary">
          <Banner v-if="summary.stop" kind="bad" title="Stopped: needs you first">{{ summary.stop }}</Banner>
          <Banner v-else-if="summary.nothing" kind="ok" title="Nothing to change">The node is already prepared.</Banner>
          <Banner v-else kind="info" title="Ready">{{ summary.changes.length }} change(s) on {{ preview.node }}. Applying them needs approval.</Banner>
          <dl class="wz-dl">
            <dt>Node</dt><dd>{{ preview.node }}</dd>
            <dt>Settings</dt><dd class="mono small">{{ Object.entries(preview.settings).map(([k, v]) => `${k}=${v}`).join('  ') }}</dd>
            <dt>Script</dt><dd class="mono small">sha256 {{ preview.script_sha256 }}</dd>
          </dl>
          <h3 v-if="summary.changes.length">Changes</h3>
          <CodeBlock v-if="summary.changes.length" :lines="summary.changes" label="changes" />
          <HelpNote title="Full dry-run output"><pre class="mono small">{{ preview.dry_run.output }}</pre></HelpNote>
        </template>
        <p v-if="errs.dryrun" class="err" role="alert">{{ errs.dryrun }}</p>
      </div>

      <div v-else-if="id === 'apply'">
        <h2>Apply</h2>
        <p class="muted">High risk: it turns on the cluster's firewall (with ACCEPT policies, so other nodes keep working) and the node firewall on {{ preview?.node }}. The job reconnects with the pinned host key, re-runs the dry run and refuses if anything changed since you reviewed it, applies, checks the result through the Proxmox API, then destroys your login.</p>
        <button v-if="!runCreated || runView?.phase === 'failed'" type="button" class="wz-btn primary" :disabled="runBusy" @click="runApply">Submit for approval and apply</button>
        <RunPanel :run="run" what="Preparing the node" />
        <p v-if="errs.apply" class="err" role="alert">{{ errs.apply }}</p>
      </div>

      <div v-else class="pv-done">
        <div class="pv-bigcheck" aria-hidden="true">&#10003;</div>
        <h2>The node is prepared</h2>
        <p class="muted">Your login has been destroyed. {{ done?.verification?.ok ? 'The VNet guard and the SDN permissions were confirmed through the Proxmox API.' : '' }}</p>
        <HelpNote v-if="done" title="Output"><pre class="mono small">{{ done.output }}</pre></HelpNote>
        <p>Next: give each tenant its own network and move its deployment onto it, from <router-link to="/infrastructure/customer-networks">Customer networks</router-link>.</p>
      </div>
    </WizardShell>
  </div>
</template>
