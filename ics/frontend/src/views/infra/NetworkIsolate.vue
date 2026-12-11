<script setup lang="ts">
// "Isolate a tenant" (owner 2026-12-11: "we should have a simple wizard to do that"): one guided path from a prepared node to a tenant whose
// deployment runs on its own network. Node > Tenant > Network > Move > Done. Every change is the same typed plan as on Customer networks
// (network.vnet.ensure, network.isolation.verify, deployment.network.move bound to its preview's plan_hash), approved and run as a job; this
// page only chains them and shows each one's progress. Preparing the node stays in its own wizard (it needs an administrator's SSH login).
import { computed, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { get, post } from '../../api'
import { Banner, HelpNote, WizardShell, useWizard, type Errors, type StepDef } from '../../wizards/kit'
import RunPanel from '../providers/RunPanel.vue'
import { useRun } from '../providers/run'
import { msg } from '../providers/api'
import { downtimeMinutes, ensurePlan, movePlan, verifyPlan, type Candidate, type MovePreview } from './netplans'
import '../providers/providers.css'

interface Dep { slug: string; status: string; on_vnet: boolean }
interface Ep { endpoint_id: string; endpoint: string; supernet?: string; flows?: { route_via?: string }; privileges?: { ok: boolean } | null
  host_route?: { ok: boolean; needed?: string | null } }
interface Assignment { id: string; customer: string; customer_name: string; endpoint: string | null; vnet: string; subnet: string; state: string
  in_sync: boolean | null; last_verified_at: string | null; deployments: Dep[] }
interface Networks { endpoints: Ep[]; assignments: Assignment[]; candidates?: Candidate[] }
interface Tenant { customer: string; name: string; endpoint: string; deployments: string[] }

const route = useRoute()
const net = ref<Networks | null>(null)
const failure = ref('')
const customer = ref<string>((route.query.tenant as string | undefined) ?? '')
const preview = ref<MovePreview | null>(null)
const moving = ref('')
const run = useRun()
const { busy: runBusy, view: runView } = run

async function load() {
  try { net.value = await get<Networks>('networks'); failure.value = '' } catch (e) { failure.value = msg(e) }
}
void load()

const ep = computed(() => net.value?.endpoints[0] ?? null)
const prepared = computed(() => ep.value?.privileges?.ok === true)
const routeOk = computed(() => ep.value?.host_route?.ok === true)
const tenants = computed<Tenant[]>(() => {
  const n = net.value
  if (!n) return []
  const out: Tenant[] = (n.candidates ?? []).map((c) => ({ customer: c.customer, name: c.customer_name, endpoint: c.endpoint, deployments: c.deployments }))
  for (const a of n.assignments) {
    if (a.endpoint && !out.some((t) => t.customer === a.customer) && (a.state !== 'ready' || !a.last_verified_at || a.deployments.some((d) => !d.on_vnet)))
      out.push({ customer: a.customer, name: a.customer_name, endpoint: a.endpoint, deployments: a.deployments.map((d) => d.slug) })
  }
  return out
})
watch(tenants, (t) => { if (!customer.value && t.length === 1) customer.value = t[0].customer }, { immediate: true })
const tenant = computed(() => tenants.value.find((t) => t.customer === customer.value) ?? null)
const assignment = computed(() => net.value?.assignments.find((a) => a.customer === customer.value) ?? null)
const networkReady = computed(() => !!assignment.value && assignment.value.state === 'ready' && assignment.value.in_sync === true && !!assignment.value.last_verified_at)
const toMove = computed(() => (assignment.value?.deployments ?? []).filter((d) => !d.on_vnet))
const allMoved = computed(() => !!assignment.value && assignment.value.deployments.length > 0 && toMove.value.length === 0)

const steps: StepDef<unknown>[] = [
  { id: 'node', title: 'Node', validate: (): Errors => (prepared.value && routeOk.value ? {} : { node: 'Prepare the node first (button above).' }) },
  { id: 'tenant', title: 'Tenant', validate: (): Errors => (tenant.value ? {} : { tenant: 'Choose a tenant.' }) },
  { id: 'network', title: 'Network', validate: (): Errors => (networkReady.value ? {} : { network: 'Create and check the network first.' }) },
  { id: 'move', title: 'Move', validate: (): Errors => (allMoved.value ? {} : { move: 'Move the deployment first.' }) },
  { id: 'done', title: 'Done' },
]
const w = useWizard(steps, {} as unknown)
const id = computed(() => w.current.value.id)
const errs = computed(() => w.m.errors)
const shellSteps = steps.map((x) => ({ id: x.id, title: x.title }))

/** Network step: create the tenant's network (skipped when it exists), then check its isolation; each an approved job. */
async function makeNetwork() {
  const t = tenant.value
  if (!t) return
  if (!assignment.value || assignment.value.state !== 'ready') {
    const p = ensurePlan(t.endpoint, t.customer)
    const j = await run.start(p.action, p.params)
    await load()
    if (j?.status !== 'succeeded') return
    run.reset()
  }
  const v = verifyPlan(t.endpoint, t.customer)
  await run.start(v.action, v.params)
  await load()
}
async function loadPreview() {
  const d = toMove.value[0]
  preview.value = null
  if (!d) return
  try { preview.value = await post<MovePreview>(`deployments/${encodeURIComponent(d.slug)}/network/move/preview`, {}); failure.value = '' }
  catch (e) { failure.value = `${d.slug}: ${msg(e)}` }
}
async function move() {
  if (!preview.value) return
  moving.value = preview.value.deployment_id
  const p = movePlan(preview.value)
  await run.start(p.action, p.params)
  await load()
  if (toMove.value.length) await loadPreview()
}
watch(id, (v) => {
  if (runBusy.value) return
  run.reset()
  if (v === 'move' && !preview.value) void loadPreview()
})
</script>

<template>
  <div class="pv-wiz">
    <WizardShell title="Isolate a tenant"
      subtitle="Puts a tenant's VMs on their own private network. Four steps; nothing changes until you approve each one."
      :steps="shellSteps" :index="w.m.index" :reached="w.m.reached" :hide-next="id === 'done'" :busy="runBusy"
      @next="w.next()" @back="w.back()" @goto="w.goto($event)">
      <Banner v-if="failure" kind="bad" title="Could not load">{{ failure }}</Banner>

      <div v-if="id === 'node'" data-testid="iso-node">
        <h2>1. Is the Proxmox node ready?</h2>
        <p class="muted">The tenant networks live inside the node{{ ep?.flows?.route_via ? ' (' + ep.flows.route_via + ')' : '' }}: no VLANs, nothing to change on your switch or router.</p>
        <ul class="iso-checks">
          <li :data-ok="routeOk"><b>{{ routeOk ? '✓' : '✗' }}</b> This console can reach the tenant networks
            <span v-if="!routeOk && ep?.host_route?.needed" class="mono small"> (add: {{ ep.host_route.needed }})</span></li>
          <li :data-ok="prepared"><b>{{ prepared ? '✓' : '✗' }}</b> The node is prepared (private network area, firewall, internet access)</li>
        </ul>
        <template v-if="!prepared">
          <p>Preparing the node is done once, with your root login to it. It has its own short wizard; come back here when it is finished.</p>
          <router-link class="wz-btn primary" data-testid="iso-prepare" to="/infrastructure/customer-networks/setup?next=isolate">Prepare the node</router-link>
        </template>
        <p v-else class="muted">Ready. Press Next.</p>
        <p v-if="errs.node" class="err" role="alert">{{ errs.node }}</p>
      </div>

      <div v-else-if="id === 'tenant'" data-testid="iso-tenant">
        <h2>2. Which tenant?</h2>
        <p v-if="!tenants.length" class="muted">Every tenant with a deployment is already isolated.</p>
        <fieldset v-else class="wz-field"><legend>Tenant</legend>
          <label v-for="t in tenants" :key="t.customer" class="iso-opt">
            <input v-model="customer" type="radio" name="tenant" :value="t.customer" />
            <span><b>{{ t.name }}</b> <span class="muted">· {{ t.deployments.length ? t.deployments.join(', ') : 'no deployment' }}</span></span>
          </label>
        </fieldset>
        <p v-if="errs.tenant" class="err" role="alert">{{ errs.tenant }}</p>
      </div>

      <div v-else-if="id === 'network'" data-testid="iso-network">
        <h2>3. Give {{ tenant?.name }} its own network</h2>
        <p class="muted">Creates the tenant's private network (its own address range) with a firewall that blocks other tenants, your office network
          and the node, then checks that the isolation is really in place. Nothing is moved yet; the deployment keeps running.</p>
        <p v-if="assignment" class="small">Network <span class="mono">{{ assignment.vnet }}</span>, addresses <span class="mono">{{ assignment.subnet }}</span>:
          <b>{{ networkReady ? 'ready and checked' : assignment.state === 'ready' ? 'created, not checked yet' : assignment.state }}</b></p>
        <button v-if="!networkReady" type="button" class="wz-btn primary" data-testid="iso-make-network" :disabled="runBusy" @click="makeNetwork">
          {{ assignment && assignment.state === 'ready' ? 'Check isolation' : 'Create network' }}</button>
        <p v-else class="muted">Done. Press Next.</p>
        <RunPanel :run="run" what="Tenant network" />
        <p v-if="errs.network" class="err" role="alert">{{ errs.network }}</p>
      </div>

      <div v-else-if="id === 'move'" data-testid="iso-move">
        <h2>4. Move {{ toMove[0]?.slug ?? 'the deployment' }} onto it</h2>
        <template v-if="preview && !allMoved">
          <p>Each VM gets a snapshot, then moves, one at a time, in this order: <b>{{ preview.order.join(' → ') }}</b> (the web gateway last).
            Expect about <b>{{ downtimeMinutes(preview) }} minute{{ downtimeMinutes(preview) === 1 ? '' : 's' }}</b> of interruption in total.</p>
          <HelpNote title="New addresses and what happens if something goes wrong">
            <ul><li v-for="(a, n) in preview.addresses" :key="n"><span class="mono">{{ n }}</span>: <span class="mono">{{ a }}</span></li></ul>
            <ul><li v-for="r in preview.rollback" :key="r">{{ r }}</li></ul>
            <ul><li v-for="h in preview.host_updates" :key="h">{{ h }}</li></ul>
          </HelpNote>
          <button v-if="!run.created.value || runView?.phase === 'failed'" type="button" class="wz-btn primary" data-testid="iso-move-go" :disabled="runBusy" @click="move">
            Move {{ preview.deployment_id }}</button>
        </template>
        <p v-else-if="allMoved" class="muted">Every deployment of this tenant is on its network. Press Next.</p>
        <p v-else-if="!failure" class="muted">Preparing the move plan…</p>
        <RunPanel :run="run" :what="'Moving ' + moving" />
        <p v-if="errs.move" class="err" role="alert">{{ errs.move }}</p>
      </div>

      <div v-else class="pv-done" data-testid="iso-done">
        <div class="pv-bigcheck" aria-hidden="true">&#10003;</div>
        <h2>{{ tenant?.name }} is isolated</h2>
        <p class="muted">Its VMs run on <span class="mono">{{ assignment?.vnet }}</span> ({{ assignment?.subnet }}). Public web traffic already follows
          the gateway. The tenant's network is checked again from <router-link to="/infrastructure/customer-networks">Customer networks</router-link>.</p>
      </div>
    </WizardShell>
  </div>
</template>

<style scoped>
.iso-checks { list-style: none; padding: 0; margin: 12px 0; display: grid; gap: 6px }
.iso-checks li[data-ok="true"] b { color: var(--ok) }
.iso-checks li[data-ok="false"] b { color: var(--bad) }
.iso-opt { display: flex; gap: 10px; align-items: center; padding: 8px 0 }
</style>
