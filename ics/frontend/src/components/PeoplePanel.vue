<script setup lang="ts">
// People of one deployment: read live from its directory; add an administrator or a user, change a password or role, lock/unlock, delete.
// Every change is a typed, audited action (directory.account.set / .lock / .delete). Owner 2026-11-20: "I should be able to create tenant(s)
// admin accounts from the console ... those accounts can login and do admin functions and also use like a regular account".
import { computed, ref } from 'vue'
import { get, type ApiError } from '../api'
import { useLoad } from '../store'
import Card from '../ui/Card.vue'
import Button from '../ui/Button.vue'
import StatusBadge from '../ui/StatusBadge.vue'
import ErrorBox from './ErrorBox.vue'
import RunPanel from '../views/providers/RunPanel.vue'
import { useRun } from '../views/providers/run'
import { ctxApi, tenantSubmitter } from '../views/tenants/context'
import { nameProblem, normaliseUsername, passwordProblem, problems, usernameProblem } from './peopleForm'

interface Person { username: string; email: string; name: string; role: 'admin' | 'user' | 'none'; locked: boolean; system: boolean }
interface People { available: boolean; reason: string | null; deployment: string; domain: string | null; people: Person[]; truncated: boolean }
// `tenant`: the panel runs inside the console's tenant context (ADR-0021 §3): it reads and submits through /tenants/<id>/admin/*, so each
// change is recorded as "platform admin X acting in tenant Y"; `readOnly` (monitoring-only or disabled tenant) hides the change buttons.
const props = defineProps<{ slug: string; tenant?: string; readOnly?: string | null }>()
const enc = encodeURIComponent(props.slug)
const err = ref<ApiError | null>(null)
async function read(): Promise<People> {
  if (!props.tenant) return get<People>(`deployments/${enc}/people`)
  const r = await ctxApi.users(props.tenant)
  const d = r.directories.find((x) => x.deployment === props.slug)
  return d ? { ...d, people: d.people } : { available: false, reason: 'This deployment has no directory yet', deployment: props.slug, domain: null, people: [], truncated: false }
}
const data = useLoad(async () => { try { err.value = null; return await read() } catch (e) { err.value = e as ApiError; return null } }, 0)
const canChange = computed(() => !props.readOnly)

const form = ref({ username: '', name: '', role: 'admin' as 'admin' | 'user', password: '' })
const editing = ref(false)
const userErr = computed(() => usernameProblem(form.value.username))
const nameErr = computed(() => nameProblem(form.value.name))
const pwErr = computed(() => passwordProblem(form.value.password, editing.value))
const blockers = computed(() => problems(form.value, editing.value))
const pwOk = computed(() => !pwErr.value)
const userOk = computed(() => !userErr.value)
const nameOk = computed(() => !nameErr.value)
// shown once the field has been typed into (or a send was tried), so an empty form does not open with red text
const touched = ref({ username: false, name: false, password: false })
const tried = ref(false)
function onUsername(e: Event) { form.value.username = normaliseUsername((e.target as HTMLInputElement).value); touched.value.username = true }
const run = useRun(props.tenant ? tenantSubmitter(props.tenant) : undefined)
const what = ref('')
async function save() {
  tried.value = true
  if (!pwOk.value || !userOk.value || !nameOk.value) return
  what.value = (editing.value ? 'Updating ' : 'Adding ') + form.value.username
  await run.start('directory.account.set', { deployment: props.slug, username: form.value.username, password: form.value.password, role: form.value.role,
    ...(form.value.name ? { display_name: form.value.name } : {}) })
  form.value.password = ''
  touched.value.password = false
  tried.value = false
  void data.reload()
}
function edit(p: Person) { editing.value = true; form.value = { username: p.username, name: p.name, role: p.role === 'admin' ? 'admin' : 'user', password: '' } }
function reset() { editing.value = false; form.value = { username: '', name: '', role: 'admin', password: '' }; touched.value = { username: false, name: false, password: false }; tried.value = false }
async function lock(p: Person) { what.value = (p.locked ? 'Unlocking ' : 'Locking ') + p.username; await run.start('directory.account.lock', { deployment: props.slug, username: p.username, locked: !p.locked }); void data.reload() }
async function remove(p: Person) {
  if (!window.confirm(`Delete ${p.username}? They can no longer sign in; their mailbox content is kept but becomes unreachable.`)) return
  what.value = 'Deleting ' + p.username; await run.start('directory.account.delete', { deployment: props.slug, username: p.username }); void data.reload()
}
// ActiveSync devices of one person and the approval-gated remote wipe (directory.account.wipe_devices, high risk; never part of Lock/Delete).
// Console only: the tenant-context submitter offers set/lock/delete, not a wipe.
interface Device { device: string; last_sync: number | null; status: number; status_name: string; history: { time: number; status_name?: string; name?: string }[] }
interface Devices { available: boolean; reason: string | null; devices: Device[]; wipe_available: boolean; wipe_unavailable_reason: string | null }
const devFor = ref<string | null>(null)
const devs = ref<Devices | null>(null)
const pick = ref<string[]>([])
async function showDevices(p: Person) {
  if (devFor.value === p.username) { devFor.value = null; return }
  devFor.value = p.username; devs.value = null; pick.value = []
  try { devs.value = await get<Devices>(`deployments/${enc}/people/${encodeURIComponent(p.username)}/devices`) } catch (e) { err.value = e as ApiError }
}
async function wipe() {
  const u = devFor.value
  if (!u || !pick.value.length) return
  if (!window.confirm(`Request a remote wipe of ${pick.value.length} device(s) of ${u}? The device erases data when it next connects while ${u} can still sign in (lock them afterwards). What is erased is decided by the device: on some phones everything, including personal data. Two approvers are needed.`)) return
  what.value = 'Remote wipe for ' + u
  await run.start('directory.account.wipe_devices', { deployment: props.slug, username: u, devices: pick.value })
}
// Kept mailboxes (a delete keeps the mail and the address): retiring one moves it aside on the mail VM, never erases it, and frees the
// address for someone new (directory.mailbox.retire, high risk). Console only, like the device list.
interface Kept { username: string; mail: string; state: string }
interface KeptList { available: boolean; reason: string | null; kept: Kept[]; retired: number; complete: boolean }
const kept = ref<KeptList | null>(null)
const keptOpen = ref(false)
async function showKept() {
  keptOpen.value = !keptOpen.value
  if (!keptOpen.value) return
  kept.value = null
  try { kept.value = await get<KeptList>(`deployments/${enc}/mailboxes/kept`) } catch (e) { err.value = e as ApiError }
}
async function retire(k: Kept) {
  if (!window.confirm(`Retire the kept mailbox ${k.mail}? Nothing is erased: its content is moved aside on the mail server and kept, but no app can open it any more. The address can then be given to someone new, whose mailbox starts empty.`)) return
  what.value = 'Retiring the mailbox ' + k.mail
  await run.start('directory.mailbox.retire', { deployment: props.slug, username: k.username })
  keptOpen.value = false
}
const when = (t: number | null) => (t ? new Date(t * 1000).toLocaleString() : '-')
const ROLE: Record<string, string> = { admin: 'Administrator', user: 'User', none: 'No access groups' }
</script>
<template>
  <Card title="People" :hint="data.data.value?.available ? `${data.data.value.people.length} in ${data.data.value.domain}` : 'From the deployment directory'" flush data-testid="people-panel">
    <template #actions><Button size="sm" variant="ghost" @click="data.reload()">Refresh</Button></template>
    <ErrorBox :error="err" />
    <p v-if="data.data.value && !data.data.value.available" class="muted small pad" data-testid="people-unavailable">{{ String(data.data.value.reason ?? '').replace(/[.\s]*$/, '.') }}
      People can be managed once the deployment's identity VM answers (deployments created before 0.8.0 need recreating).</p>
    <table v-if="data.data.value?.people.length" class="dense"><thead><tr><th>User</th><th>Name</th><th>Role</th><th>Status</th><th></th></tr></thead>
      <tbody><tr v-for="p in data.data.value.people" :key="p.username">
        <td><b>{{ p.username }}</b><div class="muted small">{{ p.email }}</div></td>
        <td>{{ p.name }}</td>
        <td>{{ ROLE[p.role] }}<span v-if="p.system" class="muted small"> (deployment administrator)</span></td>
        <td><StatusBadge :s="p.locked ? 'warning' : 'ok'" :text="p.locked ? 'Locked' : 'Active'" /></td>
        <td class="pp-act">
          <template v-if="!p.system && canChange">
            <Button size="sm" variant="ghost" @click="edit(p)">Change</Button>
            <Button size="sm" variant="ghost" @click="lock(p)">{{ p.locked ? 'Unlock' : 'Lock' }}</Button>
            <Button size="sm" variant="ghost" @click="remove(p)">Delete</Button>
            <Button v-if="!tenant" size="sm" variant="ghost" data-testid="people-devices" @click="showDevices(p)">Devices</Button>
          </template>
          <span v-else-if="p.system" class="muted small">Password under "Open your apps"</span>
        </td>
      </tr></tbody></table>
    <p v-else-if="data.data.value?.available" class="muted small pad">No people yet.</p>
    <div v-if="devFor && !tenant" class="pad" data-testid="people-device-list">
      <h4>Phones and tablets of {{ devFor }} (ActiveSync)</h4>
      <p v-if="!devs" class="muted small">Reading the devices...</p>
      <p v-else-if="!devs.available" class="muted small">{{ devs.reason }}</p>
      <template v-else>
        <p v-if="!devs.devices.length" class="muted small">No ActiveSync device has synchronised for this person.</p>
        <table v-else class="dense"><thead><tr><th></th><th>Device</th><th>Last sync</th><th>Wipe state</th></tr></thead>
          <tbody><tr v-for="d in devs.devices" :key="d.device">
            <td><input v-model="pick" type="checkbox" :value="d.device" :disabled="!devs.wipe_available" :aria-label="'Select ' + d.device"></td>
            <td><code>{{ d.device }}</code></td><td>{{ when(d.last_sync) }}</td><td>{{ d.status_name.replace(/_/g, ' ') }}</td>
          </tr></tbody></table>
        <p v-if="!devs.wipe_available" class="muted small">Remote wipe is not available here: {{ devs.wipe_unavailable_reason }}</p>
        <p v-else class="muted small">Locking or deleting a person ends their sessions but never wipes a device. A wipe is a separate request that two approvers confirm.
          An acknowledgement in the list is the device's own statement, not proof that data was erased.</p>
        <Button v-if="devs.wipe_available && devs.devices.length" size="sm" variant="danger" :disabled="!pick.length" :loading="run.busy.value" @click="wipe">Request remote wipe</Button>
      </template>
    </div>
    <div v-if="!tenant && data.data.value?.available && canChange" class="pad" data-testid="people-kept">
      <Button size="sm" variant="ghost" @click="showKept">{{ keptOpen ? 'Hide kept mailboxes' : 'Kept mailboxes of deleted people' }}</Button>
      <template v-if="keptOpen">
        <p v-if="!kept" class="muted small">Reading the mailboxes...</p>
        <p v-else-if="!kept.available" class="muted small">{{ kept.reason }}</p>
        <template v-else>
          <p v-if="!kept.kept.length" class="muted small">No kept mailbox: every mailbox belongs to a person in the directory.<template v-if="kept.retired"> {{ kept.retired }} retired earlier.</template></p>
          <table v-else class="dense"><thead><tr><th>Address</th><th>State</th><th></th></tr></thead>
            <tbody><tr v-for="k in kept.kept" :key="k.mail">
              <td><code>{{ k.mail }}</code></td><td>{{ k.state }}</td>
              <td class="pp-act"><Button size="sm" variant="danger" :loading="run.busy.value" data-testid="people-retire" @click="retire(k)">Retire</Button></td>
            </tr></tbody></table>
          <p class="muted small">Deleting a person keeps their mailbox, and that mailbox keeps the address, so the user name cannot be given to someone new.
            Retiring moves the content aside on the mail server (kept, not erased; no app can open it any more) and frees the address.</p>
          <p v-if="!kept.complete" class="muted small">The list may be incomplete (very large directory or mail server).</p>
        </template>
      </template>
    </div>
    <p v-if="readOnly && data.data.value?.available" class="muted small pad" data-testid="people-readonly">{{ readOnly }}</p>
    <form v-if="data.data.value?.available && canChange" class="pp-form pad" @submit.prevent="save">
      <h4>{{ editing ? 'Change ' + form.username : 'Add a person' }}</h4>
      <label class="small">User name<input :value="form.username" :disabled="editing" autocomplete="off" placeholder="jane" data-testid="people-username"
          :aria-invalid="(touched.username || tried) && !!userErr" @input="onUsername">
        <span v-if="(touched.username || tried) && userErr && !editing" class="pp-err" role="alert">{{ userErr }}</span></label>
      <label class="small">Full name<input v-model.trim="form.name" autocomplete="off" placeholder="Jane Doe" :aria-invalid="!!nameErr" @input="touched.name = true">
        <span v-if="nameErr" class="pp-err" role="alert">{{ nameErr }}</span></label>
      <label class="small">Role
        <select v-model="form.role"><option value="admin">Administrator (manages the organisation; also uses mail, files, documents)</option>
          <option value="user">User (mail, files, documents)</option></select></label>
      <label class="small">Password<input v-model="form.password" type="password" autocomplete="new-password" maxlength="128" data-testid="people-password"
          :aria-invalid="(touched.password || tried) && !!pwErr" @input="touched.password = true">
        <span v-if="(touched.password || tried) && pwErr" class="pp-err" role="alert">{{ pwErr }}</span></label>
      <Button size="sm" type="submit" :disabled="!pwOk || !userOk || !nameOk" :loading="run.busy.value" :title="blockers.join(' ')">{{ editing ? 'Save' : 'Add person' }}</Button>
      <Button v-if="editing" size="sm" variant="ghost" type="button" @click="reset">Cancel</Button>
      <p v-if="blockers.length" class="small pp-need" data-testid="people-blockers">To {{ editing ? 'save' : 'add this person' }}: {{ blockers.join(' ') }}</p>
      <p class="muted small">Signs in as {{ form.username || 'name' }}@{{ data.data.value?.domain ?? 'domain' }} at the portal; gets a mailbox. Password: 8 to 128 characters; letters, digits, symbols and spaces (not at the start or end). Changes need approval and are recorded in the audit log.<template v-if="tenant"> The tenant's administrators see them in their Requests list as made by you; making an administrator or changing an administrator's password needs the high-impact approval.</template></p>
    </form>
    <div class="pad"><RunPanel v-if="run.created.value" :run="run" :what="what" /></div>
  </Card>
</template>
<style scoped>
.pad { padding: 4px 16px 12px; } .pp-act { white-space: nowrap; text-align: right; }
.pp-form { display: flex; flex-wrap: wrap; gap: 8px 10px; align-items: start; border-top: 1px solid var(--line); margin-top: 6px; }
/* fields line up by their tops, so a hint under one field (0.13.79) does not lift it above the others; the buttons sit level with the inputs */
.pp-form > .btn { margin-top: 20px; }
.pp-form h4 { width: 100%; margin: 10px 0 0; font-size: 14px; }
.pp-form label { display: grid; gap: 2px; } .pp-form input { width: 12em; } .pp-form select { max-width: 26em; }
.pp-form p { width: 100%; margin: 4px 0 0; }
.pp-err { color: var(--bad); font-size: 12px; max-width: 18em; } .pp-need { color: var(--muted); }
</style>
