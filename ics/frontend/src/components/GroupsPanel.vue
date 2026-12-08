<script setup lang="ts">
// Groups of one deployment (roadmap P4.2): groups people can be put in ("Sales"), for sharing files and folders. Read live from the
// deployment's directory; every change is a typed, audited action (directory.group.create / .update / .delete / .set_members / .set_mail).
// A group can have its own mail address: mail sent to it reaches every member who has a mailbox.
// Built-in groups (mail, administrators, files roles) are shown but can never be changed here. Owner: "THIS NEEDS TO BE SIMPLE".
import { computed, ref } from 'vue'
import { get, type ApiError } from '../api'
import { useLoad } from '../store'
import Card from '../ui/Card.vue'
import Button from '../ui/Button.vue'
import ErrorBox from './ErrorBox.vue'
import RunPanel from '../views/providers/RunPanel.vue'
import { useRun } from '../views/providers/run'
import { tenantSubmitter } from '../views/tenants/context'
import { DESC, SENDERS_LABEL, defaultSenders, localProblem, nameProblem, type Group, type Groups, type Senders } from './groups'
const props = defineProps<{ slug: string; tenant?: string; readOnly?: string | null }>()
const enc = encodeURIComponent(props.slug)
const err = ref<ApiError | null>(null)
const data = useLoad(async () => { try { err.value = null; return await get<Groups>(`deployments/${enc}/groups`) } catch (e) { err.value = e as ApiError; return null } }, 0)
const own = computed(() => (data.data.value?.groups ?? []).filter((g) => !g.system))
const builtIn = computed(() => (data.data.value?.groups ?? []).filter((g) => g.system).map((g) => g.name))
const names = computed(() => Object.fromEntries((data.data.value?.people ?? []).map((p) => [p.username, p.name])))
const canChange = computed(() => !props.readOnly)
const canManage = computed(() => canChange.value && !!data.data.value?.can_manage)
const run = useRun(props.tenant ? tenantSubmitter(props.tenant) : undefined)
const what = ref('')

const form = ref({ name: '', description: '' })
const editing = ref<string | null>(null)   // the group being renamed / described, or null for a new group
const formProblem = computed(() => nameProblem(form.value.name) ?? (DESC.test(form.value.description) ? null : 'Description: one line, letters, digits and simple punctuation.'))
async function save() {
  if (!form.value.name || formProblem.value) return
  const desc = form.value.description.trim()
  if (editing.value) {
    what.value = 'Changing the group ' + editing.value
    await run.start('directory.group.update', { deployment: props.slug, name: editing.value, description: desc,
      ...(form.value.name !== editing.value ? { new_name: form.value.name } : {}) })
  } else {
    what.value = 'Creating the group ' + form.value.name
    await run.start('directory.group.create', { deployment: props.slug, name: form.value.name, ...(desc ? { description: desc } : {}) })
  }
  reset(); void data.reload()
}
function edit(g: Group) { editing.value = g.name; form.value = { name: g.name, description: g.description }; membersOf.value = null }
function reset() { editing.value = null; form.value = { name: '', description: '' } }
async function remove(g: Group) {
  if (!window.confirm(`Delete the group ${g.name}? Its ${g.members.length} member(s) stay, but files and folders shared with the group are no longer shared with them.`)) return
  what.value = 'Deleting the group ' + g.name
  await run.start('directory.group.delete', { deployment: props.slug, name: g.name }); void data.reload()
}

// members: tick the people who should be in the group; only the difference is sent
const membersOf = ref<string | null>(null)
const picked = ref<string[]>([])
function openMembers(g: Group) {
  if (membersOf.value === g.name) { membersOf.value = null; return }
  membersOf.value = g.name; picked.value = [...g.members]; reset()
}
const current = computed(() => own.value.find((g) => g.name === membersOf.value) ?? null)
const diff = computed(() => {
  const now = new Set(current.value?.members ?? []), want = new Set(picked.value)
  return { add: [...want].filter((u) => !now.has(u)).sort(), remove: [...now].filter((u) => !want.has(u)).sort() }
})
async function saveMembers() {
  const g = current.value
  if (!g || (!diff.value.add.length && !diff.value.remove.length)) return
  what.value = 'Changing the members of ' + g.name
  await run.start('directory.group.set_members', { deployment: props.slug, name: g.name, add: diff.value.add, remove: diff.value.remove })
  membersOf.value = null; void data.reload()
}

// mail address: the part before @ only
const mailOf = ref<string | null>(null)
const senders = ref<Senders>('organisation')
const sendersOk = computed(() => !!data.data.value?.mail_senders_available)
const membersOk = computed(() => !!data.data.value?.mail_members_available)
const local = ref('')
const mailProblem = computed(() => localProblem(local.value))
function openMail(g: Group) {
  if (mailOf.value === g.name) { mailOf.value = null; return }
  mailOf.value = g.name; local.value = g.mail ? g.mail.split('@')[0] : g.name.toLowerCase(); senders.value = defaultSenders(g, sendersOk.value)
  membersOf.value = null; reset()
}
async function saveMail(remove = false) {
  const g = own.value.find((x) => x.name === mailOf.value)
  if (!g || (!remove && (!local.value || mailProblem.value))) return
  what.value = remove ? 'Removing the mail address of ' + g.name : 'Setting the mail address of ' + g.name
  await run.start('directory.group.set_mail', { deployment: props.slug, name: g.name, ...(remove ? {} : { address: local.value, senders: senders.value }) })
  mailOf.value = null; void data.reload()
}
const who = (u: string) => names.value[u] && names.value[u] !== u ? `${names.value[u]} (${u})` : u
</script>
<template>
  <Card title="Groups" :hint="data.data.value?.available ? `${own.length} in ${data.data.value.domain}` : 'From the deployment directory'" flush data-testid="groups-panel">
    <template #actions><Button size="sm" variant="ghost" @click="data.reload()">Refresh</Button></template>
    <ErrorBox :error="err" />
    <p v-if="data.data.value && !data.data.value.available" class="muted small pad" data-testid="groups-unavailable">{{ data.data.value.reason }}</p>
    <template v-if="data.data.value?.available">
      <p class="muted small pad">Put people in groups such as "Sales" to share files and folders with everyone in the group at once.
        <template v-if="data.data.value.mail_distribution">Give a group a mail address and mail sent to it reaches everyone in the group.</template>
        <template v-else>Group mail addresses: {{ data.data.value.mail_unavailable_reason || 'not available yet' }}.</template></p>
      <table v-if="own.length" class="dense"><thead><tr><th>Group</th><th>Mail</th><th>Who can write</th><th>Members</th><th></th></tr></thead>
        <tbody><tr v-for="g in own" :key="g.name">
          <td><b>{{ g.name }}</b><div v-if="g.description" class="muted small">{{ g.description }}</div></td>
          <td class="small" data-testid="groups-mail">{{ g.mail || '—' }}</td>
          <td class="small" data-testid="groups-mail-senders">{{ g.mail ? SENDERS_LABEL[g.mail_senders ?? 'anyone'] : '—' }}</td>
          <td>{{ g.members.length ? g.members.map(who).join(', ') : 'Nobody yet' }}</td>
          <td class="gp-act">
            <template v-if="canChange">
              <Button size="sm" variant="ghost" data-testid="groups-members" @click="openMembers(g)">Members</Button>
              <Button v-if="data.data.value.mail_distribution" size="sm" variant="ghost" data-testid="groups-mail-edit" @click="openMail(g)">Mail</Button>
              <Button v-if="canManage" size="sm" variant="ghost" @click="edit(g)">Rename</Button>
              <Button v-if="canManage" size="sm" variant="ghost" data-testid="groups-delete" @click="remove(g)">Delete</Button>
            </template>
          </td>
        </tr></tbody></table>
      <p v-else class="muted small pad">No groups yet.</p>
      <div v-if="current" class="pad" data-testid="groups-member-list">
        <h4>Who is in {{ current.name }}?</h4>
        <div class="gp-people">
          <label v-for="p in data.data.value.people" :key="p.username" class="small"><input v-model="picked" type="checkbox" :value="p.username"> {{ who(p.username) }}</label>
        </div>
        <Button size="sm" :disabled="!diff.add.length && !diff.remove.length" :loading="run.busy.value" data-testid="groups-save-members" @click="saveMembers">Save members</Button>
        <Button size="sm" variant="ghost" @click="membersOf = null">Cancel</Button>
      </div>
      <form v-if="mailOf" class="gp-form pad" data-testid="groups-mail-form" @submit.prevent="saveMail()">
        <h4>Mail address of {{ mailOf }}</h4>
        <label class="small">Address<span class="gp-addr"><input v-model.trim="local" autocomplete="off" maxlength="32" data-testid="groups-mail-local">@{{ data.data.value.domain }}</span></label>
        <fieldset class="gp-senders small" data-testid="groups-mail-senders-choice"><legend>Who can write to it</legend>
          <label><input v-model="senders" type="radio" value="organisation" :disabled="!sendersOk" data-testid="groups-mail-org"> People in the organisation</label>
          <label><input v-model="senders" type="radio" value="members" :disabled="!membersOk" data-testid="groups-mail-members"> Members of the group only</label>
          <label><input v-model="senders" type="radio" value="anyone" data-testid="groups-mail-anyone"> Anyone, also from outside</label>
          <span v-if="!sendersOk" class="muted">{{ data.data.value.mail_senders_unavailable_reason }}</span>
          <span v-else-if="!membersOk" class="muted">{{ data.data.value.mail_members_unavailable_reason }}</span>
        </fieldset>
        <Button size="sm" type="submit" :disabled="!local || !!mailProblem" :loading="run.busy.value" data-testid="groups-mail-save">Save address</Button>
        <Button v-if="own.find((x) => x.name === mailOf)?.mail" size="sm" variant="ghost" type="button" data-testid="groups-mail-remove" @click="saveMail(true)">Remove address</Button>
        <Button size="sm" variant="ghost" type="button" @click="mailOf = null">Cancel</Button>
        <p v-if="mailProblem" class="small bad-text" role="alert">{{ mailProblem }}</p>
        <p class="muted small">Members without a mailbox are skipped.</p>
      </form>
      <p v-if="builtIn.length" class="muted small pad" data-testid="groups-builtin">Built-in groups (managed automatically, cannot be changed here): {{ builtIn.join(', ') }}.</p>
      <p v-if="readOnly" class="muted small pad">{{ readOnly }}</p>
      <p v-else-if="!data.data.value.can_manage" class="muted small pad" data-testid="groups-manage-unavailable">You can change who is in a group. {{ data.data.value.manage_unavailable_reason }}.</p>
      <form v-if="canManage" class="gp-form pad" @submit.prevent="save">
        <h4>{{ editing ? 'Rename ' + editing : 'New group' }}</h4>
        <label class="small">Name<input v-model.trim="form.name" autocomplete="off" placeholder="Sales" maxlength="32" data-testid="groups-name"></label>
        <label class="small">Description (optional)<input v-model="form.description" autocomplete="off" placeholder="Sales team" maxlength="100"></label>
        <Button size="sm" type="submit" :disabled="!form.name || !!formProblem" :loading="run.busy.value">{{ editing ? 'Save' : 'Create group' }}</Button>
        <Button v-if="editing" size="sm" variant="ghost" type="button" @click="reset">Cancel</Button>
        <p v-if="formProblem" class="small bad-text" role="alert">{{ formProblem }}</p>
        <p class="muted small">Changes need approval and are recorded in the audit log.</p>
      </form>
    </template>
    <div class="pad"><RunPanel v-if="run.created.value" :run="run" :what="what" /></div>
  </Card>
</template>
<style scoped>
.pad { padding: 4px 16px 12px; } .gp-act { white-space: nowrap; text-align: right; }
.gp-people { display: grid; grid-template-columns: repeat(auto-fill, minmax(14em, 1fr)); gap: 4px 12px; margin: 6px 0 10px; }
.gp-form { display: flex; flex-wrap: wrap; gap: 8px 10px; align-items: end; border-top: 1px solid var(--line); margin-top: 6px; }
.gp-form h4 { width: 100%; margin: 10px 0 0; font-size: 14px; }
.gp-form label { display: grid; gap: 2px; } .gp-form input { width: 14em; }
.gp-form p { width: 100%; margin: 4px 0 0; }
.bad-text { color: var(--bad, #b42318); }
.gp-senders { border: 0; padding: 0; margin: 0; display: flex; flex-direction: column; gap: 2px; } .gp-senders legend { padding: 0; }
.gp-addr { display: flex; align-items: center; gap: 4px; } .gp-addr input { width: 10em; }
</style>
