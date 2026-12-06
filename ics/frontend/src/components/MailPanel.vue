<script setup lang="ts">
// Mail settings of one deployment (roadmap P4.2): a person's other addresses, mailbox size and file storage size, and shared mailboxes with
// who may use them. Read live from the mail and files servers (GET .../mail, .../storage); every change is a typed, approved, audited action
// (directory.account.set_aliases / set_mail_quota / set_storage_quota, directory.shared_mailbox.*). Owner: "THIS NEEDS TO BE SIMPLE".
import { computed, ref, watch } from 'vue'
import { get, type ApiError } from '../api'
import { useLoad } from '../store'
import Card from '../ui/Card.vue'
import Button from '../ui/Button.vue'
import ErrorBox from './ErrorBox.vue'
import RunPanel from '../views/providers/RunPanel.vue'
import { useRun } from '../views/providers/run'
import { RIGHTS, gbToMb, mbToGb, parseAddresses, rightLabel, sameList, usageText, type Right } from '../mail'

interface MailPerson { username: string; email: string; name: string | null; system: boolean; mailbox: boolean; aliases: string[]; mail_quota: { limit_kb: number | null; used_bytes: number | null } | null }
interface Shared { name: string; mail: string; display_name: string; members: Record<Right, string[]>; members_readable: boolean; used_bytes: number | null }
interface Mail { available: boolean; reason: string | null; domain: string | null; people: MailPerson[]; shared: Shared[]; complete: boolean }
interface Drive { username: string; limit_bytes: number | null; used_bytes: number | null }
interface Storage { available: boolean; reason: string | null; drives: Drive[] }
const MAX_MAIL_MB = 1_900_000, MAX_FILES_MB = 10_000_000

const props = defineProps<{ slug: string }>()
const enc = encodeURIComponent(props.slug)
const err = ref<ApiError | null>(null)
const mail = useLoad(async () => { try { err.value = null; return await get<Mail>(`deployments/${enc}/mail`) } catch (e) { err.value = e as ApiError; return null } }, 0)
const files = useLoad(async () => { try { return await get<Storage>(`deployments/${enc}/storage`) } catch { return null } }, 0)
const m = computed(() => mail.data.value)
const drives = computed(() => new Map((files.data.value?.drives ?? []).map((d) => [d.username, d])))
const people = computed(() => (m.value?.people ?? []).filter((p) => !p.system))
const withMailbox = computed(() => people.value.filter((p) => p.mailbox))
function reload() { void mail.reload(); void files.reload() }

const run = useRun()
const what = ref('')
async function act(label: string, action: string, params: Record<string, unknown>) {
  what.value = label
  await run.start(action, { deployment: props.slug, ...params })
  reload()
}

// ---- one person at a time
const open = ref<string | null>(null)
const f = ref({ aliases: '', mailGb: '', filesGb: '' })
function edit(p: MailPerson) {
  if (open.value === p.username) { open.value = null; return }
  open.value = p.username
  const d = drives.value.get(p.username)
  f.value = { aliases: p.aliases.map((a) => a.split('@')[0]).join('\n'), mailGb: mbToGb(p.mail_quota?.limit_kb ? p.mail_quota.limit_kb / 1024 : null),
    filesGb: mbToGb(d?.limit_bytes ? d.limit_bytes / 1048576 : null) }
}
const cur = computed(() => people.value.find((p) => p.username === open.value) ?? null)
const parsed = computed(() => parseAddresses(f.value.aliases, m.value?.domain ?? ''))
const aliasChanged = computed(() => !!cur.value && !parsed.value.bad.length && !sameList(parsed.value.list, cur.value.aliases))
const mailMb = computed(() => gbToMb(f.value.mailGb, MAX_MAIL_MB))
const filesMb = computed(() => gbToMb(f.value.filesGb, MAX_FILES_MB))
const saveAliases = () => cur.value && act(`Other addresses of ${cur.value.username}`, 'directory.account.set_aliases', { username: cur.value.username, aliases: parsed.value.list })
const saveMail = () => cur.value && mailMb.value !== undefined && act(`Mailbox size of ${cur.value.username}`, 'directory.account.set_mail_quota', { username: cur.value.username, limit_mb: mailMb.value })
const saveFiles = () => cur.value && filesMb.value !== undefined && act(`File storage of ${cur.value.username}`, 'directory.account.set_storage_quota', { username: cur.value.username, quota_mb: filesMb.value })
const mailUse = (p: MailPerson) => (p.mailbox ? usageText(p.mail_quota?.used_bytes, p.mail_quota?.limit_kb ? p.mail_quota.limit_kb * 1024 : null) : 'No mailbox yet')
function filesUse(p: MailPerson) {
  if (!files.data.value?.available) return '-'
  const d = drives.value.get(p.username)
  return d ? usageText(d.used_bytes, d.limit_bytes) : 'Not used yet'
}

// ---- shared mailboxes
const nw = ref({ name: '', display: '' })
const nameOk = computed(() => /^[a-z][a-z0-9.-]{0,30}[a-z0-9]$/.test(nw.value.name) && nw.value.display.trim().length > 0 && nw.value.display.length <= 100 && !/[<>]/.test(nw.value.display))
async function createShared() {
  if (!nameOk.value) return
  await act(`New shared mailbox ${nw.value.name}@${m.value?.domain}`, 'directory.shared_mailbox.create', { name: nw.value.name, display_name: nw.value.display.trim() })
  nw.value = { name: '', display: '' }
}
const give = ref<Record<string, { who: string; right: Right }>>({})
watch(() => m.value?.shared, (list) => { for (const s of list ?? []) if (!give.value[s.name]) give.value[s.name] = { who: '', right: 'full_access' } }, { immediate: true })
function grant(s: Shared) {
  const g = give.value[s.name]
  if (!g) return
  if (g.who) void act(`${g.who} may ${rightLabel(g.right).toLowerCase()} ${s.mail}`, 'directory.shared_mailbox.grant', { name: s.name, username: g.who, kind: g.right })
}
function revoke(s: Shared, who: string, right: Right) {
  if (window.confirm(`Take away "${rightLabel(right)}" for ${who} on ${s.mail}?`))
    void act(`${who} no longer may ${rightLabel(right).toLowerCase()} ${s.mail}`, 'directory.shared_mailbox.revoke', { name: s.name, username: who, kind: right })
}
function removeShared(s: Shared) {
  if (window.confirm(`Delete the shared mailbox ${s.mail}? Everyone loses access to it. Nothing is erased: its mail is moved aside on the mail server and kept, but no app can open it any more. Two approvers are needed.`))
    void act(`Deleting the shared mailbox ${s.mail}`, 'directory.shared_mailbox.delete', { name: s.name })
}
const holders = (s: Shared) => RIGHTS.flatMap((r) => (s.members[r.value] ?? []).map((who) => ({ who, right: r.value })))
</script>
<template>
  <Card title="Mail and storage" :hint="m?.available ? `Other addresses, sizes and shared mailboxes in ${m.domain}` : 'From the mail server'" flush data-testid="mail-panel">
    <template #actions><Button size="sm" variant="ghost" @click="reload">Refresh</Button></template>
    <ErrorBox :error="err" />
    <p v-if="m && !m.available" class="muted small pad" data-testid="mail-unavailable">{{ String(m.reason ?? '').replace(/[.\s]*$/, '.') }}</p>
    <template v-else-if="m">
      <table v-if="people.length" class="dense"><thead><tr><th>Person</th><th>Other addresses</th><th>Mailbox</th><th>Files</th><th></th></tr></thead>
        <tbody>
          <template v-for="p in people" :key="p.username">
            <tr>
              <td><b>{{ p.username }}</b><div class="muted small">{{ p.email }}</div></td>
              <td><span v-if="p.aliases.length" class="small">{{ p.aliases.join(', ') }}</span><span v-else class="muted small">None</span></td>
              <td class="small">{{ mailUse(p) }}</td>
              <td class="small">{{ filesUse(p) }}</td>
              <td class="mp-act"><Button size="sm" variant="ghost" :data-testid="'mail-edit-' + p.username" @click="edit(p)">{{ open === p.username ? 'Close' : 'Change' }}</Button></td>
            </tr>
            <tr v-if="open === p.username"><td colspan="5">
              <div class="mp-edit" data-testid="mail-editor">
                <label class="small">Other addresses (one per line; mail to them arrives in {{ p.username }}'s mailbox)
                  <textarea v-model="f.aliases" rows="3" :disabled="!p.mailbox" :placeholder="'info\nsales'" /></label>
                <span class="muted small">Each becomes <i>name</i>@{{ m.domain }}.<template v-if="parsed.bad.length"> Not usable: {{ parsed.bad.join(', ') }} (letters, digits, . _ - and only @{{ m.domain }}).</template></span>
                <Button size="sm" :disabled="!aliasChanged || !p.mailbox" :loading="run.busy.value" @click="saveAliases">Save addresses</Button>
                <label class="small">Mailbox size limit in GB (empty = no limit)<input v-model="f.mailGb" inputmode="decimal" :disabled="!p.mailbox" placeholder="no limit"></label>
                <Button size="sm" :disabled="mailMb === undefined || !p.mailbox" :loading="run.busy.value" @click="saveMail">Save mailbox size</Button>
                <label class="small">File storage limit in GB (empty = no limit)<input v-model="f.filesGb" inputmode="decimal" placeholder="no limit"></label>
                <Button size="sm" :disabled="filesMb === undefined || !files.data.value?.available" :loading="run.busy.value" @click="saveFiles">Save file storage</Button>
                <p v-if="!p.mailbox" class="muted small">{{ p.username }} has no mailbox yet: save them once under People.</p>
                <p v-if="files.data.value && !files.data.value.available" class="muted small">{{ files.data.value.reason }}</p>
                <p v-else-if="!drives.get(p.username)" class="muted small">The file storage limit can be set after {{ p.username }} signed in to Files once.</p>
              </div>
            </td></tr>
          </template>
        </tbody></table>
      <p v-else class="muted small pad">No people yet: add them under People.</p>

      <div class="pad" data-testid="mail-shared">
        <h4>Shared mailboxes</h4>
        <p class="muted small">A shared mailbox (for example info@ or support@) has no password of its own: the people you choose open it in their own mail app.</p>
        <p v-if="!m.shared.length" class="muted small">No shared mailbox yet.</p>
        <div v-for="s in m.shared" :key="s.mail" class="mp-shared">
          <div class="mp-head"><b>{{ s.display_name }}</b> <code class="small">{{ s.mail }}</code>
            <Button size="sm" variant="ghost" :loading="run.busy.value" data-testid="mail-shared-delete" @click="removeShared(s)">Delete</Button></div>
          <div class="small">
            <span v-if="!holders(s).length" class="muted">Nobody can use it yet.</span>
            <span v-for="h in holders(s)" :key="h.who + h.right" class="chip">{{ h.who }}: {{ rightLabel(h.right) }}
              <button type="button" class="x" :aria-label="'Take away ' + rightLabel(h.right) + ' for ' + h.who" @click="revoke(s, h.who, h.right)">×</button></span>
          </div>
          <div v-if="give[s.name]" class="mp-give">
            <select v-model="give[s.name].who" aria-label="Person"><option value="">Choose a person...</option>
              <option v-for="p in withMailbox" :key="p.username" :value="p.username">{{ p.username }}</option></select>
            <select v-model="give[s.name].right" aria-label="What they may do"><option v-for="r in RIGHTS" :key="r.value" :value="r.value" :title="r.help">{{ r.label }}</option></select>
            <Button size="sm" :disabled="!give[s.name].who" :loading="run.busy.value" @click="grant(s)">Give access</Button>
          </div>
        </div>
        <form class="mp-give" data-testid="mail-shared-new" @submit.prevent="createShared">
          <label class="small">New shared address<span class="mp-addr"><input v-model.trim="nw.name" autocomplete="off" placeholder="info">@{{ m.domain }}</span></label>
          <label class="small">Name people see<input v-model="nw.display" autocomplete="off" placeholder="Info desk"></label>
          <Button size="sm" type="submit" :disabled="!nameOk" :loading="run.busy.value">Create shared mailbox</Button>
        </form>
        <p class="muted small">{{ RIGHTS.map((r) => r.label + ': ' + r.help).join('. ') }}. Every change needs approval and is recorded in the audit log.</p>
        <p v-if="!m.complete" class="muted small">The list may be incomplete (very large directory or mail server).</p>
      </div>
    </template>
    <div class="pad"><RunPanel v-if="run.created.value" :run="run" :what="what" /></div>
  </Card>
</template>
<style scoped>
.pad { padding: 4px 16px 12px; } .mp-act { white-space: nowrap; text-align: right; }
.mp-edit { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 6px 10px; align-items: end; padding: 6px 0; }
.mp-edit label { display: grid; gap: 2px; } .mp-edit textarea, .mp-edit input { width: 100%; max-width: 28em; }
.mp-edit > span, .mp-edit > p { grid-column: 1 / -1; margin: 0; }
.mp-shared { border-top: 1px solid var(--line); padding: 8px 0; display: grid; gap: 6px; }
.mp-head { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; } .mp-head .btn { margin-left: auto; }
.mp-give { display: flex; flex-wrap: wrap; gap: 6px 10px; align-items: end; } .mp-give label { display: grid; gap: 2px; }
.mp-addr { display: inline-flex; align-items: center; gap: 2px; } .mp-addr input { width: 9em; }
.chip { display: inline-flex; align-items: center; gap: 4px; margin: 0 6px 4px 0; padding: 1px 6px; border: 1px solid var(--line); border-radius: 10px; }
.chip .x { border: 0; background: none; cursor: pointer; color: var(--muted, inherit); padding: 0 2px; }
h4 { margin: 10px 0 4px; font-size: 14px; }
@media (max-width: 640px) { .mp-edit { grid-template-columns: 1fr; } }
</style>
