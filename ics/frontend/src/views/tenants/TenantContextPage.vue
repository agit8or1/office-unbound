<script setup lang="ts">
// ADR-0021 §3: the console in a tenant context. The tenant's sections only, in the order and words of the tenant's portal organisation
// admin (Overview, Users, Apps, Domains, Requests). Every read and change goes through /tenants/<id>/admin/*, which re-checks scope and
// role server-side; the banner and the sidebar come from the shell (App.vue, TenantBanner).
import { computed, onMounted, watch, watchEffect } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { crumbLabel } from '../../format'
import { fmtTime, useLoad } from '../../store'
import PageHeader from '../../ui/PageHeader.vue'
import Card from '../../ui/Card.vue'
import Tabs from '../../ui/Tabs.vue'
import EmptyState from '../../ui/EmptyState.vue'
import StatusBadge from '../../ui/StatusBadge.vue'
import StatCard from '../../ui/StatCard.vue'
import ErrorBox from '../../components/ErrorBox.vue'
import PeoplePanel from '../../components/PeoplePanel.vue'
import GroupsPanel from '../../components/GroupsPanel.vue'
import BrandingPanel from '../../components/BrandingPanel.vue'
import DnsCheck from './DnsCheck.vue'
import { REQUEST_TONE, SECTION_LABEL, ctxApi, enterTenant, tenantCtx } from './context'

const props = defineProps<{ id: string; tab?: string }>()
const route = useRoute()
const router = useRouter()
const s = useLoad(() => ctxApi.summary(props.id))
const reqs = useLoad(() => ctxApi.requests(props.id))
const TABS = computed(() => (s.data.value?.sections ?? Object.keys(SECTION_LABEL)).map((id) => ({ id, label: SECTION_LABEL[id] ?? id })))
const tab = computed({
  get: () => (props.tab && SECTION_LABEL[props.tab] ? props.tab : 'overview'),
  set: (v: string) => { void router.replace({ path: `/tenant-view/${props.id}/${v}`, query: route.query }) },
})
// opened by a link or a reload: enter the context (audited) unless this tab is already in it
onMounted(() => { if (tenantCtx.active?.id !== props.id) void enterTenant(props.id).catch(() => { /* the summary read shows the error */ }) })
watch(() => props.id, () => { void s.reload(); void reqs.reload(); if (tenantCtx.active?.id !== props.id) void enterTenant(props.id).catch(() => {}) })
watch(tab, (t) => { if (t === 'requests') void reqs.reload() })
watchEffect(() => { crumbLabel.value = s.data.value?.tenant.name ?? '' })
const withDomain = computed(() => (s.data.value?.deployments ?? []).filter((d) => d.domain))
const APP_LABEL: Record<string, string> = { mail: 'Mail, calendar and contacts', files: 'Files and documents' }
const platformReqs = computed(() => (reqs.data.value ?? []).filter((r) => r.platform).length)
</script>
<template>
  <div class="page" data-testid="tenant-context">
    <ErrorBox :error="s.error.value" />
    <p v-if="!s.data.value && !s.error.value" class="muted" role="status">Loading tenant…</p>
    <template v-if="s.data.value">
      <PageHeader :title="s.data.value.tenant.name" :sub="s.data.value.domains.join(', ') || 'No domain yet'"
                  help="You see what this tenant's administrators see in their portal. Changes are requested as you, follow this console's approvals and are listed in the tenant's own Requests.">
        <template #actions>
          <StatusBadge v-if="s.data.value.read_only" s="disabled" text="Read only" />
          <router-link class="btn sm" :to="`/tenants/${s.data.value.tenant.id}`">Tenant settings</router-link>
        </template>
      </PageHeader>
      <div v-if="s.data.value.read_only_reason" class="alert warn" role="status" data-testid="ctx-readonly">{{ s.data.value.read_only_reason }}</div>
      <Tabs v-model="tab" :tabs="TABS" />

      <template v-if="tab === 'overview'">
        <section class="statgrid cstats" aria-label="Tenant summary">
          <StatCard label="Deployments" :value="s.data.value.deployments.length" :sub="s.data.value.deployments.filter((d) => d.status === 'active').length + ' active'" icon="rocket" tone="info" :to="`/tenant-view/${props.id}/apps`" />
          <StatCard label="Domains" :value="s.data.value.domains.length" :sub="s.data.value.domains.join(', ') || 'none yet'" icon="network" tone="info" :to="`/tenant-view/${props.id}/domains`" />
          <StatCard label="Open requests" :value="s.data.value.pending_requests" :sub="s.data.value.pending_requests ? 'waiting for approval' : 'none waiting'" icon="shield"
                    :tone="s.data.value.pending_requests ? 'warn' : 'ok'" :to="`/tenant-view/${props.id}/requests`" />
        </section>
        <Card title="Acting as">
          <dl class="kv">
            <dt>Platform administrator</dt><dd>{{ s.data.value.acting_as.username }} <span class="muted">({{ s.data.value.acting_as.role }})</span></dd>
            <dt>Changes</dt><dd>{{ s.data.value.can_change ? 'Requested as you; they need this console\'s approval' : (s.data.value.read_only_reason || 'Your role can read only') }}</dd>
            <dt v-if="s.data.value.customer_approval">Tenant approval</dt><dd v-if="s.data.value.customer_approval">Changes to this tenant's infrastructure also need the tenant's approval</dd>
          </dl>
        </Card>
      </template>

      <template v-else-if="tab === 'users'">
        <template v-if="s.data.value.can_read_people">
          <section v-for="d in s.data.value.deployments" :key="d.slug" class="csect">
            <h2 v-if="s.data.value.deployments.length > 1" class="h2like">{{ d.domain ?? d.slug }} <span class="muted small">deployment {{ d.slug }}</span></h2>
            <PeoplePanel :slug="d.slug" :tenant="s.data.value.tenant.id" :read-only="s.data.value.can_change ? null : (s.data.value.read_only_reason || 'Your role can read the people but not change them.')" />
            <GroupsPanel class="cgap" :slug="d.slug" :tenant="s.data.value.tenant.id" :read-only="s.data.value.can_change ? null : (s.data.value.read_only_reason || 'Your role can read the groups but not change them.')" />
          </section>
          <EmptyState v-if="!s.data.value.deployments.length" title="No users yet" text="Users live in a deployment's directory: this tenant has no deployment yet." icon="users" />
        </template>
        <EmptyState v-else title="Admins only" text="Reading a tenant's people needs the admin role." icon="shield" />
      </template>

      <template v-else-if="tab === 'apps'">
        <Card v-for="d in s.data.value.deployments" :key="d.slug" :title="d.domain ?? d.slug" :hint="`Deployment ${d.slug}`">
          <ul v-if="Object.keys(d.apps).length" class="clist"><li v-for="(on, a) in d.apps" :key="a"><StatusBadge :s="on ? 'ok' : 'disabled'" :text="on ? 'On' : 'Off'" /> {{ APP_LABEL[a] ?? a }}</li></ul>
          <p v-else class="muted">No apps yet: the deployment has not been created.</p>
          <p class="muted small">Who may use an app follows the person's role (Users). Apps are added or removed with a deployment change.</p>
        </Card>
        <template v-if="s.data.value.can_read_people">
          <BrandingPanel v-for="d in s.data.value.deployments" :key="'b-' + d.slug" class="cgap" :slug="d.slug" :tenant="s.data.value.tenant.id"
                         :read-only="s.data.value.can_change ? null : (s.data.value.read_only_reason || 'Your role can see the colour and logo but not change them.')" />
        </template>
        <EmptyState v-if="!s.data.value.deployments.length" title="No apps yet" icon="box" />
      </template>

      <template v-else-if="tab === 'domains'">
        <Card v-for="d in withDomain" :key="d.slug" :title="d.domain ?? ''" :hint="`Deployment ${d.slug}`">
          <DnsCheck :tenant="s.data.value.tenant.id" :deployment="d.slug" :domain="d.domain" />
        </Card>
        <EmptyState v-if="!withDomain.length" title="No domains yet" text="A domain appears here once a deployment of this tenant has been created." icon="network" />
      </template>

      <template v-else-if="tab === 'requests'">
        <ErrorBox :error="reqs.error.value" />
        <Card title="Requests" :hint="platformReqs ? `${platformReqs} by platform administrators` : 'Changes asked for in this tenant'" flush>
          <div v-if="reqs.data.value?.length" class="tablewrap" tabindex="0" role="region" aria-label="Requests">
            <table class="dense">
              <thead><tr><th scope="col">Request</th><th scope="col">By</th><th scope="col">State</th><th scope="col">When</th></tr></thead>
              <tbody>
                <tr v-for="r in reqs.data.value" :key="r.id">
                  <th scope="row">{{ r.summary }}<div v-if="r.error" class="small bad-text">{{ r.error }}</div></th>
                  <td>{{ r.platform ? r.requested_by.replace(/^platform:/, '') + ' (platform administrator)' : r.requested_by }}</td>
                  <td><StatusBadge :s="REQUEST_TONE[r.state] ?? r.state" :text="r.state_label" /><span v-if="r.risk === 'high'" class="muted small"> high impact</span></td>
                  <td class="muted">{{ fmtTime(r.created_at) }}</td>
                </tr>
              </tbody>
            </table>
          </div>
          <p v-else-if="reqs.data.value" class="muted pad">No requests yet.</p>
        </Card>
      </template>
    </template>
  </div>
</template>
<style scoped>
.cstats { margin: 14px 0 18px; }
.csect + .csect { margin-top: 18px; }
.cgap { margin-top: 14px; }
.csect .h2like { display: flex; gap: 10px; align-items: baseline; margin: 0 0 10px; }
.clist { list-style: none; padding: 0; margin: 0 0 8px; display: grid; gap: 6px; }
.pad { padding: 12px 16px; }
.bad-text { color: var(--bad, #b42318); }
</style>
