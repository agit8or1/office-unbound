import type { RouteRecordRaw } from 'vue-router'
import type { Role } from './api'
import { wizardRoutes } from './wizards'
import type { WizardRoute } from './wizards'
import { providerRoutes } from './views/providers/routes'

declare module 'vue-router' {
  interface RouteMeta {
    title?: string
    section?: string                        // breadcrumb group, e.g. "Infrastructure"
    parent?: { label: string; to: string }  // list page this detail page hangs under
    min?: Role                              // minimum role (default viewer)
    bare?: boolean                          // render without the console shell (login, enroll, full-screen wizards)
  }
}

const infraList = (path: string, kind: string, title: string): RouteRecordRaw[] => [
  { path: `/infrastructure/${path}`, name: `infra-${path}`, component: () => import('./views/infra/InfraList.vue'), props: { kind }, meta: { title, section: 'Infrastructure' } },
  { path: `/infrastructure/${path}/:id`, name: `infra-${path}-detail`, component: () => import('./views/infra/InfraDetail.vue'), props: (r) => ({ kind, id: String(r.params.id) }),
    meta: { title, section: 'Infrastructure', parent: { label: title, to: `/infrastructure/${path}` } } },
]

/** The setup wizard is full-screen (no console chrome); the others live inside the console shell. */
const wizardRecord = (w: WizardRoute): RouteRecordRaw => ({
  path: w.path, name: w.name, component: w.component,
  meta: { title: w.title, section: w.path === '/setup' || w.path === '/setup/connection' ? 'Administration' : 'Deployments', min: w.minRole, bare: w.path === '/setup' },
  // ADR-0016: connecting a NEW cluster is the sign-in wizard; editing one (?endpoint=<id>) is Manage access; the token flow stays under "Use an API token"
  ...(w.path === '/setup' || w.path === '/setup/connection'
    ? { beforeEnter: (to: { query: Record<string, unknown> }) => (to.query.endpoint ? `/infrastructure/providers/${String(to.query.endpoint)}/access` : '/infrastructure/providers/proxmox/connect') } : {}),
})

export const routes: RouteRecordRaw[] = [
  { path: '/', redirect: '/overview' },
  { path: '/login', name: 'login', component: () => import('./views/Login.vue'), meta: { title: 'Sign in', bare: true } },
  { path: '/enroll', name: 'enroll', component: () => import('./views/Enroll.vue'), meta: { title: 'Enroll', bare: true } },
  { path: '/overview', name: 'overview', component: () => import('./views/Overview.vue'), meta: { title: 'Overview' } },
  ...infraList('clusters', 'cluster', 'Clusters'),
  ...infraList('nodes', 'node', 'Nodes'),
  ...infraList('vms', 'vm', 'Virtual machines'),
  ...infraList('containers', 'lxc', 'Containers'),
  ...infraList('storage', 'storage', 'Storage'),
  ...infraList('networks', 'network', 'Networks'),
  { path: '/infrastructure/customer-networks/isolate', name: 'network-isolate', component: () => import('./views/infra/NetworkIsolate.vue'), meta: { title: 'Isolate a tenant', section: 'Infrastructure', parent: { label: 'Customer networks', to: '/infrastructure/customer-networks' }, min: 'admin' } },
  { path: '/infrastructure/customer-networks/setup', name: 'network-setup', component: () => import('./views/infra/NetworkSetup.vue'), meta: { title: 'Set up network isolation', section: 'Infrastructure', parent: { label: 'Customer networks', to: '/infrastructure/customer-networks' }, min: 'admin' } },
  { path: '/infrastructure/customer-networks', name: 'customer-networks', component: () => import('./views/infra/CustomerNetworks.vue'), meta: { title: 'Customer networks', section: 'Infrastructure' } },
  { path: '/deployments', name: 'deployments', component: () => import('./views/Deployments.vue'), meta: { title: 'Deployments', section: 'Deployments' } },
  { path: '/deployments/history', name: 'deployment-history', component: () => import('./views/DeploymentHistory.vue'), meta: { title: 'Deployment history', section: 'Deployments' } },
  { path: '/deployments/:id', name: 'deployment-detail', component: () => import('./views/DeploymentDetail.vue'), props: true, meta: { title: 'Deployment', section: 'Deployments', parent: { label: 'Deployments', to: '/deployments' } } },
  { path: '/jobs/:id?', name: 'jobs', component: () => import('./views/Jobs.vue'), meta: { title: 'Jobs', section: 'Operations' } },
  { path: '/plans/:id?', name: 'plans', component: () => import('./views/Plans.vue'), meta: { title: 'Approvals', section: 'Operations' } },
  { path: '/approvals', redirect: '/plans' },
  { path: '/images', name: 'images', component: () => import('./views/Images.vue'), meta: { title: 'Images', section: 'Administration' } },
  { path: '/releases', name: 'releases', component: () => import('./views/Releases.vue'), meta: { title: 'Releases', section: 'Operations' } },
  { path: '/rollouts/:id?', name: 'rollouts', component: () => import('./views/Rollouts.vue'), meta: { title: 'Rollouts', section: 'Operations' } },
  { path: '/maintenance', name: 'maintenance', component: () => import('./views/Maintenance.vue'), meta: { title: 'Maintenance', section: 'Operations' } },
  { path: '/checks/:id?', name: 'checks', component: () => import('./views/Checks.vue'), meta: { title: 'Health checks', section: 'Monitoring' } },
  { path: '/monitoring/infrastructure', name: 'infra-health', component: () => import('./views/infra/InfraHealth.vue'), meta: { title: 'Infrastructure health', section: 'Monitoring' } },
  { path: '/utilization', name: 'utilization', component: () => import('./views/Utilization.vue'), meta: { title: 'Utilization', section: 'Monitoring' } },
  { path: '/capacity', name: 'capacity', component: () => import('./views/Capacity.vue'), meta: { title: 'Capacity', section: 'Monitoring' } },
  { path: '/incidents/:id?', name: 'incidents', component: () => import('./views/Incidents.vue'), meta: { title: 'Incidents', section: 'Monitoring' } },
  // ADR-0021: tenants (customers) and their settings; platform admins = the console's own accounts
  { path: '/tenants', name: 'tenants', component: () => import('./views/tenants/TenantsPage.vue'), meta: { title: 'Tenants', section: 'Administration' } },
  { path: '/tenants/:id/:tab?', name: 'tenant', component: () => import('./views/tenants/TenantPage.vue'), props: true,
    meta: { title: 'Tenant', section: 'Administration', parent: { label: 'Tenants', to: '/tenants' } } },
  // ADR-0021 §3: the console in a tenant context (Switch to tenant)
  { path: '/tenant-view/:id/:tab?', name: 'tenant-view', component: () => import('./views/tenants/TenantContextPage.vue'), props: true,
    meta: { title: 'Tenant view', section: 'Administration', parent: { label: 'Tenants', to: '/tenants' } } },
  { path: '/users/:rest(.*)*', name: 'users', component: () => import('./views/admin/users/UsersPage.vue'), meta: { title: 'Platform administrators', section: 'Administration', min: 'viewer' } },
  { path: '/endpoints', name: 'endpoints', component: () => import('./views/Endpoints.vue'), meta: { title: 'Integrations', section: 'Administration' } },
  { path: '/inventory/:id?', name: 'inventory', component: () => import('./views/Inventory.vue'), meta: { title: 'Inventory snapshots', section: 'Administration' } },
  { path: '/settings/network', name: 'network-settings', component: () => import('./views/NetworkSettings.vue'), meta: { title: 'Network and domains', section: 'Administration', min: 'admin' } },
  { path: '/system', name: 'system', component: () => import('./views/System.vue'), meta: { title: 'System settings', section: 'Administration', min: 'admin' } },
  { path: '/preview', name: 'preview', component: () => import('./views/Preview.vue'), meta: { title: 'Plan preview', section: 'Administration', min: 'operator' } },
  { path: '/audit', name: 'audit', component: () => import('./views/Audit.vue'), meta: { title: 'Audit log', section: 'Administration', min: 'approver' } },
  { path: '/upcoming', name: 'upcoming', component: () => import('./views/Upcoming.vue'), meta: { title: 'Upcoming features' } },
  ...providerRoutes,
  ...wizardRoutes.map(wizardRecord),
  { path: '/:pathMatch(.*)*', name: 'not-found', component: () => import('./views/NotFound.vue'), meta: { title: 'Not found' } },
]
