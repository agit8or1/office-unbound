<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { get, type BuildInfo, type Incident, type Plan } from './api'
import { hasRole, loadSession, logout, session } from './store'
import { buildLabel, crumbLabel } from './format'
import { hasPath } from './router'
import { isActive, sectionFor, visibleNav, type NavItem, type NavSection } from './nav'
import NavTabs from './ui/NavTabs.vue'
import { applyTheme, isDark, prefs, pushRecent, type ThemePref } from './prefs'
import Icon from './ui/Icon.vue'
import BrandMark from './ui/BrandMark.vue'
import ToastHost from './ui/ToastHost.vue'
import ControllerBanner from './components/ControllerBanner.vue'
import CommandPalette from './components/CommandPalette.vue'
import TenantBanner from './components/TenantBanner.vue'
import TenantPicker from './components/TenantPicker.vue'
import { SECTION_LABEL, clearTenantContext, contextPath, exitTenant, tenantCtx } from './views/tenants/context'

const route = useRoute()
const router = useRouter()
function focusMain() { const m = document.getElementById('main'); m?.focus(); m?.scrollIntoView?.() }

// ---- theme: system (default), light or dark; stored with the other preferences ----
const sysDark = ref(false)
let mq: MediaQueryList | undefined
const onScheme = () => { sysDark.value = !!mq?.matches }
const dark = computed(() => (sysDark.value, isDark(prefs.theme)))
const themeOpen = ref(false)
const THEMES: { id: ThemePref; label: string; icon: 'sun' | 'moon' | 'gear' }[] = [
  { id: 'system', label: 'Match system', icon: 'gear' }, { id: 'light', label: 'Light', icon: 'sun' }, { id: 'dark', label: 'Dark', icon: 'moon' }]
function setTheme(t: ThemePref) { prefs.theme = t; applyTheme(t); themeOpen.value = false }

const build = ref<BuildInfo | null>(null)
async function loadBuild() {
  try { build.value = await get<BuildInfo>('version') } catch { /* footer falls back to the product name */ }
}
watch(() => session.user?.username, () => { if (session.user) void loadBuild() })

// nav badges: active incidents and plans waiting for approval (real counts, refreshed every 30 s while the tab is visible)
const badges = ref({ incidents: 0, approvals: 0 })
let timer: number | undefined
async function refreshBadges() {
  if (!session.user) return
  try {
    const [i, p] = await Promise.all([get<Incident[]>('incidents?status=active&limit=200'), get<Plan[]>('plans?status=pending_approval')])
    badges.value = { incidents: i.length, approvals: p.filter((x) => x.status === 'pending_approval').length }
  } catch { /* badges are best effort */ }
}

// ---- layout: sidebar collapsed to icons (preference) or forced to icons on tablets; off-canvas below 860 px ----
const tablet = ref(false)
let tq: MediaQueryList | undefined
const onTablet = () => { tablet.value = !!tq?.matches }
const mini = computed(() => (prefs.collapsed || tablet.value) && !navOpen.value)
const paletteOpen = ref(false)
function onGlobalKey(e: KeyboardEvent) {
  if ((e.ctrlKey || e.metaKey) && !e.altKey && e.key.toLowerCase() === 'k') { e.preventDefault(); paletteOpen.value = !paletteOpen.value }
}
const isMac = typeof navigator !== 'undefined' && /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent)

onMounted(async () => {
  applyTheme(prefs.theme)
  mq = window.matchMedia?.('(prefers-color-scheme: dark)'); onScheme(); mq?.addEventListener?.('change', onScheme)
  tq = window.matchMedia?.('(min-width: 861px) and (max-width: 1100px)'); onTablet(); tq?.addEventListener?.('change', onTablet)
  document.addEventListener('keydown', onGlobalKey)
  await loadSession()
  void loadBuild()
  void refreshBadges()
  timer = window.setInterval(() => { if (!document.hidden) void refreshBadges() }, 30000)
})
onUnmounted(() => {
  clearInterval(timer); mq?.removeEventListener?.('change', onScheme); tq?.removeEventListener?.('change', onTablet)
  document.removeEventListener('keydown', onGlobalKey);
})

// auth redirects
const bare = computed(() => !!route.meta.bare)
// Owner decision (2026-11-15): login always lands on the dashboard; the setup wizard is offered there (Overview getting-started card),
// never opened automatically.
watch([() => session.ready, () => session.user, () => route.name], () => {
  if (!session.ready) return
  if (route.name === 'enroll') return
  if (!session.user && route.name !== 'login') void router.replace('/login')
  else if (session.user && route.name === 'login') { void router.replace('/overview'); void refreshBadges() }
}, { immediate: true })

const denied = computed(() => !!route.meta.min && !hasRole(route.meta.min))
const navOpen = ref(false)
// off-canvas navigation (narrow screens): focus moves into it when opened, Escape closes it and returns focus to the menu button
const menuBtn = ref<HTMLButtonElement | null>(null)
const sideNav = ref<HTMLElement | null>(null)
async function toggleNav() {
  navOpen.value = !navOpen.value
  if (navOpen.value) { await nextTick(); sideNav.value?.querySelector<HTMLElement>('a.navitem')?.focus() }
}
function closeNav() { if (!navOpen.value) return; navOpen.value = false; menuBtn.value?.focus() }

// ---- six sidebar entries (owner 2026-12-04); the pages of the current entry are a tab strip at the top of the page ----
const sections = computed(() => visibleNav(hasRole, hasPath))
const activeSection = computed(() => sectionFor(route.path, route.meta.section))
const count = (b?: NavItem['badge']) => (b ? badges.value[b] : 0)
const tabs = computed(() => {
  const s = sections.value.find((x: NavSection) => x.id === activeSection.value)
  if (!s || s.items.length < 2 || tenantCtx.active) return null
  return { label: s.label, tabs: s.items.map((i) => ({ label: i.label, to: i.to!, active: isActive(i, route.path), count: count(i.badge), soft: i.badge === 'approvals' })) }
})
watch(() => route.fullPath, () => { navOpen.value = false; themeOpen.value = false; crumbLabel.value = '' })

// ---- tenant context (ADR-0021 §3/§4): the tenant's sections plus a way back to the platform pages; presentation only ----
watch(() => session.user, (u) => { if (!u) clearTenantContext() })
const ctxSections = Object.keys(SECTION_LABEL)
const ctxIcon: Record<string, 'dashboard' | 'users' | 'box' | 'network' | 'list'> = { overview: 'dashboard', users: 'users', apps: 'box', domains: 'network', requests: 'list' }
async function backToPlatform() { const id = await exitTenant(); void router.push(id ? `/tenants/${id}` : '/tenants') }

// ---- recently visited (command palette): page title, refined by the detail page's own label once it loads ----
watch(() => route.path, (p) => { if (session.user && !route.meta.bare && route.name !== 'not-found') prefs.recent = pushRecent(prefs.recent, p, String(route.meta.title ?? '')) })
watch(crumbLabel, (l) => { if (l && prefs.recent[0]?.path === route.path) prefs.recent[0] = { ...prefs.recent[0], title: `${route.meta.title}: ${l}` } })

const crumbs = computed(() => {
  const out: { label: string; to?: string }[] = []
  const m = route.meta
  if (m.section && m.section !== m.parent?.label) out.push({ label: m.section })  // "Deployments / Deployments / x" read as a stutter
  if (m.parent) { out.push({ label: m.parent.label, to: m.parent.to }); out.push({ label: crumbLabel.value || (route.params.id ? String(route.params.id).slice(0, 8) : String(m.title ?? '')) }) }
  else if (route.params.id && typeof route.params.id === 'string') { out.push({ label: String(m.title), to: route.path.split('/').slice(0, 2).join('/') }); out.push({ label: crumbLabel.value || route.params.id.slice(0, 8) }) }
  else out.push({ label: m.title ?? '' })
  return out
})
watch(() => route.meta.title, (t) => { document.title = (t ? t + ' - ' : '') + 'Office Unbound' }, { immediate: true })
</script>

<template>
  <a class="skip" href="#main" @click.prevent="focusMain">Skip to content</a>
  <main v-if="!session.ready" class="center muted" role="status">Loading…</main>
  <router-view v-else-if="bare || !session.user" />
  <div v-else class="shell" :class="{ 'shell-mini': mini }">
    <aside ref="sideNav" class="side" :class="{ open: navOpen, mini }" @keydown.esc="closeNav">
      <div class="brand"><BrandMark /><span class="bn">Office Unbound</span><small>Infrastructure</small></div>
      <nav v-if="tenantCtx.active" aria-label="Tenant" data-testid="tenant-nav">
        <p class="ctxhead lbl" :title="tenantCtx.active.name">{{ tenantCtx.active.name }}</p>
        <ul class="navlist">
          <li v-for="t in ctxSections" :key="t" class="navsecwrap">
            <router-link :to="contextPath(tenantCtx.active.id, t)" class="navitem navtop" :class="{ active: route.path === contextPath(tenantCtx.active.id, t) }"
                         :aria-current="route.path === contextPath(tenantCtx.active.id, t) ? 'page' : undefined" :title="mini ? SECTION_LABEL[t] : undefined">
              <Icon :name="ctxIcon[t]" /><span class="lbl">{{ SECTION_LABEL[t] }}</span>
            </router-link>
          </li>
          <li class="navsecwrap">
            <button type="button" class="navitem navtop" data-testid="back-to-platform" :title="mini ? 'Back to platform pages' : undefined" @click="backToPlatform">
              <Icon name="sliders" /><span class="lbl">Back to platform pages</span></button>
          </li>
        </ul>
      </nav>
      <nav v-else aria-label="Main">
        <ul class="navlist">
          <li v-for="s in sections" :key="s.id" class="navsecwrap" :class="{ cur: s.id === activeSection }">
            <router-link :to="s.to!" class="navitem navtop" :class="{ active: s.id === activeSection }" :aria-current="s.id === activeSection ? 'page' : undefined"
                         :title="mini ? s.label : undefined" :data-nav="s.id" @click="navOpen = false">
              <Icon :name="s.icon" /><span class="lbl">{{ s.label }}</span>
              <span v-if="count(s.badge)" class="count" :class="{ soft: s.badge === 'approvals' }">{{ count(s.badge) }}<span class="sr">{{ s.badge === 'approvals' ? ' waiting for approval' : ' active incidents' }}</span></span>
            </router-link>
          </li>
        </ul>
      </nav>
      <div class="foot">
        <router-link to="/upcoming" class="navitem upnext" :class="{ active: route.path === '/upcoming' }" :title="mini ? 'Upcoming features' : undefined">
          <Icon name="sparkle" /><span class="lbl">Upcoming features</span></router-link>
        <button type="button" class="navitem collapse-btn" :aria-pressed="prefs.collapsed" :title="prefs.collapsed ? 'Expand sidebar' : 'Collapse sidebar'"
                @click="prefs.collapsed = !prefs.collapsed">
          <Icon name="sidebar" /><span class="lbl">{{ prefs.collapsed ? 'Expand sidebar' : 'Collapse sidebar' }}</span></button>
        <div class="build lbl" data-testid="build-label">{{ buildLabel(build) }}</div>
      </div>
    </aside>
    <div class="scrim" :class="{ open: navOpen }" @click="closeNav"></div>
    <div class="main-col">
      <ControllerBanner />
      <TenantBanner />
      <header class="top">
        <button ref="menuBtn" class="iconbtn menu-btn" aria-label="Open navigation" :aria-expanded="navOpen" @click="toggleNav"><Icon name="menu" /></button>
        <nav class="crumbs grow" aria-label="Breadcrumb">
          <router-link to="/overview">Console</router-link>
          <template v-for="(c, i) in crumbs" :key="i"><span class="sep">/</span>
            <router-link v-if="c.to" :to="c.to">{{ c.label }}</router-link>
            <span v-else :class="{ here: i === crumbs.length - 1 }">{{ c.label }}</span>
          </template>
        </nav>
        <TenantPicker />
        <button type="button" class="searchbtn" aria-haspopup="dialog" :aria-keyshortcuts="isMac ? 'Meta+K' : 'Control+K'" @click="paletteOpen = true">
          <Icon name="search" /><span class="st">Search</span><kbd>{{ isMac ? '⌘' : 'Ctrl' }} K</kbd></button>
        <div class="menuwrap">
          <button class="iconbtn" aria-haspopup="menu" :aria-expanded="themeOpen" aria-label="Theme" title="Theme and density" @click="themeOpen = !themeOpen"><Icon :name="dark ? 'moon' : 'sun'" /></button>
          <ul v-if="themeOpen" class="menu" role="menu" aria-label="Display" @keydown.esc="themeOpen = false">
            <li class="menuhead" role="presentation">Theme</li>
            <li v-for="t in THEMES" :key="t.id" role="none">
              <button type="button" role="menuitemradio" :aria-checked="prefs.theme === t.id" @click="setTheme(t.id)"><Icon :name="t.icon" />{{ t.label }}<Icon v-if="prefs.theme === t.id" name="check" class="ck" /></button>
            </li>
            <li class="menuhead" role="presentation">Density</li>
            <li v-for="d in [{ v: false, l: 'Comfortable' }, { v: true, l: 'Compact' }]" :key="d.l" role="none">
              <button type="button" role="menuitemradio" :aria-checked="prefs.dense === d.v" @click="prefs.dense = d.v; themeOpen = false"><Icon name="list" />{{ d.l }}<Icon v-if="prefs.dense === d.v" name="check" class="ck" /></button>
            </li>
          </ul>
        </div>
        <div class="userchip"><span class="avatar" aria-hidden="true">{{ session.user.username.slice(0, 2) }}</span><span class="meta"><b>{{ session.user.username }}</b><span class="muted">{{ session.user.role }}</span></span></div>
        <button class="iconbtn" aria-label="Sign out" title="Sign out" @click="logout"><Icon name="logout" /></button>
      </header>
      <main id="main" ref="main" tabindex="-1" :class="{ dense: prefs.dense }">
        <div v-if="denied" class="alert bad" role="alert">Your role ({{ session.user.role }}) cannot open this page.</div>
        <template v-else>
          <NavTabs v-if="tabs" :label="tabs.label" :tabs="tabs.tabs" />
          <router-view v-slot="{ Component }"><component :is="Component" :key="String(route.name)" /></router-view>
        </template>
      </main>
    </div>
  </div>
  <CommandPalette :open="paletteOpen" :current="route.path" @close="paletteOpen = false" />
  <ToastHost />
</template>
