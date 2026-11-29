<script setup lang="ts">
// ADR-0022: planned features are listed here, once, instead of as inert entries in the navigation. Nothing on this page is a link to a
// feature: it says what is planned and where it will appear, so nobody mistakes a plan for a working page.
import { plannedItems } from '../nav'
import { hasRole } from '../store'
import PageHeader from '../ui/PageHeader.vue'
import Icon from '../ui/Icon.vue'
const items = plannedItems(hasRole)
</script>
<template>
  <div class="page">
    <PageHeader title="Upcoming features" sub="Planned, not built yet. Each will appear in the navigation section shown once it ships." />
    <ul class="upc">
      <li v-for="p in items" :key="p.item.label">
        <Icon :name="p.item.icon" />
        <div><b>{{ p.item.label }}</b> <span class="badge planned"><span class="bt">Planned</span></span>
          <p class="muted">{{ p.item.note }}</p><p class="small faint">Will appear under {{ p.section }}</p></div>
      </li>
    </ul>
  </div>
</template>
<style scoped>
.upc { list-style: none; margin: 0; padding: 0; display: grid; gap: 4px; max-width: 760px; }
.upc li { display: grid; grid-template-columns: 20px 1fr; gap: 14px; padding: 14px 4px; border-bottom: 1px solid var(--line); }
.upc li:last-child { border-bottom: 0; }
.upc svg { width: 20px; height: 20px; color: var(--muted); margin-top: 2px; }
.upc p { margin: 4px 0 0; }
</style>
