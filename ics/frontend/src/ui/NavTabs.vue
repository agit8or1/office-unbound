<script setup lang="ts">
// The pages of one sidebar area as a row of links (owner 2026-12-04: six sidebar entries, the rest are tabs at the top of the page).
// Plain links, so Tab/Enter, middle-click and deep links all work; the current page carries aria-current="page".
defineProps<{ label: string; tabs: { label: string; to: string; active: boolean; count?: number; soft?: boolean }[] }>()
</script>
<template>
  <nav class="navtabs" :aria-label="label + ' pages'" data-testid="nav-tabs">
    <router-link v-for="t in tabs" :key="t.to" :to="t.to" :class="{ active: t.active }" :aria-current="t.active ? 'page' : undefined">
      {{ t.label }}<span v-if="t.count" class="count" :class="{ soft: t.soft }">{{ t.count }}<span class="sr">{{ t.soft ? ' waiting for approval' : ' active' }}</span></span>
    </router-link>
  </nav>
</template>
