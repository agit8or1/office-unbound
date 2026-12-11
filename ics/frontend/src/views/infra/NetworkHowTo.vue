<script setup lang="ts">
// Owner 2026-12-10: "for network isolation, it should explain in SIMPLE terms HOW to do. Will it be vlan tagged/etc".
// Plain-language explanation plus a live checklist. Values come from the cluster's saved network settings (GET /networks); nothing here
// changes anything.
import { computed } from 'vue'

export interface HowToEndpoint {
  supernet?: string; flows?: { route_via?: string; ics_ip?: string }; privileges?: { ok: boolean } | null
  host_route?: { ok: boolean; needed?: string | null }
}
const props = defineProps<{ endpoint?: HowToEndpoint | null; networks?: number; onNetwork?: number; deployments?: number; compact?: boolean }>()

const node = computed(() => props.endpoint?.flows?.route_via ?? 'your Proxmox node')
const pool = computed(() => props.endpoint?.supernet ?? '10.64.0.0/16')
const ics = computed(() => props.endpoint?.flows?.ics_ip ?? 'this console server')
type Step = { key: string; title: string; text: string; done: boolean | null; code?: string }
const steps = computed<Step[]>(() => [
  { key: 'route', title: 'This console can reach the new networks',
    text: `This server (${ics.value}) needs one route: "send ${pool.value} to ${node.value}". It is added once on this server; your router does not change.`,
    done: props.endpoint?.host_route ? props.endpoint.host_route.ok : null,
    code: props.endpoint?.host_route?.ok ? undefined : (props.endpoint?.host_route?.needed ?? `ip route add ${pool.value} via ${node.value}   (make it permanent in /etc/netplan)`) },
  { key: 'prepare', title: 'Prepare the Proxmox node (once)',
    text: 'Press "Set up network isolation", log in to the node once as root, read the dry run, then apply. It creates the private networks area, turns on its firewall and lets VMs reach the internet through the node. Your login is destroyed afterwards.',
    done: props.endpoint?.privileges ? props.endpoint.privileges.ok : props.endpoint ? false : null },
  { key: 'network', title: 'Give the tenant its own network',
    text: 'Under "Tenants without a VNet", press "Create VNet" (a VNet is the tenant\'s private network). It gets its own address range, for example 10.64.1.0/24. Then press "Verify isolation".',
    done: props.networks === undefined ? null : props.networks > 0 },
  { key: 'move', title: 'Move its deployment onto it',
    text: 'Press "Move <deployment>…" and confirm. Each VM is snapshotted first, then moved one at a time (the web gateway last). Expect a short interruption per VM. If a VM does not come back, it switches back by itself.',
    done: props.deployments ? (props.onNetwork ?? 0) >= props.deployments : null },
])
</script>
<template>
  <section class="howto" data-testid="net-howto" aria-labelledby="net-howto-h">
    <h2 id="net-howto-h">How network isolation works</h2>
    <ul class="facts">
      <li><b>No VLANs, nothing to configure on your switch or router.</b> The tenant networks exist only inside the Proxmox node
        ({{ node }}), like a private switch inside the server. Nothing is tagged on your physical network.</li>
      <li><b>Each tenant gets its own private network</b> from {{ pool }}. The node is that network's router. Traffic to the internet
        leaves with the node's own address (NAT), so to your router it looks like the node.</li>
      <li><b>A firewall on every tenant network</b> lets its VMs reach the internet, this console and the services they need,
        and blocks everything else: other tenants, your office LAN and the Proxmox node itself.</li>
      <li><b>One limit:</b> an isolated tenant's VMs must all run on this one node. Spreading them over several nodes would need VLAN or
        VXLAN networks, which Office Unbound does not set up yet.</li>
    </ul>
    <template v-if="!compact">
      <h3>What to do</h3>
      <ol class="steps">
        <li v-for="s in steps" :key="s.key" :data-testid="'net-howto-' + s.key">
          <span class="mark" :class="s.done === true ? 'ok' : s.done === false ? 'todo' : 'unk'" aria-hidden="true"
            :data-state="s.done === true ? 'done' : s.done === false ? 'todo' : 'unknown'">{{ s.done === true ? '✓' : '' }}</span>
          <div><span class="sr">{{ s.done === true ? 'Done: ' : s.done === false ? 'To do: ' : '' }}</span><b>{{ s.title }}</b><p>{{ s.text }}</p><code v-if="s.code" class="mono">{{ s.code }}</code></div>
        </li>
      </ol>
      <p class="muted small">Public web and mail traffic follows the gateway VM by itself: right after it moves, this console server
        points the deployment's public names at its new address. Nothing is left to edit by hand.</p>
    </template>
  </section>
</template>
<style scoped>
.howto { border: 1px solid var(--line); border-radius: var(--radius, 8px); background: var(--surface); padding: 16px 18px; margin-bottom: 16px }
.howto h2 { font-size: 15px; margin: 0 0 8px }
.howto h3 { font-size: 13px; margin: 14px 0 6px }
.howto > p.small { margin: 12px 0 0 }
.facts { margin: 0; padding-left: 18px; display: grid; gap: 6px; line-height: 1.45 }
.steps { list-style: none; margin: 0; padding: 0; display: grid; gap: 10px }
.steps li { display: grid; grid-template-columns: 22px 1fr; gap: 10px; align-items: start }
.steps p { margin: 2px 0 0; line-height: 1.45 }
.steps code { display: inline-block; margin-top: 4px; padding: 2px 6px; border-radius: 4px; background: var(--sunken); overflow-wrap: anywhere }
.mark { width: 20px; height: 20px; border-radius: 50%; border: 2px solid var(--line-strong); display: grid; place-items: center; font-size: 12px; line-height: 1 }
.mark.ok { border-color: var(--ok); color: var(--ok) }
.mark.todo { border-color: var(--warn) }
</style>
