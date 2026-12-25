<script lang="ts">
	import { onDestroy } from 'svelte';
	import { Activity, AlertCircle, ExternalLink, Loader2, Play } from '@lucide/svelte';
	import {
		computeTlsDaysRemaining,
		formatProbeApiError,
		formatProbeStatus,
		listProbes,
		ProbeApiError,
		runProbeNow,
		type EndpointProbe
	} from '$lib/api/probes';
	import HeartbeatStrip from '$lib/components/fleet/HeartbeatStrip.svelte';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import type { FleetHeartbeat } from '$lib/fleet/types';

	let {
		serverId,
		canManage = false,
		externalMode = false,
		initialProbes = [],
		externalLoading = false,
		externalError = null,
		onProbesChange
	}: {
		serverId: number;
		canManage?: boolean;
		externalMode?: boolean;
		initialProbes?: EndpointProbe[];
		externalLoading?: boolean;
		externalError?: string | null;
		onProbesChange?: (next: EndpointProbe[]) => void;
	} = $props();

	let probes = $state<EndpointProbe[]>([]);
	let loading = $state(false);
	let error = $state<string | null>(null);
	let runningId = $state<number | null>(null);
	let cooldowns = $state<Record<number, number>>({});
	let cooldownTimer: ReturnType<typeof setInterval> | null = null;
	let destroyed = false;

	function ensureCooldownTicker(): void {
		if (cooldownTimer !== null) return;
		cooldownTimer = setInterval(() => {
			let anyLeft = false;
			const next: Record<number, number> = {};
			for (const [k, v] of Object.entries(cooldowns)) {
				const rem = v - 1;
				if (rem > 0) {
					next[Number(k)] = rem;
					anyLeft = true;
				}
			}
			cooldowns = next;
			if (!anyLeft && cooldownTimer !== null) {
				clearInterval(cooldownTimer);
				cooldownTimer = null;
			}
		}, 1000);
	}

	onDestroy(() => {
		destroyed = true;
		if (cooldownTimer !== null) {
			clearInterval(cooldownTimer);
			cooldownTimer = null;
		}
	});

	function clearCooldowns() {
		cooldowns = {};
		if (cooldownTimer !== null) {
			clearInterval(cooldownTimer);
			cooldownTimer = null;
		}
	}

	async function load(requestedId: number, signal: AbortSignal): Promise<void> {
		if (!requestedId || destroyed) return;
		loading = true;
		error = null;
		try {
			const res = await listProbes({ serverId: requestedId, historyLimit: 20 }, fetch, { signal });
			if (destroyed || signal.aborted || requestedId !== serverId) return;
			probes = res;
		} catch (err) {
			if (destroyed || signal.aborted || requestedId !== serverId) return;
			if (err instanceof DOMException && err.name === 'AbortError') return;
			error = formatProbeApiError(err, 'Unable to load endpoint probes.');
		} finally {
			if (!destroyed && !signal.aborted && requestedId === serverId) {
				loading = false;
			}
		}
	}

	$effect(() => {
		const currentId = serverId;
		if (externalMode) {
			probes = initialProbes;
			loading = externalLoading;
			error = externalError;
			runningId = null;
			clearCooldowns();
			return;
		}
		probes = [];
		error = null;
		runningId = null;
		clearCooldowns();
		if (!currentId) {
			loading = false;
			return;
		}
		const controller = new AbortController();
		void load(currentId, controller.signal);
		return () => {
			controller.abort();
		};
	});

	function toHeartbeats(probe: EndpointProbe): FleetHeartbeat[] {
		return [...(probe.history ?? [])]
			.reverse()
			.map((r) => ({
				status: r.status === 'up' ? 'online' : r.status === 'degraded' ? 'degraded' : 'offline',
				recordedAt: r.checkedAt
			}));
	}

	function uptimePercent(probe: EndpointProbe): number | null {
		if (!probe.history || probe.history.length === 0) return null;
		const ok = probe.history.filter((r) => r.status === 'up' || r.status === 'degraded').length;
		return Math.round((ok / probe.history.length) * 1000) / 10;
	}

	async function handleRun(probe: EndpointProbe): Promise<void> {
		const requestServerId = serverId;
		if (!canManage || runningId !== null || (cooldowns[probe.id] ?? 0) > 0) return;
		runningId = probe.id;
		error = null;
		try {
			const res = await runProbeNow(probe.id);
			if (destroyed || requestServerId !== serverId) return;
			const nextProbes = probes.map((p) => {
				if (p.id !== probe.id) return p;
				const nextHist = [res.result, ...(p.history ?? []).filter((h) => h.id !== res.result.id)].slice(0, 20);
				return { ...res.probe, history: nextHist };
			});
			probes = nextProbes;
			onProbesChange?.(nextProbes);
		} catch (err) {
			if (err instanceof ProbeApiError && err.status === 429) {
				cooldowns = { ...cooldowns, [probe.id]: err.retryAfterSeconds ?? 10 };
				ensureCooldownTicker();
			}
			error = formatProbeApiError(err, 'Unable to run probe.');
		} finally {
			runningId = null;
		}
	}
</script>

<Card.Root data-testid="server-probes-card">
	<Card.Header class="flex flex-row items-center justify-between gap-3 px-4 py-3">
		<div class="flex items-center gap-2">
			<Activity class="size-4 text-muted-foreground" aria-hidden="true" />
			<div>
				<Card.Title class="text-sm font-semibold">Endpoint Probes</Card.Title>
				<Card.Description class="text-[11px]">
					Active HTTP, HTTPS, TLS, and TCP checks linked to this server.
				</Card.Description>
			</div>
		</div>
		<a
			href="/certificates?server_id={serverId}"
			class="inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground"
		>
			<span>Manage probes</span>
			<ExternalLink class="size-3" aria-hidden="true" />
		</a>
	</Card.Header>
	<Card.Content class="px-4 pb-4 pt-0">
		{#if error}
			<div role="alert" class="mb-3 flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive">
				<AlertCircle class="size-3.5 shrink-0" aria-hidden="true" />
				<span>{error}</span>
			</div>
		{/if}

		{#if loading && probes.length === 0}
			<div class="flex items-center gap-2 py-4 text-xs text-muted-foreground">
				<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
				<span>Loading probes…</span>
			</div>
		{:else if probes.length === 0}
			<p class="py-3 text-xs text-muted-foreground" data-testid="server-probes-empty">
				No endpoint probes linked to this server yet.
			</p>
		{:else}
			<div class="divide-y divide-border/60">
				{#each probes as probe (probe.id)}
					{@const tlsDays = computeTlsDaysRemaining(probe.lastTlsNotAfter)}
					{@const cd = cooldowns[probe.id] ?? 0}
					<div class="flex flex-wrap items-center justify-between gap-3 py-2.5 text-xs">
						<div class="min-w-0">
							<div class="flex items-center gap-2">
								<span class="truncate font-medium text-foreground">{probe.name}</span>
								<Badge variant="outline" class="px-1.5 py-0 text-[10px] uppercase">{probe.probeType}</Badge>
								<Badge variant="outline" class="text-[10px]">{formatProbeStatus(probe.lastStatus)}</Badge>
							</div>
							<p class="truncate font-mono text-[11px] text-muted-foreground">
								{probe.target}
								{#if tlsDays !== null}
									<span class="ml-2">TLS {tlsDays}d</span>
								{/if}
							</p>
						</div>
						<div class="flex items-center gap-3">
							<HeartbeatStrip heartbeats={toHeartbeats(probe)} uptimePercent={uptimePercent(probe)} slots={12} />
							{#if canManage}
								<Button
									type="button"
									variant="outline"
									size="sm"
									class="h-7 px-2 text-[11px]"
									disabled={runningId !== null || cd > 0}
									onclick={() => void handleRun(probe)}
								>
									{#if runningId === probe.id}
										<Loader2 class="size-3 animate-spin" aria-hidden="true" />
									{:else}
										<Play class="size-3" aria-hidden="true" />
									{/if}
									<span>{cd > 0 ? `${cd}s` : 'Run'}</span>
								</Button>
							{/if}
						</div>
					</div>
				{/each}
			</div>
		{/if}
	</Card.Content>
</Card.Root>
