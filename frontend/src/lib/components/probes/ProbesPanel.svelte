<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import {
		AlertCircle,
		Activity,
		Loader2,
		Play,
		Plus,
		RefreshCw,
		Search,
		ShieldAlert
	} from '@lucide/svelte';
	import type { Group, ServerResponse } from '$lib/api/client';
	import {
		computeTlsDaysRemaining,
		deleteProbe,
		formatProbeApiError,
		formatProbeStatus,
		getProbe,
		listProbes,
		ProbeApiError,
		runProbeNow,
		type EndpointProbe,
		type ProbeStatus,
		type ProbeType
	} from '$lib/api/probes';
	import HeartbeatStrip from '$lib/components/fleet/HeartbeatStrip.svelte';
	import ProbeDetailModal from '$lib/components/probes/ProbeDetailModal.svelte';
	import ProbeModal, { type ProbeModalState } from '$lib/components/probes/ProbeModal.svelte';
	import { ActionMenu, type ActionMenuItem } from '$lib/components/ui/action-menu';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import ModalShell from '$lib/components/ui/ModalShell.svelte';
	import { Select, type SelectOption } from '$lib/components/ui/select';
	import type { FleetHeartbeat } from '$lib/fleet/types';

	let {
		servers = [],
		groups = [],
		canRead = true,
		canManage = false,
		canUseGlobal = true,
		initialServerId = null
	}: {
		servers?: ServerResponse[];
		groups?: Group[];
		canRead?: boolean;
		canManage?: boolean;
		canUseGlobal?: boolean;
		initialServerId?: number | null;
	} = $props();

	let probes = $state<EndpointProbe[]>([]);
	let loading = $state(false);
	let error = $state<string | null>(null);
	let notice = $state<string | null>(null);
	let searchQuery = $state('');
	let typeFilter = $state<'all' | ProbeType>('all');
	let statusFilter = $state<'all' | ProbeStatus>('all');

	let runningId = $state<number | null>(null);
	let cooldowns = $state<Record<number, number>>({});
	let cooldownTimer: ReturnType<typeof setInterval> | null = null;

	let activeModal = $state<ProbeModalState | null>(null);
	let detailTarget = $state<EndpointProbe | null>(null);
	let detailLoading = $state(false);
	let deleteTarget = $state<EndpointProbe | null>(null);
	let deleteBusy = $state(false);
	let deleteError = $state<string | null>(null);

	let destroyed = false;

	const TYPE_OPTIONS: SelectOption[] = [
		{ value: 'all', label: 'All types' },
		{ value: 'https', label: 'HTTPS' },
		{ value: 'http', label: 'HTTP' },
		{ value: 'tls', label: 'TLS' },
		{ value: 'tcp', label: 'TCP' }
	];

	const STATUS_OPTIONS: SelectOption[] = [
		{ value: 'all', label: 'All statuses' },
		{ value: 'up', label: 'Up' },
		{ value: 'degraded', label: 'Degraded' },
		{ value: 'down', label: 'Down' },
		{ value: 'unknown', label: 'Pending' }
	];

	const serverMap = $derived(new Map(servers.map((s) => [s.id, s.name])));
	const groupMap = $derived(new Map(groups.map((g) => [g.id, g.name])));

	const filteredProbes = $derived.by(() => {
		const q = searchQuery.trim().toLowerCase();
		return probes.filter((p) => {
			if (typeFilter !== 'all' && p.probeType !== typeFilter) return false;
			if (statusFilter !== 'all' && p.lastStatus !== statusFilter) return false;
			if (!q) return true;
			return p.name.toLowerCase().includes(q) || p.target.toLowerCase().includes(q);
		});
	});

	const summaryStats = $derived.by(() => {
		let up = 0;
		let degraded = 0;
		let down = 0;
		let tlsExpiring = 0;
		for (const p of probes) {
			if (p.lastStatus === 'up') up++;
			else if (p.lastStatus === 'degraded') degraded++;
			else if (p.lastStatus === 'down') down++;
			const days = computeTlsDaysRemaining(p.lastTlsNotAfter);
			if (days !== null && days <= p.tlsWarnDays) {
				tlsExpiring++;
			}
		}
		return { total: probes.length, up, degraded, down, tlsExpiring };
	});

	function ensureCooldownTicker(): void {
		if (cooldownTimer !== null) return;
		cooldownTimer = setInterval(() => {
			let anyLeft = false;
			const next: Record<number, number> = {};
			for (const [key, secs] of Object.entries(cooldowns)) {
				const rem = secs - 1;
				if (rem > 0) {
					next[Number(key)] = rem;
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

	function scopeLabel(probe: EndpointProbe): string {
		if (probe.serverId != null) return serverMap.get(probe.serverId) ?? `Server #${probe.serverId}`;
		if (probe.groupId != null) return groupMap.get(probe.groupId) ?? `Group #${probe.groupId}`;
		return 'Global';
	}

	function statusBadgeClass(status: ProbeStatus): string {
		switch (status) {
			case 'up':
				return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300';
			case 'degraded':
				return 'border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300';
			case 'down':
				return 'border-destructive/30 bg-destructive/10 text-destructive';
			default:
				return 'border-border bg-muted/40 text-muted-foreground';
		}
	}

	function tlsDaysClass(probe: EndpointProbe, days: number): string {
		if (days <= probe.tlsCritDays) return 'font-semibold text-destructive';
		if (days <= probe.tlsWarnDays) return 'font-semibold text-amber-700 dark:text-amber-300';
		return 'text-foreground';
	}

	export async function loadProbes(): Promise<void> {
		if (!canRead || destroyed) return;
		loading = true;
		error = null;
		try {
			probes = await listProbes({
				historyLimit: 20,
				...(initialServerId ? { serverId: initialServerId } : {})
			});
		} catch (err) {
			if (!destroyed) {
				error = formatProbeApiError(err, 'Unable to load endpoint probes.');
			}
		} finally {
			if (!destroyed) loading = false;
		}
	}

	onMount(() => {
		void loadProbes();
	});

	async function handleRunNow(probe: EndpointProbe): Promise<void> {
		if (!canManage || runningId !== null || (cooldowns[probe.id] ?? 0) > 0) return;
		runningId = probe.id;
		error = null;
		notice = null;
		try {
			const res = await runProbeNow(probe.id);
			probes = probes.map((p) => {
				if (p.id !== probe.id) return p;
				const nextHist = [res.result, ...(p.history ?? []).filter((h) => h.id !== res.result.id)].slice(0, 20);
				return { ...res.probe, history: nextHist };
			});
			if (res.result.errorCode === 'ssrf_blocked') {
				error = `${probe.name}: blocked by anti-SSRF policy. Configure SUAR_PROBE_ALLOWED_CIDRS on the backend to allow trusted LAN subnets.`;
			} else {
				notice = `Checked "${probe.name}": ${formatProbeStatus(res.result.status)} (${res.result.latencyMs}ms).`;
			}
		} catch (err) {
			if (err instanceof ProbeApiError && err.status === 429) {
				const secs = err.retryAfterSeconds ?? 10;
				cooldowns = { ...cooldowns, [probe.id]: secs };
				ensureCooldownTicker();
			}
			error = formatProbeApiError(err, 'Unable to run probe.');
		} finally {
			runningId = null;
		}
	}

	async function openDetail(probe: EndpointProbe): Promise<void> {
		detailTarget = probe;
		detailLoading = true;
		try {
			detailTarget = await getProbe(probe.id, 50);
		} catch (err) {
			error = formatProbeApiError(err, 'Unable to load probe history.');
		} finally {
			detailLoading = false;
		}
	}

	function buildActions(probe: EndpointProbe): ActionMenuItem[] {
		const items: ActionMenuItem[] = [];
		const cd = cooldowns[probe.id] ?? 0;
		if (canManage) {
			items.push({
				id: 'run',
				label: runningId === probe.id ? 'Running…' : cd > 0 ? `Retry in ${cd}s` : 'Run now',
				disabled: runningId !== null || cd > 0,
				onclick: () => void handleRunNow(probe)
			});
		}
		items.push({
			id: 'details',
			label: 'Details & history',
			onclick: () => void openDetail(probe)
		});
		if (canManage) {
			items.push({
				id: 'edit',
				label: 'Edit',
				onclick: () => (activeModal = { kind: 'edit', probe })
			});
			items.push({
				id: 'delete',
				label: 'Delete',
				variant: 'destructive',
				separatorBefore: true,
				onclick: () => {
					deleteError = null;
					deleteTarget = probe;
				}
			});
		}
		return items;
	}

	async function confirmDelete(): Promise<void> {
		if (!deleteTarget || deleteBusy) return;
		deleteBusy = true;
		deleteError = null;
		try {
			const deleted = deleteTarget;
			await deleteProbe(deleted.id);
			probes = probes.filter((p) => p.id !== deleted.id);
			deleteTarget = null;
			notice = `Deleted probe "${deleted.name}".`;
		} catch (err) {
			deleteError = formatProbeApiError(err, 'Unable to delete probe.');
		} finally {
			deleteBusy = false;
		}
	}
</script>

<div class="space-y-4" data-testid="probes-panel">
	{#if notice}
		<div
			role="status"
			class="flex items-center justify-between gap-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-800 dark:text-emerald-200"
		>
			<span>{notice}</span>
			<button type="button" class="text-[11px] underline" onclick={() => (notice = null)}>Dismiss</button>
		</div>
	{/if}

	{#if error}
		<div
			role="alert"
			data-testid="probes-error"
			class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
		>
			<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
			<span>{error}</span>
		</div>
	{/if}

	<div class="grid grid-cols-2 gap-3 lg:grid-cols-4" data-testid="probes-summary">
		<div class="rounded-lg border border-border bg-card px-3.5 py-3">
			<p class="text-[11px] font-medium uppercase tracking-wide text-muted-foreground">Total probes</p>
			<p class="mt-1 text-2xl font-semibold tabular-nums text-foreground">{summaryStats.total}</p>
		</div>
		<div class="rounded-lg border border-border bg-card px-3.5 py-3">
			<p class="text-[11px] font-medium uppercase tracking-wide text-muted-foreground">Up / Degraded</p>
			<p class="mt-1 text-2xl font-semibold tabular-nums text-emerald-700 dark:text-emerald-300">
				{summaryStats.up}
				<span class="text-sm font-normal text-amber-700 dark:text-amber-300">/ {summaryStats.degraded}</span>
			</p>
		</div>
		<div class="rounded-lg border border-border bg-card px-3.5 py-3">
			<p class="text-[11px] font-medium uppercase tracking-wide text-muted-foreground">Down</p>
			<p class="mt-1 text-2xl font-semibold tabular-nums text-destructive">{summaryStats.down}</p>
		</div>
		<div class="rounded-lg border border-border bg-card px-3.5 py-3">
			<p class="text-[11px] font-medium uppercase tracking-wide text-muted-foreground">TLS expiring</p>
			<p class="mt-1 text-2xl font-semibold tabular-nums text-amber-700 dark:text-amber-300">{summaryStats.tlsExpiring}</p>
		</div>
	</div>

	<div class="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
		<div class="flex flex-1 flex-wrap items-center gap-2">
			<div class="relative w-full sm:max-w-xs">
				<Search class="pointer-events-none absolute left-2.5 top-2 size-3.5 text-muted-foreground" aria-hidden="true" />
				<input
					type="search"
					aria-label="Search probes"
					placeholder="Search name or target…"
					bind:value={searchQuery}
					class="h-8 w-full rounded-md border border-input bg-background pl-8 pr-2.5 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
				/>
			</div>
			<Select
				id="probes-type-filter"
				aria-label="Filter by probe type"
				class="w-32"
				options={TYPE_OPTIONS}
				value={typeFilter}
				onchange={(v) => (typeFilter = v as 'all' | ProbeType)}
			/>
			<Select
				id="probes-status-filter"
				aria-label="Filter by probe status"
				class="w-36"
				options={STATUS_OPTIONS}
				value={statusFilter}
				onchange={(v) => (statusFilter = v as 'all' | ProbeStatus)}
			/>
		</div>
		<div class="flex items-center gap-2">
			<Button type="button" variant="outline" size="sm" disabled={loading} onclick={() => void loadProbes()}>
				<RefreshCw class="size-3.5 {loading ? 'animate-spin' : ''}" aria-hidden="true" />
				<span>Refresh</span>
			</Button>
			{#if canManage}
				<Button
					type="button"
					size="sm"
					data-testid="add-probe-button"
					onclick={() => (activeModal = { kind: 'create', defaultServerId: initialServerId })}
				>
					<Plus class="size-3.5" aria-hidden="true" />
					<span>Add probe</span>
				</Button>
			{/if}
		</div>
	</div>

	{#if loading && probes.length === 0}
		<div class="flex items-center justify-center rounded-lg border border-border bg-card py-14 text-sm text-muted-foreground">
			<Loader2 class="mr-2 size-4 animate-spin" aria-hidden="true" />
			<span>Loading endpoint probes…</span>
		</div>
	{:else if probes.length === 0}
		<div class="rounded-lg border border-border bg-card px-6 py-12 text-center" data-testid="probes-empty">
			<Activity class="mx-auto mb-3 size-6 text-muted-foreground" aria-hidden="true" />
			<p class="text-sm font-medium text-foreground">No endpoint probes configured</p>
			<p class="mt-1 text-xs text-muted-foreground">
				Monitor HTTP/HTTPS endpoints, TLS certificate expiry, and TCP ports with active SSRF-safe checks.
			</p>
			{#if canManage}
				<div class="mt-4">
					<Button type="button" size="sm" onclick={() => (activeModal = { kind: 'create', defaultServerId: initialServerId })}>
						<Plus class="size-3.5" aria-hidden="true" />
						<span>Create first probe</span>
					</Button>
				</div>
			{/if}
		</div>
	{:else if filteredProbes.length === 0}
		<div class="rounded-lg border border-border bg-card px-6 py-10 text-center text-xs text-muted-foreground">
			No probes match your current filters.
		</div>
	{:else}
		<div class="rounded-lg border border-border bg-card">
			<div class="overflow-x-auto">
				<table class="w-full text-left text-xs">
					<thead class="border-b border-border bg-muted/30 text-[11px] text-muted-foreground">
						<tr>
							<th class="px-4 py-2.5 font-medium">Probe</th>
							<th class="px-3 py-2.5 font-medium">Scope</th>
							<th class="px-3 py-2.5 font-medium">History (20)</th>
							<th class="px-3 py-2.5 font-medium">Status</th>
							<th class="px-3 py-2.5 text-right font-medium">Latency / TLS</th>
							<th class="px-4 py-2.5 text-right font-medium">Actions</th>
						</tr>
					</thead>
					<tbody class="divide-y divide-border/60">
						{#each filteredProbes as probe (probe.id)}
							{@const tlsDays = computeTlsDaysRemaining(probe.lastTlsNotAfter)}
							{@const cd = cooldowns[probe.id] ?? 0}
							<tr data-testid={`probe-row-${probe.id}`}>
								<td class="px-4 py-2.5">
									<div class="flex items-center gap-2">
										<button
											type="button"
											class="font-medium text-foreground hover:underline"
											onclick={() => void openDetail(probe)}
										>
											{probe.name}
										</button>
										<Badge variant="outline" class="px-1.5 py-0 text-[10px] uppercase">
											{probe.probeType}
										</Badge>
										{#if probe.lastErrorCode === 'ssrf_blocked'}
											<span title="Blocked by anti-SSRF policy (SUAR_PROBE_ALLOWED_CIDRS)" class="text-amber-600 dark:text-amber-300">
												<ShieldAlert class="size-3.5" aria-hidden="true" />
											</span>
										{/if}
									</div>
									<p class="mt-0.5 truncate font-mono text-[11px] text-muted-foreground">{probe.target}</p>
								</td>
								<td class="px-3 py-2.5">
									<Badge variant="outline" class="text-[11px] font-normal">
										{scopeLabel(probe)}
									</Badge>
								</td>
								<td class="px-3 py-2.5">
									<HeartbeatStrip heartbeats={toHeartbeats(probe)} uptimePercent={uptimePercent(probe)} slots={20} />
								</td>
								<td class="px-3 py-2.5">
									<Badge variant="outline" class={statusBadgeClass(probe.lastStatus)}>
										{formatProbeStatus(probe.lastStatus)}
									</Badge>
								</td>
								<td class="px-3 py-2.5 text-right tabular-nums">
									<div class="text-foreground">{probe.lastLatencyMs !== null ? `${probe.lastLatencyMs}ms` : '—'}</div>
									{#if tlsDays !== null}
										<div class="text-[11px] {tlsDaysClass(probe, tlsDays)}">
											TLS {tlsDays}d
										</div>
									{/if}
								</td>
								<td class="px-4 py-2.5 text-right">
									<div class="inline-flex items-center gap-1.5">
										{#if canManage}
											<Button
												type="button"
												variant="outline"
												size="sm"
												class="h-7 px-2 text-[11px]"
												disabled={runningId !== null || cd > 0}
												data-testid={`probe-run-${probe.id}`}
												onclick={() => void handleRunNow(probe)}
											>
												{#if runningId === probe.id}
													<Loader2 class="size-3 animate-spin" aria-hidden="true" />
												{:else}
													<Play class="size-3" aria-hidden="true" />
												{/if}
												<span>{cd > 0 ? `${cd}s` : 'Run'}</span>
											</Button>
										{/if}
										<ActionMenu items={buildActions(probe)} label={`Actions for ${probe.name}`} />
									</div>
								</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
		</div>
	{/if}
</div>

<ProbeModal
	modal={activeModal}
	{servers}
	{groups}
	{canUseGlobal}
	onClose={() => (activeModal = null)}
	onSuccess={async (_probe, msg) => {
		activeModal = null;
		notice = msg;
		await loadProbes();
	}}
/>

<ProbeDetailModal
	probe={detailTarget}
	loading={detailLoading}
	onClose={() => (detailTarget = null)}
/>

<ModalShell
	open={Boolean(deleteTarget)}
	title="Delete endpoint probe"
	titleId="probe-delete-title"
	descriptionText={deleteTarget ? `Delete "${deleteTarget.name}" and its check history?` : ''}
	size="sm"
	busy={deleteBusy}
	onClose={() => (deleteTarget = null)}
>
	<Card.Content class="px-5 py-3 text-xs">
		{#if deleteError}
			<div role="alert" class="rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-destructive">
				{deleteError}
			</div>
		{:else}
			<p class="text-muted-foreground">This action cannot be undone.</p>
		{/if}
	</Card.Content>
	<Card.Footer class="justify-end gap-2 border-t border-border px-5 py-3">
		<Button type="button" variant="outline" size="sm" disabled={deleteBusy} onclick={() => (deleteTarget = null)}>
			Cancel
		</Button>
		<Button type="button" variant="destructive" size="sm" disabled={deleteBusy} onclick={() => void confirmDelete()}>
			{deleteBusy ? 'Deleting…' : 'Delete'}
		</Button>
	</Card.Footer>
</ModalShell>
