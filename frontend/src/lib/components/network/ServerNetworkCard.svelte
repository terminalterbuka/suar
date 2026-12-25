<script lang="ts">
	import { onDestroy } from 'svelte';
	import {
		AlertCircle,
		Check,
		Copy,
		Loader2,
		Network,
		Plus,
		RefreshCw,
		Shield,
		ShieldAlert,
		Trash2
	} from '@lucide/svelte';
	import {
		buildBaselineFromExposedSockets,
		formatBindScope,
		formatFirewallBackend,
		formatFirewallStatus,
		formatNetworkApiError,
		formatOverallNetworkStatus,
		getServerNetwork,
		NetworkApiError,
		refreshServerNetwork,
		updateServerNetworkBaseline,
		type ListeningSocket,
		type NetworkBaselineEntry,
		type NetworkBindScope,
		type NetworkOverallStatus,
		type ServerNetworkResponse
	} from '$lib/api/network';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import ModalShell from '$lib/components/ui/ModalShell.svelte';
	import { Select, type SelectOption } from '$lib/components/ui/select';

	type SocketFilter = 'all' | 'exposed' | 'private' | 'loopback';

	let {
		serverId,
		canManage = false,
		externalMode = false,
		initialSnapshot = null,
		externalLoading = false,
		externalError = null,
		onSnapshotChange
	}: {
		serverId: number;
		canManage?: boolean;
		externalMode?: boolean;
		initialSnapshot?: ServerNetworkResponse | null;
		externalLoading?: boolean;
		externalError?: string | null;
		onSnapshotChange?: (snap: ServerNetworkResponse) => void;
	} = $props();

	const SUDOERS_SNIPPET =
		'suar ALL=(root) NOPASSWD: /usr/bin/ss, /usr/sbin/ufw, /usr/bin/firewall-cmd, /usr/sbin/nft, /usr/sbin/iptables';

	const PROTOCOL_OPTIONS: SelectOption[] = [
		{ value: 'tcp', label: 'TCP' },
		{ value: 'udp', label: 'UDP' }
	];

	const inputClass =
		'h-8 w-full rounded-md border border-input bg-background px-2.5 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring';

	let snapshot = $state<ServerNetworkResponse | null>(null);
	let loading = $state(false);
	let refreshing = $state(false);
	let acceptingBaseline = $state(false);
	let error = $state<string | null>(null);
	let cooldown = $state(0);
	let copied = $state(false);
	let activeFilter = $state<SocketFilter>('all');

	// Baseline editor modal state
	let editorOpen = $state(false);
	let draftEntries = $state<NetworkBaselineEntry[]>([]);
	let draftProto = $state<'tcp' | 'udp'>('tcp');
	let draftPort = $state('');
	let draftNote = $state('');
	let editorError = $state<string | null>(null);
	let savingBaseline = $state(false);

	let cooldownTimer: ReturnType<typeof setInterval> | null = null;
	let copyTimer: ReturnType<typeof setTimeout> | null = null;
	let destroyed = false;

	const needsSudoersHint = $derived(
		snapshot !== null &&
			(snapshot.firewallCapability === 'permission_denied' ||
				snapshot.socketsCapability === 'permission_denied')
	);

	const showNonRootProcessNote = $derived(
		snapshot !== null &&
			snapshot.collected &&
			snapshot.socketsCapability === 'available' &&
			!snapshot.payload.processAttributionAvailable &&
			!needsSudoersHint
	);

	const exposedCount = $derived(
		snapshot ? snapshot.wildcardPortCount + snapshot.publicPortCount : 0
	);

	const allSockets = $derived<ListeningSocket[]>(snapshot?.payload.sockets ?? []);

	const filterCounts = $derived({
		all: allSockets.length,
		exposed: allSockets.filter((s) => s.scope === 'wildcard' || s.scope === 'public').length,
		private: allSockets.filter((s) => s.scope === 'private').length,
		loopback: allSockets.filter((s) => s.scope === 'loopback').length
	});

	const filteredSockets = $derived.by(() => {
		switch (activeFilter) {
			case 'exposed':
				return allSockets.filter((s) => s.scope === 'wildcard' || s.scope === 'public');
			case 'private':
				return allSockets.filter((s) => s.scope === 'private');
			case 'loopback':
				return allSockets.filter((s) => s.scope === 'loopback');
			default:
				return allSockets;
		}
	});

	function startCooldown(seconds: number): void {
		cooldown = Math.max(1, Math.ceil(seconds));
		if (cooldownTimer !== null) return;
		cooldownTimer = setInterval(() => {
			if (cooldown <= 1) {
				cooldown = 0;
				if (cooldownTimer !== null) {
					clearInterval(cooldownTimer);
					cooldownTimer = null;
				}
			} else {
				cooldown -= 1;
			}
		}, 1000);
	}

	onDestroy(() => {
		destroyed = true;
		if (cooldownTimer !== null) {
			clearInterval(cooldownTimer);
			cooldownTimer = null;
		}
		if (copyTimer !== null) {
			clearTimeout(copyTimer);
			copyTimer = null;
		}
	});

	function clearCooldown() {
		cooldown = 0;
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
			const res = await getServerNetwork(requestedId, fetch, { signal });
			if (destroyed || signal.aborted || requestedId !== serverId) return;
			snapshot = res;
		} catch (err) {
			if (destroyed || signal.aborted || requestedId !== serverId) return;
			if (err instanceof DOMException && err.name === 'AbortError') return;
			error = formatNetworkApiError(err, 'Unable to load network exposure.');
		} finally {
			if (!destroyed && !signal.aborted && requestedId === serverId) {
				loading = false;
			}
		}
	}

	$effect(() => {
		const currentId = serverId;
		if (externalMode) {
			snapshot = initialSnapshot;
			loading = externalLoading;
			error = externalError;
			refreshing = false;
			acceptingBaseline = false;
			savingBaseline = false;
			editorOpen = false;
			editorError = null;
			draftEntries = [];
			clearCooldown();
			return;
		}
		snapshot = null;
		error = null;
		refreshing = false;
		acceptingBaseline = false;
		savingBaseline = false;
		editorOpen = false;
		editorError = null;
		draftEntries = [];
		clearCooldown();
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

	async function handleRefresh(): Promise<void> {
		const requestServerId = serverId;
		if (!canManage || refreshing || cooldown > 0 || !requestServerId) return;
		refreshing = true;
		error = null;
		try {
			const res = await refreshServerNetwork(requestServerId);
			if (destroyed || requestServerId !== serverId) return;
			snapshot = res;
			onSnapshotChange?.(res);
		} catch (err) {
			if (destroyed || requestServerId !== serverId) return;
			if (err instanceof NetworkApiError && err.status === 429) {
				startCooldown(err.retryAfterSeconds ?? 30);
			}
			error = formatNetworkApiError(err, 'Unable to refresh network exposure.');
		} finally {
			if (!destroyed && requestServerId === serverId) {
				refreshing = false;
			}
		}
	}

	async function handleAcceptCurrentBaseline(): Promise<void> {
		const requestServerId = serverId;
		if (!canManage || !snapshot || acceptingBaseline || !requestServerId) return;
		acceptingBaseline = true;
		error = null;
		try {
			const nextEntries = buildBaselineFromExposedSockets(
				snapshot.payload.sockets,
				snapshot.baseline.entries
			);
			const res = await updateServerNetworkBaseline(requestServerId, nextEntries);
			if (destroyed || requestServerId !== serverId) return;
			snapshot = res;
			onSnapshotChange?.(res);
		} catch (err) {
			if (destroyed || requestServerId !== serverId) return;
			error = formatNetworkApiError(err, 'Unable to update network baseline.');
		} finally {
			if (!destroyed && requestServerId === serverId) {
				acceptingBaseline = false;
			}
		}
	}

	function openBaselineEditor(): void {
		if (!canManage) return;
		draftEntries = (snapshot?.baseline.entries ?? []).map((e) => ({ ...e }));
		draftProto = 'tcp';
		draftPort = '';
		draftNote = '';
		editorError = null;
		editorOpen = true;
	}

	function closeBaselineEditor(): void {
		if (savingBaseline) return;
		editorOpen = false;
		editorError = null;
	}

	function addDraftEntry(): void {
		editorError = null;
		const trimmed = String(draftPort).trim();
		const portNum = Number(trimmed);
		if (!/^\d+$/.test(trimmed) || !Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
			editorError = 'Port must be an integer between 1 and 65535.';
			return;
		}
		const note = draftNote.trim();
		if (note.length > 120) {
			editorError = 'Note must be at most 120 characters.';
			return;
		}
		const exists = draftEntries.some((e) => e.protocol === draftProto && e.port === portNum);
		if (exists) {
			editorError = `${draftProto.toUpperCase()}/${portNum} is already in the baseline.`;
			return;
		}
		const next = [...draftEntries, note ? { protocol: draftProto, port: portNum, note } : { protocol: draftProto, port: portNum }];
		next.sort((a, b) => (a.port !== b.port ? a.port - b.port : a.protocol.localeCompare(b.protocol)));
		draftEntries = next;
		draftPort = '';
		draftNote = '';
	}

	function removeDraftEntry(protocol: 'tcp' | 'udp', port: number): void {
		draftEntries = draftEntries.filter((e) => !(e.protocol === protocol && e.port === port));
		editorError = null;
	}

	function syncDraftFromCurrent(): void {
		if (!snapshot) return;
		editorError = null;
		draftEntries = buildBaselineFromExposedSockets(snapshot.payload.sockets, draftEntries);
	}

	async function handleSaveBaseline(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		const requestServerId = serverId;
		if (!canManage || savingBaseline || !requestServerId) return;
		savingBaseline = true;
		editorError = null;
		try {
			const res = await updateServerNetworkBaseline(requestServerId, draftEntries);
			if (destroyed || requestServerId !== serverId) return;
			snapshot = res;
			onSnapshotChange?.(res);
			editorOpen = false;
		} catch (err) {
			if (destroyed || requestServerId !== serverId) return;
			editorError = formatNetworkApiError(err, 'Unable to save network baseline.');
		} finally {
			if (!destroyed && requestServerId === serverId) {
				savingBaseline = false;
			}
		}
	}

	async function copySudoers(): Promise<void> {
		try {
			if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
				await navigator.clipboard.writeText(SUDOERS_SNIPPET);
			}
			copied = true;
			if (copyTimer !== null) clearTimeout(copyTimer);
			copyTimer = setTimeout(() => {
				copied = false;
				copyTimer = null;
			}, 2000);
		} catch {
			copied = false;
		}
	}

	function overallBadgeClass(status: NetworkOverallStatus): string {
		switch (status) {
			case 'healthy':
				return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-800 dark:text-emerald-300';
			case 'drift':
			case 'permission_denied':
				return 'border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300';
			case 'firewall_inactive':
			case 'error':
				return 'border-destructive/30 bg-destructive/10 text-destructive';
			default:
				return 'text-muted-foreground';
		}
	}

	function scopeBadgeClass(scope: NetworkBindScope): string {
		switch (scope) {
			case 'wildcard':
			case 'public':
				return 'border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300';
			case 'private':
				return 'border-border bg-muted/60 text-foreground';
			default:
				return 'text-muted-foreground';
		}
	}

	function firewallValueClass(status: string): string {
		if (status === 'active') return 'text-emerald-700 dark:text-emerald-300';
		if (status === 'inactive') return 'text-destructive';
		return 'text-foreground';
	}

	function formatBindEndpoint(sock: ListeningSocket): string {
		const host = sock.interface ? `${sock.address}%${sock.interface}` : sock.address;
		return host.includes(':') && !host.startsWith('[') ? `[${host}]` : host;
	}

	function formatTimestamp(iso?: string | null): string {
		if (!iso) return '';
		const ts = Date.parse(iso);
		if (!Number.isFinite(ts)) return iso;
		return new Date(ts).toLocaleString();
	}
</script>

<Card.Root data-testid="server-network-card">
	<Card.Header class="flex flex-row flex-wrap items-center justify-between gap-3 px-4 py-3">
		<div class="flex min-w-0 items-center gap-2">
			<Network class="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
			<div class="min-w-0">
				<div class="flex flex-wrap items-center gap-2">
					<Card.Title class="text-sm font-semibold">Network Exposure</Card.Title>
					{#if snapshot}
						<Badge
							variant="outline"
							data-testid="network-overall-badge"
							class="text-[10px] {overallBadgeClass(snapshot.overallStatus)}"
						>
							{formatOverallNetworkStatus(snapshot.overallStatus)}
						</Badge>
					{/if}
				</div>
				<Card.Description class="text-[11px]">
					{#if snapshot?.collected && snapshot.collectedAt}
						Last checked {formatTimestamp(snapshot.collectedAt)}
					{:else}
						Read-only listening sockets, baseline drift, and host firewall visibility.
					{/if}
				</Card.Description>
			</div>
		</div>
		{#if canManage}
			<div class="flex shrink-0 items-center gap-2">
				<Button
					type="button"
					variant="outline"
					size="sm"
					class="h-7 px-2 text-[11px]"
					data-testid="network-edit-baseline-btn"
					onclick={openBaselineEditor}
				>
					Edit Baseline
				</Button>
				<Button
					type="button"
					variant="outline"
					size="sm"
					class="h-7 px-2 text-[11px]"
					data-testid="network-refresh-btn"
					aria-label={cooldown > 0 ? `Retry network refresh in ${cooldown}s` : 'Refresh network exposure'}
					disabled={refreshing || cooldown > 0}
					onclick={() => void handleRefresh()}
				>
					{#if refreshing}
						<Loader2 class="size-3 animate-spin" aria-hidden="true" />
					{:else}
						<RefreshCw class="size-3" aria-hidden="true" />
					{/if}
					<span>{cooldown > 0 ? `Retry in ${cooldown}s` : 'Refresh Now'}</span>
				</Button>
			</div>
		{/if}
	</Card.Header>

	<Card.Content class="space-y-4 px-4 pb-4 pt-0">
		{#if error}
			<div
				role="alert"
				data-testid="network-error-banner"
				class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
			>
				<AlertCircle class="size-3.5 shrink-0" aria-hidden="true" />
				<span>{error}</span>
			</div>
		{/if}

		{#if loading && !snapshot}
			<div class="flex items-center gap-2 py-4 text-xs text-muted-foreground">
				<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
				<span>Loading network exposure…</span>
			</div>
		{:else if !snapshot || !snapshot.collected}
			<div
				class="flex flex-wrap items-center justify-between gap-3 rounded-md border border-border/60 px-3 py-3 text-xs text-muted-foreground"
				data-testid="network-uncollected"
			>
				<span>
					Network exposure has not been collected yet.{canManage ? ' Run a read-only scan to capture sockets and firewall status.' : ''}
				</span>
				{#if canManage}
					<Button
						type="button"
						variant="outline"
						size="sm"
						class="h-7 px-2.5 text-[11px]"
						data-testid="network-scan-now-btn"
						disabled={refreshing || cooldown > 0}
						onclick={() => void handleRefresh()}
					>
						{#if refreshing}
							<Loader2 class="size-3 animate-spin" aria-hidden="true" />
						{:else}
							<RefreshCw class="size-3" aria-hidden="true" />
						{/if}
						<span>{cooldown > 0 ? `Retry in ${cooldown}s` : 'Scan Now'}</span>
					</Button>
				{/if}
			</div>
		{:else}
			<!-- 4 concise summary metrics -->
			<div class="grid grid-cols-2 gap-2.5 lg:grid-cols-4" data-testid="network-metrics-grid">
				<div class="rounded-md border border-border/60 px-3 py-2">
					<div class="flex items-center gap-1.5 text-[10px] font-medium uppercase tracking-wide text-muted-foreground">
						<Shield class="size-3" aria-hidden="true" />
						<span>Firewall</span>
					</div>
					<div
						class="mt-1 text-xs font-semibold {firewallValueClass(snapshot.payload.firewall.status)}"
						data-testid="network-firewall-summary"
					>
						{formatFirewallStatus(snapshot.payload.firewall.status)}
						{#if snapshot.payload.firewall.backend !== 'none' && snapshot.payload.firewall.status !== 'unsupported'}
							<span class="font-normal text-muted-foreground">
								· {formatFirewallBackend(snapshot.payload.firewall.backend)}
							</span>
						{/if}
					</div>
					{#if snapshot.payload.firewall.defaultIncoming || snapshot.payload.firewall.ruleCount > 0}
						<div class="mt-0.5 text-[10px] text-muted-foreground">
							{#if snapshot.payload.firewall.defaultIncoming}
								in: {snapshot.payload.firewall.defaultIncoming}
							{/if}
							{#if snapshot.payload.firewall.defaultIncoming && snapshot.payload.firewall.ruleCount > 0}
								·
							{/if}
							{#if snapshot.payload.firewall.ruleCount > 0}
								{snapshot.payload.firewall.ruleCount} rules
							{/if}
						</div>
					{/if}
				</div>

				<div class="rounded-md border border-border/60 px-3 py-2">
					<div class="text-[10px] font-medium uppercase tracking-wide text-muted-foreground">
						Exposed Ports
					</div>
					<div class="mt-1 text-xs font-semibold tabular-nums text-foreground">
						{exposedCount}
					</div>
					<div class="mt-0.5 text-[10px] tabular-nums text-muted-foreground">
						{snapshot.wildcardPortCount} wildcard · {snapshot.publicPortCount} public
					</div>
				</div>

				<div class="rounded-md border px-3 py-2 {snapshot.driftPortCount > 0 ? 'border-amber-500/30 bg-amber-500/5' : 'border-border/60'}">
					<div class="text-[10px] font-medium uppercase tracking-wide text-muted-foreground">
						Port Drift
					</div>
					<div class="mt-1 text-xs font-semibold tabular-nums {snapshot.driftPortCount > 0 ? 'text-amber-800 dark:text-amber-300' : 'text-foreground'}">
						{snapshot.driftPortCount}
					</div>
					<div class="mt-0.5 text-[10px] text-muted-foreground">
						{snapshot.baseline.initialized ? `${snapshot.baseline.entries.length} baselined` : 'No baseline yet'}
					</div>
				</div>

				<div class="rounded-md border px-3 py-2 {snapshot.sensitiveExposedCount > 0 ? 'border-amber-500/30 bg-amber-500/5' : 'border-border/60'}">
					<div class="text-[10px] font-medium uppercase tracking-wide text-muted-foreground">
						Sensitive Exposed
					</div>
					<div class="mt-1 text-xs font-semibold tabular-nums {snapshot.sensitiveExposedCount > 0 ? 'text-amber-800 dark:text-amber-300' : 'text-foreground'}">
						{snapshot.sensitiveExposedCount}
					</div>
					<div class="mt-0.5 text-[10px] tabular-nums text-muted-foreground">
						{snapshot.totalListeningCount} total listening
					</div>
				</div>
			</div>

			{#if needsSudoersHint}
				<div
					role="status"
					data-testid="network-sudoers-callout"
					class="space-y-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2.5 text-xs text-amber-900 dark:text-amber-200"
				>
					<div class="flex items-start gap-2">
						<ShieldAlert class="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
						<p>
							This non-root SSH account needs read-only access to inspect host firewall rules or socket processes.
							Add the snippet below to <code class="font-mono text-[11px]">/etc/sudoers.d/suar-network</code>:
						</p>
					</div>
					<div class="flex items-center justify-between gap-2 rounded border border-amber-500/20 bg-background/80 px-2.5 py-1.5">
						<code class="truncate font-mono text-[11px] text-foreground">{SUDOERS_SNIPPET}</code>
						<Button
							type="button"
							variant="outline"
							size="sm"
							class="h-6 shrink-0 px-2 text-[10px]"
							data-testid="network-copy-sudoers-btn"
							onclick={() => void copySudoers()}
						>
							{#if copied}
								<Check class="size-3" aria-hidden="true" />
								<span>Copied</span>
							{:else}
								<Copy class="size-3" aria-hidden="true" />
								<span>Copy</span>
							{/if}
						</Button>
					</div>
				</div>
			{:else if showNonRootProcessNote}
				<p class="text-[11px] text-muted-foreground" data-testid="network-nonroot-note">
					Process names require root or read-only <code class="font-mono text-[10px]">sudo -n ss</code> access.
				</p>
			{/if}

			{#if snapshot.driftPortCount > 0}
				<div
					role="status"
					data-testid="network-drift-banner"
					class="flex flex-wrap items-center justify-between gap-3 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2.5 text-xs text-amber-900 dark:text-amber-200"
				>
					<div class="min-w-0 space-y-1">
						<div class="font-medium">
							{snapshot.driftPortCount} unacknowledged exposed {snapshot.driftPortCount === 1 ? 'port' : 'ports'} outside baseline:
						</div>
						<div class="flex flex-wrap items-center gap-1.5">
							{#each snapshot.payload.driftPorts as dp (`${dp.protocol}-${dp.port}-${dp.address}`)}
								<Badge
									variant="outline"
									class="border-amber-500/40 bg-background/70 font-mono text-[10px] text-foreground"
								>
									{dp.protocol}/{dp.port}{#if dp.sensitiveLabel} · {dp.sensitiveLabel}{/if}
								</Badge>
							{/each}
						</div>
					</div>
					{#if canManage}
						<Button
							type="button"
							variant="outline"
							size="sm"
							class="h-7 shrink-0 bg-background/90 px-2.5 text-[11px] text-foreground"
							data-testid="network-accept-baseline-btn"
							disabled={acceptingBaseline}
							onclick={() => void handleAcceptCurrentBaseline()}
						>
							{#if acceptingBaseline}
								<Loader2 class="size-3 animate-spin" aria-hidden="true" />
							{/if}
							<span>Accept Current as Baseline</span>
						</Button>
					{/if}
				</div>
			{/if}

			<!-- Scope Filter Pills & Listening Sockets Table -->
			<section class="space-y-2">
				<div class="flex flex-wrap items-center gap-1.5" role="tablist" aria-label="Socket scope filter">
					{#each [
						{ id: 'all', label: 'All', count: filterCounts.all },
						{ id: 'exposed', label: 'Exposed', count: filterCounts.exposed },
						{ id: 'private', label: 'Private', count: filterCounts.private },
						{ id: 'loopback', label: 'Loopback', count: filterCounts.loopback }
					] as tab (tab.id)}
						<button
							type="button"
							role="tab"
							aria-selected={activeFilter === tab.id}
							data-testid="network-filter-{tab.id}"
							onclick={() => (activeFilter = tab.id as SocketFilter)}
							class="inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-[11px] font-medium transition-colors {activeFilter === tab.id
								? 'border-primary bg-primary/10 text-primary'
								: 'border-border/60 bg-background text-muted-foreground hover:bg-muted/60 hover:text-foreground'}"
						>
							<span>{tab.label}</span>
							<span class="tabular-nums opacity-80">{tab.count}</span>
						</button>
					{/each}
				</div>

				{#if filteredSockets.length === 0}
					<p class="rounded-md border border-border/60 px-3 py-4 text-center text-xs text-muted-foreground" data-testid="network-sockets-empty">
						No listening sockets match this filter.
					</p>
				{:else}
					<div class="overflow-x-auto rounded-md border border-border/60">
						<table class="w-full text-left text-xs" data-testid="network-sockets-table">
							<thead class="border-b border-border/60 bg-muted/40 text-[10px] font-semibold uppercase tracking-wide text-muted-foreground">
								<tr>
									<th class="px-3 py-2">Port / Proto</th>
									<th class="px-3 py-2">Bind Address</th>
									<th class="px-3 py-2">Scope</th>
									<th class="px-3 py-2">Process</th>
									<th class="px-3 py-2">Flags</th>
								</tr>
							</thead>
							<tbody class="divide-y divide-border/50">
								{#each filteredSockets as sock (`${sock.protocol}-${sock.address}-${sock.interface ?? ''}-${sock.port}`)}
									<tr class="hover:bg-muted/20">
										<td class="whitespace-nowrap px-3 py-1.5 font-mono font-medium tabular-nums text-foreground">
											{sock.port}/{sock.protocol}
										</td>
										<td class="whitespace-nowrap px-3 py-1.5 font-mono text-[11px] text-muted-foreground">
											{formatBindEndpoint(sock)}
										</td>
										<td class="whitespace-nowrap px-3 py-1.5">
											<Badge variant="outline" class="px-1.5 py-0 text-[10px] {scopeBadgeClass(sock.scope)}">
												{formatBindScope(sock.scope)}
											</Badge>
										</td>
										<td class="whitespace-nowrap px-3 py-1.5 font-mono text-[11px] text-muted-foreground">
											{#if sock.process}
												{sock.process}{#if sock.pid} ({sock.pid}){/if}
											{:else}
												—
											{/if}
										</td>
										<td class="px-3 py-1.5">
											<div class="flex flex-wrap items-center gap-1">
												{#if sock.unacknowledged}
													<Badge
														variant="outline"
														class="border-amber-500/30 bg-amber-500/10 px-1.5 py-0 text-[10px] text-amber-800 dark:text-amber-300"
													>
														Unacknowledged
													</Badge>
												{/if}
												{#if sock.sensitiveLabel}
													<Badge
														variant="outline"
														class="border-destructive/30 bg-destructive/10 px-1.5 py-0 text-[10px] text-destructive"
													>
														{sock.sensitiveLabel}
													</Badge>
												{/if}
											</div>
										</td>
									</tr>
								{/each}
							</tbody>
						</table>
					</div>
				{/if}
			</section>
		{/if}
	</Card.Content>
</Card.Root>

<ModalShell
	open={editorOpen}
	title="Edit Network Baseline"
	titleId="network-baseline-modal-title"
	descriptionText="Acknowledged wildcard and public listening ports for this server."
	size="lg"
	busy={savingBaseline}
	testId="network-baseline-modal"
	onClose={closeBaselineEditor}
>
	<form autocomplete="off" onsubmit={handleSaveBaseline} novalidate>
		<Card.Content class="max-h-[70vh] space-y-4 overflow-y-auto px-5 py-4">
			{#if editorError}
				<div
					role="alert"
					data-testid="network-baseline-error"
					class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
				>
					<AlertCircle class="size-3.5 shrink-0" aria-hidden="true" />
					<span>{editorError}</span>
				</div>
			{/if}

			<div class="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border/60 bg-muted/30 px-3 py-2 text-[11px] text-muted-foreground">
				<span>
					Source: <strong class="font-medium text-foreground">
						{snapshot?.baseline.source === 'manual'
							? 'Manual'
							: snapshot?.baseline.source === 'auto'
								? 'Auto-captured'
								: 'Not set'}
					</strong>
					{#if snapshot?.baseline.updatedAt}
						· Updated {formatTimestamp(snapshot.baseline.updatedAt)}
					{/if}
				</span>
				{#if snapshot?.collected}
					<Button
						type="button"
						variant="outline"
						size="sm"
						class="h-6 px-2 text-[10px]"
						data-testid="network-sync-exposed-btn"
						disabled={savingBaseline}
						onclick={syncDraftFromCurrent}
					>
						Sync from Current Exposed
					</Button>
				{/if}
			</div>

			<div class="grid grid-cols-1 gap-2 sm:grid-cols-[90px_110px_1fr_auto] sm:items-end">
				<div class="space-y-1">
					<label for="baseline-proto" class="block text-[11px] font-medium text-foreground">Protocol</label>
					<Select
						id="baseline-proto"
						aria-label="Protocol"
						class="w-full"
						options={PROTOCOL_OPTIONS}
						value={draftProto}
						disabled={savingBaseline}
						onchange={(v) => (draftProto = v === 'udp' ? 'udp' : 'tcp')}
					/>
				</div>
				<div class="space-y-1">
					<label for="baseline-port" class="block text-[11px] font-medium text-foreground">Port</label>
					<input
						id="baseline-port"
						data-testid="baseline-port-input"
						type="number"
						min="1"
						max="65535"
						placeholder="443"
						bind:value={draftPort}
						disabled={savingBaseline}
						class={inputClass}
					/>
				</div>
				<div class="space-y-1">
					<label for="baseline-note" class="block text-[11px] font-medium text-foreground">Note (optional)</label>
					<input
						id="baseline-note"
						data-testid="baseline-note-input"
						type="text"
						maxlength="120"
						placeholder="HTTPS reverse proxy"
						bind:value={draftNote}
						disabled={savingBaseline}
						class={inputClass}
					/>
				</div>
				<Button
					type="button"
					variant="outline"
					size="sm"
					class="h-8 px-3 text-xs"
					data-testid="baseline-add-btn"
					disabled={savingBaseline}
					onclick={addDraftEntry}
				>
					<Plus class="size-3.5" aria-hidden="true" />
					<span>Add</span>
				</Button>
			</div>

			{#if draftEntries.length === 0}
				<p class="rounded-md border border-dashed border-border px-3 py-4 text-center text-xs text-muted-foreground" data-testid="baseline-empty">
					No baseline ports configured. All public or wildcard listening ports will be reported as drift.
				</p>
			{:else}
				<div class="divide-y divide-border/60 rounded-md border border-border/60" data-testid="baseline-entries-list">
					{#each draftEntries as entry (`${entry.protocol}-${entry.port}`)}
						<div class="flex items-center justify-between gap-2 px-3 py-1.5 text-xs">
							<div class="min-w-0 truncate">
								<span class="font-mono font-medium text-foreground">{entry.protocol}/{entry.port}</span>
								{#if entry.note}
									<span class="ml-2 text-muted-foreground">{entry.note}</span>
								{/if}
							</div>
							<Button
								type="button"
								variant="ghost"
								size="icon-sm"
								aria-label={`Remove ${entry.protocol}/${entry.port}`}
								data-testid="baseline-remove-{entry.protocol}-{entry.port}"
								disabled={savingBaseline}
								onclick={() => removeDraftEntry(entry.protocol, entry.port)}
							>
								<Trash2 class="size-3.5 text-muted-foreground hover:text-destructive" aria-hidden="true" />
							</Button>
						</div>
					{/each}
				</div>
			{/if}
		</Card.Content>
		<Card.Footer class="flex items-center justify-end gap-2 border-t border-border px-5 py-3">
			<Button
				type="button"
				variant="outline"
				size="sm"
				disabled={savingBaseline}
				onclick={closeBaselineEditor}
			>
				Cancel
			</Button>
			<Button
				type="submit"
				size="sm"
				data-testid="baseline-save-btn"
				disabled={savingBaseline}
			>
				{#if savingBaseline}
					<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
				{/if}
				<span>Save Baseline</span>
			</Button>
		</Card.Footer>
	</form>
</ModalShell>
