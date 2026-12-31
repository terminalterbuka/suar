<script lang="ts">
	import { page } from '$app/state';
	import {
		AlertCircle,
		AlertTriangle,
		Loader2,
		Package,
		RefreshCw,
		RotateCw,
		Search,
		ShieldAlert,
		ShieldCheck
	} from '@lucide/svelte';
	import type { CurrentUserWithPermissions } from '$lib/api/client';
	import {
		computeRebootPendingDays,
		formatSecurityApiError,
		getFleetSecurityPosture,
		isRowNeedsAttention,
		type FleetSecurityPostureResponse,
		type FleetServerPostureRow,
		type SecurityPostureGrade
	} from '$lib/api/security';
	import { hasPermission } from '$lib/auth/permissions';
	import ServerSecurityModal from '$lib/components/security/ServerSecurityModal.svelte';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import { formatAbsoluteTime } from '$lib/fleet/format';

	type SecurityTab = 'hardening' | 'patches';

	const currentUser = $derived(
		(page.data?.user as CurrentUserWithPermissions | null | undefined) ?? null
	);
	const canAudit = $derived(hasPermission(currentUser, 'servers.connect'));
	const canManageWaivers = $derived(hasPermission(currentUser, 'servers.update'));

	let activeTab = $state<SecurityTab>('hardening');
	let loading = $state(false);
	let error = $state<string | null>(null);
	let posture = $state<FleetSecurityPostureResponse | null>(null);

	let searchQuery = $state('');
	let needsAttentionOnly = $state(false);
	let inspectTarget = $state<{ id: number; name: string; hostname: string } | null>(null);

	let loadSeq = 0;

	const GRADES: readonly SecurityPostureGrade[] = ['A', 'B', 'C', 'D', 'F'];

	const allRows = $derived<FleetServerPostureRow[]>(posture?.servers ?? []);
	const needsAttentionCount = $derived(allRows.filter(isRowNeedsAttention).length);

	const filteredHardeningRows = $derived.by(() => {
		const q = searchQuery.trim().toLowerCase();
		return allRows.filter((row) => {
			if (needsAttentionOnly && !isRowNeedsAttention(row)) return false;
			if (!q) return true;
			return (
				row.server_name.toLowerCase().includes(q) ||
				row.hostname.toLowerCase().includes(q) ||
				row.os.toLowerCase().includes(q)
			);
		});
	});

	const sortedPatchExposureRows = $derived.by(() => {
		const q = searchQuery.trim().toLowerCase();
		const filtered = allRows.filter((row) => {
			if (!q) return true;
			return (
				row.server_name.toLowerCase().includes(q) ||
				row.hostname.toLowerCase().includes(q) ||
				row.os.toLowerCase().includes(q)
			);
		});

		return [...filtered].sort((a, b) => {
			if (a.reboot_required !== b.reboot_required) {
				return a.reboot_required ? -1 : 1;
			}
			if (a.reboot_required && b.reboot_required) {
				const ta = a.reboot_required_since ? Date.parse(a.reboot_required_since) : Number.MAX_SAFE_INTEGER;
				const tb = b.reboot_required_since ? Date.parse(b.reboot_required_since) : Number.MAX_SAFE_INTEGER;
				if (ta !== tb) return ta - tb;
			}
			if (b.security_updates_pending !== a.security_updates_pending) {
				return b.security_updates_pending - a.security_updates_pending;
			}
			return a.server_name.localeCompare(b.server_name);
		});
	});

	function gradeBadgeClass(grade: SecurityPostureGrade): string {
		switch (grade) {
			case 'A':
			case 'B':
				return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300';
			case 'C':
				return 'border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300';
			case 'D':
			case 'F':
				return 'border-destructive/30 bg-destructive/10 text-destructive';
		}
	}

	async function loadPosture(signal?: AbortSignal): Promise<void> {
		const seq = ++loadSeq;
		loading = true;
		error = null;
		try {
			const res = await getFleetSecurityPosture(fetch, signal ? { signal } : undefined);
			if (signal?.aborted || seq !== loadSeq) return;
			posture = res;
		} catch (err) {
			if (signal?.aborted || seq !== loadSeq) return;
			if (err instanceof DOMException && err.name === 'AbortError') return;
			error = formatSecurityApiError(err, 'Unable to load fleet security posture.');
		} finally {
			if (!signal?.aborted && seq === loadSeq) {
				loading = false;
			}
		}
	}

	$effect(() => {
		const tabParam = page.url?.searchParams?.get('tab');
		if (tabParam === 'patches') {
			activeTab = 'patches';
		} else if (tabParam === 'hardening') {
			activeTab = 'hardening';
		}
	});

	$effect(() => {
		const controller = new AbortController();
		void loadPosture(controller.signal);
		return () => {
			loadSeq++;
			controller.abort();
		};
	});

	function openInspect(row: FleetServerPostureRow): void {
		inspectTarget = {
			id: row.server_id,
			name: row.server_name,
			hostname: row.hostname
		};
	}

	function handleModalUpdated(): void {
		void loadPosture();
	}
</script>

<svelte:head>
	<title>Security Posture · Suar</title>
</svelte:head>

<div class="space-y-6">
	<!-- Page Header -->
	<div class="flex flex-wrap items-center justify-between gap-4">
		<div>
			<h1 class="text-xl font-semibold tracking-tight text-foreground">Security Posture</h1>
			<p class="mt-0.5 text-sm text-muted-foreground">
				Agentless Linux hardening posture, active waivers, and patch/kernel reboot exposure across your fleet.
			</p>
		</div>
		<Button
			type="button"
			variant="outline"
			size="sm"
			class="h-8"
			disabled={loading}
			onclick={() => void loadPosture()}
			data-testid="security-refresh-btn"
		>
			{#if loading}
				<Loader2 class="mr-1.5 size-3.5 animate-spin" aria-hidden="true" />
				Refreshing…
			{:else}
				<RefreshCw class="mr-1.5 size-3.5" aria-hidden="true" />
				Refresh
			{/if}
		</Button>
	</div>

	{#if error}
		<div
			role="alert"
			class="flex flex-wrap items-center justify-between gap-3 rounded-md border border-destructive/40 bg-destructive/10 px-4 py-3 text-sm text-destructive"
		>
			<div class="flex items-center gap-2">
				<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
				<span>{error}</span>
			</div>
			<Button type="button" variant="outline" size="sm" onclick={() => void loadPosture()}>
				Retry
			</Button>
		</div>
	{/if}

	<!-- 4 Fleet KPI Cards -->
	<div class="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4" data-testid="security-kpi-grid">
		<!-- KPI 1: Fleet Posture -->
		<Card.Root data-testid="kpi-fleet-posture">
			<Card.Content class="space-y-2 pt-5">
				<div class="flex items-center justify-between">
					<span class="text-xs font-medium text-muted-foreground">Fleet Posture</span>
					<ShieldCheck class="size-4 text-muted-foreground" aria-hidden="true" />
				</div>
				<div class="flex items-baseline gap-2">
					<span class="font-mono text-2xl font-bold tabular-nums text-foreground">
						{posture?.summary.average_score !== null && posture?.summary.average_score !== undefined
							? Math.round(posture.summary.average_score)
							: '—'}
					</span>
					<span class="font-mono text-xs text-muted-foreground tabular-nums">
						{posture ? `${posture.summary.audited_servers} / ${posture.summary.total_servers} audited` : '—'}
					</span>
				</div>
				<div class="flex flex-wrap items-center gap-1 pt-0.5">
					{#each GRADES as g (g)}
						<span class="inline-flex items-center gap-1 rounded border border-border px-1.5 py-0.5 font-mono text-[10px] tabular-nums text-muted-foreground">
							<strong class="text-foreground">{g}</strong>
							<span>{posture?.summary.grade_distribution[g] ?? 0}</span>
						</span>
					{/each}
				</div>
			</Card.Content>
		</Card.Root>

		<!-- KPI 2: Open Findings -->
		<Card.Root data-testid="kpi-open-findings">
			<Card.Content class="space-y-2 pt-5">
				<div class="flex items-center justify-between">
					<span class="text-xs font-medium text-muted-foreground">Open Findings</span>
					<ShieldAlert class="size-4 text-muted-foreground" aria-hidden="true" />
				</div>
				<div class="flex items-baseline gap-2">
					<span class="font-mono text-2xl font-bold tabular-nums text-foreground">
						{posture?.summary.servers_with_open_critical ?? 0}
					</span>
					<span class="text-xs text-muted-foreground">servers with critical</span>
				</div>
				<p class="font-mono text-xs text-muted-foreground tabular-nums">
					{posture?.summary.servers_with_open_high ?? 0} servers with open high
				</p>
			</Card.Content>
		</Card.Root>

		<!-- KPI 3: Security Patches -->
		<Card.Root data-testid="kpi-security-patches">
			<Card.Content class="space-y-2 pt-5">
				<div class="flex items-center justify-between">
					<span class="text-xs font-medium text-muted-foreground">Security Patches</span>
					<Package class="size-4 text-muted-foreground" aria-hidden="true" />
				</div>
				<div class="flex items-baseline gap-2">
					<span class="font-mono text-2xl font-bold tabular-nums text-foreground">
						{posture?.summary.total_security_updates_pending ?? 0}
					</span>
					<span class="text-xs text-muted-foreground">pending packages</span>
				</div>
				<p class="text-xs text-muted-foreground">OS security updates awaiting install</p>
			</Card.Content>
		</Card.Root>

		<!-- KPI 4: Reboot Exposure -->
		<Card.Root data-testid="kpi-reboot-exposure">
			<Card.Content class="space-y-2 pt-5">
				<div class="flex items-center justify-between">
					<span class="text-xs font-medium text-muted-foreground">Reboot Exposure</span>
					<RotateCw class="size-4 text-muted-foreground" aria-hidden="true" />
				</div>
				<div class="flex items-baseline gap-2">
					<span class="font-mono text-2xl font-bold tabular-nums text-foreground">
						{posture?.summary.servers_reboot_required ?? 0}
					</span>
					<span class="text-xs text-muted-foreground">servers pending reboot</span>
				</div>
				<p class="text-xs text-muted-foreground">Hosts awaiting kernel/security restart</p>
			</Card.Content>
		</Card.Root>
	</div>

	<!-- Tabs & Filter Toolbar -->
	<div class="space-y-4">
		<div class="flex flex-wrap items-center justify-between gap-3 border-b border-border pb-2">
			<div role="tablist" aria-label="Security views" class="flex items-center gap-1">
				<button
					type="button"
					role="tab"
					aria-selected={activeTab === 'hardening'}
					data-testid="security-tab-hardening"
					onclick={() => (activeTab = 'hardening')}
					class={`rounded-md px-3 py-1.5 text-sm font-medium transition-colors ${
						activeTab === 'hardening'
							? 'bg-primary text-primary-foreground'
							: 'text-muted-foreground hover:bg-muted hover:text-foreground'
					}`}
				>
					Hardening Posture
				</button>
				<button
					type="button"
					role="tab"
					aria-selected={activeTab === 'patches'}
					data-testid="security-tab-patches"
					onclick={() => (activeTab = 'patches')}
					class={`rounded-md px-3 py-1.5 text-sm font-medium transition-colors ${
						activeTab === 'patches'
							? 'bg-primary text-primary-foreground'
							: 'text-muted-foreground hover:bg-muted hover:text-foreground'
					}`}
				>
					Patch &amp; Reboot Exposure
				</button>
			</div>

			<div class="flex flex-wrap items-center gap-2">
				<div class="relative">
					<Search class="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
					<input
						type="search"
						aria-label="Filter servers"
						placeholder="Filter by server, host, or OS…"
						bind:value={searchQuery}
						class="h-8 w-56 rounded-md border border-input bg-background pl-8 pr-3 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
					/>
				</div>

				{#if activeTab === 'hardening'}
					<button
						type="button"
						aria-pressed={needsAttentionOnly}
						onclick={() => (needsAttentionOnly = !needsAttentionOnly)}
						data-testid="filter-needs-attention"
						class={`inline-flex h-8 items-center gap-1.5 rounded-md border px-2.5 text-xs font-medium transition-colors ${
							needsAttentionOnly
								? 'border-destructive/40 bg-destructive/10 text-destructive'
								: 'border-input bg-background text-foreground hover:bg-accent'
						}`}
					>
						<AlertTriangle class="size-3.5" aria-hidden="true" />
						<span>Needs Attention</span>
						<span class="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] tabular-nums text-foreground">
							{needsAttentionCount}
						</span>
					</button>
				{/if}
			</div>
		</div>

		{#if loading && !posture}
			<Card.Root>
				<Card.Content class="flex items-center justify-center gap-2 py-14 text-sm text-muted-foreground">
					<Loader2 class="size-4 animate-spin" aria-hidden="true" />
					<span>Loading fleet security posture…</span>
				</Card.Content>
			</Card.Root>
		{:else if activeTab === 'hardening'}
			<Card.Root data-testid="security-hardening-table-card">
				<Card.Content class="p-0">
					{#if filteredHardeningRows.length === 0}
						<div class="py-12 text-center text-sm text-muted-foreground">
							{allRows.length === 0
								? 'No servers in scope yet.'
								: 'No servers match the active filters.'}
						</div>
					{:else}
						<div class="overflow-x-auto">
							<table class="w-full text-left text-xs">
								<thead class="border-b border-border bg-muted/30 text-[11px] uppercase tracking-wide text-muted-foreground">
									<tr>
										<th class="px-4 py-2.5 font-medium">Server</th>
										<th class="px-3 py-2.5 font-medium">Grade</th>
										<th class="px-3 py-2.5 font-medium">Score</th>
										<th class="px-3 py-2.5 font-medium">Open Findings</th>
										<th class="px-3 py-2.5 font-medium">Coverage</th>
										<th class="px-3 py-2.5 font-medium">Audited</th>
										<th class="px-4 py-2.5 text-right font-medium">Action</th>
									</tr>
								</thead>
								<tbody class="divide-y divide-border">
									{#each filteredHardeningRows as row (row.server_id)}
										<tr data-testid={`hardening-row-${row.server_id}`}>
											<td class="px-4 py-2.5">
												<a
													href={`/servers/${row.server_id}?tab=security`}
													class="font-medium text-foreground hover:text-primary hover:underline"
												>
													{row.server_name}
												</a>
												<div class="font-mono text-[11px] text-muted-foreground">{row.hostname}</div>
											</td>
											<td class="px-3 py-2.5">
												{#if row.security_grade}
													<Badge variant="outline" class={`font-mono font-semibold ${gradeBadgeClass(row.security_grade)}`}>
														{row.security_grade}
													</Badge>
												{:else}
													<Badge variant="outline" class="border-border bg-muted/40 text-muted-foreground">
														Pending
													</Badge>
												{/if}
											</td>
											<td class="px-3 py-2.5 font-mono tabular-nums">
												{#if row.security_score !== null}
													<span class="font-medium text-foreground">{row.security_score}/100</span>
													{#if row.raw_score !== null && row.raw_score !== row.security_score}
														<span class="ml-1.5 text-[11px] text-muted-foreground">(raw {row.raw_score})</span>
													{/if}
												{:else}
													<span class="text-muted-foreground">—</span>
												{/if}
											</td>
											<td class="px-3 py-2.5">
												<div class="flex flex-wrap items-center gap-1 font-mono tabular-nums">
													{#if row.security_open_critical > 0}
														<Badge variant="outline" class="border-destructive/30 bg-destructive/10 text-[11px] text-destructive">
															{row.security_open_critical} Critical
														</Badge>
													{/if}
													{#if row.security_open_high > 0}
														<Badge variant="outline" class="border-amber-500/30 bg-amber-500/10 text-[11px] text-amber-800 dark:text-amber-300">
															{row.security_open_high} High
														</Badge>
													{/if}
													{#if row.security_open_critical === 0 && row.security_open_high === 0}
														<span class="text-muted-foreground">None</span>
													{/if}
												</div>
											</td>
											<td class="px-3 py-2.5">
												{#if row.security_restricted_checks > 0}
													<Badge
														variant="outline"
														class="border-border bg-muted/40 font-mono text-[11px] tabular-nums text-muted-foreground"
													>
														{row.security_restricted_checks} restricted
													</Badge>
												{:else if row.security_audited_at}
													<span class="text-muted-foreground">Full</span>
												{:else}
													<span class="text-muted-foreground">—</span>
												{/if}
											</td>
											<td class="px-3 py-2.5 font-mono text-[11px] tabular-nums text-muted-foreground">
												{row.security_audited_at ? formatAbsoluteTime(row.security_audited_at) : 'Never'}
											</td>
											<td class="px-4 py-2.5 text-right">
												<Button
													type="button"
													variant="outline"
													size="sm"
													class="h-7 px-2.5 text-xs"
													onclick={() => openInspect(row)}
													data-testid={`inspect-hardening-${row.server_id}`}
												>
													Inspect
												</Button>
											</td>
										</tr>
									{/each}
								</tbody>
							</table>
						</div>
					{/if}
				</Card.Content>
			</Card.Root>
		{:else}
			<Card.Root data-testid="security-patches-table-card">
				<Card.Content class="p-0">
					{#if sortedPatchExposureRows.length === 0}
						<div class="py-12 text-center text-sm text-muted-foreground">
							{allRows.length === 0
								? 'No servers in scope yet.'
								: 'No servers match the active search filter.'}
						</div>
					{:else}
						<div class="overflow-x-auto">
							<table class="w-full text-left text-xs">
								<thead class="border-b border-border bg-muted/30 text-[11px] uppercase tracking-wide text-muted-foreground">
									<tr>
										<th class="px-4 py-2.5 font-medium">Server</th>
										<th class="px-3 py-2.5 font-medium">OS</th>
										<th class="px-3 py-2.5 font-medium">Security Updates</th>
										<th class="px-3 py-2.5 font-medium">Reboot Status</th>
										<th class="px-3 py-2.5 font-medium">Grade</th>
										<th class="px-3 py-2.5 font-medium">Audited</th>
										<th class="px-4 py-2.5 text-right font-medium">Action</th>
									</tr>
								</thead>
								<tbody class="divide-y divide-border">
									{#each sortedPatchExposureRows as row (row.server_id)}
										{@const pendingDays = row.reboot_required ? computeRebootPendingDays(row.reboot_required_since) : 0}
										<tr data-testid={`patch-row-${row.server_id}`}>
											<td class="px-4 py-2.5">
												<a
													href={`/servers/${row.server_id}?tab=security`}
													class="font-medium text-foreground hover:text-primary hover:underline"
												>
													{row.server_name}
												</a>
												<div class="font-mono text-[11px] text-muted-foreground">{row.hostname}</div>
											</td>
											<td class="max-w-[200px] truncate px-3 py-2.5 text-foreground" title={row.os || 'Unknown'}>
												{row.os || 'Unknown'}
											</td>
											<td class="px-3 py-2.5 font-mono tabular-nums">
												{#if row.security_updates_pending > 10}
													<Badge variant="outline" class="border-destructive/30 bg-destructive/10 text-destructive">
														{row.security_updates_pending} pending
													</Badge>
												{:else if row.security_updates_pending > 0}
													<Badge variant="outline" class="border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300">
														{row.security_updates_pending} pending
													</Badge>
												{:else}
													<Badge variant="outline" class="border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300">
														0
													</Badge>
												{/if}
											</td>
											<td class="px-3 py-2.5 font-mono tabular-nums">
												{#if row.reboot_required}
													<Badge
														variant="outline"
														class={pendingDays >= 7
															? 'border-destructive/30 bg-destructive/10 text-destructive'
															: 'border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300'}
													>
														Reboot required · {pendingDays}d
													</Badge>
												{:else}
													<span class="text-muted-foreground">Up to date</span>
												{/if}
											</td>
											<td class="px-3 py-2.5">
												{#if row.security_grade}
													<Badge variant="outline" class={`font-mono font-semibold ${gradeBadgeClass(row.security_grade)}`}>
														{row.security_grade}
													</Badge>
												{:else}
													<span class="text-muted-foreground">Pending</span>
												{/if}
											</td>
											<td class="px-3 py-2.5 font-mono text-[11px] tabular-nums text-muted-foreground">
												{row.security_audited_at ? formatAbsoluteTime(row.security_audited_at) : 'Never'}
											</td>
											<td class="px-4 py-2.5 text-right">
												<Button
													type="button"
													variant="outline"
													size="sm"
													class="h-7 px-2.5 text-xs"
													onclick={() => openInspect(row)}
													data-testid={`inspect-patch-${row.server_id}`}
												>
													Inspect
												</Button>
											</td>
										</tr>
									{/each}
								</tbody>
							</table>
						</div>
					{/if}
				</Card.Content>
			</Card.Root>
		{/if}
	</div>
</div>

<ServerSecurityModal
	server={inspectTarget}
	{canAudit}
	{canManageWaivers}
	onClose={() => (inspectTarget = null)}
	onUpdated={handleModalUpdated}
/>
