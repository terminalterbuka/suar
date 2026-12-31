<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import {
		Activity,
		AlertCircle,
		Loader2,
		Pause,
		Play,
		Plus,
		RefreshCw,
		Search,
		ShieldAlert,
		ShieldCheck,
		X,
		Zap
	} from '@lucide/svelte';
	import type { Group, ServerResponse } from '$lib/api/client';
	import {
		computeTlsDaysRemaining,
		deleteProbe,
		formatProbeApiError,
		formatProbeStatus,
		getProbe,
		getProbeSLA,
		getProbeWindowSLA,
		hasProbeSecurityIssue,
		listProbes,
		pauseProbe,
		ProbeApiError,
		resumeProbe,
		runProbeNow,
		type EndpointProbe,
		type ProbeSLAResponse,
		type ProbeSLAWindowKey,
		type ProbeStatus,
		type ProbeType,
		type SecurityGrade
	} from '$lib/api/probes';
	import HeartbeatStrip from '$lib/components/fleet/HeartbeatStrip.svelte';
	import ProbeDetailModal from '$lib/components/probes/ProbeDetailModal.svelte';
	import ProbeModal, { type ProbeModalState } from '$lib/components/probes/ProbeModal.svelte';
	import ProbeSecurityModal from '$lib/components/probes/ProbeSecurityModal.svelte';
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

	type StatusFilterValue = 'all' | ProbeStatus | 'paused';
	type QuickFilterValue = 'all' | 'healthy' | 'down' | 'tls_expiring' | 'security_issues';
	type SortOptionValue = 'name' | 'worst_sla' | 'tls_expiry' | 'highest_latency';

	let probes = $state<EndpointProbe[]>([]);
	let loading = $state(false);
	let error = $state<string | null>(null);
	let notice = $state<string | null>(null);
	let searchQuery = $state('');
	let typeFilter = $state<'all' | ProbeType>('all');
	let statusFilter = $state<StatusFilterValue>('all');
	let scopeFilter = $state<string>('all');
	let quickFilter = $state<QuickFilterValue>('all');
	let sortBy = $state<SortOptionValue>('name');
	let slaWindow = $state<ProbeSLAWindowKey>('30d');

	let runningId = $state<number | null>(null);
	let togglingId = $state<number | null>(null);
	let cooldowns = $state<Record<number, number>>({});
	let cooldownTimer: ReturnType<typeof setInterval> | null = null;

	let activeModal = $state<ProbeModalState | null>(null);
	let securityTarget = $state<EndpointProbe | null>(null);
	let detailTarget = $state<EndpointProbe | null>(null);
	let detailLoading = $state(false);
	let detailSLA = $state<ProbeSLAResponse | null>(null);
	let detailSLALoading = $state(false);
	let detailSLAError = $state<string | null>(null);
	let detailRequestSeq = 0;
	let detailController: AbortController | null = null;

	let deleteTarget = $state<EndpointProbe | null>(null);
	let deleteBusy = $state(false);
	let deleteError = $state<string | null>(null);

	let destroyed = false;

	const SLA_WINDOWS: ProbeSLAWindowKey[] = ['24h', '7d', '30d'];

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
		{ value: 'paused', label: 'Paused' },
		{ value: 'unknown', label: 'Pending' }
	];

	const SORT_OPTIONS: SelectOption[] = [
		{ value: 'name', label: 'Sort: Name' },
		{ value: 'worst_sla', label: 'Sort: Worst SLA' },
		{ value: 'tls_expiry', label: 'Sort: Soonest TLS expiry' },
		{ value: 'highest_latency', label: 'Sort: Highest latency' }
	];

	const serverMap = $derived(new Map(servers.map((s) => [s.id, s.name])));
	const groupMap = $derived(new Map(groups.map((g) => [g.id, g.name])));

	function isTlsExpiring(probe: EndpointProbe): boolean {
		const days = computeTlsDaysRemaining(probe.lastTlsNotAfter);
		if (days !== null && days <= probe.tlsWarnDays) {
			return true;
		}
		return (
			probe.lastErrorCode === 'tls_cert_expired' ||
			probe.lastErrorCode === 'tls_expiring_critical' ||
			probe.lastErrorCode === 'tls_expiring_warning'
		);
	}

	const scopeOptions = $derived.by<SelectOption[]>(() => {
		const opts: SelectOption[] = [
			{ value: 'all', label: 'All scopes' },
			{ value: 'global', label: 'Global' }
		];
		const serverEntries = new Map<number, string>();
		const groupEntries = new Map<number, string>();
		for (const p of probes) {
			if (p.serverId != null && !serverEntries.has(p.serverId)) {
				serverEntries.set(p.serverId, serverMap.get(p.serverId) ?? `Server #${p.serverId}`);
			} else if (p.groupId != null && !groupEntries.has(p.groupId)) {
				groupEntries.set(p.groupId, groupMap.get(p.groupId) ?? `Group #${p.groupId}`);
			}
		}
		const sortedServers = [...serverEntries.entries()].sort((a, b) =>
			a[1].localeCompare(b[1], undefined, { sensitivity: 'base' })
		);
		for (const [id, name] of sortedServers) {
			opts.push({ value: `server:${id}`, label: name });
		}
		const sortedGroups = [...groupEntries.entries()].sort((a, b) =>
			a[1].localeCompare(b[1], undefined, { sensitivity: 'base' })
		);
		for (const [id, name] of sortedGroups) {
			opts.push({ value: `group:${id}`, label: `Group: ${name}` });
		}
		return opts;
	});

	const hasActiveFilters = $derived(
		searchQuery.trim() !== '' ||
			typeFilter !== 'all' ||
			statusFilter !== 'all' ||
			scopeFilter !== 'all' ||
			quickFilter !== 'all'
	);

	function clearAllFilters(): void {
		searchQuery = '';
		typeFilter = 'all';
		statusFilter = 'all';
		scopeFilter = 'all';
		quickFilter = 'all';
	}

	function toggleQuickFilter(target: QuickFilterValue): void {
		if (target === 'all') {
			quickFilter = 'all';
			statusFilter = 'all';
			return;
		}
		if (quickFilter === target) {
			quickFilter = 'all';
		} else {
			quickFilter = target;
			if (target === 'healthy' || target === 'down') {
				statusFilter = 'all';
			}
		}
	}

	function compareNullableAsc(a: number | null, b: number | null): number {
		if (a === null && b === null) return 0;
		if (a === null) return 1;
		if (b === null) return -1;
		return a - b;
	}

	function compareNullableDesc(a: number | null, b: number | null): number {
		if (a === null && b === null) return 0;
		if (a === null) return 1;
		if (b === null) return -1;
		return b - a;
	}

	const filteredProbes = $derived.by(() => {
		const q = searchQuery.trim().toLowerCase();
		const matched = probes.filter((p) => {
			if (typeFilter !== 'all' && p.probeType !== typeFilter) return false;

			if (statusFilter === 'paused') {
				if (p.enabled) return false;
			} else if (statusFilter !== 'all') {
				if (!p.enabled || p.lastStatus !== statusFilter) return false;
			}

			if (scopeFilter === 'global') {
				if (p.serverId !== null || p.groupId !== null) return false;
			} else if (scopeFilter.startsWith('server:')) {
				const sid = Number(scopeFilter.slice('server:'.length));
				if (p.serverId !== sid) return false;
			} else if (scopeFilter.startsWith('group:')) {
				const gid = Number(scopeFilter.slice('group:'.length));
				if (p.groupId !== gid) return false;
			}

			if (quickFilter === 'healthy') {
				if (!p.enabled || (p.lastStatus !== 'up' && p.lastStatus !== 'degraded')) return false;
			} else if (quickFilter === 'down') {
				if (!p.enabled || p.lastStatus !== 'down') return false;
			} else if (quickFilter === 'tls_expiring') {
				if (!isTlsExpiring(p)) return false;
			} else if (quickFilter === 'security_issues') {
				if (!hasProbeSecurityIssue(p)) return false;
			}

			if (!q) return true;
			return p.name.toLowerCase().includes(q) || p.target.toLowerCase().includes(q);
		});

		const activeWindow = slaWindow;
		return [...matched].sort((a, b) => {
			let diff = 0;
			if (sortBy === 'worst_sla') {
				diff = compareNullableAsc(getProbeWindowSLA(a, activeWindow), getProbeWindowSLA(b, activeWindow));
			} else if (sortBy === 'tls_expiry') {
				diff = compareNullableAsc(
					computeTlsDaysRemaining(a.lastTlsNotAfter),
					computeTlsDaysRemaining(b.lastTlsNotAfter)
				);
			} else if (sortBy === 'highest_latency') {
				diff = compareNullableDesc(a.lastLatencyMs, b.lastLatencyMs);
			}
			if (diff !== 0) return diff;
			return a.name.localeCompare(b.name, undefined, { sensitivity: 'base' });
		});
	});

	const summaryStats = $derived.by(() => {
		let up = 0;
		let degraded = 0;
		let down = 0;
		let tlsExpiring = 0;
		let securityIssues = 0;
		for (const p of probes) {
			if (p.enabled) {
				if (p.lastStatus === 'up') up++;
				else if (p.lastStatus === 'degraded') degraded++;
				else if (p.lastStatus === 'down') down++;
			}
			if (isTlsExpiring(p)) {
				tlsExpiring++;
			}
			if (hasProbeSecurityIssue(p)) {
				securityIssues++;
			}
		}
		return { total: probes.length, up, degraded, down, tlsExpiring, securityIssues };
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
		detailController?.abort();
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

	function recentHistoryPercent(probe: EndpointProbe): number | null {
		if (!probe.history || probe.history.length === 0) return null;
		const effective = probe.history.filter((r) => !r.inMaintenance);
		if (effective.length === 0) return null;
		const ok = effective.filter((r) => r.status === 'up' || r.status === 'degraded').length;
		return Math.round((ok / effective.length) * 1000) / 10;
	}

	function slaToneClass(pct: number | null): string {
		if (pct === null) return 'text-muted-foreground';
		if (pct >= 99.9) return 'text-emerald-700 dark:text-emerald-400';
		if (pct >= 99.0) return 'text-amber-700 dark:text-amber-400';
		return 'text-destructive';
	}

	function formatSlaPct(pct: number | null): string {
		return pct === null ? '—' : `${pct.toFixed(2)}%`;
	}

	function scopeLabel(probe: EndpointProbe): string {
		if (probe.serverId != null) return serverMap.get(probe.serverId) ?? `Server #${probe.serverId}`;
		if (probe.groupId != null) return groupMap.get(probe.groupId) ?? `Group #${probe.groupId}`;
		return 'Global';
	}

	function statusBadgeClass(probe: EndpointProbe): string {
		if (!probe.enabled) {
			return 'border-slate-500/30 bg-slate-500/10 text-slate-600 dark:border-slate-400/30 dark:bg-slate-500/15 dark:text-slate-300';
		}
		switch (probe.lastStatus) {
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

	function statusBadgeLabel(probe: EndpointProbe): string {
		return probe.enabled ? formatProbeStatus(probe.lastStatus) : 'Paused';
	}

	function securityGradeBadgeClass(grade: SecurityGrade): string {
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

	function handleSecurityUpdated(probeId: number, patch: Partial<EndpointProbe>): void {
		probes = probes.map((p) => (p.id === probeId ? { ...p, ...patch } : p));
		if (securityTarget?.id === probeId) {
			securityTarget = { ...securityTarget, ...patch };
		}
		if (detailTarget?.id === probeId) {
			detailTarget = { ...detailTarget, ...patch };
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

	async function handleToggleEnabled(probe: EndpointProbe): Promise<void> {
		if (!canManage || togglingId !== null) return;
		togglingId = probe.id;
		error = null;
		notice = null;
		try {
			const updated = probe.enabled ? await pauseProbe(probe.id) : await resumeProbe(probe.id);
			probes = probes.map((p) => (p.id === probe.id ? { ...updated, history: p.history } : p));
			if (detailTarget?.id === probe.id) {
				detailTarget = { ...updated, history: detailTarget.history };
			}
			notice = updated.enabled
				? `Resumed probe "${updated.name}".`
				: `Paused probe "${updated.name}". Scheduled checks are suspended.`;
		} catch (err) {
			error = formatProbeApiError(err, 'Unable to update probe state.');
		} finally {
			togglingId = null;
		}
	}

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
			if (detailTarget?.id === probe.id) {
				const nextHist = [res.result, ...(detailTarget.history ?? []).filter((h) => h.id !== res.result.id)].slice(0, 50);
				detailTarget = { ...res.probe, history: nextHist };
				void refreshDetailSLA(probe.id);
			}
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

	async function refreshDetailSLA(probeId: number): Promise<void> {
		const seq = detailRequestSeq;
		detailSLALoading = true;
		detailSLAError = null;
		try {
			const slaRes = await getProbeSLA(probeId, 168);
			if (destroyed || seq !== detailRequestSeq || detailTarget?.id !== probeId) return;
			detailSLA = slaRes;
		} catch (err) {
			if (destroyed || seq !== detailRequestSeq || detailTarget?.id !== probeId) return;
			detailSLAError = formatProbeApiError(err, 'Unable to load SLA breakdown.');
		} finally {
			if (!destroyed && seq === detailRequestSeq) {
				detailSLALoading = false;
			}
		}
	}

	async function openDetail(probe: EndpointProbe): Promise<void> {
		const seq = ++detailRequestSeq;
		detailController?.abort();
		const controller = new AbortController();
		detailController = controller;

		detailTarget = probe;
		detailLoading = true;
		detailSLA = null;
		detailSLALoading = true;
		detailSLAError = null;

		const [detailRes, slaRes] = await Promise.allSettled([
			getProbe(probe.id, 50, fetch, { signal: controller.signal }),
			getProbeSLA(probe.id, 168, fetch, { signal: controller.signal })
		]);

		if (destroyed || seq !== detailRequestSeq || controller.signal.aborted) return;

		if (detailRes.status === 'fulfilled') {
			detailTarget = detailRes.value;
		} else {
			error = formatProbeApiError(detailRes.reason, 'Unable to load probe history.');
		}
		detailLoading = false;

		if (slaRes.status === 'fulfilled') {
			detailSLA = slaRes.value;
		} else {
			detailSLAError = formatProbeApiError(slaRes.reason, 'Unable to load SLA breakdown.');
		}
		detailSLALoading = false;
	}

	function closeDetail(): void {
		detailRequestSeq++;
		detailController?.abort();
		detailTarget = null;
		detailSLA = null;
		detailSLAError = null;
		detailLoading = false;
		detailSLALoading = false;
	}

	function buildActions(probe: EndpointProbe): ActionMenuItem[] {
		const items: ActionMenuItem[] = [];
		const cd = cooldowns[probe.id] ?? 0;
		if (canManage) {
			items.push({
				id: 'toggle',
				label: togglingId === probe.id ? 'Updating…' : probe.enabled ? 'Pause probe' : 'Resume probe',
				disabled: togglingId !== null,
				onclick: () => void handleToggleEnabled(probe)
			});
			items.push({
				id: 'check',
				label: runningId === probe.id ? 'Checking…' : cd > 0 ? `Retry in ${cd}s` : 'Check now',
				disabled: runningId !== null || cd > 0,
				onclick: () => void handleRunNow(probe)
			});
		}
		items.push({
			id: 'details',
			label: 'Details & SLA',
			onclick: () => void openDetail(probe)
		});
		if (probe.probeType !== 'tcp') {
			items.push({
				id: 'security',
				label: 'Security audit',
				onclick: () => (securityTarget = probe)
			});
		}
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
			if (detailTarget?.id === deleted.id) {
				closeDetail();
			}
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
		<button
			type="button"
			data-testid="kpi-total"
			aria-pressed={quickFilter === 'all' && statusFilter === 'all'}
			onclick={() => toggleQuickFilter('all')}
			class="rounded-lg border bg-card px-3.5 py-3 text-left transition-colors hover:bg-muted/30 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring {quickFilter === 'all' && statusFilter === 'all'
				? 'border-primary/50 ring-1 ring-primary/40'
				: 'border-border'}"
		>
			<p class="text-[11px] font-medium uppercase tracking-wide text-muted-foreground">Total probes</p>
			<p class="mt-1 font-mono text-2xl font-semibold tabular-nums text-foreground">{summaryStats.total}</p>
		</button>
		<button
			type="button"
			data-testid="kpi-healthy"
			aria-pressed={quickFilter === 'healthy'}
			onclick={() => toggleQuickFilter('healthy')}
			class="rounded-lg border bg-card px-3.5 py-3 text-left transition-colors hover:bg-muted/30 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring {quickFilter === 'healthy'
				? 'border-emerald-500/60 ring-1 ring-emerald-500/40'
				: 'border-border'}"
		>
			<p class="text-[11px] font-medium uppercase tracking-wide text-muted-foreground">Up / Degraded</p>
			<p class="mt-1 font-mono text-2xl font-semibold tabular-nums text-emerald-700 dark:text-emerald-300">
				{summaryStats.up}
				<span class="text-sm font-normal text-amber-700 dark:text-amber-300">/ {summaryStats.degraded}</span>
			</p>
		</button>
		<button
			type="button"
			data-testid="kpi-down"
			aria-pressed={quickFilter === 'down'}
			onclick={() => toggleQuickFilter('down')}
			class="rounded-lg border bg-card px-3.5 py-3 text-left transition-colors hover:bg-muted/30 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring {quickFilter === 'down'
				? 'border-destructive/60 ring-1 ring-destructive/40'
				: 'border-border'}"
		>
			<p class="text-[11px] font-medium uppercase tracking-wide text-muted-foreground">Down</p>
			<p class="mt-1 font-mono text-2xl font-semibold tabular-nums text-destructive">{summaryStats.down}</p>
		</button>
		<button
			type="button"
			data-testid="kpi-tls-expiring"
			aria-pressed={quickFilter === 'tls_expiring'}
			onclick={() => toggleQuickFilter('tls_expiring')}
			class="rounded-lg border bg-card px-3.5 py-3 text-left transition-colors hover:bg-muted/30 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring {quickFilter === 'tls_expiring'
				? 'border-amber-500/60 ring-1 ring-amber-500/40'
				: 'border-border'}"
		>
			<p class="text-[11px] font-medium uppercase tracking-wide text-muted-foreground">TLS expiring</p>
			<p class="mt-1 font-mono text-2xl font-semibold tabular-nums text-amber-700 dark:text-amber-300">{summaryStats.tlsExpiring}</p>
		</button>
	</div>

	<div class="flex flex-col gap-2 lg:flex-row lg:items-center lg:justify-between">
		<div class="flex flex-1 flex-wrap items-center gap-2">
			<div class="relative w-full sm:w-56">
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
				size="sm"
				wrapperClass="w-28"
				options={TYPE_OPTIONS}
				value={typeFilter}
				onchange={(v) => (typeFilter = v as 'all' | ProbeType)}
			/>
			<Select
				id="probes-status-filter"
				aria-label="Filter by probe status"
				size="sm"
				wrapperClass="w-32"
				options={STATUS_OPTIONS}
				value={statusFilter}
				onchange={(v) => {
					statusFilter = v as StatusFilterValue;
					if (v !== 'all' && (quickFilter === 'healthy' || quickFilter === 'down')) {
						quickFilter = 'all';
					}
				}}
			/>
			<Select
				id="probes-scope-filter"
				aria-label="Filter by scope"
				size="sm"
				wrapperClass="w-36"
				options={scopeOptions}
				value={scopeFilter}
				onchange={(v) => (scopeFilter = v)}
			/>
			<Select
				id="probes-sort"
				aria-label="Sort probes"
				size="sm"
				wrapperClass="w-44"
				options={SORT_OPTIONS}
				value={sortBy}
				onchange={(v) => (sortBy = v as SortOptionValue)}
			/>
			<button
				type="button"
				aria-pressed={quickFilter === 'security_issues'}
				data-testid="filter-security-issues"
				onclick={() => toggleQuickFilter('security_issues')}
				class="inline-flex h-8 items-center gap-1.5 rounded-md border px-2.5 text-xs font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring {quickFilter === 'security_issues'
					? 'border-destructive/60 bg-destructive/10 text-destructive'
					: 'border-input bg-background text-muted-foreground hover:bg-muted/40 hover:text-foreground'}"
			>
				<ShieldCheck class="size-3.5 shrink-0" aria-hidden="true" />
				<span>Security Issues</span>
				{#if summaryStats.securityIssues > 0}
					<span class="rounded bg-destructive/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold tabular-nums text-destructive">
						{summaryStats.securityIssues}
					</span>
				{/if}
			</button>
			{#if hasActiveFilters}
				<Button
					type="button"
					variant="ghost"
					size="sm"
					class="h-8 px-2 text-xs text-muted-foreground hover:text-foreground"
					data-testid="clear-probe-filters"
					onclick={clearAllFilters}
				>
					<X class="size-3.5" aria-hidden="true" />
					<span>Clear filters</span>
				</Button>
			{/if}
		</div>

		<div class="flex flex-wrap items-center gap-2">
			<div
				class="inline-flex h-8 items-center rounded-md border border-border bg-muted/30 p-0.5"
				role="group"
				aria-label="SLA window"
				data-testid="sla-window-switcher"
			>
				{#each SLA_WINDOWS as win (win)}
					<button
						type="button"
						aria-pressed={slaWindow === win}
						data-testid={`sla-window-${win}`}
						onclick={() => (slaWindow = win)}
						class="h-7 rounded px-2 font-mono text-[11px] font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring {slaWindow === win
							? 'bg-background text-foreground shadow-xs'
							: 'text-muted-foreground hover:text-foreground'}"
					>
						{win}
					</button>
				{/each}
			</div>
			<Button type="button" variant="outline" size="sm" class="h-8" disabled={loading} onclick={() => void loadProbes()}>
				<RefreshCw class="size-3.5 {loading ? 'animate-spin' : ''}" aria-hidden="true" />
				<span>Refresh</span>
			</Button>
			{#if canManage}
				<Button
					type="button"
					size="sm"
					class="h-8"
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
			<p>No probes match your current filters.</p>
			{#if hasActiveFilters}
				<div class="mt-3">
					<Button type="button" variant="outline" size="sm" onclick={clearAllFilters}>
						Clear filters
					</Button>
				</div>
			{/if}
		</div>
	{:else}
		<div class="rounded-lg border border-border bg-card">
			<div class="overflow-x-auto">
				<table class="w-full text-left text-xs" data-testid="probes-table">
					<thead class="border-b border-border bg-muted/30 text-[11px] text-muted-foreground">
						<tr>
							<th class="px-4 py-2.5 font-medium">Probe</th>
							<th class="px-3 py-2.5 font-medium">Scope</th>
							<th class="px-3 py-2.5 font-medium">History (20)</th>
							<th class="px-3 py-2.5 text-right font-medium whitespace-nowrap">SLA ({slaWindow})</th>
							<th class="px-3 py-2.5 font-medium">Status</th>
							<th class="px-3 py-2.5 font-medium whitespace-nowrap">Security</th>
							<th class="px-3 py-2.5 text-right font-medium">Latency / TLS</th>
							<th class="px-4 py-2.5 text-right font-medium">Actions</th>
						</tr>
					</thead>
					<tbody class="divide-y divide-border/60">
						{#each filteredProbes as probe (probe.id)}
							{@const tlsDays = computeTlsDaysRemaining(probe.lastTlsNotAfter)}
							{@const cd = cooldowns[probe.id] ?? 0}
							{@const selectedSla = getProbeWindowSLA(probe, slaWindow)}
							<tr data-testid={`probe-row-${probe.id}`}>
								<td class="px-4 py-2.5">
									<div class="flex items-center gap-2">
										<button
											type="button"
											class="font-medium text-foreground hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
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
									<HeartbeatStrip heartbeats={toHeartbeats(probe)} uptimePercent={recentHistoryPercent(probe)} slots={20} />
								</td>
								<td class="px-3 py-2.5 text-right whitespace-nowrap">
									<span
										data-testid={`probe-sla-${probe.id}`}
										class="font-mono text-xs font-semibold tabular-nums {slaToneClass(selectedSla)}"
										title={`Rolling ${slaWindow} SLA (planned maintenance excluded)`}
									>
										{formatSlaPct(selectedSla)}
									</span>
								</td>
								<td class="px-3 py-2.5 whitespace-nowrap">
									<Badge
										variant="outline"
										data-testid={`probe-status-${probe.id}`}
										class={statusBadgeClass(probe)}
									>
										{statusBadgeLabel(probe)}
									</Badge>
								</td>
								<td class="px-3 py-2.5 whitespace-nowrap" data-testid={`probe-security-cell-${probe.id}`}>
									{#if (probe.security_audit_mode ?? 'off') === 'off' && !probe.security_grade}
										<span class="text-muted-foreground">Off</span>
									{:else if !probe.security_grade}
										<button
											type="button"
											data-testid={`probe-security-btn-${probe.id}`}
											aria-label={`View security audit for ${probe.name} (Pending)`}
											onclick={() => (securityTarget = probe)}
											class="inline-flex items-center gap-1 rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
										>
											<Badge variant="outline" class="border-border bg-muted/40 text-muted-foreground hover:bg-muted">
												Pending
											</Badge>
										</button>
									{:else}
										<button
											type="button"
											data-testid={`probe-security-btn-${probe.id}`}
											aria-label={`View security audit for ${probe.name} (Grade ${probe.security_grade}${probe.security_drift_detected ? ', drift detected' : ''})`}
											onclick={() => (securityTarget = probe)}
											class="inline-flex items-center gap-1 rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
										>
											<Badge
												variant="outline"
												class="font-mono font-semibold {securityGradeBadgeClass(probe.security_grade)}"
											>
												{probe.security_grade}
											</Badge>
											{#if probe.security_drift_detected}
												<Badge
													variant="outline"
													data-testid={`probe-drift-pill-${probe.id}`}
													class="border-amber-500/40 bg-amber-500/15 px-1.5 py-0 text-[10px] text-amber-800 dark:text-amber-300"
												>
													Drift
												</Badge>
											{/if}
										</button>
									{/if}
								</td>
								<td class="px-3 py-2.5 text-right font-mono tabular-nums whitespace-nowrap">
									<div class="text-foreground">{probe.lastLatencyMs !== null ? `${probe.lastLatencyMs}ms` : '—'}</div>
									{#if tlsDays !== null}
										<div class="text-[11px] {tlsDaysClass(probe, tlsDays)}">
											TLS {tlsDays}d
										</div>
									{/if}
								</td>
								<td class="px-4 py-2.5 text-right whitespace-nowrap">
									<div class="inline-flex items-center gap-1.5">
										{#if canManage}
											<Button
												type="button"
												variant="outline"
												size="sm"
												class="h-7 px-2 text-[11px]"
												disabled={togglingId !== null}
												data-testid={`probe-toggle-${probe.id}`}
												onclick={() => void handleToggleEnabled(probe)}
											>
												{#if togglingId === probe.id}
													<Loader2 class="size-3 animate-spin" aria-hidden="true" />
												{:else if probe.enabled}
													<Pause class="size-3" aria-hidden="true" />
												{:else}
													<Play class="size-3" aria-hidden="true" />
												{/if}
												<span>{probe.enabled ? 'Pause' : 'Resume'}</span>
											</Button>
											<Button
												type="button"
												variant="outline"
												size="sm"
												class="h-7 {cd > 0 ? 'px-2 text-[11px] font-mono tabular-nums' : 'w-7 p-0'}"
												title={cd > 0 ? `Rate limited — retry in ${cd}s` : 'Check now'}
												aria-label={cd > 0 ? `Check now (retry in ${cd}s)` : 'Check now'}
												disabled={runningId !== null || cd > 0}
												data-testid={`probe-check-${probe.id}`}
												onclick={() => void handleRunNow(probe)}
											>
												{#if runningId === probe.id}
													<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
												{:else if cd > 0}
													<span>{cd}s</span>
												{:else}
													<Zap class="size-3.5" aria-hidden="true" />
												{/if}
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
	sla={detailSLA}
	loading={detailLoading}
	slaLoading={detailSLALoading}
	slaError={detailSLAError}
	{canManage}
	checking={detailTarget !== null && runningId === detailTarget.id}
	onCheckNow={(p) => void handleRunNow(p)}
	onClose={closeDetail}
/>

<ProbeSecurityModal
	probe={securityTarget}
	{canManage}
	onClose={() => (securityTarget = null)}
	onUpdated={handleSecurityUpdated}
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
	<Card.Footer class="flex justify-end gap-2 border-t border-border px-5 py-3">
		<Button type="button" variant="outline" size="sm" disabled={deleteBusy} onclick={() => (deleteTarget = null)}>
			Cancel
		</Button>
		<Button type="button" variant="destructive" size="sm" disabled={deleteBusy} onclick={() => void confirmDelete()}>
			{deleteBusy ? 'Deleting…' : 'Delete'}
		</Button>
	</Card.Footer>
</ModalShell>
