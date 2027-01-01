<script lang="ts">
	import { onDestroy } from 'svelte';
	import { page } from '$app/state';
	import {
		Activity,
		AlertCircle,
		AlertTriangle,
		Check,
		CheckCircle2,
		ChevronDown,
		ChevronRight,
		Copy,
		KeyRound,
		Loader2,
		Network,
		Package,
		RefreshCw,
		Search,
		ShieldAlert,
		ShieldCheck,
		X
	} from '@lucide/svelte';
	import type { CurrentUserWithPermissions } from '$lib/api/client';
	import {
		formatApprovalApiError,
		formatApprovalKind,
		formatCapabilityLabel,
		formatRemainingTime,
		getApproval,
		listApprovals,
		type ApprovalKind,
		type ApprovalRequest,
		type ApprovalsListResponse,
		type ApprovalStatus
	} from '$lib/api/approvals';
	import {
		computeRebootPendingDays,
		formatGuardEngineLabel,
		formatSecurityApiError,
		getFleetAuthWatch,
		getFleetAuthorizedKeys,
		getFleetSecurityPosture,
		isRowDrifted,
		isRowNeedsAttention,
		truncateFingerprint,
		type AuthorizedKeyStatus,
		type FleetAuthWatchResponse,
		type FleetAuthWatchRow,
		type FleetAuthorizedKey,
		type FleetAuthorizedKeysResponse,
		type FleetSecurityPostureResponse,
		type FleetServerPostureRow,
		type SecurityPostureGrade
	} from '$lib/api/security';
	import { hasPermission } from '$lib/auth/permissions';
	import ApprovalDecisionModal from '$lib/components/security/ApprovalDecisionModal.svelte';
	import KnownSSHKeyModal from '$lib/components/security/KnownSSHKeyModal.svelte';
	import ServerSecurityModal from '$lib/components/security/ServerSecurityModal.svelte';
	import TrustedCIDRsModal from '$lib/components/security/TrustedCIDRsModal.svelte';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import { formatAbsoluteTime } from '$lib/fleet/format';

	type SecurityTab = 'hardening' | 'patches' | 'keys' | 'persistence' | 'auth' | 'approvals';
	type ApprovalViewFilter = 'pending' | 'active_grants' | 'all';

	const currentUser = $derived(
		(page.data?.user as CurrentUserWithPermissions | null | undefined) ?? null
	);
	const canAudit = $derived(hasPermission(currentUser, 'servers.connect'));
	const canManageWaivers = $derived(hasPermission(currentUser, 'servers.update'));
	const isUnrestricted = $derived(
		!currentUser?.accessScope || currentUser.accessScope === 'all'
	);
	const canClassifyGlobalKeys = $derived(canManageWaivers && isUnrestricted);
	const isScopedOperator = $derived(canManageWaivers && !isUnrestricted);

	let activeTab = $state<SecurityTab>('hardening');
	let loading = $state(false);
	let error = $state<string | null>(null);
	let pageNotice = $state<string | null>(null);
	let posture = $state<FleetSecurityPostureResponse | null>(null);

	let searchQuery = $state('');
	let needsAttentionOnly = $state(false);
	let driftOnly = $state(false);
	let inspectTarget = $state<{ id: number; name: string; hostname: string } | null>(null);

	// Authorized Keys (Tab 3) state
	let keysLoading = $state(false);
	let keysError = $state<string | null>(null);
	let keysData = $state<FleetAuthorizedKeysResponse | null>(null);
	let keyStatusFilter = $state<AuthorizedKeyStatus | ''>('');
	let keyRootOnly = $state(false);
	let keyWeakOnly = $state(false);
	let keySearchQuery = $state('');
	let expandedKeyFingerprints = $state<string[]>([]);
	let classifyTarget = $state<FleetAuthorizedKey | null>(null);
	let copiedFp = $state<string | null>(null);
	let copyTimer: ReturnType<typeof setTimeout> | null = null;

	// Auth Watch (Tab 5) state
	let authLoading = $state(false);
	let authError = $state<string | null>(null);
	let authWatch = $state<FleetAuthWatchResponse | null>(null);
	let authSearchQuery = $state('');
	let authAnomaliesOnly = $state(false);
	let authNoGuardOnly = $state(false);
	let trustedCIDRsOpen = $state(false);

	// Approvals (Tab 6) state
	let approvalsLoading = $state(false);
	let approvalsError = $state<string | null>(null);
	let approvalsData = $state<ApprovalsListResponse | null>(null);
	let approvalViewFilter = $state<ApprovalViewFilter>('pending');
	let approvalKindFilter = $state<ApprovalKind | ''>('');
	let selectedApproval = $state<ApprovalRequest | null>(null);

	let loadSeq = 0;
	let keysLoadSeq = 0;
	let authLoadSeq = 0;
	let approvalsLoadSeq = 0;
	let deepLinkSeq = 0;

	const GRADES: readonly SecurityPostureGrade[] = ['A', 'B', 'C', 'D', 'F'];

	const allRows = $derived<FleetServerPostureRow[]>(posture?.servers ?? []);
	const allAuthRows = $derived<FleetAuthWatchRow[]>(authWatch?.servers ?? []);
	const authAnomalyCount = $derived(
		allAuthRows.filter((row) => row.auth_anomaly_detected).length
	);
	const authNoGuardCount = $derived(
		allAuthRows.filter((row) => row.auth_audited_at !== null && !row.guard_active && !row.guard_restricted).length
	);
	const filteredAuthRows = $derived.by(() => {
		const q = authSearchQuery.trim().toLowerCase();
		return allAuthRows.filter((row) => {
			if (authAnomaliesOnly && !row.auth_anomaly_detected) return false;
			if (authNoGuardOnly && !(row.auth_audited_at !== null && !row.guard_active && !row.guard_restricted)) {
				return false;
			}
			if (!q) return true;
			return (
				row.server_name.toLowerCase().includes(q) ||
				row.hostname.toLowerCase().includes(q) ||
				row.auth_guard_engine.toLowerCase().includes(q)
			);
		});
	});
	const needsAttentionCount = $derived(allRows.filter(isRowNeedsAttention).length);
	const driftCount = $derived(allRows.filter(isRowDrifted).length);
	const persistenceDriftCount = $derived(
		allRows.filter((row) => row.security_persistence_drift).length
	);
	const hasActiveKeyFilters = $derived(
		keyStatusFilter !== '' || keyRootOnly || keyWeakOnly || keySearchQuery.trim() !== ''
	);

	function clearCopyTimer(): void {
		if (copyTimer) {
			clearTimeout(copyTimer);
			copyTimer = null;
		}
	}

	onDestroy(() => {
		clearCopyTimer();
	});

	const filteredHardeningRows = $derived.by(() => {
		const q = searchQuery.trim().toLowerCase();
		return allRows.filter((row) => {
			if (needsAttentionOnly && !isRowNeedsAttention(row)) return false;
			if (driftOnly && !isRowDrifted(row)) return false;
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

	const sortedPersistenceRows = $derived.by(() => {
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
			if (a.security_persistence_drift !== b.security_persistence_drift) {
				return a.security_persistence_drift ? -1 : 1;
			}
			if (a.security_drift_detected !== b.security_drift_detected) {
				return a.security_drift_detected ? -1 : 1;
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

	function keyStatusBadgeClass(status: AuthorizedKeyStatus): string {
		switch (status) {
			case 'trusted':
				return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300';
			case 'revoked':
				return 'border-destructive/30 bg-destructive/10 text-destructive';
			default:
				return 'border-border bg-muted/40 text-muted-foreground';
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

	async function loadAuthorizedKeys(signal?: AbortSignal): Promise<void> {
		const seq = ++keysLoadSeq;
		keysLoading = true;
		keysError = null;
		try {
			const res = await getFleetAuthorizedKeys(
				{
					status: keyStatusFilter,
					root_only: keyRootOnly,
					weak_only: keyWeakOnly,
					q: keySearchQuery
				},
				fetch,
				signal ? { signal } : undefined
			);
			if (signal?.aborted || seq !== keysLoadSeq) return;
			keysData = res;
		} catch (err) {
			if (signal?.aborted || seq !== keysLoadSeq) return;
			if (err instanceof DOMException && err.name === 'AbortError') return;
			keysError = formatSecurityApiError(err, 'Unable to load fleet authorized keys.');
		} finally {
			if (!signal?.aborted && seq === keysLoadSeq) {
				keysLoading = false;
			}
		}
	}

	async function loadAuthWatch(signal?: AbortSignal): Promise<void> {
		const seq = ++authLoadSeq;
		authLoading = true;
		authError = null;
		try {
			const res = await getFleetAuthWatch(fetch, signal ? { signal } : undefined);
			if (signal?.aborted || seq !== authLoadSeq) return;
			authWatch = res;
		} catch (err) {
			if (signal?.aborted || seq !== authLoadSeq) return;
			if (err instanceof DOMException && err.name === 'AbortError') return;
			authError = formatSecurityApiError(err, 'Unable to load fleet auth watch.');
		} finally {
			if (!signal?.aborted && seq === authLoadSeq) {
				authLoading = false;
			}
		}
	}

	function approvalStatusBadgeClass(status: ApprovalStatus): string {
		switch (status) {
			case 'approved':
				return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300';
			case 'pending':
				return 'border-amber-500/40 bg-amber-500/10 text-amber-800 dark:text-amber-300';
			case 'rejected':
			case 'revoked':
				return 'border-destructive/30 bg-destructive/10 text-destructive';
			default:
				return 'border-border bg-muted/40 text-muted-foreground';
		}
	}

	function approvalActionSummary(req: ApprovalRequest): string {
		if (req.kind === 'jit_access') {
			const caps = req.capabilities.map(formatCapabilityLabel).join(', ');
			return caps ? `${caps} (${req.requested_duration_minutes}m)` : `${req.requested_duration_minutes}m JIT`;
		}
		if (req.kind === 'runbook_exec') {
			const rbName = typeof req.payload_summary?.runbook_name === 'string' ? req.payload_summary.runbook_name : '';
			return rbName ? `Runbook: ${rbName}` : 'Runbook execution';
		}
		const toolName = typeof req.payload_summary?.tool_name === 'string' ? req.payload_summary.tool_name : '';
		return toolName ? `MCP: ${toolName}` : 'MCP tool action';
	}

	async function loadApprovals(signal?: AbortSignal): Promise<void> {
		const seq = ++approvalsLoadSeq;
		approvalsLoading = true;
		approvalsError = null;
		try {
			const params: {
				status?: ApprovalStatus | '';
				kind?: ApprovalKind | '';
				active_grants?: boolean;
				limit?: number;
			} = {
				kind: approvalKindFilter,
				limit: 100
			};
			if (approvalViewFilter === 'pending') {
				params.status = 'pending';
			} else if (approvalViewFilter === 'active_grants') {
				params.active_grants = true;
			}
			const res = await listApprovals(params, fetch, signal ? { signal } : undefined);
			if (signal?.aborted || seq !== approvalsLoadSeq) return;
			approvalsData = res;
		} catch (err) {
			if (signal?.aborted || seq !== approvalsLoadSeq) return;
			if (err instanceof DOMException && err.name === 'AbortError') return;
			approvalsError = formatApprovalApiError(err, 'Unable to load approval queue.');
		} finally {
			if (!signal?.aborted && seq === approvalsLoadSeq) {
				approvalsLoading = false;
			}
		}
	}

	$effect(() => {
		const tabParam = page.url?.searchParams?.get('tab');
		const reqParam = page.url?.searchParams?.get('request');
		if (
			tabParam === 'hardening' ||
			tabParam === 'patches' ||
			tabParam === 'keys' ||
			tabParam === 'persistence' ||
			tabParam === 'auth' ||
			tabParam === 'approvals'
		) {
			activeTab = tabParam;
		}
		if (tabParam === 'approvals' && reqParam) {
			const parsedId = Number(reqParam);
			if (Number.isInteger(parsedId) && parsedId > 0) {
				const seq = ++deepLinkSeq;
				const controller = new AbortController();
				void getApproval(parsedId, fetch, { signal: controller.signal })
					.then((res) => {
						if (!controller.signal.aborted && seq === deepLinkSeq) {
							selectedApproval = res.request;
						}
					})
					.catch(() => {
						// Ignore deep-link errors; user still sees the approvals tab.
					});
				return () => {
					deepLinkSeq++;
					controller.abort();
				};
			}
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

	$effect(() => {
		if (activeTab !== 'auth') return;
		const controller = new AbortController();
		void loadAuthWatch(controller.signal);
		return () => {
			authLoadSeq++;
			controller.abort();
		};
	});

	$effect(() => {
		if (activeTab !== 'approvals') return;
		const _view = approvalViewFilter;
		const _kind = approvalKindFilter;
		void _view;
		void _kind;

		const controller = new AbortController();
		void loadApprovals(controller.signal);
		return () => {
			approvalsLoadSeq++;
			controller.abort();
		};
	});

	$effect(() => {
		if (activeTab !== 'keys') return;
		// Track reactive filter dependencies explicitly.
		const _status = keyStatusFilter;
		const _root = keyRootOnly;
		const _weak = keyWeakOnly;
		const _q = keySearchQuery;
		void _status;
		void _root;
		void _weak;
		void _q;

		const controller = new AbortController();
		void loadAuthorizedKeys(controller.signal);
		return () => {
			keysLoadSeq++;
			controller.abort();
		};
	});

	function openInspect(row: { server_id: number; server_name: string; hostname: string }): void {
		inspectTarget = {
			id: row.server_id,
			name: row.server_name,
			hostname: row.hostname
		};
	}

	function handleModalUpdated(): void {
		void loadPosture();
		if (activeTab === 'keys') {
			void loadAuthorizedKeys();
		}
		if (activeTab === 'auth') {
			void loadAuthWatch();
		}
	}

	function handleRefreshAll(): void {
		pageNotice = null;
		void loadPosture();
		if (activeTab === 'keys') {
			void loadAuthorizedKeys();
		}
		if (activeTab === 'auth') {
			void loadAuthWatch();
		}
		if (activeTab === 'approvals') {
			void loadApprovals();
		}
	}

	async function handleApprovalUpdated(updated: ApprovalRequest, notice: string): Promise<void> {
		selectedApproval = updated;
		pageNotice = notice;
		await loadApprovals();
	}

	async function handleTrustedCIDRsChanged(notice: string): Promise<void> {
		pageNotice = notice;
		await loadAuthWatch();
	}

	function toggleKeyStatusFilter(status: AuthorizedKeyStatus): void {
		keyStatusFilter = keyStatusFilter === status ? '' : status;
	}

	function resetKeyFilters(): void {
		keyStatusFilter = '';
		keyRootOnly = false;
		keyWeakOnly = false;
		keySearchQuery = '';
	}

	function toggleLocations(fp: string): void {
		if (expandedKeyFingerprints.includes(fp)) {
			expandedKeyFingerprints = expandedKeyFingerprints.filter((item) => item !== fp);
		} else {
			expandedKeyFingerprints = [...expandedKeyFingerprints, fp];
		}
	}

	async function handleCopyFingerprint(fp: string): Promise<void> {
		try {
			if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
				await navigator.clipboard.writeText(fp);
				copiedFp = fp;
				clearCopyTimer();
				copyTimer = setTimeout(() => {
					copiedFp = null;
					copyTimer = null;
				}, 2000);
			}
		} catch {
			// Ignore clipboard permission errors in restricted contexts.
		}
	}

	async function handleKeyClassified(notice: string): Promise<void> {
		pageNotice = notice;
		await Promise.all([loadAuthorizedKeys(), loadPosture()]);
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
				Agentless Linux hardening posture, security drift detection, fleet SSH authorized keys, and persistence watch.
			</p>
		</div>
		<Button
			type="button"
			variant="outline"
			size="sm"
			class="h-8"
			disabled={loading || keysLoading || authLoading || approvalsLoading}
			onclick={handleRefreshAll}
			data-testid="security-refresh-btn"
		>
			{#if loading || keysLoading || authLoading || approvalsLoading}
				<Loader2 class="mr-1.5 size-3.5 animate-spin" aria-hidden="true" />
				Refreshing…
			{:else}
				<RefreshCw class="mr-1.5 size-3.5" aria-hidden="true" />
				Refresh
			{/if}
		</Button>
	</div>

	{#if pageNotice}
		<div
			role="status"
			data-testid="security-page-notice"
			class="flex flex-wrap items-center justify-between gap-3 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-4 py-2.5 text-sm text-emerald-700 dark:text-emerald-300"
		>
			<div class="flex items-center gap-2">
				<CheckCircle2 class="size-4 shrink-0" aria-hidden="true" />
				<span>{pageNotice}</span>
			</div>
			<button
				type="button"
				onclick={() => (pageNotice = null)}
				aria-label="Dismiss notice"
				class="rounded p-1 hover:bg-emerald-500/20"
			>
				<X class="size-3.5" aria-hidden="true" />
			</button>
		</div>
	{/if}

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

		<!-- KPI 2: Open Findings & Drift -->
		<Card.Root data-testid="kpi-open-findings">
			<Card.Content class="space-y-2 pt-5">
				<div class="flex items-center justify-between">
					<span class="text-xs font-medium text-muted-foreground">Open Findings &amp; Drift</span>
					<ShieldAlert class="size-4 text-muted-foreground" aria-hidden="true" />
				</div>
				<div class="flex items-baseline gap-2">
					<span class="font-mono text-2xl font-bold tabular-nums text-foreground">
						{posture?.summary.servers_with_open_critical ?? 0}
					</span>
					<span class="text-xs text-muted-foreground">critical · {posture?.summary.servers_with_open_high ?? 0} high</span>
				</div>
				<div class="flex flex-wrap items-center gap-1.5 font-mono text-[11px] tabular-nums">
					<span class={(posture?.summary.servers_with_security_drift ?? 0) > 0 ? 'text-amber-800 dark:text-amber-300' : 'text-muted-foreground'}>
						{posture?.summary.servers_with_security_drift ?? 0} posture drift
					</span>
					<span class="text-muted-foreground">·</span>
					<span class={(posture?.summary.servers_with_persistence_drift ?? 0) > 0 ? 'text-destructive' : 'text-muted-foreground'}>
						{posture?.summary.servers_with_persistence_drift ?? 0} persistence drift
					</span>
				</div>
			</Card.Content>
		</Card.Root>

		<!-- KPI 3: Patches & Reboots -->
		<Card.Root data-testid="kpi-security-patches">
			<Card.Content class="space-y-2 pt-5">
				<div class="flex items-center justify-between">
					<span class="text-xs font-medium text-muted-foreground">Patches &amp; Reboots</span>
					<Package class="size-4 text-muted-foreground" aria-hidden="true" />
				</div>
				<div class="flex items-baseline gap-2">
					<span class="font-mono text-2xl font-bold tabular-nums text-foreground">
						{posture?.summary.total_security_updates_pending ?? 0}
					</span>
					<span class="text-xs text-muted-foreground">security updates</span>
				</div>
				<p class="font-mono text-xs text-muted-foreground tabular-nums">
					{posture?.summary.servers_reboot_required ?? 0} servers pending reboot
				</p>
			</Card.Content>
		</Card.Root>

		<!-- KPI 4: Authorized Keys -->
		<Card.Root data-testid="kpi-authorized-keys">
			<Card.Content class="space-y-2 pt-5">
				<div class="flex items-center justify-between">
					<span class="text-xs font-medium text-muted-foreground">Authorized Keys</span>
					<KeyRound class="size-4 text-muted-foreground" aria-hidden="true" />
				</div>
				<div class="flex items-baseline gap-2">
					<span class="font-mono text-2xl font-bold tabular-nums text-foreground">
						{posture?.summary.unclassified_authorized_keys ?? 0}
					</span>
					<span class="text-xs text-muted-foreground">unclassified keys</span>
				</div>
				{#if (posture?.summary.revoked_keys_present ?? 0) > 0}
					<div class="flex items-center gap-1.5 font-mono text-xs font-medium tabular-nums text-destructive" data-testid="kpi-revoked-keys-warning">
						<AlertTriangle class="size-3.5 shrink-0" aria-hidden="true" />
						<span>{posture?.summary.revoked_keys_present} revoked key{posture?.summary.revoked_keys_present === 1 ? '' : 's'} present</span>
					</div>
				{:else}
					<p class="font-mono text-xs text-muted-foreground tabular-nums">
						0 revoked keys present
					</p>
				{/if}
			</Card.Content>
		</Card.Root>
	</div>

	<!-- Tabs & Filter Toolbar -->
	<div class="space-y-4">
		<div class="flex flex-wrap items-center justify-between gap-3 border-b border-border pb-2">
			<div role="tablist" aria-label="Security views" class="flex flex-wrap items-center gap-1">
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
				<button
					type="button"
					role="tab"
					aria-selected={activeTab === 'keys'}
					data-testid="security-tab-keys"
					onclick={() => (activeTab = 'keys')}
					class={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-sm font-medium transition-colors ${
						activeTab === 'keys'
							? 'bg-primary text-primary-foreground'
							: 'text-muted-foreground hover:bg-muted hover:text-foreground'
					}`}
				>
					<span>Authorized Keys</span>
					{#if (posture?.summary.revoked_keys_present ?? 0) > 0}
						<span class="rounded-full bg-destructive px-1.5 py-0.2 font-mono text-[10px] font-semibold tabular-nums text-destructive-foreground">
							{posture?.summary.revoked_keys_present}
						</span>
					{/if}
				</button>
				<button
					type="button"
					role="tab"
					aria-selected={activeTab === 'persistence'}
					data-testid="security-tab-persistence"
					onclick={() => (activeTab = 'persistence')}
					class={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-sm font-medium transition-colors ${
						activeTab === 'persistence'
							? 'bg-primary text-primary-foreground'
							: 'text-muted-foreground hover:bg-muted hover:text-foreground'
					}`}
				>
					<span>Persistence Watch</span>
					{#if persistenceDriftCount > 0}
						<span class="rounded-full bg-destructive px-1.5 py-0.2 font-mono text-[10px] font-semibold tabular-nums text-destructive-foreground">
							{persistenceDriftCount}
						</span>
					{/if}
				</button>
				<button
					type="button"
					role="tab"
					aria-selected={activeTab === 'auth'}
					data-testid="security-tab-auth"
					onclick={() => (activeTab = 'auth')}
					class={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-sm font-medium transition-colors ${
						activeTab === 'auth'
							? 'bg-primary text-primary-foreground'
							: 'text-muted-foreground hover:bg-muted hover:text-foreground'
					}`}
				>
					<span>Auth Watch</span>
					{#if (authWatch?.summary.servers_with_anomalies ?? 0) > 0}
						<span class="rounded-full bg-destructive px-1.5 py-0.2 font-mono text-[10px] font-semibold tabular-nums text-destructive-foreground">
							{authWatch?.summary.servers_with_anomalies}
						</span>
					{/if}
				</button>
				<button
					type="button"
					role="tab"
					aria-selected={activeTab === 'approvals'}
					data-testid="security-tab-approvals"
					onclick={() => (activeTab = 'approvals')}
					class={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-sm font-medium transition-colors ${
						activeTab === 'approvals'
							? 'bg-primary text-primary-foreground'
							: 'text-muted-foreground hover:bg-muted hover:text-foreground'
					}`}
				>
					<span>Approvals</span>
					{#if (approvalsData?.summary.pending_count ?? 0) > 0}
						<span
							data-testid="approvals-tab-pending-badge"
							class="rounded-full bg-amber-500 px-1.5 py-0.2 font-mono text-[10px] font-semibold tabular-nums text-amber-950"
						>
							{approvalsData?.summary.pending_count}
						</span>
					{/if}
				</button>
			</div>

			{#if activeTab !== 'keys' && activeTab !== 'auth' && activeTab !== 'approvals'}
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

						<button
							type="button"
							aria-pressed={driftOnly}
							onclick={() => (driftOnly = !driftOnly)}
							data-testid="filter-drift"
							class={`inline-flex h-8 items-center gap-1.5 rounded-md border px-2.5 text-xs font-medium transition-colors ${
								driftOnly
									? 'border-amber-500/40 bg-amber-500/10 text-amber-800 dark:text-amber-300'
									: 'border-input bg-background text-foreground hover:bg-accent'
							}`}
						>
							<Activity class="size-3.5" aria-hidden="true" />
							<span>Drift</span>
							<span class="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] tabular-nums text-foreground">
								{driftCount}
							</span>
						</button>
					{/if}
				</div>
			{/if}
		</div>

		{#if activeTab === 'approvals'}
			<!-- Tab 6: JIT & HITL Approvals Queue -->
			<div class="space-y-4" data-testid="security-approvals-panel">
				{#if approvalsError}
					<div
						role="alert"
						class="flex flex-wrap items-center justify-between gap-3 rounded-md border border-destructive/40 bg-destructive/10 px-4 py-3 text-sm text-destructive"
					>
						<div class="flex items-center gap-2">
							<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
							<span>{approvalsError}</span>
						</div>
						<Button type="button" variant="outline" size="sm" onclick={() => void loadApprovals()}>
							Retry
						</Button>
					</div>
				{/if}

				<div class="flex flex-wrap items-center justify-between gap-3" data-testid="security-approvals-toolbar">
					<div class="flex flex-wrap items-center gap-2">
						<button
							type="button"
							aria-pressed={approvalViewFilter === 'pending'}
							onclick={() => (approvalViewFilter = 'pending')}
							data-testid="approvals-filter-pending"
							class={`inline-flex h-8 items-center gap-1.5 rounded-md border px-2.5 text-xs font-medium transition-colors ${
								approvalViewFilter === 'pending'
									? 'border-amber-500/40 bg-amber-500/10 text-amber-800 dark:text-amber-300'
									: 'border-input bg-background text-foreground hover:bg-accent'
							}`}
						>
							<span>Pending</span>
							<span class="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] tabular-nums text-foreground">
								{approvalsData?.summary.pending_count ?? 0}
							</span>
						</button>
						<button
							type="button"
							aria-pressed={approvalViewFilter === 'active_grants'}
							onclick={() => (approvalViewFilter = 'active_grants')}
							data-testid="approvals-filter-active-grants"
							class={`inline-flex h-8 items-center gap-1.5 rounded-md border px-2.5 text-xs font-medium transition-colors ${
								approvalViewFilter === 'active_grants'
									? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
									: 'border-input bg-background text-foreground hover:bg-accent'
							}`}
						>
							<span>Active Grants</span>
							<span class="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] tabular-nums text-foreground">
								{approvalsData?.summary.active_grants_count ?? 0}
							</span>
						</button>
						<button
							type="button"
							aria-pressed={approvalViewFilter === 'all'}
							onclick={() => (approvalViewFilter = 'all')}
							data-testid="approvals-filter-all"
							class={`inline-flex h-8 items-center gap-1.5 rounded-md border px-2.5 text-xs font-medium transition-colors ${
								approvalViewFilter === 'all'
									? 'border-primary/40 bg-primary/10 text-primary'
									: 'border-input bg-background text-foreground hover:bg-accent'
							}`}
						>
							<span>History / All</span>
						</button>
					</div>

					<div class="flex flex-wrap items-center gap-1.5">
						{#each [
							{ value: '', label: 'All' },
							{ value: 'jit_access', label: 'JIT Access' },
							{ value: 'runbook_exec', label: 'Runbook' },
							{ value: 'mcp_action', label: 'MCP Action' }
						] as opt (opt.value)}
							<button
								type="button"
								aria-pressed={approvalKindFilter === opt.value}
								onclick={() => (approvalKindFilter = opt.value as ApprovalKind | '')}
								data-testid={`approvals-kind-${opt.value || 'all'}`}
								class={`inline-flex h-8 items-center rounded-md border px-2.5 text-xs font-medium transition-colors ${
									approvalKindFilter === opt.value
										? 'border-primary/40 bg-primary/10 text-primary'
										: 'border-input bg-background text-muted-foreground hover:bg-accent hover:text-foreground'
								}`}
							>
								{opt.label}
							</button>
						{/each}
					</div>
				</div>

				<Card.Root>
					<Card.Content class="p-0">
						{#if approvalsLoading && !approvalsData}
							<div class="flex items-center justify-center gap-2 py-12 text-sm text-muted-foreground">
								<Loader2 class="size-4 animate-spin" aria-hidden="true" />
								<span>Loading approval queue…</span>
							</div>
						{:else if (approvalsData?.requests.length ?? 0) === 0}
							<div class="py-12 text-center text-sm text-muted-foreground" data-testid="approvals-empty-state">
								No approval requests match the current filter.
							</div>
						{:else}
							<div class="overflow-x-auto">
								<table class="w-full text-left text-xs" data-testid="approvals-table">
									<thead class="border-b border-border bg-muted/30 text-[11px] uppercase tracking-wide text-muted-foreground">
										<tr>
											<th class="px-4 py-2.5 font-medium">ID</th>
											<th class="px-3 py-2.5 font-medium">Kind</th>
											<th class="px-3 py-2.5 font-medium">Status</th>
											<th class="px-3 py-2.5 font-medium">Targets</th>
											<th class="px-3 py-2.5 font-medium">Action / Scope</th>
											<th class="px-3 py-2.5 font-medium">Reason</th>
											<th class="px-3 py-2.5 font-medium">Time</th>
											<th class="px-4 py-2.5 text-right font-medium">Review</th>
										</tr>
									</thead>
									<tbody class="divide-y divide-border">
										{#each approvalsData?.requests ?? [] as req (req.id)}
											<tr data-testid={`approval-row-${req.id}`}>
												<td class="px-4 py-2.5 font-mono font-semibold tabular-nums text-foreground">
													#{req.id}
												</td>
												<td class="px-3 py-2.5">
													<Badge variant="secondary" class="text-[11px]">
														{formatApprovalKind(req.kind)}
													</Badge>
												</td>
												<td class="px-3 py-2.5">
													<Badge
														variant="outline"
														class={`text-[11px] capitalize ${approvalStatusBadgeClass(req.status)}`}
													>
														{req.status}
													</Badge>
												</td>
												<td class="px-3 py-2.5 font-mono text-[11px] tabular-nums text-muted-foreground">
													{#if req.target_server_ids.length > 0}
														{req.target_server_ids.map((id) => `#${id}`).join(', ')}
													{:else}
														Global
													{/if}
												</td>
												<td class="px-3 py-2.5 font-medium text-foreground">
													{approvalActionSummary(req)}
												</td>
												<td class="max-w-xs truncate px-3 py-2.5 text-muted-foreground" title={req.reason}>
													{req.reason}
												</td>
												<td class="px-3 py-2.5 font-mono text-[11px] tabular-nums text-muted-foreground">
													{#if req.status === 'pending'}
														{formatRemainingTime(req.pending_expires_at)}
													{:else if req.grant_expires_at}
														{formatRemainingTime(req.grant_expires_at)}
													{:else}
														{formatAbsoluteTime(req.created_at) ?? req.created_at}
													{/if}
												</td>
												<td class="px-4 py-2.5 text-right">
													<Button
														type="button"
														variant="outline"
														size="sm"
														class="h-7 px-2.5 text-xs"
														onclick={() => (selectedApproval = req)}
														data-testid={`inspect-approval-${req.id}`}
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
			</div>
		{:else if activeTab === 'auth'}
			<!-- Tab 5: Auth & Login Anomaly Watch -->
			<div class="space-y-4" data-testid="security-auth-panel">
				{#if authError}
					<div
						role="alert"
						class="flex flex-wrap items-center justify-between gap-3 rounded-md border border-destructive/40 bg-destructive/10 px-4 py-3 text-sm text-destructive"
					>
						<div class="flex items-center gap-2">
							<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
							<span>{authError}</span>
						</div>
						<Button type="button" variant="outline" size="sm" onclick={() => void loadAuthWatch()}>
							Retry
						</Button>
					</div>
				{/if}

				<div class="flex flex-wrap items-center justify-between gap-3" data-testid="security-auth-toolbar">
					<div class="flex flex-wrap items-center gap-2">
						<div class="relative">
							<Search class="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
							<input
								type="search"
								aria-label="Filter auth watch servers"
								placeholder="Filter by server, host, or guard…"
								bind:value={authSearchQuery}
								data-testid="auth-search-input"
								class="h-8 w-56 rounded-md border border-input bg-background pl-8 pr-3 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
							/>
						</div>

						<button
							type="button"
							aria-pressed={authAnomaliesOnly}
							onclick={() => (authAnomaliesOnly = !authAnomaliesOnly)}
							data-testid="auth-filter-anomalies"
							class={`inline-flex h-8 items-center gap-1.5 rounded-md border px-2.5 text-xs font-medium transition-colors ${
								authAnomaliesOnly
									? 'border-destructive/40 bg-destructive/10 text-destructive'
									: 'border-input bg-background text-foreground hover:bg-accent'
							}`}
						>
							<AlertTriangle class="size-3.5" aria-hidden="true" />
							<span>Anomalies</span>
							<span class="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] tabular-nums text-foreground">
								{authAnomalyCount}
							</span>
						</button>

						<button
							type="button"
							aria-pressed={authNoGuardOnly}
							onclick={() => (authNoGuardOnly = !authNoGuardOnly)}
							data-testid="auth-filter-no-guard"
							class={`inline-flex h-8 items-center gap-1.5 rounded-md border px-2.5 text-xs font-medium transition-colors ${
								authNoGuardOnly
									? 'border-amber-500/40 bg-amber-500/10 text-amber-800 dark:text-amber-300'
									: 'border-input bg-background text-foreground hover:bg-accent'
							}`}
						>
							<ShieldAlert class="size-3.5" aria-hidden="true" />
							<span>No Guard</span>
							<span class="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] tabular-nums text-foreground">
								{authNoGuardCount}
							</span>
						</button>
					</div>

					<Button
						type="button"
						variant="outline"
						size="sm"
						class="h-8 text-xs"
						onclick={() => (trustedCIDRsOpen = true)}
						data-testid="open-trusted-cidrs-btn"
					>
						<Network class="mr-1.5 size-3.5" aria-hidden="true" />
						<span>Trusted CIDRs ({authWatch?.summary.trusted_cidrs_count ?? 0})</span>
					</Button>
				</div>

				<Card.Root data-testid="security-auth-table-card">
					<Card.Content class="p-0">
						{#if authLoading && !authWatch}
							<div class="flex items-center justify-center gap-2 py-12 text-sm text-muted-foreground">
								<Loader2 class="size-4 animate-spin" aria-hidden="true" />
								<span>Loading fleet auth &amp; login watch…</span>
							</div>
						{:else if filteredAuthRows.length === 0}
							<div class="py-12 text-center text-sm text-muted-foreground">
								{allAuthRows.length === 0
									? 'No servers in scope yet.'
									: 'No servers match the active auth watch filters.'}
							</div>
						{:else}
							<div class="overflow-x-auto">
								<table class="w-full text-left text-xs">
									<thead class="border-b border-border bg-muted/30 text-[11px] uppercase tracking-wide text-muted-foreground">
										<tr>
											<th class="px-4 py-2.5 font-medium">Server</th>
											<th class="px-3 py-2.5 font-medium">Status</th>
											<th class="px-3 py-2.5 font-medium">Failed (1h / 24h)</th>
											<th class="px-3 py-2.5 font-medium">Accepted (24h)</th>
											<th class="px-3 py-2.5 font-medium">Brute-Force Guard</th>
											<th class="px-3 py-2.5 font-medium">Scanned</th>
											<th class="px-4 py-2.5 text-right font-medium">Action</th>
										</tr>
									</thead>
									<tbody class="divide-y divide-border">
										{#each filteredAuthRows as row (row.server_id)}
											<tr data-testid={`auth-row-${row.server_id}`}>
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
													<div class="flex flex-wrap items-center gap-1">
														{#if row.auth_anomaly_detected}
															<Badge variant="outline" class="border-destructive/40 bg-destructive/10 text-destructive">
																Anomaly{row.anomalies_count > 0 ? ` (${row.anomalies_count})` : ''}
															</Badge>
														{:else if row.auth_audited_at === null}
															<Badge variant="outline" class="border-border bg-muted/40 text-muted-foreground">
																Pending
															</Badge>
														{:else if row.log_source_restricted}
															<Badge variant="outline" class="border-border bg-muted/50 text-muted-foreground">
																Restricted
															</Badge>
														{:else}
															<Badge variant="outline" class="border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300">
																Clean
															</Badge>
														{/if}
													</div>
												</td>
												<td class="px-3 py-2.5 font-mono tabular-nums">
													{#if row.auth_audited_at === null}
														<span class="text-muted-foreground">—</span>
													{:else if row.log_source_restricted}
														<span class="text-muted-foreground">Restricted</span>
													{:else}
														<span class={row.auth_failed_logins_1h >= 50 ? 'font-semibold text-destructive' : 'text-foreground'}>
															{row.auth_failed_logins_1h}
														</span>
														<span class="text-muted-foreground"> / {row.failed_logins_24h}</span>
													{/if}
												</td>
												<td class="px-3 py-2.5 font-mono tabular-nums text-foreground">
													{row.auth_audited_at !== null ? row.accepted_logins_24h : '—'}
												</td>
												<td class="px-3 py-2.5">
													{#if row.auth_audited_at === null}
														<span class="text-muted-foreground">—</span>
													{:else if row.guard_restricted}
														<div class="flex flex-wrap items-center gap-1">
															<span class="font-medium text-foreground">{formatGuardEngineLabel(row.auth_guard_engine)}</span>
															<Badge variant="outline" class="border-border bg-muted/50 text-[10px] text-muted-foreground">
																Restricted
															</Badge>
														</div>
													{:else if row.guard_active}
														<Badge variant="outline" class="border-emerald-500/30 bg-emerald-500/10 font-mono text-[11px] tabular-nums text-emerald-700 dark:text-emerald-300">
															{formatGuardEngineLabel(row.auth_guard_engine)} · {row.guard_banned_count} banned
														</Badge>
													{:else}
														<span class="text-muted-foreground">None</span>
													{/if}
												</td>
												<td class="px-3 py-2.5 font-mono text-[11px] tabular-nums text-muted-foreground">
													{row.auth_audited_at ? formatAbsoluteTime(row.auth_audited_at) : 'Never'}
												</td>
												<td class="px-4 py-2.5 text-right">
													<Button
														type="button"
														variant="outline"
														size="sm"
														class="h-7 px-2.5 text-xs"
														onclick={() => openInspect(row)}
														data-testid={`inspect-auth-${row.server_id}`}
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
			</div>
		{:else if activeTab === 'keys'}
			<!-- Tab 3: Authorized Keys Fleet Map -->
			<div class="space-y-4" data-testid="security-keys-panel">
				{#if isScopedOperator}
					<div
						role="status"
						data-testid="keys-scoped-operator-note"
						class="flex items-center gap-2 rounded-md border border-border bg-muted/40 px-3 py-2 text-xs text-muted-foreground"
					>
						<KeyRound class="size-3.5 shrink-0" aria-hidden="true" />
						<span>
							Showing authorized keys for your scoped servers. Global SSH key classification (Trusted / Revoked) requires unrestricted server scope.
						</span>
					</div>
				{/if}

				{#if keysError}
					<div
						role="alert"
						class="flex flex-wrap items-center justify-between gap-3 rounded-md border border-destructive/40 bg-destructive/10 px-4 py-3 text-sm text-destructive"
					>
						<div class="flex items-center gap-2">
							<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
							<span>{keysError}</span>
						</div>
						<Button type="button" variant="outline" size="sm" onclick={() => void loadAuthorizedKeys()}>
							Retry
						</Button>
					</div>
				{/if}

				<!-- Keys Summary & Filter Toolbar -->
				<div class="flex flex-wrap items-center justify-between gap-3">
					<div class="flex flex-wrap items-center gap-1.5" data-testid="authorized-keys-summary">
						<Badge variant="outline" class="font-mono text-[11px] tabular-nums">
							{keysData?.summary.total_unique_keys ?? 0} unique
						</Badge>

						<button
							type="button"
							aria-pressed={keyStatusFilter === 'unclassified'}
							onclick={() => toggleKeyStatusFilter('unclassified')}
							data-testid="keys-filter-unclassified"
							class={`inline-flex h-8 items-center gap-1.5 rounded-md border px-2.5 text-xs font-medium transition-colors ${
								keyStatusFilter === 'unclassified'
									? 'border-primary/50 bg-primary/10 text-primary'
									: 'border-input bg-background text-foreground hover:bg-accent'
							}`}
						>
							<span>Unclassified</span>
							<span class="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] tabular-nums text-foreground">
								{keysData?.summary.unclassified_count ?? 0}
							</span>
						</button>

						<button
							type="button"
							aria-pressed={keyStatusFilter === 'revoked'}
							onclick={() => toggleKeyStatusFilter('revoked')}
							data-testid="keys-filter-revoked"
							class={`inline-flex h-8 items-center gap-1.5 rounded-md border px-2.5 text-xs font-medium transition-colors ${
								keyStatusFilter === 'revoked'
									? 'border-destructive/40 bg-destructive/10 text-destructive'
									: 'border-input bg-background text-foreground hover:bg-accent'
							}`}
						>
							<span>Revoked</span>
							<span class="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] tabular-nums text-foreground">
								{keysData?.summary.revoked_count ?? 0}
							</span>
						</button>

						<button
							type="button"
							aria-pressed={keyStatusFilter === 'trusted'}
							onclick={() => toggleKeyStatusFilter('trusted')}
							data-testid="keys-filter-trusted"
							class={`inline-flex h-8 items-center gap-1.5 rounded-md border px-2.5 text-xs font-medium transition-colors ${
								keyStatusFilter === 'trusted'
									? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
									: 'border-input bg-background text-foreground hover:bg-accent'
							}`}
						>
							<span>Trusted</span>
						</button>

						<button
							type="button"
							aria-pressed={keyRootOnly}
							onclick={() => (keyRootOnly = !keyRootOnly)}
							data-testid="keys-filter-root"
							class={`inline-flex h-8 items-center gap-1.5 rounded-md border px-2.5 text-xs font-medium transition-colors ${
								keyRootOnly
									? 'border-amber-500/40 bg-amber-500/10 text-amber-800 dark:text-amber-300'
									: 'border-input bg-background text-foreground hover:bg-accent'
							}`}
						>
							<span>Root Access</span>
							<span class="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] tabular-nums text-foreground">
								{keysData?.summary.root_access_count ?? 0}
							</span>
						</button>

						<button
							type="button"
							aria-pressed={keyWeakOnly}
							onclick={() => (keyWeakOnly = !keyWeakOnly)}
							data-testid="keys-filter-weak"
							class={`inline-flex h-8 items-center gap-1.5 rounded-md border px-2.5 text-xs font-medium transition-colors ${
								keyWeakOnly
									? 'border-destructive/40 bg-destructive/10 text-destructive'
									: 'border-input bg-background text-foreground hover:bg-accent'
							}`}
						>
							<span>Weak Keys</span>
							<span class="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] tabular-nums text-foreground">
								{keysData?.summary.weak_count ?? 0}
							</span>
						</button>

						{#if hasActiveKeyFilters}
							<Button
								type="button"
								variant="ghost"
								size="sm"
								class="h-8 px-2 text-xs text-muted-foreground"
								onclick={resetKeyFilters}
								data-testid="keys-filter-reset"
							>
								Reset
							</Button>
						{/if}
					</div>

					<div class="relative">
						<Search class="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
						<input
							type="search"
							aria-label="Search authorized keys"
							placeholder="Search fingerprint, label, owner, or comment…"
							bind:value={keySearchQuery}
							data-testid="keys-search-input"
							class="h-8 w-64 rounded-md border border-input bg-background pl-8 pr-3 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
						/>
					</div>
				</div>

				<Card.Root data-testid="security-keys-table-card">
					<Card.Content class="p-0">
						{#if keysLoading && !keysData}
							<div class="flex items-center justify-center gap-2 py-12 text-sm text-muted-foreground">
								<Loader2 class="size-4 animate-spin" aria-hidden="true" />
								<span>Loading fleet authorized keys…</span>
							</div>
						{:else if !keysData || keysData.keys.length === 0}
							<div class="py-12 text-center text-sm text-muted-foreground">
								{hasActiveKeyFilters
									? 'No SSH public keys match the active filters.'
									: 'No SSH authorized_keys entries have been observed yet.'}
							</div>
						{:else}
							<div class="overflow-x-auto">
								<table class="w-full text-left text-xs">
									<thead class="border-b border-border bg-muted/30 text-[11px] uppercase tracking-wide text-muted-foreground">
										<tr>
											<th class="px-4 py-2.5 font-medium">Status &amp; Label</th>
											<th class="px-3 py-2.5 font-medium">Fingerprint</th>
											<th class="px-3 py-2.5 font-medium">Key Type</th>
											<th class="px-3 py-2.5 font-medium">Blast Radius</th>
											{#if canClassifyGlobalKeys}
												<th class="px-4 py-2.5 text-right font-medium">Action</th>
											{/if}
										</tr>
									</thead>
									<tbody class="divide-y divide-border">
										{#each keysData.keys as key, idx (key.fingerprint_sha256)}
											{@const isExpanded = expandedKeyFingerprints.includes(key.fingerprint_sha256)}
											<tr data-testid={`fleet-key-row-${idx}`}>
												<td class="px-4 py-2.5">
													<div class="flex flex-wrap items-center gap-1.5">
														<Badge variant="outline" class={`text-[11px] capitalize ${keyStatusBadgeClass(key.status)}`}>
															{key.status}
														</Badge>
														{#if key.label}
															<span class="font-medium text-foreground">{key.label}</span>
														{:else}
															<span class="text-muted-foreground">Unlabeled key</span>
														{/if}
													</div>
													{#if key.owner}
														<div class="mt-0.5 text-[11px] text-muted-foreground">{key.owner}</div>
													{/if}
												</td>
												<td class="px-3 py-2.5">
													<div class="flex items-center gap-1.5">
														<span class="font-mono text-[11px] text-foreground" title={key.fingerprint_sha256}>
															{truncateFingerprint(key.fingerprint_sha256, 22)}
														</span>
														<button
															type="button"
															onclick={() => void handleCopyFingerprint(key.fingerprint_sha256)}
															aria-label={`Copy fingerprint ${key.fingerprint_sha256}`}
															class="inline-flex size-6 items-center justify-center rounded border border-border/70 bg-background text-muted-foreground hover:bg-muted hover:text-foreground"
														>
															{#if copiedFp === key.fingerprint_sha256}
																<Check class="size-3 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
															{:else}
																<Copy class="size-3" aria-hidden="true" />
															{/if}
														</button>
													</div>
												</td>
												<td class="px-3 py-2.5 font-mono tabular-nums">
													<div class="flex flex-wrap items-center gap-1.5">
														<span class="text-foreground">{key.key_type}</span>
														{#if key.key_bits > 0}
															<span class="text-muted-foreground">{key.key_bits}b</span>
														{/if}
														{#if key.is_weak}
															<Badge variant="outline" class="border-destructive/30 bg-destructive/10 text-[10px] text-destructive">
																Weak
															</Badge>
														{/if}
													</div>
												</td>
												<td class="px-3 py-2.5">
													<div class="flex flex-wrap items-center gap-1.5 font-mono tabular-nums">
														<span class="font-medium text-foreground">
															{key.server_count} server{key.server_count === 1 ? '' : 's'}
														</span>
														{#if key.has_root_access}
															<Badge variant="outline" class="border-amber-500/30 bg-amber-500/10 text-[10px] text-amber-800 dark:text-amber-300">
																root
															</Badge>
														{/if}
														<button
															type="button"
															onclick={() => toggleLocations(key.fingerprint_sha256)}
															aria-expanded={isExpanded}
															data-testid={`toggle-key-locations-${idx}`}
															class="inline-flex items-center gap-1 rounded border border-border px-1.5 py-0.5 text-[11px] font-sans text-muted-foreground hover:bg-muted hover:text-foreground"
														>
															{#if isExpanded}
																<ChevronDown class="size-3" aria-hidden="true" />
															{:else}
																<ChevronRight class="size-3" aria-hidden="true" />
															{/if}
															<span>Locations ({key.locations.length})</span>
														</button>
													</div>
												</td>
												{#if canClassifyGlobalKeys}
													<td class="px-4 py-2.5 text-right">
														<Button
															type="button"
															variant="outline"
															size="sm"
															class="h-7 px-2.5 text-xs"
															onclick={() => (classifyTarget = key)}
															data-testid={`classify-key-btn-${idx}`}
														>
															{key.status === 'unclassified' ? 'Classify' : 'Edit'}
														</Button>
													</td>
												{/if}
											</tr>
											{#if isExpanded}
												<tr class="bg-muted/20" data-testid={`fleet-key-locations-${idx}`}>
													<td colspan={canClassifyGlobalKeys ? 5 : 4} class="px-6 py-3">
														<div class="space-y-1.5">
															<div class="text-[11px] font-medium uppercase tracking-wide text-muted-foreground">
																Observed Placements ({key.locations.length})
															</div>
															<div class="divide-y divide-border/60 rounded-md border border-border bg-background">
																{#each key.locations as loc, lIdx (`${loc.server_id}-${loc.os_user}-${loc.source_path}-${lIdx}`)}
																	<div class="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs">
																		<div class="flex flex-wrap items-center gap-2">
																			<a
																				href={`/servers/${loc.server_id}?tab=security`}
																				class="font-medium text-foreground hover:text-primary hover:underline"
																			>
																				{loc.server_name}
																			</a>
																			<span class="font-mono text-muted-foreground">{loc.os_user}</span>
																			{#if loc.os_user === 'root'}
																				<Badge variant="outline" class="border-amber-500/30 bg-amber-500/10 text-[10px] text-amber-800 dark:text-amber-300">
																					root
																				</Badge>
																			{/if}
																			<span class="font-mono text-[11px] text-muted-foreground">{loc.source_path}</span>
																		</div>
																		<div class="flex flex-wrap items-center gap-2">
																			{#if loc.options_flags}
																				<span class="font-mono text-[11px] text-amber-800 dark:text-amber-300">
																					{loc.options_flags}
																				</span>
																			{/if}
																			{#if loc.comment}
																				<span class="text-foreground">{loc.comment}</span>
																			{/if}
																			<span class="font-mono text-[11px] tabular-nums text-muted-foreground">
																				Last seen {formatAbsoluteTime(loc.last_seen_at)}
																			</span>
																		</div>
																	</div>
																{/each}
															</div>
														</div>
													</td>
												</tr>
											{/if}
										{/each}
									</tbody>
								</table>
							</div>
						{/if}
					</Card.Content>
				</Card.Root>
			</div>
		{:else if loading && !posture}
			<Card.Root>
				<Card.Content class="flex items-center justify-center gap-2 py-14 text-sm text-muted-foreground">
					<Loader2 class="size-4 animate-spin" aria-hidden="true" />
					<span>Loading fleet security posture…</span>
				</Card.Content>
			</Card.Root>
		{:else if activeTab === 'hardening'}
			<!-- Tab 1: Hardening Posture -->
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
										<th class="px-3 py-2.5 font-medium">Grade &amp; Drift</th>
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
												<div class="flex flex-wrap items-center gap-1.5">
													{#if row.security_grade}
														<Badge variant="outline" class={`font-mono font-semibold ${gradeBadgeClass(row.security_grade)}`}>
															{row.security_grade}
														</Badge>
													{:else}
														<Badge variant="outline" class="border-border bg-muted/40 text-muted-foreground">
															Pending
														</Badge>
													{/if}
													{#if row.security_drift_detected}
														<Badge
															variant="outline"
															class="border-amber-500/40 bg-amber-500/10 text-[11px] text-amber-800 dark:text-amber-300"
															data-testid={`drift-pill-${row.server_id}`}
														>
															Drift
														</Badge>
													{/if}
													{#if row.security_persistence_drift}
														<Badge
															variant="outline"
															class="border-destructive/40 bg-destructive/10 text-[11px] text-destructive"
															data-testid={`persistence-pill-${row.server_id}`}
														>
															Persistence
														</Badge>
													{/if}
												</div>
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
		{:else if activeTab === 'patches'}
			<!-- Tab 2: Patch & Reboot Exposure -->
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
		{:else}
			<!-- Tab 4: Persistence Watch -->
			<Card.Root data-testid="security-persistence-table-card">
				<Card.Content class="p-0">
					{#if sortedPersistenceRows.length === 0}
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
										<th class="px-3 py-2.5 font-medium">Persistence Status</th>
										<th class="px-3 py-2.5 font-medium">Posture Drift</th>
										<th class="px-3 py-2.5 font-medium">Authorized Keys</th>
										<th class="px-3 py-2.5 font-medium">Grade</th>
										<th class="px-3 py-2.5 font-medium">Audited</th>
										<th class="px-4 py-2.5 text-right font-medium">Action</th>
									</tr>
								</thead>
								<tbody class="divide-y divide-border">
									{#each sortedPersistenceRows as row (row.server_id)}
										<tr data-testid={`persistence-row-${row.server_id}`}>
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
												{#if row.security_persistence_drift}
													<Badge variant="outline" class="border-destructive/40 bg-destructive/10 text-destructive">
														Changed
													</Badge>
												{:else if row.security_audited_at}
													<Badge variant="outline" class="border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300">
														Baseline clean
													</Badge>
												{:else}
													<Badge variant="outline" class="border-border bg-muted/40 text-muted-foreground">
														Pending
													</Badge>
												{/if}
											</td>
											<td class="px-3 py-2.5">
												{#if row.security_drift_detected}
													<Badge variant="outline" class="border-amber-500/40 bg-amber-500/10 text-amber-800 dark:text-amber-300">
														Drifted
													</Badge>
												{:else if row.security_audited_at}
													<span class="text-muted-foreground">Clean</span>
												{:else}
													<span class="text-muted-foreground">—</span>
												{/if}
											</td>
											<td class="px-3 py-2.5 font-mono tabular-nums text-foreground">
												{row.authorized_keys_count}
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
													data-testid={`inspect-persistence-${row.server_id}`}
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
	onAuthWatchUpdated={handleModalUpdated}
/>

<KnownSSHKeyModal
	sshKey={classifyTarget}
	onClose={() => (classifyTarget = null)}
	onSaved={handleKeyClassified}
/>

<TrustedCIDRsModal
	open={trustedCIDRsOpen}
	canManage={canClassifyGlobalKeys}
	{isScopedOperator}
	onClose={() => (trustedCIDRsOpen = false)}
	onChanged={handleTrustedCIDRsChanged}
/>

<ApprovalDecisionModal
	request={selectedApproval}
	{currentUser}
	onClose={() => (selectedApproval = null)}
	onUpdated={handleApprovalUpdated}
/>
