<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { onDestroy, onMount } from 'svelte';
	import {
		AlertCircle,
		Check,
		Loader2,
		Plus,
		RefreshCw,
		Search,
		ShieldCheck
	} from '@lucide/svelte';
	import {
		ApiError,
		listGroups,
		listServers,
		type CurrentUserWithPermissions,
		type Group,
		type ServerResponse
	} from '$lib/api/client';
	import ProbesPanel from '$lib/components/probes/ProbesPanel.svelte';
	import { hasPermission } from '$lib/auth/permissions';
	import {
		checkCertificate,
		deleteCertificate,
		formatCertificateApiError,
		formatCertificateStatus,
		formatDaysRemaining,
		listCertificates
	} from '$lib/certificates/client';
	import type {
		Certificate,
		CertificateStatus,
		CertificateSummary
	} from '$lib/certificates/types';
	import CertificateDetailModal from '$lib/components/certificates/CertificateDetailModal.svelte';
	import CertificateModal, {
		type CertificateModalState
	} from '$lib/components/certificates/CertificateModal.svelte';
	import { ActionMenu, type ActionMenuItem } from '$lib/components/ui/action-menu';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import ModalShell from '$lib/components/ui/ModalShell.svelte';
	import { Select, type SelectOption } from '$lib/components/ui/select';
	import { formatAbsoluteTime, formatUtcTime } from '$lib/fleet/format';

	const currentUser = $derived(
		(page.data?.user as CurrentUserWithPermissions | null | undefined) ?? null
	);
	const canRead = $derived(hasPermission(currentUser, 'alerts.read'));
	const canManage = $derived(hasPermission(currentUser, 'servers.update'));
	const canUseGlobal = $derived(
		currentUser?.role === 'admin' &&
			(!currentUser.accessScope || currentUser.accessScope === 'all')
	);
	const initialServerId = $derived.by(() => {
		const raw = page.url?.searchParams?.get('server_id');
		const n = raw ? Number(raw) : Number.NaN;
		return Number.isInteger(n) && n > 0 ? n : null;
	});

	type ActiveTab = 'probes' | 'inventory';
	function resolveTabParam(raw: string | null | undefined): ActiveTab {
		const normalized = (raw ?? '').trim().toLowerCase();
		return normalized === 'tls' || normalized === 'inventory' ? 'inventory' : 'probes';
	}

	let activeTab = $state<ActiveTab>('probes');
	let groups = $state<Group[]>([]);

	$effect(() => {
		const tabParam = page.url?.searchParams?.get('tab');
		if (tabParam) {
			activeTab = resolveTabParam(tabParam);
		}
	});

	let certificates = $state<Certificate[]>([]);
	let summary = $state<CertificateSummary>({
		total: 0,
		valid: 0,
		expiring: 0,
		expired: 0,
		error: 0,
		pending: 0
	});
	let servers = $state<ServerResponse[]>([]);
	let loading = $state(false);
	let error = $state<string | null>(null);
	let statusNotice = $state<string | null>(null);
	let searchQuery = $state('');
	let statusFilter = $state<'all' | CertificateStatus>('all');
	let checkingId = $state<number | null>(null);

	let activeModal = $state<CertificateModalState | null>(null);
	let detailTarget = $state<Certificate | null>(null);
	let deleteTarget = $state<Certificate | null>(null);
	let deleteBusy = $state(false);
	let deleteError = $state<string | null>(null);

	let requestSeq = 0;
	let requestController: AbortController | null = null;
	let destroyed = false;

	const statusFilterOptions: SelectOption[] = [
		{ value: 'all', label: 'All statuses' },
		{ value: 'valid', label: 'Valid' },
		{ value: 'expiring', label: 'Expiring soon' },
		{ value: 'expired', label: 'Expired' },
		{ value: 'error', label: 'Error' },
		{ value: 'pending', label: 'Pending' }
	];

	const filteredCertificates = $derived.by(() => {
		const q = searchQuery.trim().toLowerCase();
		return certificates.filter((c) => {
			if (statusFilter !== 'all' && c.status !== statusFilter) return false;
			if (!q) return true;
			return (
				c.name.toLowerCase().includes(q) ||
				c.host.toLowerCase().includes(q) ||
				(c.issuer ?? '').toLowerCase().includes(q) ||
				(c.serverName ?? '').toLowerCase().includes(q)
			);
		});
	});

	const summaryCards = $derived([
		{
			label: 'Total',
			value: summary.total,
			tone: 'text-foreground'
		},
		{
			label: 'Valid',
			value: summary.valid,
			tone: 'text-emerald-700 dark:text-emerald-300'
		},
		{
			label: 'Expiring soon',
			value: summary.expiring,
			tone: 'text-amber-700 dark:text-amber-300'
		},
		{
			label: 'Expired / Error',
			value: summary.expired + summary.error,
			tone: 'text-destructive'
		}
	]);

	function statusBadgeClass(status: CertificateStatus): string {
		switch (status) {
			case 'valid':
				return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:border-emerald-400/30 dark:bg-emerald-500/15 dark:text-emerald-300';
			case 'expiring':
				return 'border-amber-500/30 bg-amber-500/10 text-amber-800 dark:border-amber-400/30 dark:bg-amber-500/15 dark:text-amber-300';
			case 'expired':
			case 'error':
				return 'border-destructive/30 bg-destructive/10 text-destructive';
			default:
				return 'border-border bg-muted/40 text-muted-foreground';
		}
	}

	function daysRemainingClass(cert: Certificate): string {
		if (cert.daysRemaining === null) return 'text-muted-foreground';
		if (cert.status === 'expired' || cert.daysRemaining < 0 || cert.daysRemaining <= cert.criticalDays) {
			return 'text-destructive font-semibold';
		}
		if (cert.status === 'expiring' || cert.daysRemaining <= cert.warningDays) {
			return 'text-amber-700 dark:text-amber-300 font-semibold';
		}
		return 'text-foreground';
	}

	function buildActionItems(cert: Certificate): ActionMenuItem[] {
		const items: ActionMenuItem[] = [];
		if (canManage) {
			items.push({
				id: 'check',
				label: checkingId === cert.id ? 'Checking…' : 'Check now',
				disabled: checkingId !== null,
				onclick: () => void handleCheckNow(cert)
			});
		}
		items.push({
			id: 'details',
			label: 'Details',
			onclick: () => (detailTarget = cert)
		});
		if (canManage) {
			items.push({
				id: 'edit',
				label: 'Edit',
				onclick: () => (activeModal = { kind: 'edit', certificate: cert })
			});
			items.push({
				id: 'delete',
				label: 'Delete',
				variant: 'destructive',
				separatorBefore: true,
				onclick: () => {
					deleteError = null;
					deleteTarget = cert;
				}
			});
		}
		return items;
	}

	async function loadAll() {
		if (!canRead || destroyed) return;
		const seq = ++requestSeq;
		requestController?.abort();
		const controller = new AbortController();
		requestController = controller;

		loading = true;
		error = null;
		try {
			const res = await listCertificates({}, undefined, { signal: controller.signal });
			if (seq !== requestSeq || destroyed) return;
			certificates = res.certificates;
			summary = res.summary;

			if (canManage) {
				const [srvRes, grpRes] = await Promise.all([
					listServers().catch(() => null),
					listGroups().catch(() => null)
				]);
				if (seq !== requestSeq || destroyed) return;
				if (srvRes) servers = srvRes;
				if (grpRes) groups = grpRes;
			}
		} catch (e) {
			if (seq !== requestSeq || destroyed) return;
			if (e instanceof ApiError && e.code === 'aborted') return;
			if (e instanceof ApiError && e.status === 401) {
				await goto('/login?reason=expired');
				return;
			}
			error = formatCertificateApiError(e, 'Failed to load SSL/TLS certificates.');
		} finally {
			if (seq === requestSeq && !destroyed) {
				loading = false;
			}
		}
	}

	async function handleCheckNow(cert: Certificate) {
		if (!canManage || checkingId !== null) return;
		checkingId = cert.id;
		error = null;
		statusNotice = null;
		try {
			const updated = await checkCertificate(cert.id);
			if (detailTarget?.id === updated.id) {
				detailTarget = updated;
			}
			statusNotice = `Checked ${updated.name}: ${formatCertificateStatus(updated.status)}.`;
			await loadAll();
		} catch (e) {
			error = formatCertificateApiError(e, `Failed to check ${cert.name}.`);
		} finally {
			checkingId = null;
		}
	}

	async function handleSaved(cert: Certificate, mode: 'create' | 'edit') {
		statusNotice =
			mode === 'create'
				? `Added certificate ${cert.name} (${cert.host}:${cert.port}).`
				: `Updated certificate ${cert.name}.`;
		await loadAll();
	}

	async function confirmDelete() {
		if (!deleteTarget || deleteBusy) return;
		deleteBusy = true;
		deleteError = null;
		try {
			const name = deleteTarget.name;
			await deleteCertificate(deleteTarget.id);
			deleteTarget = null;
			statusNotice = `Deleted certificate ${name}.`;
			await loadAll();
		} catch (e) {
			deleteError = formatCertificateApiError(e, 'Failed to delete certificate.');
		} finally {
			deleteBusy = false;
		}
	}

	onMount(loadAll);

	onDestroy(() => {
		destroyed = true;
		requestSeq++;
		requestController?.abort();
	});
</script>

<svelte:head>
	<title>Probes · Suar</title>
</svelte:head>

<div class="w-full space-y-4">
	<div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
		<div>
			<h1 class="text-2xl font-semibold tracking-tight text-foreground">
				Probes &amp; TLS Certificates
			</h1>
			<p class="mt-0.5 text-sm text-muted-foreground">
				Active HTTP, HTTPS, TLS, and TCP endpoint probes, SLA tracking, and TLS certificate inventory.
			</p>
		</div>
		{#if activeTab === 'inventory'}
			<div class="flex flex-wrap items-center gap-2">
				<Button type="button" variant="outline" size="sm" onclick={loadAll} disabled={loading}>
					<RefreshCw class="size-4 {loading ? 'animate-spin' : ''}" aria-hidden="true" />
					<span>Reload</span>
				</Button>
				{#if canManage}
					<Button
						type="button"
						size="sm"
						onclick={() => (activeModal = { kind: 'create' })}
						data-testid="add-certificate-btn"
					>
						<Plus class="size-4" aria-hidden="true" />
						<span>Add certificate</span>
					</Button>
				{/if}
			</div>
		{/if}
	</div>

	<div class="inline-flex rounded-lg border border-border bg-muted/30 p-1" role="tablist" aria-label="Monitoring views">
		<button
			type="button"
			role="tab"
			aria-selected={activeTab === 'probes'}
			data-testid="tab-endpoint-probes"
			onclick={() => (activeTab = 'probes')}
			class="rounded-md px-3 py-1.5 text-xs font-medium transition-colors {activeTab === 'probes'
				? 'bg-background text-foreground shadow-sm'
				: 'text-muted-foreground hover:text-foreground'}"
		>
			Endpoint Probes
		</button>
		<button
			type="button"
			role="tab"
			aria-selected={activeTab === 'inventory'}
			data-testid="tab-tls-inventory"
			onclick={() => (activeTab = 'inventory')}
			class="rounded-md px-3 py-1.5 text-xs font-medium transition-colors {activeTab === 'inventory'
				? 'bg-background text-foreground shadow-sm'
				: 'text-muted-foreground hover:text-foreground'}"
		>
			TLS Inventory
		</button>
	</div>

	{#if !canRead}
		<div
			role="alert"
			class="rounded-lg border border-destructive/30 bg-destructive/10 px-4 py-3 text-sm text-destructive"
		>
			You do not have permission to view endpoint probes or SSL/TLS certificates.
		</div>
	{:else if activeTab === 'probes'}
		<ProbesPanel
			{servers}
			{groups}
			{canRead}
			{canManage}
			{canUseGlobal}
			{initialServerId}
		/>
	{:else}
		{#if error}
			<div
				role="alert"
				data-testid="certificates-error"
				class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-4 py-3 text-sm text-destructive"
			>
				<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
				<span>{error}</span>
			</div>
		{/if}

		{#if statusNotice}
			<div
				role="status"
				data-testid="certificates-status"
				class="flex items-center gap-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-700 dark:text-emerald-300"
			>
				<Check class="size-4 shrink-0" aria-hidden="true" />
				<span>{statusNotice}</span>
			</div>
		{/if}

		<!-- Summary strip -->
		<div class="grid grid-cols-2 gap-3 lg:grid-cols-4" data-testid="certificates-summary">
			{#each summaryCards as item (item.label)}
				<div class="rounded-lg border border-border bg-card px-3.5 py-3">
					<p class="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
						{item.label}
					</p>
					<p class="mt-1 text-2xl font-semibold tabular-nums {item.tone}">
						{item.value}
					</p>
				</div>
			{/each}
		</div>

		<!-- Toolbar -->
		<div class="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
			<div class="flex flex-1 flex-col gap-2 sm:flex-row sm:items-center">
				<div class="relative w-full sm:max-w-xs">
					<label class="sr-only" for="cert-search">Search certificates</label>
					<Search
						class="pointer-events-none absolute left-2.5 top-2 size-4 text-muted-foreground"
						aria-hidden="true"
					/>
					<input
						id="cert-search"
						type="search"
						bind:value={searchQuery}
						placeholder="Filter by name, host, issuer, server…"
						class="h-8 w-full rounded-md border border-input bg-card pl-8 pr-2.5 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
					/>
				</div>
				<Select
					aria-label="Status filter"
					size="sm"
					wrapperClass="w-full sm:w-44"
					options={statusFilterOptions}
					bind:value={statusFilter}
				/>
			</div>
			<div class="text-xs tabular-nums text-muted-foreground">
				{filteredCertificates.length} of {certificates.length} shown
			</div>
		</div>

		{#if loading && certificates.length === 0}
			<div class="flex items-center justify-center rounded-lg border border-border bg-card py-16">
				<div class="flex items-center gap-2 text-sm text-muted-foreground">
					<Loader2 class="size-5 animate-spin" aria-hidden="true" />
					<span>Loading certificates…</span>
				</div>
			</div>
		{:else if certificates.length === 0}
			<Card.Root>
				<Card.Content class="flex flex-col items-center justify-center py-14 text-center">
					<div class="mb-3 rounded-full bg-muted p-3 text-muted-foreground">
						<ShieldCheck class="size-6" aria-hidden="true" />
					</div>
					<h2 class="text-base font-medium text-foreground">No SSL/TLS certificates configured</h2>
					<p class="mt-1 max-w-md text-xs text-muted-foreground">
						Add an HTTPS or TLS endpoint to track certificate validity, expiry countdowns, and renewal alerts.
					</p>
					{#if canManage}
						<Button
							type="button"
							size="sm"
							class="mt-4"
							onclick={() => (activeModal = { kind: 'create' })}
						>
							<Plus class="size-4" aria-hidden="true" />
							<span>Add certificate</span>
						</Button>
					{/if}
				</Card.Content>
			</Card.Root>
		{:else if filteredCertificates.length === 0}
			<div class="rounded-lg border border-border bg-card px-6 py-12 text-center">
				<p class="text-sm font-medium text-foreground">No certificates match the current filters</p>
				<div class="mt-3">
					<Button
						type="button"
						size="sm"
						variant="outline"
						onclick={() => {
							searchQuery = '';
							statusFilter = 'all';
						}}
					>
						Clear filters
					</Button>
				</div>
			</div>
		{:else}
			<div class="rounded-lg border border-border bg-card">
				<div class="overflow-x-auto">
					<table class="w-full text-left text-sm" data-testid="certificates-table">
						<thead class="border-b border-border bg-muted/40 text-[11px] uppercase tracking-wider text-muted-foreground">
							<tr>
								<th scope="col" class="px-3.5 py-2.5 font-medium">Target</th>
								<th scope="col" class="px-3 py-2.5 font-medium whitespace-nowrap">Status</th>
								<th scope="col" class="px-3 py-2.5 font-medium whitespace-nowrap">Days left</th>
								<th scope="col" class="px-3 py-2.5 font-medium">Issuer &amp; Expires</th>
								<th scope="col" class="hidden px-3 py-2.5 font-medium lg:table-cell">Linked server</th>
								<th scope="col" class="px-3.5 py-2.5 text-right font-medium whitespace-nowrap">Actions</th>
							</tr>
						</thead>
						<tbody class="divide-y divide-border">
							{#each filteredCertificates as cert (cert.id)}
								<tr class="transition-colors hover:bg-muted/20">
									<td class="min-w-[11rem] max-w-[16rem] px-3.5 py-2.5 align-middle">
										<div class="min-w-0 space-y-0.5 leading-tight">
											<button
												type="button"
												onclick={() => (detailTarget = cert)}
												class="block max-w-full truncate text-left font-medium text-foreground transition-colors hover:text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
											>
												{cert.name}
											</button>
											<div class="truncate font-mono text-[11px] text-muted-foreground">
												{cert.host}:{cert.port}
												{#if !cert.enabled}
													<span class="ml-1 text-amber-700 dark:text-amber-300">(paused)</span>
												{/if}
											</div>
										</div>
									</td>
									<td class="px-3 py-2.5 align-middle whitespace-nowrap">
										<Badge variant="outline" class={statusBadgeClass(cert.status)}>
											{formatCertificateStatus(cert.status)}
										</Badge>
									</td>
									<td class="px-3 py-2.5 align-middle whitespace-nowrap font-mono text-xs tabular-nums {daysRemainingClass(cert)}">
										{formatDaysRemaining(cert.daysRemaining)}
									</td>
									<td class="min-w-[11rem] max-w-[15rem] px-3 py-2.5 align-middle text-xs">
										<div class="truncate text-foreground" title={cert.issuer ?? undefined}>
											{cert.issuer ?? '—'}
										</div>
										<div
											class="truncate font-mono text-[11px] tabular-nums text-muted-foreground"
											title={formatUtcTime(cert.notAfter) ?? undefined}
										>
											{formatAbsoluteTime(cert.notAfter) ?? 'Not inspected yet'}
										</div>
									</td>
									<td class="hidden max-w-[10rem] px-3 py-2.5 align-middle text-xs lg:table-cell">
										{#if cert.serverId && cert.serverName}
											<a
												href="/servers/{cert.serverId}"
												class="block truncate font-medium text-primary hover:underline"
											>
												{cert.serverName}
											</a>
										{:else}
											<span class="text-muted-foreground/70">Standalone</span>
										{/if}
									</td>
									<td class="px-3.5 py-2.5 text-right align-middle whitespace-nowrap">
										<ActionMenu
											items={buildActionItems(cert)}
											label={`Actions for ${cert.name}`}
											triggerTestId={`cert-actions-${cert.id}`}
										/>
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			</div>
		{/if}
	{/if}
</div>

<CertificateModal
	modalState={activeModal}
	{servers}
	onClose={() => (activeModal = null)}
	onSaved={handleSaved}
/>

<CertificateDetailModal
	certificate={detailTarget}
	{canManage}
	checking={detailTarget !== null && checkingId === detailTarget.id}
	onClose={() => (detailTarget = null)}
	onCheck={handleCheckNow}
/>

{#if deleteTarget}
	<ModalShell
		open={true}
		title="Delete certificate target"
		titleId="cert-delete-title"
		titleClass="text-destructive"
		size="sm"
		panelClass="border-destructive/30"
		busy={deleteBusy}
		testId="certificate-delete-dialog"
		onClose={() => (deleteTarget = null)}
	>
		<Card.Content class="space-y-3 px-5 py-4 text-xs">
			{#if deleteError}
				<div
					role="alert"
					class="rounded border border-destructive/30 bg-destructive/10 px-3 py-2 text-destructive"
				>
					{deleteError}
				</div>
			{/if}
			<p class="text-muted-foreground">
				Remove <span class="font-semibold text-foreground">{deleteTarget.name}</span>
				(<span class="font-mono">{deleteTarget.host}:{deleteTarget.port}</span>) from SSL/TLS monitoring?
			</p>
		</Card.Content>
		<Card.Footer class="flex items-center justify-end gap-2 border-t border-border px-5 py-3">
			<Button
				type="button"
				variant="outline"
				size="sm"
				onclick={() => (deleteTarget = null)}
				disabled={deleteBusy}
			>
				Cancel
			</Button>
			<Button
				type="button"
				variant="destructive"
				size="sm"
				onclick={confirmDelete}
				disabled={deleteBusy}
			>
				{#if deleteBusy}
					<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
				{/if}
				<span>Delete</span>
			</Button>
		</Card.Footer>
	</ModalShell>
{/if}
