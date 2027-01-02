<script lang="ts">
	import { onDestroy } from 'svelte';
	import {
		AlertCircle,
		AlertTriangle,
		Box,
		CheckCircle2,
		Info,
		Loader2,
		RefreshCw,
		ScrollText,
		Search,
		Server
	} from '@lucide/svelte';
	import { ApiError } from '$lib/api/client';
	import ContainerLogsModal from '$lib/components/monitoring/ContainerLogsModal.svelte';
	import { ActionMenu, type ActionMenuItem } from '$lib/components/ui/action-menu';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import ModalShell from '$lib/components/ui/ModalShell.svelte';
	import { Select } from '$lib/components/ui/select';
	import {
		getRuntimeOverview,
		runContainerAction,
		runServiceAction
	} from '$lib/runtime/client';
	import type {
		ContainerAction,
		ContainerItem,
		ContainerRuntime,
		RuntimeOverview,
		ServiceAction,
		SystemdService
	} from '$lib/runtime/types';

	let {
		serverId,
		canManageRuntime = false,
		canReadLogs = false,
		refreshSignal = 0
	}: {
		serverId: number;
		canManageRuntime?: boolean;
		canReadLogs?: boolean;
		refreshSignal?: number;
	} = $props();

	type ServiceStatusFilter = 'all' | 'active' | 'failed' | 'inactive';
	type ContainerStatusFilter = 'all' | 'running' | 'stopped';

	type PendingConfirmation =
		| {
				kind: 'service';
				unit: string;
				action: ServiceAction;
				isCriticalSsh: boolean;
		  }
		| {
				kind: 'container';
				runtime: ContainerRuntime;
				containerId: string;
				containerName: string;
				action: ContainerAction;
		  };

	const SERVICE_STATUS_OPTIONS: Array<{ value: ServiceStatusFilter; label: string }> = [
		{ value: 'all', label: 'All' },
		{ value: 'active', label: 'Active' },
		{ value: 'failed', label: 'Failed' },
		{ value: 'inactive', label: 'Inactive' }
	];

	const CONTAINER_STATUS_OPTIONS: Array<{ value: ContainerStatusFilter; label: string }> = [
		{ value: 'all', label: 'All' },
		{ value: 'running', label: 'Running' },
		{ value: 'stopped', label: 'Stopped' }
	];

	let overview = $state<RuntimeOverview | null>(null);
	let loading = $state(true);
	let loadError = $state<string | null>(null);
	let manualReloadTick = $state(0);

	let serviceSearch = $state('');
	let serviceStatus = $state<ServiceStatusFilter>('all');
	let containerSearch = $state('');
	let containerStatus = $state<ContainerStatusFilter>('all');

	let actionPendingKey = $state<string | null>(null);
	let actionFeedback = $state<{ ok: boolean; message: string; output?: string } | null>(null);
	let pendingConfirm = $state<PendingConfirmation | null>(null);

	let logModalTarget = $state<{
		runtime: ContainerRuntime;
		container: string;
		containerName: string;
	} | null>(null);

	let lastServerId: number | null = null;
	let lastRefreshSignal = 0;
	let requestSeq = 0;
	let actionSeq = 0;
	let destroyed = false;

	function isCriticalSshUnit(unit: string): boolean {
		const normalized = unit.trim().toLowerCase();
		return (
			normalized === 'ssh.service' ||
			normalized === 'sshd.service' ||
			normalized === 'ssh' ||
			normalized === 'sshd'
		);
	}

	function serviceBadgeClasses(activeState: string): string {
		const normalized = activeState.trim().toLowerCase();
		if (normalized === 'active') {
			return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:border-emerald-400/30 dark:bg-emerald-500/15 dark:text-emerald-300';
		}
		if (normalized === 'failed') {
			return 'border-destructive/40 bg-destructive/10 text-destructive';
		}
		return 'border-border bg-muted/40 text-muted-foreground';
	}

	function containerBadgeClasses(state: string): string {
		const normalized = state.trim().toLowerCase();
		if (normalized === 'running') {
			return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:border-emerald-400/30 dark:bg-emerald-500/15 dark:text-emerald-300';
		}
		if (normalized === 'paused' || normalized === 'restarting') {
			return 'border-amber-500/40 bg-amber-500/10 text-amber-800 dark:border-amber-400/40 dark:bg-amber-500/15 dark:text-amber-300';
		}
		return 'border-border bg-muted/40 text-muted-foreground';
	}

	function formatRuntimeLabel(runtime: ContainerRuntime): string {
		return runtime === 'docker' ? 'Docker' : 'Podman';
	}

	$effect(() => {
		const currentServerId = serverId;
		const currentRefreshSignal = refreshSignal;
		void manualReloadTick;

		const serverChanged = lastServerId !== currentServerId;
		if (serverChanged) {
			lastServerId = currentServerId;
			overview = null;
			loadError = null;
			serviceSearch = '';
			serviceStatus = 'all';
			containerSearch = '';
			containerStatus = 'all';
			actionFeedback = null;
			actionPendingKey = null;
			pendingConfirm = null;
			logModalTarget = null;
		}
		const isBackground =
			!serverChanged && currentRefreshSignal > 0 && currentRefreshSignal !== lastRefreshSignal;
		lastRefreshSignal = currentRefreshSignal;

		if (!Number.isFinite(currentServerId) || currentServerId <= 0) {
			loading = false;
			overview = null;
			return;
		}

		const seq = ++requestSeq;
		const controller = new AbortController();
		loading = true;
		loadError = null;

		getRuntimeOverview(currentServerId, fetch, {
			signal: controller.signal,
			background: isBackground
		})
			.then((res) => {
				if (controller.signal.aborted || seq !== requestSeq || destroyed) return;
				overview = res;
				loading = false;
			})
			.catch((err) => {
				if (controller.signal.aborted || seq !== requestSeq || destroyed) return;
				if (err instanceof ApiError && err.code === 'aborted') return;
				loadError =
					err instanceof Error && err.message
						? err.message
						: 'Unable to load runtime overview.';
				loading = false;
			});

		return () => {
			controller.abort();
		};
	});

	const filteredServices = $derived.by(() => {
		const list = overview?.systemd.services ?? [];
		const needle = serviceSearch.trim().toLowerCase();
		return list.filter((svc) => {
			if (serviceStatus !== 'all') {
				const state = svc.activeState.trim().toLowerCase();
				if (state !== serviceStatus) return false;
			}
			if (needle) {
				const matchesUnit = svc.unit.toLowerCase().includes(needle);
				const matchesDesc = svc.description.toLowerCase().includes(needle);
				if (!matchesUnit && !matchesDesc) return false;
			}
			return true;
		});
	});

	const filteredContainers = $derived.by(() => {
		const list = overview?.containers.items ?? [];
		const needle = containerSearch.trim().toLowerCase();
		return list.filter((item) => {
			const isRunning = item.state.trim().toLowerCase() === 'running';
			if (containerStatus === 'running' && !isRunning) return false;
			if (containerStatus === 'stopped' && isRunning) return false;
			if (needle) {
				const matchesName = item.name.toLowerCase().includes(needle);
				const matchesId = item.shortId.toLowerCase().includes(needle) || item.id.toLowerCase().includes(needle);
				const matchesImage = item.image.toLowerCase().includes(needle);
				if (!matchesName && !matchesId && !matchesImage) return false;
			}
			return true;
		});
	});

	function handleReload(): void {
		manualReloadTick += 1;
	}

	function buildServiceMenuItems(svc: SystemdService): ActionMenuItem[] {
		return [
			{
				id: 'start',
				label: 'Start',
				onclick: () => requestServiceAction(svc, 'start')
			},
			{
				id: 'stop',
				label: 'Stop',
				variant: 'destructive',
				separatorBefore: true,
				onclick: () => requestServiceAction(svc, 'stop')
			},
			{
				id: 'reload',
				label: 'Reload',
				onclick: () => requestServiceAction(svc, 'reload')
			},
			{
				id: 'enable',
				label: 'Enable',
				onclick: () => requestServiceAction(svc, 'enable')
			},
			{
				id: 'disable',
				label: 'Disable',
				onclick: () => requestServiceAction(svc, 'disable')
			}
		];
	}

	function buildContainerMenuItems(item: ContainerItem): ActionMenuItem[] {
		return [
			{
				id: 'start',
				label: 'Start',
				onclick: () => requestContainerAction(item, 'start')
			},
			{
				id: 'stop',
				label: 'Stop',
				variant: 'destructive',
				separatorBefore: true,
				onclick: () => requestContainerAction(item, 'stop')
			}
		];
	}

	function requestServiceAction(svc: SystemdService, action: ServiceAction): void {
		if (!canManageRuntime || actionPendingKey !== null) return;
		const isCriticalSsh = isCriticalSshUnit(svc.unit);
		if (action === 'stop' || isCriticalSsh) {
			pendingConfirm = {
				kind: 'service',
				unit: svc.unit,
				action,
				isCriticalSsh
			};
			return;
		}
		void executeServiceAction(svc.unit, action);
	}

	function requestContainerAction(item: ContainerItem, action: ContainerAction): void {
		if (!canManageRuntime || actionPendingKey !== null) return;
		if (action === 'stop') {
			pendingConfirm = {
				kind: 'container',
				runtime: item.runtime,
				containerId: item.id || item.name,
				containerName: item.name || item.shortId,
				action
			};
			return;
		}
		void executeContainerAction(item.runtime, item.id || item.name, item.name || item.shortId, action);
	}

	async function executeServiceAction(unit: string, action: ServiceAction): Promise<void> {
		const startedServerId = serverId;
		const seq = ++actionSeq;
		actionPendingKey = `service:${unit}:${action}`;
		actionFeedback = null;
		try {
			const res = await runServiceAction(startedServerId, { unit, action });
			if (destroyed || startedServerId !== serverId || seq !== actionSeq) return;
			pendingConfirm = null;
			actionFeedback = {
				ok: res.ok,
				message: res.ok
					? `Service ${res.unit}: ${res.action} succeeded.`
					: `Service ${res.unit}: ${res.action} failed.`,
				output: res.output?.trim() || undefined
			};
			if (res.ok) {
				manualReloadTick += 1;
			}
		} catch (err) {
			if (destroyed || startedServerId !== serverId || seq !== actionSeq) return;
			pendingConfirm = null;
			actionFeedback = {
				ok: false,
				message:
					err instanceof Error && err.message
						? err.message
						: `Failed to ${action} service ${unit}.`
			};
		} finally {
			if (!destroyed && startedServerId === serverId && seq === actionSeq) {
				actionPendingKey = null;
			}
		}
	}

	async function executeContainerAction(
		runtime: ContainerRuntime,
		containerId: string,
		containerName: string,
		action: ContainerAction
	): Promise<void> {
		const startedServerId = serverId;
		const seq = ++actionSeq;
		actionPendingKey = `container:${runtime}:${containerId}:${action}`;
		actionFeedback = null;
		try {
			const res = await runContainerAction(startedServerId, {
				runtime,
				container: containerId,
				action
			});
			if (destroyed || startedServerId !== serverId || seq !== actionSeq) return;
			pendingConfirm = null;
			actionFeedback = {
				ok: res.ok,
				message: res.ok
					? `Container ${containerName}: ${res.action} succeeded.`
					: `Container ${containerName}: ${res.action} failed.`,
				output: res.output?.trim() || undefined
			};
			if (res.ok) {
				manualReloadTick += 1;
			}
		} catch (err) {
			if (destroyed || startedServerId !== serverId || seq !== actionSeq) return;
			pendingConfirm = null;
			actionFeedback = {
				ok: false,
				message:
					err instanceof Error && err.message
						? err.message
						: `Failed to ${action} container ${containerName}.`
			};
		} finally {
			if (!destroyed && startedServerId === serverId && seq === actionSeq) {
				actionPendingKey = null;
			}
		}
	}

	function confirmPendingAction(): void {
		if (!pendingConfirm || actionPendingKey !== null) return;
		if (pendingConfirm.kind === 'service') {
			void executeServiceAction(pendingConfirm.unit, pendingConfirm.action);
		} else {
			void executeContainerAction(
				pendingConfirm.runtime,
				pendingConfirm.containerId,
				pendingConfirm.containerName,
				pendingConfirm.action
			);
		}
	}

	function cancelPendingAction(): void {
		if (actionPendingKey !== null) return;
		pendingConfirm = null;
	}

	function handleWindowKeydown(event: KeyboardEvent): void {
		if (pendingConfirm && event.key === 'Escape') {
			event.preventDefault();
			cancelPendingAction();
		}
	}

	onDestroy(() => {
		destroyed = true;
	});
</script>

<svelte:window onkeydown={handleWindowKeydown} />

<div class="space-y-5" data-testid="runtime-inspector-panel">
	{#if actionFeedback}
		<div
			role={actionFeedback.ok ? 'status' : 'alert'}
			data-testid="runtime-action-feedback"
			class={actionFeedback.ok
				? 'space-y-1 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-2.5 text-xs text-emerald-900 dark:border-emerald-400/30 dark:bg-emerald-500/15 dark:text-emerald-200'
				: 'space-y-1 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2.5 text-xs text-destructive'}
		>
			<div class="flex items-center gap-2 font-medium">
				{#if actionFeedback.ok}
					<CheckCircle2 class="size-4 shrink-0 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
				{:else}
					<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
				{/if}
				<span>{actionFeedback.message}</span>
			</div>
			{#if actionFeedback.output}
				<pre class="overflow-x-auto rounded bg-surface-code p-2 font-mono text-[11px] text-foreground">{actionFeedback.output}</pre>
			{/if}
		</div>
	{/if}

	{#if loadError}
		<div
			role="alert"
			class="flex flex-wrap items-center justify-between gap-3 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2.5 text-xs text-destructive"
		>
			<div class="flex items-center gap-2">
				<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
				<span>{loadError}</span>
			</div>
			<Button type="button" variant="outline" size="xs" onclick={handleReload}>
				Retry
			</Button>
		</div>
	{/if}

	{#if loading && !overview}
		<div
			class="flex items-center justify-center gap-2 rounded-md border border-border bg-muted/20 py-10 text-sm text-muted-foreground"
			aria-busy="true"
			data-testid="runtime-loading"
		>
			<Loader2 class="size-4 animate-spin" aria-hidden="true" />
			<span>Loading services and containers…</span>
		</div>
	{:else if overview}
		<div class="flex flex-wrap items-center justify-between gap-2">
			<p class="text-xs text-muted-foreground">
				Collected at <span class="font-mono tabular-nums">{overview.collectedAt}</span>
			</p>
			<Button
				type="button"
				variant="outline"
				size="xs"
				onclick={handleReload}
				disabled={loading}
			>
				{#if loading}
					<Loader2 class="size-3 animate-spin" aria-hidden="true" />
				{:else}
					<RefreshCw class="size-3" aria-hidden="true" />
				{/if}
				<span>Reload runtime</span>
			</Button>
		</div>

		<!-- Systemd Services Section -->
		<section aria-labelledby="runtime-systemd-heading" class="space-y-2.5">
			<div class="flex flex-wrap items-center justify-between gap-2">
				<div class="flex items-center gap-2">
					<Server class="size-4 text-muted-foreground" aria-hidden="true" />
					<h3 id="runtime-systemd-heading" class="text-xs font-semibold text-foreground">
						Systemd Services
					</h3>
					{#if overview.systemd.available}
						<Badge variant="secondary" class="text-[11px] tabular-nums">
							{filteredServices.length}
							{#if filteredServices.length !== overview.systemd.services.length}
								/ {overview.systemd.services.length}
							{/if}
						</Badge>
					{/if}
				</div>

				{#if overview.systemd.available}
					<div class="flex flex-wrap items-center gap-2">
						<div class="relative min-w-[12rem]">
							<Search
								class="pointer-events-none absolute left-2.5 top-2 size-3.5 text-muted-foreground"
								aria-hidden="true"
							/>
							<input
								type="search"
								aria-label="Search services"
								placeholder="Filter unit or description…"
								bind:value={serviceSearch}
								class="h-8 w-full rounded-md border border-input bg-background pl-8 pr-2 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
							/>
						</div>
						<Select
							aria-label="Service status"
							options={SERVICE_STATUS_OPTIONS}
							bind:value={serviceStatus}
						/>
					</div>
				{/if}
			</div>

			{#if !overview.systemd.available}
				<div
					role="status"
					data-testid="runtime-systemd-unavailable"
					class="flex flex-col gap-1 rounded-md border border-border bg-muted/20 px-3.5 py-3 text-xs text-muted-foreground"
				>
					<div class="flex items-center gap-2 font-medium text-foreground">
						<Info class="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
						<span>Systemd is not available on this host.</span>
					</div>
					{#if overview.systemd.error}
						<p class="pl-6 text-muted-foreground">{overview.systemd.error}</p>
					{/if}
				</div>
			{:else}
				{#if overview.systemd.error}
					<div
						role="status"
						class="flex items-center gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-foreground"
					>
						<AlertTriangle class="size-4 shrink-0 text-amber-600 dark:text-amber-400" aria-hidden="true" />
						<span>{overview.systemd.error}</span>
					</div>
				{/if}

				{#if overview.systemd.truncated}
					<div
						role="status"
						data-testid="runtime-systemd-truncated"
						class="flex items-center gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-foreground"
					>
						<Info class="size-4 shrink-0 text-amber-600 dark:text-amber-400" aria-hidden="true" />
						<span>Service list truncated to server limit.</span>
					</div>
				{/if}

				{#if overview.systemd.services.length === 0}
					<p class="rounded-md border border-border bg-muted/20 px-3.5 py-4 text-xs text-muted-foreground">
						No systemd services found.
					</p>
				{:else if filteredServices.length === 0}
					<p class="rounded-md border border-border bg-muted/20 px-3.5 py-4 text-xs text-muted-foreground">
						No systemd services match the current filter.
					</p>
				{:else}
					{@const showServiceActions = canReadLogs || canManageRuntime}
					<div class="max-h-[520px] overflow-auto rounded-md border border-border" data-testid="systemd-services-scroll">
						<table class="w-full border-collapse text-xs" data-testid="systemd-services-table">
							<thead class="sticky top-0 z-10 border-b bg-muted/95 text-[11px] text-muted-foreground backdrop-blur-xs">
								<tr>
									<th scope="col" class="px-3 py-2 text-left font-medium">Unit</th>
									<th scope="col" class="px-3 py-2 text-left font-medium">State</th>
									<th scope="col" class="px-3 py-2 text-left font-medium">Description</th>
									{#if showServiceActions}
										<th scope="col" class="px-3 py-2 text-right font-medium">Actions</th>
									{/if}
								</tr>
							</thead>
							<tbody class="divide-y divide-border">
								{#each filteredServices as svc (svc.unit)}
									<tr data-unit={svc.unit} class="hover:bg-muted/20">
										<td class="px-3 py-2 align-middle font-mono font-medium text-foreground whitespace-nowrap">
											{svc.unit}
										</td>
										<td class="px-3 py-2 align-middle whitespace-nowrap">
											<div class="inline-flex items-center gap-1.5">
												<Badge
													variant="outline"
													class="text-[11px] {serviceBadgeClasses(svc.activeState)}"
												>
													{svc.activeState}
												</Badge>
												{#if svc.subState}
													<span class="font-mono text-[11px] text-muted-foreground">
														{svc.subState}
													</span>
												{/if}
											</div>
										</td>
										<td class="px-3 py-2 align-middle text-muted-foreground">
											<span class="line-clamp-2">{svc.description || '—'}</span>
										</td>
										{#if showServiceActions}
											<td class="px-3 py-2 text-right align-middle whitespace-nowrap">
												<div class="inline-flex flex-nowrap items-center justify-end gap-1.5 whitespace-nowrap">
													{#if canReadLogs}
														<Button
															variant="outline"
															size="xs"
															href={`/servers/${serverId}/logs?unit=${encodeURIComponent(svc.unit)}`}
														>
															<ScrollText class="size-3" aria-hidden="true" />
															<span>Logs</span>
														</Button>
													{/if}
													{#if canManageRuntime}
														<Button
															type="button"
															variant="outline"
															size="xs"
															disabled={actionPendingKey !== null}
															onclick={() => requestServiceAction(svc, 'restart')}
														>
															{#if actionPendingKey === `service:${svc.unit}:restart`}
																<Loader2 class="size-3 animate-spin" aria-hidden="true" />
															{/if}
															<span>Restart</span>
														</Button>
														<ActionMenu
															items={buildServiceMenuItems(svc)}
															label={`More actions for ${svc.unit}`}
															disabled={actionPendingKey !== null}
														/>
													{/if}
												</div>
											</td>
										{/if}
									</tr>
								{/each}
							</tbody>
						</table>
					</div>
				{/if}
			{/if}
		</section>

		<!-- Containers Section -->
		<section aria-labelledby="runtime-containers-heading" class="space-y-2.5 border-t border-border pt-4">
			<div class="flex flex-wrap items-center justify-between gap-2">
				<div class="flex items-center gap-2">
					<Box class="size-4 text-muted-foreground" aria-hidden="true" />
					<h3 id="runtime-containers-heading" class="text-xs font-semibold text-foreground">
						Containers (Docker / Podman)
					</h3>
					{#if overview.containers.runtimes.length > 0}
						<Badge variant="secondary" class="text-[11px] tabular-nums">
							{filteredContainers.length}
							{#if filteredContainers.length !== overview.containers.items.length}
								/ {overview.containers.items.length}
							{/if}
						</Badge>
					{/if}
				</div>

				{#if overview.containers.runtimes.length > 0}
					<div class="flex flex-wrap items-center gap-2">
						<div class="relative min-w-[12rem]">
							<Search
								class="pointer-events-none absolute left-2.5 top-2 size-3.5 text-muted-foreground"
								aria-hidden="true"
							/>
							<input
								type="search"
								aria-label="Search containers"
								placeholder="Filter name, ID, or image…"
								bind:value={containerSearch}
								class="h-8 w-full rounded-md border border-input bg-background pl-8 pr-2 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
							/>
						</div>
						<Select
							aria-label="Container status"
							options={CONTAINER_STATUS_OPTIONS}
							bind:value={containerStatus}
						/>
					</div>
				{/if}
			</div>

			{#if overview.containers.error}
				<div
					role="status"
					data-testid="runtime-containers-error"
					class="flex items-center gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-foreground"
				>
					<AlertTriangle class="size-4 shrink-0 text-amber-600 dark:text-amber-400" aria-hidden="true" />
					<span>{overview.containers.error}</span>
				</div>
			{/if}

			{#if overview.containers.runtimes.length === 0}
				<div
					role="status"
					data-testid="runtime-containers-unavailable"
					class="flex items-center gap-2 rounded-md border border-border bg-muted/20 px-3.5 py-3 text-xs text-muted-foreground"
				>
					<Info class="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
					<span>No container runtime (Docker or Podman) detected on this host.</span>
				</div>
			{:else}
				{#if overview.containers.truncated}
					<div
						role="status"
						data-testid="runtime-containers-truncated"
						class="flex items-center gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-foreground"
					>
						<Info class="size-4 shrink-0 text-amber-600 dark:text-amber-400" aria-hidden="true" />
						<span>Container list truncated to server limit.</span>
					</div>
				{/if}

				{#if overview.containers.items.length === 0}
					<p class="rounded-md border border-border bg-muted/20 px-3.5 py-4 text-xs text-muted-foreground">
						No containers found.
					</p>
				{:else if filteredContainers.length === 0}
					<p class="rounded-md border border-border bg-muted/20 px-3.5 py-4 text-xs text-muted-foreground">
						No containers match the current filter.
					</p>
				{:else}
					{@const showContainerActions = canReadLogs || canManageRuntime}
					<div class="max-h-[420px] overflow-auto rounded-md border border-border" data-testid="containers-scroll">
						<table class="w-full border-collapse text-xs" data-testid="containers-table">
							<thead class="sticky top-0 z-10 border-b bg-muted/95 text-[11px] text-muted-foreground backdrop-blur-xs">
								<tr>
									<th scope="col" class="px-3 py-2 text-left font-medium">Container</th>
									<th scope="col" class="px-3 py-2 text-left font-medium">Runtime</th>
									<th scope="col" class="px-3 py-2 text-left font-medium">Image</th>
									<th scope="col" class="px-3 py-2 text-left font-medium">Status</th>
									<th scope="col" class="px-3 py-2 text-left font-medium">Ports</th>
									{#if showContainerActions}
										<th scope="col" class="px-3 py-2 text-right font-medium">Actions</th>
									{/if}
								</tr>
							</thead>
							<tbody class="divide-y divide-border">
								{#each filteredContainers as item (`${item.runtime}:${item.id}`)}
									<tr data-container={item.name || item.shortId} class="hover:bg-muted/20">
										<td class="px-3 py-2 align-middle">
											<div class="font-medium text-foreground">{item.name || item.shortId}</div>
											{#if item.shortId}
												<div class="font-mono text-[11px] text-muted-foreground">{item.shortId}</div>
											{/if}
										</td>
										<td class="px-3 py-2 align-middle whitespace-nowrap">
											<Badge variant="secondary" class="text-[11px]">
												{formatRuntimeLabel(item.runtime)}
											</Badge>
										</td>
										<td class="px-3 py-2 align-middle font-mono text-muted-foreground">
											<span class="break-all">{item.image}</span>
										</td>
										<td class="px-3 py-2 align-middle whitespace-nowrap">
											<div class="inline-flex items-center gap-1.5">
												<Badge
													variant="outline"
													class="text-[11px] {containerBadgeClasses(item.state)}"
												>
													{item.state}
												</Badge>
												{#if item.status}
													<span class="text-[11px] text-muted-foreground">{item.status}</span>
												{/if}
											</div>
										</td>
										<td class="px-3 py-2 align-middle font-mono text-[11px] tabular-nums text-muted-foreground">
											{item.ports || '—'}
										</td>
										{#if showContainerActions}
											<td class="px-3 py-2 text-right align-middle whitespace-nowrap">
												<div class="inline-flex flex-nowrap items-center justify-end gap-1.5 whitespace-nowrap">
													{#if canReadLogs}
														<Button
															type="button"
															variant="outline"
															size="xs"
															onclick={() => {
																logModalTarget = {
																	runtime: item.runtime,
																	container: item.id || item.name,
																	containerName: item.name || item.shortId
																};
															}}
														>
															<ScrollText class="size-3" aria-hidden="true" />
															<span>Logs</span>
														</Button>
													{/if}
													{#if canManageRuntime}
														<Button
															type="button"
															variant="outline"
															size="xs"
															disabled={actionPendingKey !== null}
															onclick={() => requestContainerAction(item, 'restart')}
														>
															{#if actionPendingKey === `container:${item.runtime}:${item.id || item.name}:restart`}
																<Loader2 class="size-3 animate-spin" aria-hidden="true" />
															{/if}
															<span>Restart</span>
														</Button>
														<ActionMenu
															items={buildContainerMenuItems(item)}
															label={`More actions for ${item.name || item.shortId}`}
															disabled={actionPendingKey !== null}
														/>
													{/if}
												</div>
											</td>
										{/if}
									</tr>
								{/each}
							</tbody>
						</table>
					</div>
				{/if}
			{/if}
		</section>
	{/if}
</div>

{#if pendingConfirm}
	<ModalShell
		open={true}
		title={pendingConfirm.kind === 'service'
			? `Confirm ${pendingConfirm.action} on ${pendingConfirm.unit}`
			: `Confirm ${pendingConfirm.action} on ${pendingConfirm.containerName}`}
		titleId="runtime-confirm-title"
		titleClass="text-destructive"
		size="sm"
		panelClass="border-destructive/30"
		busy={actionPendingKey !== null}
		testId="runtime-confirm-dialog"
		onClose={cancelPendingAction}
	>
		{#snippet headerIcon()}
			<AlertTriangle class="size-4 text-destructive" aria-hidden="true" />
		{/snippet}
		{#snippet description()}
			{#if pendingConfirm?.kind === 'service'}
				You are about to run <span class="font-mono font-medium text-foreground">{pendingConfirm.action}</span> on service
				<span class="font-mono font-medium text-foreground">{pendingConfirm.unit}</span>.
			{:else if pendingConfirm}
				You are about to run <span class="font-mono font-medium text-foreground">{pendingConfirm.action}</span> on
				{formatRuntimeLabel(pendingConfirm.runtime)} container
				<span class="font-mono font-medium text-foreground">{pendingConfirm.containerName}</span>.
			{/if}
		{/snippet}
		<Card.Content class="px-5 py-4">
			{#if pendingConfirm.kind === 'service' && pendingConfirm.isCriticalSsh}
				<div
					role="alert"
					class="rounded-md border border-destructive/40 bg-destructive/10 p-3 text-xs text-destructive"
				>
					SSH disconnect risk: modifying <span class="font-mono font-semibold">{pendingConfirm.unit}</span> may interrupt active SSH connections and lock out remote access from Suar.
				</div>
			{:else}
				<p class="text-xs text-muted-foreground">
					Stopping a running workload interrupts active requests and processes until started again.
				</p>
			{/if}
		</Card.Content>
		<Card.Footer class="flex items-center justify-end gap-2 border-t border-border px-5 py-3">
			<Button
				type="button"
				variant="outline"
				size="sm"
				onclick={cancelPendingAction}
				disabled={actionPendingKey !== null}
			>
				Cancel
			</Button>
			<Button
				type="button"
				variant="destructive"
				size="sm"
				onclick={confirmPendingAction}
				disabled={actionPendingKey !== null}
			>
				{#if actionPendingKey !== null}
					<Loader2 class="size-4 animate-spin" aria-hidden="true" />
					<span>Running…</span>
				{:else}
					<span>Confirm</span>
				{/if}
			</Button>
		</Card.Footer>
	</ModalShell>
{/if}

{#if logModalTarget}
	<ContainerLogsModal
		open={true}
		{serverId}
		runtime={logModalTarget.runtime}
		container={logModalTarget.container}
		containerName={logModalTarget.containerName}
		onClose={() => {
			logModalTarget = null;
		}}
	/>
{/if}
