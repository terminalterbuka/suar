<script lang="ts">
	import { onDestroy } from 'svelte';
	import {
		AlertCircle,
		Check,
		Copy,
		HardDrive,
		Loader2,
		RefreshCw,
		ShieldAlert
	} from '@lucide/svelte';
	import {
		formatDeviceHealth,
		formatOverallStorageStatus,
		formatStorageApiError,
		getServerStorage,
		refreshServerStorage,
		StorageApiError,
		type DeviceHealth,
		type OverallStorageStatus,
		type ServerStorageResponse
	} from '$lib/api/storage';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';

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
		initialSnapshot?: ServerStorageResponse | null;
		externalLoading?: boolean;
		externalError?: string | null;
		onSnapshotChange?: (snap: ServerStorageResponse) => void;
	} = $props();

	const SUDOERS_SNIPPET = `suar ALL=(root) NOPASSWD: /usr/sbin/smartctl, /usr/sbin/nvme, /sbin/zpool, /usr/sbin/zpool`;

	let snapshot = $state<ServerStorageResponse | null>(null);
	let loading = $state(false);
	let refreshing = $state(false);
	let error = $state<string | null>(null);
	let cooldown = $state(0);
	let copied = $state(false);
	let cooldownTimer: ReturnType<typeof setInterval> | null = null;
	let copyTimer: ReturnType<typeof setTimeout> | null = null;
	let destroyed = false;

	const needsSudoersHint = $derived(
		snapshot !== null &&
			(snapshot.zfsCapability === 'permission_denied' ||
				snapshot.mdadmCapability === 'permission_denied' ||
				snapshot.smartCapability === 'permission_denied')
	);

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
			const res = await getServerStorage(requestedId, fetch, { signal });
			if (destroyed || signal.aborted || requestedId !== serverId) return;
			snapshot = res;
		} catch (err) {
			if (destroyed || signal.aborted || requestedId !== serverId) return;
			if (err instanceof DOMException && err.name === 'AbortError') return;
			error = formatStorageApiError(err, 'Unable to load storage health.');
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
			clearCooldown();
			return;
		}
		snapshot = null;
		error = null;
		refreshing = false;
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
			const res = await refreshServerStorage(requestServerId);
			if (destroyed || requestServerId !== serverId) return;
			snapshot = res;
			onSnapshotChange?.(res);
		} catch (err) {
			if (destroyed || requestServerId !== serverId) return;
			if (err instanceof StorageApiError && err.status === 429) {
				startCooldown(err.retryAfterSeconds ?? 30);
			}
			error = formatStorageApiError(err, 'Unable to refresh storage health.');
		} finally {
			if (!destroyed && requestServerId === serverId) {
				refreshing = false;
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

	function overallBadgeClass(status: OverallStorageStatus): string {
		switch (status) {
			case 'healthy':
				return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-800 dark:text-emerald-300';
			case 'degraded':
			case 'permission_denied':
				return 'border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300';
			case 'failing':
			case 'error':
				return 'border-destructive/30 bg-destructive/10 text-destructive';
			default:
				return 'text-muted-foreground';
		}
	}

	function deviceBadgeClass(health: DeviceHealth): string {
		switch (health) {
			case 'passed':
				return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-800 dark:text-emerald-300';
			case 'warning':
				return 'border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300';
			case 'failed':
				return 'border-destructive/30 bg-destructive/10 text-destructive';
			default:
				return 'text-muted-foreground';
		}
	}

	function formatBytes(bytes: number): string {
		if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
		const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
		let val = bytes;
		let idx = 0;
		while (val >= 1024 && idx < units.length - 1) {
			val /= 1024;
			idx += 1;
		}
		return `${val >= 10 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`;
	}

	function formatTimestamp(iso: string | null): string {
		if (!iso) return '';
		const ts = Date.parse(iso);
		if (!Number.isFinite(ts)) return iso;
		return new Date(ts).toLocaleString();
	}
</script>

<Card.Root data-testid="server-storage-card">
	<Card.Header class="flex flex-row items-center justify-between gap-3 px-4 py-3">
		<div class="flex min-w-0 items-center gap-2">
			<HardDrive class="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
			<div class="min-w-0">
				<div class="flex flex-wrap items-center gap-2">
					<Card.Title class="text-sm font-semibold">Storage Health</Card.Title>
					{#if snapshot}
						<Badge
							variant="outline"
							data-testid="storage-overall-badge"
							class="text-[10px] {overallBadgeClass(snapshot.overallStatus)}"
						>
							{formatOverallStorageStatus(snapshot.overallStatus)}
						</Badge>
					{/if}
				</div>
				<Card.Description class="text-[11px]">
					{#if snapshot?.collected && snapshot.collectedAt}
						Last checked {formatTimestamp(snapshot.collectedAt)}
					{:else}
						Read-only ZFS, mdadm RAID, and SMART / NVMe health telemetry.
					{/if}
				</Card.Description>
			</div>
		</div>
		{#if canManage}
			<Button
				type="button"
				variant="outline"
				size="sm"
				class="h-7 shrink-0 px-2 text-[11px]"
				data-testid="storage-refresh-btn"
				aria-label={cooldown > 0 ? `Retry storage refresh in ${cooldown}s` : 'Refresh storage health'}
				disabled={refreshing || cooldown > 0}
				onclick={() => void handleRefresh()}
			>
				{#if refreshing}
					<Loader2 class="size-3 animate-spin" aria-hidden="true" />
				{:else}
					<RefreshCw class="size-3" aria-hidden="true" />
				{/if}
				<span>{cooldown > 0 ? `Retry in ${cooldown}s` : 'Refresh'}</span>
			</Button>
		{/if}
	</Card.Header>

	<Card.Content class="space-y-4 px-4 pb-4 pt-0">
		{#if error}
			<div
				role="alert"
				data-testid="storage-error-banner"
				class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
			>
				<AlertCircle class="size-3.5 shrink-0" aria-hidden="true" />
				<span>{error}</span>
			</div>
		{/if}

		{#if loading && !snapshot}
			<div class="flex items-center gap-2 py-4 text-xs text-muted-foreground">
				<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
				<span>Loading storage health…</span>
			</div>
		{:else if !snapshot || !snapshot.collected}
			<p class="py-3 text-xs text-muted-foreground" data-testid="storage-uncollected">
				Storage health has not been collected yet.{canManage ? ' Click Refresh to run a read-only check.' : ''}
			</p>
		{:else if snapshot.overallStatus === 'unsupported'}
			<p class="py-2 text-xs text-muted-foreground" data-testid="storage-unsupported">
				No ZFS pools, mdadm arrays, or physical SMART/NVMe devices detected on this host.
			</p>
		{:else}
			{#if needsSudoersHint}
				<div
					role="status"
					data-testid="storage-sudoers-callout"
					class="space-y-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2.5 text-xs text-amber-900 dark:text-amber-200"
				>
					<div class="flex items-start gap-2">
						<ShieldAlert class="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
						<p>
							This non-root SSH account needs read-only access to inspect SMART, NVMe, or ZFS telemetry.
							Add the snippet below to <code class="font-mono text-[11px]">/etc/sudoers.d/suar-storage</code>:
						</p>
					</div>
					<div class="flex items-center justify-between gap-2 rounded border border-amber-500/20 bg-background/80 px-2.5 py-1.5">
						<code class="truncate font-mono text-[11px] text-foreground">{SUDOERS_SNIPPET}</code>
						<Button
							type="button"
							variant="outline"
							size="sm"
							class="h-6 shrink-0 px-2 text-[10px]"
							data-testid="storage-copy-sudoers-btn"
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
			{/if}

			{#if snapshot.payload.zfs.capability === 'available' && snapshot.payload.zfs.pools.length > 0}
				<section class="space-y-1.5" data-testid="storage-zfs-section">
					<h3 class="text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
						ZFS Pools
					</h3>
					<div class="divide-y divide-border/60 rounded-md border border-border/60">
						{#each snapshot.payload.zfs.pools as pool (pool.name)}
							<div class="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs">
								<div class="min-w-0 space-y-0.5">
									<div class="flex items-center gap-2">
										<span class="font-mono font-medium text-foreground">{pool.name}</span>
										<Badge
											variant="outline"
											class="text-[10px] {pool.health.toUpperCase() === 'ONLINE'
												? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-800 dark:text-emerald-300'
												: pool.health.toUpperCase() === 'DEGRADED'
													? 'border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300'
													: 'border-destructive/30 bg-destructive/10 text-destructive'}"
										>
											{pool.health}
										</Badge>
									</div>
									{#if pool.scan}
										<p class="truncate text-[11px] text-muted-foreground">{pool.scan}</p>
									{/if}
									{#if pool.faultedVdevs && pool.faultedVdevs.length > 0}
										<p class="text-[11px] text-destructive">{pool.faultedVdevs.join(', ')}</p>
									{/if}
								</div>
								<div class="flex items-center gap-3 font-mono text-[11px] tabular-nums text-muted-foreground">
									<span>
										{formatBytes(pool.allocBytes)} / {formatBytes(pool.sizeBytes)}
										{#if pool.capacityPct !== undefined}({pool.capacityPct}%){/if}
									</span>
									<span class={pool.readErrors + pool.writeErrors + pool.checksumErrors > 0 ? 'font-medium text-destructive' : ''}>
										R:{pool.readErrors} W:{pool.writeErrors} C:{pool.checksumErrors}
									</span>
								</div>
							</div>
						{/each}
					</div>
				</section>
			{/if}

			{#if snapshot.payload.mdadm.capability === 'available' && snapshot.payload.mdadm.arrays.length > 0}
				<section class="space-y-1.5" data-testid="storage-mdadm-section">
					<h3 class="text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
						mdadm RAID Arrays
					</h3>
					<div class="divide-y divide-border/60 rounded-md border border-border/60">
						{#each snapshot.payload.mdadm.arrays as arr (arr.name)}
							<div class="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs">
								<div class="min-w-0 space-y-0.5">
									<div class="flex items-center gap-2">
										<span class="font-mono font-medium text-foreground">{arr.name}</span>
										{#if arr.level}
											<Badge variant="outline" class="px-1.5 py-0 text-[10px] uppercase">{arr.level}</Badge>
										{/if}
										<Badge
											variant="outline"
											class="text-[10px] {arr.state === 'inactive'
												? 'border-destructive/30 bg-destructive/10 text-destructive'
												: arr.degraded
													? 'border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300'
													: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-800 dark:text-emerald-300'}"
										>
											{arr.state}
										</Badge>
									</div>
									{#if arr.syncAction}
										<p class="text-[11px] text-amber-700 dark:text-amber-300">
											{arr.syncPct !== undefined ? `${arr.syncAction} ${arr.syncPct}%` : arr.syncAction}
										</p>
									{/if}
								</div>
								<div class="flex items-center gap-3 font-mono text-[11px] tabular-nums text-muted-foreground">
									<span>{arr.activeDevices}/{arr.totalDevices}</span>
									{#if arr.bitmap}
										<span>[{arr.bitmap}]</span>
									{/if}
									{#if arr.failedDevices > 0}
										<span class="font-medium text-destructive">{arr.failedDevices} failed</span>
									{/if}
									{#if arr.spareDevices > 0}
										<span>{arr.spareDevices} spare</span>
									{/if}
								</div>
							</div>
						{/each}
					</div>
				</section>
			{/if}

			{#if snapshot.payload.smart.capability === 'available' && snapshot.payload.smart.devices.length > 0}
				<section class="space-y-1.5" data-testid="storage-smart-section">
					<h3 class="text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
						SMART / NVMe Disks
					</h3>
					<div class="divide-y divide-border/60 rounded-md border border-border/60">
						{#each snapshot.payload.smart.devices as dev (dev.devicePath)}
							<div class="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs">
								<div class="min-w-0 space-y-0.5">
									<div class="flex flex-wrap items-center gap-2">
										<span class="font-mono font-medium text-foreground">{dev.devicePath}</span>
										{#if dev.protocol}
											<Badge variant="outline" class="px-1.5 py-0 text-[10px] uppercase">{dev.protocol}</Badge>
										{/if}
										<Badge variant="outline" class="text-[10px] {deviceBadgeClass(dev.health)}">
											{formatDeviceHealth(dev.health)}
										</Badge>
									</div>
									{#if dev.model}
										<p class="truncate text-[11px] text-muted-foreground">{dev.model}</p>
									{/if}
									{#if dev.warnings && dev.warnings.length > 0}
										<p class="text-[11px] text-amber-700 dark:text-amber-300">{dev.warnings.join(' · ')}</p>
									{/if}
								</div>
								<div class="flex flex-wrap items-center gap-3 font-mono text-[11px] tabular-nums text-muted-foreground">
									{#if dev.tempC !== undefined}
										<span>{dev.tempC}°C</span>
									{/if}
									{#if dev.powerOnHours !== undefined}
										<span>{dev.powerOnHours}h</span>
									{/if}
									{#if dev.wearPct !== undefined}
										<span>Wear {dev.wearPct}%</span>
									{/if}
									{#if dev.mediaErrors !== undefined && dev.mediaErrors > 0}
										<span class="font-medium text-destructive">Media {dev.mediaErrors}</span>
									{/if}
									{#if dev.reallocatedSectors !== undefined && dev.reallocatedSectors > 0}
										<span class="text-amber-700 dark:text-amber-300">Realloc {dev.reallocatedSectors}</span>
									{/if}
									{#if dev.pendingSectors !== undefined && dev.pendingSectors > 0}
										<span class="text-amber-700 dark:text-amber-300">Pending {dev.pendingSectors}</span>
									{/if}
									{#if dev.offlineUncorrectable !== undefined && dev.offlineUncorrectable > 0}
										<span class="text-amber-700 dark:text-amber-300">Uncorr {dev.offlineUncorrectable}</span>
									{/if}
								</div>
							</div>
						{/each}
					</div>
				</section>
			{/if}
		{/if}
	</Card.Content>
</Card.Root>
