<script lang="ts">
	import { AlertCircle, AlertTriangle, BellOff } from '@lucide/svelte';
	import type { Certificate } from '$lib/certificates/types';
	import type { ServerNetworkResponse } from '$lib/api/network';
	import type { EndpointProbe } from '$lib/api/probes';
	import type { AlertSnooze } from '$lib/api/snooze';
	import type { ServerStorageResponse } from '$lib/api/storage';
	import type { ServerWatchlistResponse } from '$lib/api/watchlist';
	import { formatAbsoluteTime } from '$lib/fleet/format';

	export type ServerDetailTab = 'telemetry' | 'services' | 'posture' | 'security' | 'access';

	interface PostureChip {
		id: string;
		severity: 'critical' | 'warning' | 'neutral';
		label: string;
		tab?: ServerDetailTab;
		anchorId?: string;
		isSnooze?: boolean;
	}

	let {
		isOffline = false,
		rebootRequired = false,
		watchlist = null,
		storage = null,
		network = null,
		probes = [],
		certificates = [],
		activeSnooze = null,
		onSelectTarget,
		onSnoozeClick
	}: {
		isOffline?: boolean;
		rebootRequired?: boolean;
		watchlist?: ServerWatchlistResponse | null;
		storage?: ServerStorageResponse | null;
		network?: ServerNetworkResponse | null;
		probes?: EndpointProbe[];
		certificates?: Certificate[];
		activeSnooze?: AlertSnooze | null;
		onSelectTarget?: (tab: ServerDetailTab, anchorId?: string) => void;
		onSnoozeClick?: () => void;
	} = $props();

	const chips = $derived.by((): PostureChip[] => {
		const critical: PostureChip[] = [];
		const warning: PostureChip[] = [];
		const neutral: PostureChip[] = [];

		// Priority 1 — Critical (destructive)
		if (isOffline) {
			critical.push({
				id: 'offline',
				severity: 'critical',
				label: 'Server offline',
				tab: 'telemetry'
			});
		}

		const downServices = (watchlist?.statuses ?? []).filter(
			(s) => s.status === 'failed' || s.status === 'inactive' || s.status === 'not_found'
		).length;
		if (downServices > 0) {
			critical.push({
				id: 'watchlist-down',
				severity: 'critical',
				label: downServices === 1 ? '1 service down' : `${downServices} services down`,
				tab: 'services',
				anchorId: 'card-watchlist'
			});
		}

		const storageCritical =
			storage?.collected === true &&
			(storage.overallStatus === 'failing' ||
				(storage.smartFailingCount ?? 0) > 0);
		if (storageCritical) {
			critical.push({
				id: 'storage-critical',
				severity: 'critical',
				label: 'Storage critical',
				tab: 'posture',
				anchorId: 'card-storage'
			});
		}

		if (network?.collected === true && network.firewallStatus === 'inactive') {
			critical.push({
				id: 'firewall-off',
				severity: 'critical',
				label: 'Firewall off',
				tab: 'posture',
				anchorId: 'card-network'
			});
		}

		const downProbes = probes.filter((p) => p.enabled && p.lastStatus === 'down').length;
		if (downProbes > 0) {
			critical.push({
				id: 'probes-down',
				severity: 'critical',
				label: downProbes === 1 ? '1 probe down' : `${downProbes} probes down`,
				tab: 'services',
				anchorId: 'card-probes'
			});
		}

		const expiredCerts = certificates.filter((c) => c.status === 'expired').length;
		if (expiredCerts > 0) {
			critical.push({
				id: 'cert-expired',
				severity: 'critical',
				label: expiredCerts === 1 ? 'Cert expired' : `${expiredCerts} certs expired`,
				tab: 'services',
				anchorId: 'card-certificates'
			});
		}

		// Priority 2 — Warning (amber)
		if (network?.collected === true && (network.driftPortCount ?? 0) > 0) {
			warning.push({
				id: 'port-drift',
				severity: 'warning',
				label: `${network.driftPortCount} port drift`,
				tab: 'posture',
				anchorId: 'card-network'
			});
		}

		if (network?.collected === true && (network.sensitiveExposedCount ?? 0) > 0) {
			const n = network.sensitiveExposedCount;
			warning.push({
				id: 'sensitive-port',
				severity: 'warning',
				label: n === 1 ? '1 sensitive port' : `${n} sensitive ports`,
				tab: 'posture',
				anchorId: 'card-network'
			});
		}

		if (!storageCritical && storage?.collected === true && storage.overallStatus === 'degraded') {
			warning.push({
				id: 'storage-degraded',
				severity: 'warning',
				label: 'Storage degraded',
				tab: 'posture',
				anchorId: 'card-storage'
			});
		}

		const expiringCerts = certificates
			.filter(
				(c) =>
					c.status !== 'expired' &&
					c.daysRemaining != null &&
					c.daysRemaining >= 0 &&
					c.daysRemaining <= 14
			)
			.sort((a, b) => (a.daysRemaining ?? 999) - (b.daysRemaining ?? 999));
		if (expiringCerts.length > 0) {
			const minDays = Math.max(0, Math.floor(expiringCerts[0].daysRemaining ?? 0));
			warning.push({
				id: 'cert-expiring',
				severity: 'warning',
				label: `Cert expiring (${minDays}d)`,
				tab: 'services',
				anchorId: 'card-certificates'
			});
		}

		if (rebootRequired) {
			warning.push({
				id: 'reboot-required',
				severity: 'warning',
				label: 'Reboot required',
				tab: 'telemetry',
				anchorId: 'card-updates'
			});
		}

		// Priority 3 — Neutral context
		if (activeSnooze) {
			const untilLabel = activeSnooze.expiresAt
				? `until ${formatAbsoluteTime(activeSnooze.expiresAt)}`
				: 'indefinitely';
			neutral.push({
				id: 'alerts-snoozed',
				severity: 'neutral',
				label: `Alerts snoozed · ${untilLabel}`,
				isSnooze: true
			});
		}

		return [...critical, ...warning, ...neutral];
	});

	function chipClass(severity: PostureChip['severity']): string {
		if (severity === 'critical') {
			return 'border-destructive/30 bg-destructive/10 text-destructive hover:bg-destructive/15';
		}
		if (severity === 'warning') {
			return 'border-amber-500/30 bg-amber-500/10 text-amber-800 hover:bg-amber-500/15 dark:text-amber-300';
		}
		return 'border-border bg-muted/50 text-foreground hover:bg-muted';
	}

	function handleClick(chip: PostureChip) {
		if (chip.isSnooze) {
			onSnoozeClick?.();
			return;
		}
		if (chip.tab) {
			onSelectTarget?.(chip.tab, chip.anchorId);
		}
	}
</script>

{#if chips.length > 0}
	<div
		class="flex flex-wrap items-center gap-2 rounded-lg border border-border bg-card px-3.5 py-2.5"
		role="region"
		aria-label="Active server posture summary"
		data-testid="server-posture-strip"
	>
		{#each chips as chip (chip.id)}
			<button
				type="button"
				data-testid={`posture-chip-${chip.id}`}
				onclick={() => handleClick(chip)}
				class={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-medium tabular-nums transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring ${chipClass(chip.severity)}`}
			>
				{#if chip.severity === 'critical'}
					<AlertCircle class="size-3.5 shrink-0" aria-hidden="true" />
				{:else if chip.severity === 'warning'}
					<AlertTriangle class="size-3.5 shrink-0" aria-hidden="true" />
				{:else}
					<BellOff class="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
				{/if}
				<span>{chip.label}</span>
			</button>
		{/each}
	</div>
{/if}
