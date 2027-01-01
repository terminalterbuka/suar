<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { onDestroy, tick } from 'svelte';
	import {
		AlertCircle,
		AlertTriangle,
		ArrowLeft,
		CheckCircle2,
		Cpu,
		Edit,
		FolderOpen,
		Key,
		Loader2,
		RefreshCw,
		ScrollText,
		Shield,
		ShieldAlert,
		ShieldCheck,
		Terminal,
		Trash2,
		XCircle,
		Zap
	} from '@lucide/svelte';
	import { formatAbsoluteTime, formatKWh, formatUtcTime, formatWatts, powerSourceBadge } from '$lib/fleet/format';
	import * as Card from '$lib/components/ui/card';
	import ModalShell from '$lib/components/ui/ModalShell.svelte';
	import AlertSnoozeModal from '$lib/components/alerts/AlertSnoozeModal.svelte';
	import {
		clearAlertSnooze,
		createAlertSnooze,
		listActiveAlertSnoozes,
		type AlertSnooze
	} from '$lib/api/snooze';
	import ServerProbesCard from '$lib/components/probes/ServerProbesCard.svelte';
	import ServerNetworkCard from '$lib/components/network/ServerNetworkCard.svelte';
	import RequestJITModal from '$lib/components/security/RequestJITModal.svelte';
	import ServerSecurityPanel from '$lib/components/security/ServerSecurityPanel.svelte';
	import {
		formatRemainingTime,
		isActiveJITGrant,
		listApprovals,
		type ApprovalRequest
	} from '$lib/api/approvals';
	import ServerStorageCard from '$lib/components/storage/ServerStorageCard.svelte';
	import ServerWatchlistCard from '$lib/components/watchlist/ServerWatchlistCard.svelte';
	import ServerPostureStrip, { type ServerDetailTab } from '$lib/components/servers/ServerPostureStrip.svelte';
	import {
		formatStorageApiError,
		getServerStorage,
		type ServerStorageResponse
	} from '$lib/api/storage';
	import {
		formatNetworkApiError,
		getServerNetwork,
		type ServerNetworkResponse
	} from '$lib/api/network';
	import {
		formatProbeApiError,
		listProbes,
		type EndpointProbe
	} from '$lib/api/probes';
	import {
		getServerWatchlist,
		putServerWatchlist,
		type ServerWatchlistResponse,
		type WatchlistItemInput,
		type WatchlistMode
	} from '$lib/api/watchlist';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import { Select } from '$lib/components/ui/select';
	import {
		ApiError,
		deleteServer,
		getMonitoring,
		getServer,
		getServerCapabilities,
		getServerOverview,
		revokeHostKey,
		scanHostKey,
		setServerVisibility,
		refreshMonitoring,
		testServer,
		trustHostKey,
		updateServer,
		type Capability,
		type CredentialInput,
		type HostKeyScanResult,
		type ServerMonitoringResponse,
		type ServerOverviewResponse,
		type ServerResponse,
		type TestResultResponse
	} from '$lib/api/client';
	import { hasPermission } from '$lib/auth/permissions';
	import {
		formatCertificateStatus,
		formatDaysRemaining,
		listCertificates
	} from '$lib/certificates/client';
	import type { Certificate } from '$lib/certificates/types';
	import {
		formatSSHKeyApiError,
		formatSSHKeyType,
		listSSHKeys,
		shortSSHKeyFingerprint
	} from '$lib/ssh-keys/client';
	import type { SSHKey } from '$lib/ssh-keys/types';
	import MonitoringPanel from '$lib/components/monitoring/MonitoringPanel.svelte';
	import ServerUptimePanel from '$lib/components/monitoring/ServerUptimePanel.svelte';
	import type { MonitoringSystem } from '$lib/fleet/types';
	import { monitoringStateAfterFailure, monitoringStateAfterSuccess } from '$lib/monitoring/state';
import type {
	MonitoringAttempt,
	MonitoringData,
	MonitoringLoadResult,
	MonitoringReason,
	RefreshResult
} from '$lib/monitoring/types';

	const serverId = $derived(Number(page.params.id));
	const canUpdate = $derived(hasPermission(page.data?.user, 'servers.update'));
	const canDelete = $derived(hasPermission(page.data?.user, 'servers.delete'));
	const canReadAlerts = $derived(hasPermission(page.data?.user, 'alerts.read'));
	const canManageAlerts = $derived(hasPermission(page.data?.user, 'alerts.manage'));
	const currentUser = $derived(page.data?.user ?? null);
	const canRequestJIT = $derived(
		Boolean(currentUser && (currentUser.role === 'admin' || currentUser.role === 'operator'))
	);

	let activeSnoozes = $state<AlertSnooze[]>([]);
	let snoozeModalOpen = $state(false);
	let snoozeBusy = $state(false);
	let serverActiveJITGrants = $state<ApprovalRequest[]>([]);
	let requestJITModalOpen = $state(false);
	let watchlist = $state<ServerWatchlistResponse | null>(null);
	let watchlistLoading = $state(false);
	let watchlistSaving = $state(false);
	let watchlistError = $state<string | null>(null);

	let storageSnapshot = $state<ServerStorageResponse | null>(null);
	let storageLoading = $state(false);
	let storageError = $state<string | null>(null);
	let networkSnapshot = $state<ServerNetworkResponse | null>(null);
	let networkLoading = $state(false);
	let networkError = $state<string | null>(null);
	let serverProbes = $state<EndpointProbe[]>([]);
	let probesLoading = $state(false);
	let probesError = $state<string | null>(null);

	const VALID_DETAIL_TABS: readonly ServerDetailTab[] = ['telemetry', 'services', 'posture', 'security', 'access'];

	function parseDetailTab(raw: string | null): ServerDetailTab {
		if (raw && (VALID_DETAIL_TABS as readonly string[]).includes(raw)) {
			return raw as ServerDetailTab;
		}
		return 'telemetry';
	}

	let activeDetailTab = $state<ServerDetailTab>(parseDetailTab(page.url?.searchParams?.get('tab') ?? null));

	function selectDetailTab(tab: ServerDetailTab) {
		activeDetailTab = tab;
		if (typeof window !== 'undefined' && window.history?.replaceState) {
			try {
				const url = new URL(window.location.href);
				if (tab === 'telemetry') {
					url.searchParams.delete('tab');
				} else {
					url.searchParams.set('tab', tab);
				}
				window.history.replaceState(window.history.state, '', url.toString());
			} catch {
				// Ignore history errors in restricted test environments.
			}
		}
	}

	async function handlePostureTarget(tab: ServerDetailTab, anchorId?: string) {
		selectDetailTab(tab);
		if (!anchorId) return;
		await tick();
		const el = typeof document !== 'undefined' ? document.getElementById(anchorId) : null;
		el?.scrollIntoView?.({ behavior: 'smooth', block: 'start' });
	}

	async function loadDomainPostureBatch(requestedId: number, signal: AbortSignal) {
		if (!requestedId) return;
		storageLoading = true;
		storageError = null;
		networkLoading = true;
		networkError = null;
		probesLoading = true;
		probesError = null;

		const [storageRes, networkRes, probesRes] = await Promise.allSettled([
			getServerStorage(requestedId, fetch, { signal }),
			getServerNetwork(requestedId, fetch, { signal }),
			listProbes({ serverId: requestedId, historyLimit: 20 }, fetch, { signal })
		]);

		if (signal.aborted || requestedId !== serverId || deactivated) return;

		if (storageRes.status === 'fulfilled') {
			storageSnapshot = storageRes.value;
		} else if (!(storageRes.reason instanceof DOMException && storageRes.reason.name === 'AbortError')) {
			storageError = formatStorageApiError(storageRes.reason, 'Unable to load storage health.');
		}
		storageLoading = false;

		if (networkRes.status === 'fulfilled') {
			networkSnapshot = networkRes.value;
		} else if (!(networkRes.reason instanceof DOMException && networkRes.reason.name === 'AbortError')) {
			networkError = formatNetworkApiError(networkRes.reason, 'Unable to load network exposure.');
		}
		networkLoading = false;

		if (probesRes.status === 'fulfilled') {
			serverProbes = probesRes.value;
		} else if (!(probesRes.reason instanceof DOMException && probesRes.reason.name === 'AbortError')) {
			probesError = formatProbeApiError(probesRes.reason, 'Unable to load endpoint probes.');
		}
		probesLoading = false;
	}

	async function loadWatchlist(requestedId: number, signal?: AbortSignal) {
		watchlistLoading = true;
		watchlistError = null;
		try {
			const res = await getServerWatchlist(requestedId, fetch, signal ? { signal } : undefined);
			if (signal?.aborted || requestedId !== serverId || deactivated) return;
			watchlist = res;
		} catch (err) {
			if (signal?.aborted || requestedId !== serverId || deactivated) return;
			if (err instanceof DOMException && err.name === 'AbortError') return;
			watchlistError = err instanceof Error ? err.message : 'Unable to load watchlist.';
		} finally {
			if (!signal?.aborted && requestedId === serverId && !deactivated) {
				watchlistLoading = false;
			}
		}
	}

	async function handleWatchlistSave(payload: {
		watchlistMode: WatchlistMode;
		items: WatchlistItemInput[];
	}) {
		if (!server) return;
		watchlistSaving = true;
		watchlistError = null;
		try {
			watchlist = await putServerWatchlist(server.id, payload);
		} catch (err) {
			watchlistError = err instanceof Error ? err.message : 'Unable to save watchlist.';
		} finally {
			watchlistSaving = false;
		}
	}

	const serverActiveSnooze = $derived.by(() => {
		if (!server) return null;
		const direct = activeSnoozes.find((z) => z.scopeType === 'server' && z.targetId === server!.id);
		if (direct) return direct;
		const groupIds = new Set((monitoringData?.overview.groups ?? []).map((g) => g.id));
		return activeSnoozes.find((z) => z.scopeType === 'group' && groupIds.has(z.targetId)) ?? null;
	});

	async function loadActiveSnoozes(signal?: AbortSignal) {
		if (!canReadAlerts) return;
		try {
			const list = await listActiveAlertSnoozes();
			if (signal?.aborted || deactivated) return;
			activeSnoozes = list;
		} catch {
			if (signal?.aborted || deactivated) return;
			activeSnoozes = [];
		}
	}

	const activeUserJITGrant = $derived.by(() => {
		if (!currentUser) return null;
		return (
			serverActiveJITGrants.find(
				(g) => isActiveJITGrant(g) && g.requester_user_id === currentUser.id
			) ?? null
		);
	});

	async function loadServerActiveJITGrants(requestedId: number, signal?: AbortSignal) {
		if (!requestedId || !currentUser) return;
		try {
			const res = await listApprovals(
				{ active_grants: true, server_id: requestedId },
				fetch,
				signal ? { signal } : undefined
			);
			if (signal?.aborted || requestedId !== serverId || deactivated) return;
			serverActiveJITGrants = res.requests ?? [];
		} catch {
			if (signal?.aborted || requestedId !== serverId || deactivated) return;
			serverActiveJITGrants = [];
		}
	}

	async function handleDetailSnoozeSubmit(payload: {
		scopeType: 'server' | 'group';
		targetId: number;
		durationMinutes: number | null;
		reason: string;
	}) {
		snoozeBusy = true;
		try {
			await createAlertSnooze(payload);
			snoozeModalOpen = false;
			await loadActiveSnoozes();
		} catch (err) {
			pageError = err instanceof Error ? err.message : 'Unable to snooze alerts.';
		} finally {
			snoozeBusy = false;
		}
	}

	async function handleDetailUnsnooze(id: number) {
		try {
			await clearAlertSnooze(id);
			await loadActiveSnoozes();
		} catch (err) {
			pageError = err instanceof Error ? err.message : 'Unable to clear snooze.';
		}
	}
	const canConnect = $derived(hasPermission(page.data?.user, 'servers.connect'));
	const canReadLogs = $derived(hasPermission(page.data?.user, 'logs.read'));
	const canReadFiles = $derived(hasPermission(page.data?.user, 'files.read'));
	const canManageRuntime = $derived(hasPermission(page.data?.user, 'runtime.manage'));
	const canReadSSHKeys = $derived(hasPermission(page.data?.user, 'ssh_keys.read'));
	const canReadCertificates = $derived(hasPermission(page.data?.user, 'alerts.read'));

	let server = $state<ServerResponse | null>(null);
	let capabilities = $state<Capability[]>([]);
	let loading = $state(true);
	let pageError = $state<string | null>(null);

	// Connectivity testing state
	let testing = $state(false);
	let testResult = $state<TestResultResponse | null>(null);

	// Host-key workflow state
	let scanning = $state(false);
	let scanResult = $state<HostKeyScanResult | null>(null);
	let trusting = $state(false);
	let revoking = $state(false);
	let hostKeyActionMsg = $state<string | null>(null);

	// Credential update state
	let showCredForm = $state(false);
	let updatingCred = $state(false);
	let credPassword = $state('');
	let credPrivateKeyPEM = $state('');
	let credPassphrase = $state('');
	let credSSHKeyId = $state('');
	let credError = $state<string | null>(null);
	let credSuccess = $state<string | null>(null);
	let vaultKeys = $state<SSHKey[]>([]);
	let vaultKeysLoaded = $state(false);
	let loadingVaultKeys = $state(false);
	let vaultKeysError = $state<string | null>(null);
	let vaultController: AbortController | null = null;
	let vaultSeq = 0;

	let linkedCertificates = $state<Certificate[]>([]);
	let certController: AbortController | null = null;
	let certSeq = 0;

	const vaultKeyOptions = $derived(
		vaultKeys.map((k) => ({
			value: String(k.id),
			label: `${k.name} (${formatSSHKeyType(k.keyType)} · ${shortSSHKeyFingerprint(k.fingerprintSha256)})`
		}))
	);

	// Delete state
	let deleting = $state(false);
	let showDeleteConfirm = $state(false);
	let deleteError = $state<string | null>(null);

	// Monitoring domain: independent from the management state above.
	let monitoringData = $state<MonitoringData | null>(null);

	const isServerOffline = $derived(
		server?.status === 'unreachable' || monitoringData?.overview.health === 'offline'
	);
	const serverRebootRequired = $derived(
		Boolean(monitoringData?.monitoring.snapshot?.rebootRequired ?? monitoringData?.overview?.rebootRequired)
	);
	const telemetryTabDot = $derived<'critical' | 'warning' | null>(
		isServerOffline ? 'critical' : serverRebootRequired ? 'warning' : null
	);
	const servicesTabDot = $derived.by((): 'critical' | 'warning' | null => {
		const downSvc = (watchlist?.statuses ?? []).some(
			(s) => s.status === 'failed' || s.status === 'inactive' || s.status === 'not_found'
		);
		const downProbe = serverProbes.some((p) => p.enabled && p.lastStatus === 'down');
		const expiredCert = linkedCertificates.some((c) => c.status === 'expired');
		if (downSvc || downProbe || expiredCert) return 'critical';
		const expiringCert = linkedCertificates.some(
			(c) => c.status !== 'expired' && c.daysRemaining != null && c.daysRemaining >= 0 && c.daysRemaining <= 14
		);
		return expiringCert ? 'warning' : null;
	});
	const postureTabDot = $derived.by((): 'critical' | 'warning' | null => {
		const storageCrit =
			storageSnapshot?.collected === true &&
			(storageSnapshot.overallStatus === 'failing' || (storageSnapshot.smartFailingCount ?? 0) > 0);
		const fwOff = networkSnapshot?.collected === true && networkSnapshot.firewallStatus === 'inactive';
		if (storageCrit || fwOff) return 'critical';
		const driftOrSens =
			networkSnapshot?.collected === true &&
			((networkSnapshot.driftPortCount ?? 0) > 0 || (networkSnapshot.sensitiveExposedCount ?? 0) > 0);
		const storageDeg = storageSnapshot?.collected === true && storageSnapshot.overallStatus === 'degraded';
		return driftOrSens || storageDeg ? 'warning' : null;
	});
	const securityTabDot = $derived.by((): 'critical' | 'warning' | null => {
		if (!server) return null;
		if (
			server.security_grade === 'D' ||
			server.security_grade === 'F' ||
			(server.security_open_critical ?? 0) > 0 ||
			server.auth_anomaly_detected === true
		) {
			return 'critical';
		}
		if (
			server.security_grade === 'C' ||
			(server.security_updates_pending ?? 0) > 0 ||
			server.security_drift_detected === true ||
			server.security_persistence_drift === true
		) {
			return 'warning';
		}
		return null;
	});
	let monitoringAttempt = $state<MonitoringAttempt>({ status: 'idle', reason: null, error: null });
	let monitoringEpoch = 0;
	let managementSeq = 0;
	let monitoringController: AbortController | null = null;
	let deactivated = false;
	let telemetryRefreshKey = $state(0);

	const canRefresh = $derived(hasPermission(page.data?.user, 'monitoring.refresh'));

	function nonEmpty(value: string | null | undefined): string | null {
		return value && value.trim() ? value : null;
	}

	function formatSystemOs(system: MonitoringSystem | null | undefined): string | null {
		const name = nonEmpty(system?.osName);
		const version = nonEmpty(system?.osVersion);
		if (name && version) {
			return name.includes(version) ? name : `${name} ${version}`;
		}
		return name ?? nonEmpty(system?.osId);
	}

	const snapshotSystem = $derived(monitoringData?.monitoring.snapshot?.system ?? null);
	const displayOS = $derived(
		nonEmpty(server?.os) ?? formatSystemOs(snapshotSystem) ?? nonEmpty(monitoringData?.overview?.os)
	);
	const displayKernel = $derived(
		nonEmpty(server?.kernel) ??
			nonEmpty(snapshotSystem?.kernelVersion) ??
			nonEmpty(monitoringData?.overview?.kernel)
	);
	const displayArch = $derived(
		nonEmpty(server?.architecture) ??
			nonEmpty(snapshotSystem?.architecture) ??
			nonEmpty(monitoringData?.overview?.architecture)
	);
	const displayHostname = $derived(
		nonEmpty(server?.remoteHostname) ??
			nonEmpty(snapshotSystem?.detectedHostname) ??
			nonEmpty(monitoringData?.overview?.remoteHostname)
	);
	const displayPendingUpdates = $derived(
		monitoringData?.monitoring.snapshot?.pendingUpdates ?? monitoringData?.overview?.pendingUpdates ?? null
	);
	const displaySecurityUpdates = $derived(
		monitoringData?.monitoring.snapshot?.securityUpdates ?? monitoringData?.overview?.securityUpdates ?? null
	);
	const displayRebootRequired = $derived(
		monitoringData?.monitoring.snapshot?.rebootRequired ?? monitoringData?.overview?.rebootRequired ?? null
	);
	const displayPackageManager = $derived(
		nonEmpty(monitoringData?.monitoring.snapshot?.packageManager) ??
			nonEmpty(monitoringData?.overview?.packageManager)
	);
	const displayPowerWatts = $derived(
		monitoringData?.monitoring.snapshot?.powerWatts ?? monitoringData?.overview?.powerWatts ?? null
	);
	const displayPowerSource = $derived(
		monitoringData?.monitoring.snapshot?.powerSource ?? monitoringData?.overview?.powerSource ?? null
	);
	const displayPowerBadge = $derived(powerSourceBadge(displayPowerSource, false));
	const displayEnergy24h = $derived(monitoringData?.overview?.energyKwh24h ?? null);
	const displayEnergy7d = $derived(monitoringData?.overview?.energyKwh7d ?? null);
	const displayEnergy30d = $derived(monitoringData?.overview?.energyKwh30d ?? null);
	const hasBareMetalThermal = $derived(
		(monitoringData?.monitoring.snapshot?.temperature?.sensors?.length ?? 0) > 0 ||
			monitoringData?.monitoring.snapshot?.temperature?.cpuC != null ||
			monitoringData?.monitoring.snapshot?.temperature?.maxC != null ||
			monitoringData?.overview?.tempCpuC != null ||
			monitoringData?.overview?.tempMaxC != null
	);
	const showPowerCard = $derived(
		displayPowerWatts !== null ||
			displayEnergy24h !== null ||
			displayEnergy7d !== null ||
			displayEnergy30d !== null ||
			hasBareMetalThermal ||
			server?.powerMode === 'manual_estimate'
	);

	function abortError(): ApiError {
		return new ApiError(0, 'aborted', 'Request cancelled');
	}

	function asApiError(e: unknown): ApiError {
		return e instanceof ApiError ? e : new ApiError(0, 'internal_error', 'Monitoring request failed.');
	}

	async function loadMonitoring(
		reason: MonitoringReason,
		options?: { background?: boolean }
	): Promise<MonitoringLoadResult> {
		const token = ++monitoringEpoch;
		monitoringController?.abort();
		const controller = new AbortController();
		monitoringController = controller;
		monitoringAttempt = { status: 'loading', reason, error: null };
		if (reason === 'initial') monitoringData = null;
		try {
			const reqOpts = { signal: controller.signal, background: options?.background };
			const [overview, monitoring] = await Promise.all([
				getServerOverview(serverId, undefined, reqOpts),
				getMonitoring(serverId, undefined, reqOpts)
			]);
			if (token !== monitoringEpoch) return { ok: false, error: abortError() };
			const next = monitoringStateAfterSuccess(monitoringData, overview, monitoring, reason);
			monitoringData = next.data;
			monitoringAttempt = next.attempt;
			if (reason !== 'initial') telemetryRefreshKey += 1;
			return { ok: true, error: null };
		} catch (e) {
			if (token !== monitoringEpoch) return { ok: false, error: abortError() };
			const error = asApiError(e);
			if (error.code === 'aborted') return { ok: false, error };
			const next = monitoringStateAfterFailure(monitoringData, reason, error);
			monitoringData = next.data;
			monitoringAttempt = next.attempt;
			return { ok: false, error };
		}
	}

	function onRetryMonitoring(): Promise<MonitoringLoadResult> {
		return loadMonitoring('retry');
	}

	function onReloadMonitoring(options?: { background?: boolean }): Promise<MonitoringLoadResult> {
		return loadMonitoring('scheduled', options);
	}

	async function onRefresh(options?: { background?: boolean }): Promise<RefreshResult> {
		try {
			const result = await refreshMonitoring(serverId, undefined, options);
			telemetryRefreshKey += 1;
			return { ok: true, joinedExisting: result.joinedExisting, error: null };
		} catch (e) {
			return { ok: false, joinedExisting: false, error: asApiError(e) };
		}
	}

	function onDeactivate(): void {
		if (deactivated) return;
		deactivated = true;
		monitoringEpoch++;
		monitoringController?.abort();
		vaultSeq++;
		vaultController?.abort();
		certSeq++;
		certController?.abort();
	}

	async function loadLinkedCertificates(requestedId: number) {
		if (!canReadCertificates || !Number.isFinite(requestedId) || requestedId <= 0) {
			linkedCertificates = [];
			return;
		}
		const seq = ++certSeq;
		certController?.abort();
		const controller = new AbortController();
		certController = controller;
		const res = await listCertificates({ serverId: requestedId }, undefined, {
			signal: controller.signal
		}).catch(() => null);
		if (seq !== certSeq || controller.signal.aborted || requestedId !== serverId) return;
		linkedCertificates = res?.certificates ?? [];
	}

	async function loadVaultKeys() {
		if (!canReadSSHKeys) return;
		const seq = ++vaultSeq;
		vaultController?.abort();
		const controller = new AbortController();
		vaultController = controller;
		loadingVaultKeys = true;
		vaultKeysError = null;
		try {
			const res = await listSSHKeys(undefined, { signal: controller.signal });
			if (seq !== vaultSeq) return;
			vaultKeys = res;
			vaultKeysLoaded = true;
		} catch (e) {
			if (seq !== vaultSeq) return;
			if (e instanceof ApiError && e.code === 'aborted') return;
			vaultKeysError = formatSSHKeyApiError(e, 'Failed to load SSH key vault.');
		} finally {
			if (seq === vaultSeq) loadingVaultKeys = false;
		}
	}

	function openCredForm() {
		showCredForm = true;
		credError = null;
		credSSHKeyId = server?.sshKeyId ? String(server.sshKeyId) : '';
		if (server?.authMethod === 'vault_key' && canReadSSHKeys && !vaultKeysLoaded && !loadingVaultKeys) {
			void loadVaultKeys();
		}
	}

	async function loadServer() {
		const requestedId = serverId;
		const seq = ++managementSeq;
		const isCurrent = () => seq === managementSeq && requestedId === serverId;
		loading = true;
		pageError = null;
		try {
			const [s, caps] = await Promise.all([
				getServer(requestedId),
				getServerCapabilities(requestedId).catch(() => [])
			]);
			if (!isCurrent()) return;
			server = s;
			capabilities = caps;
		} catch (e) {
			if (!isCurrent()) return;
			if (e instanceof ApiError && e.status === 401) {
				await goto('/login?reason=expired');
				return;
			}
			pageError = e instanceof ApiError ? e.message : 'Failed to load server details.';
		} finally {
			if (isCurrent()) loading = false;
		}
	}

	async function handleTest() {
		testing = true;
		testResult = null;
		pageError = null;
		try {
			const res = await testServer(serverId);
			testResult = res;
			// Refresh server & capabilities
			await loadServer();
		} catch (e) {
			pageError = e instanceof ApiError ? e.message : 'Test failed to execute.';
		} finally {
			testing = false;
		}
	}

	async function handleScan() {
		scanning = true;
		scanResult = null;
		hostKeyActionMsg = null;
		pageError = null;
		try {
			const res = await scanHostKey(serverId);
			scanResult = res;
		} catch (e) {
			pageError = e instanceof ApiError ? e.message : 'Host key scan failed.';
		} finally {
			scanning = false;
		}
	}

	async function handleTrust(fingerprint: string) {
		trusting = true;
		hostKeyActionMsg = null;
		pageError = null;
		try {
			const updated = await trustHostKey(serverId, fingerprint);
			server = updated;
			scanResult = null;
			hostKeyActionMsg = 'Host key successfully verified and trusted.';
		} catch (e) {
			pageError = e instanceof ApiError ? e.message : 'Failed to approve host key.';
		} finally {
			trusting = false;
		}
	}

	async function handleRevoke() {
		revoking = true;
		hostKeyActionMsg = null;
		pageError = null;
		try {
			const updated = await revokeHostKey(serverId);
			server = updated;
			scanResult = null;
			hostKeyActionMsg = 'Host key trust revoked.';
		} catch (e) {
			pageError = e instanceof ApiError ? e.message : 'Failed to revoke host key.';
		} finally {
			revoking = false;
		}
	}

	async function handleUpdateCredentials(event: SubmitEvent) {
		event.preventDefault();
		if (!server) return;
		credError = null;
		credSuccess = null;

		const credInput: CredentialInput = {};

		if (server.authMethod === 'password') {
			if (!credPassword) {
				credError = 'Password is required.';
				return;
			}
			credInput.password = credPassword;
		} else if (server.authMethod === 'vault_key') {
			if (!credSSHKeyId) {
				credError = 'Please select an SSH key from the vault.';
				return;
			}
			credInput.sshKeyId = Number(credSSHKeyId);
		} else {
			if (!credPrivateKeyPEM.trim()) {
				credError = 'Private key is required.';
				return;
			}
			if (credPrivateKeyPEM.trim().length < 100) {
				credError = 'Private key is too short to be a valid PEM key.';
				return;
			}
			credInput.privateKeyPEM = credPrivateKeyPEM.trim();
			if (credPassphrase) {
				credInput.passphrase = credPassphrase;
			}
		}

		updatingCred = true;
		try {
			const updated = await updateServer(serverId, { credential: credInput });
			server = updated;
			credSuccess = 'Credentials updated and encrypted successfully.';
			credPassword = '';
			credPrivateKeyPEM = '';
			credPassphrase = '';
			showCredForm = false;
		} catch (e) {
			credError = e instanceof ApiError ? e.message : 'Failed to update credentials.';
		} finally {
			updatingCred = false;
		}
	}

	async function handleDelete() {
		deleting = true;
		deleteError = null;
		try {
			await deleteServer(serverId);
			await goto('/servers');
		} catch (e) {
			deleteError = e instanceof ApiError ? e.message : 'Failed to delete server.';
		} finally {
			deleting = false;
		}
	}

	$effect(() => {
		const id = serverId;
		const controller = new AbortController();
		onDeactivateReset();
		watchlist = null;
		watchlistError = null;
		activeSnoozes = [];
		storageSnapshot = null;
		storageError = null;
		networkSnapshot = null;
		networkError = null;
		serverProbes = [];
		probesError = null;
		loadServer();
		loadMonitoring('initial');
		void loadLinkedCertificates(id);
		void loadWatchlist(id, controller.signal);
		void loadActiveSnoozes(controller.signal);
		void loadDomainPostureBatch(id, controller.signal);
		void loadServerActiveJITGrants(id, controller.signal);
		return () => {
			controller.abort();
		};
	});

	function onDeactivateReset() {
		deactivated = false;
		monitoringEpoch++;
		monitoringController?.abort();
	}

	onDestroy(onDeactivate);
</script>

<svelte:head>
	<title>{server ? server.name : 'Server Details'} · Suar</title>
</svelte:head>

<div class="w-full space-y-5">
	<div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
		<div class="flex items-center gap-3">
			<Button variant="ghost" size="sm" onclick={() => goto('/servers')}>
				<ArrowLeft class="size-4" aria-hidden="true" />
				Back to servers
			</Button>
		</div>
	</div>

	{#if server}
		<!-- Header with main actions -->
		<div class="flex flex-col gap-4 rounded-lg border border-border bg-card px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
			<div class="min-w-0 space-y-1">
				<div class="flex flex-wrap items-center gap-2.5">
					<h1 class="truncate text-2xl font-semibold tracking-tight">{server.name}</h1>
					<Badge
						variant={server.status === 'reachable' ? 'outline' : server.status === 'unreachable' ? 'destructive' : 'outline'}
						class={server.status === 'reachable'
							? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:border-emerald-400/30 dark:bg-emerald-500/15 dark:text-emerald-300'
							: ''}
					>
						{#if server.status === 'reachable'}
							<CheckCircle2 class="mr-1 size-3" aria-hidden="true" />
						{:else if server.status === 'unreachable'}
							<XCircle class="mr-1 size-3" aria-hidden="true" />
						{/if}
						{server.status}
					</Badge>
					{#if monitoringData?.overview.in_maintenance}
						<Badge
							variant="outline"
							data-testid="server-detail-maintenance-badge"
							class="border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300"
						>
							In Maintenance
						</Badge>
					{/if}
					{#if server.jit_approval_required}
						{#if activeUserJITGrant}
							<Badge
								variant="outline"
								data-testid="server-jit-active-badge"
								class="border-emerald-500/30 bg-emerald-500/10 font-mono text-[11px] tabular-nums text-emerald-700 dark:text-emerald-300"
							>
								JIT Active · {formatRemainingTime(activeUserJITGrant.grant_expires_at)}
							</Badge>
						{:else}
							<Badge
								variant="outline"
								data-testid="server-jit-required-badge"
								class="border-amber-500/40 bg-amber-500/10 text-amber-800 dark:text-amber-300"
							>
								JIT Required
							</Badge>
							{#if canRequestJIT}
								<Button
									variant="outline"
									size="sm"
									data-testid="server-request-jit-btn"
									onclick={() => (requestJITModalOpen = true)}
								>
									Request JIT
								</Button>
							{/if}
						{/if}
					{/if}
					{#if serverActiveSnooze}
						<Badge
							variant="outline"
							data-testid="server-detail-snoozed-badge"
							class="border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300"
						>
							Alerts snoozed ({serverActiveSnooze.scopeType === 'group' ? `Group: ${serverActiveSnooze.targetName}` : 'Server'}{serverActiveSnooze.expiresAt ? '' : ' · Until cleared'})
						</Badge>
						{#if canManageAlerts}
							<Button
								variant="outline"
								size="sm"
								data-testid="server-detail-unsnooze-button"
								onclick={() => void handleDetailUnsnooze(serverActiveSnooze!.id)}
							>
								Unsnooze
							</Button>
						{/if}
					{:else if canManageAlerts}
						<Button
							variant="outline"
							size="sm"
							data-testid="server-detail-snooze-button"
							onclick={() => (snoozeModalOpen = true)}
						>
							Snooze alerts
						</Button>
					{/if}
					{#if server.hiddenFromFleet}
						<Badge variant="outline" data-testid="server-detail-hidden-badge" class="text-muted-foreground">
							Hidden from fleet
						</Badge>
						{#if canUpdate}
							<Button
								variant="outline"
								size="sm"
								data-testid="server-detail-unhide-button"
								onclick={async () => {
									if (!server) return;
									try {
										await setServerVisibility(server.id, false);
										server = { ...server, hiddenFromFleet: false };
									} catch (err) {
										pageError = err instanceof Error ? err.message : 'Unable to unhide server.';
									}
								}}
							>
								Unhide
							</Button>
						{/if}
					{/if}
				</div>
				<p class="truncate font-mono text-xs text-muted-foreground">
					{server.username}@{server.hostname}:{server.port}
				</p>
				{#if (monitoringData?.overview.groups?.length ?? 0) > 0 || (monitoringData?.overview.tags?.length ?? 0) > 0}
					<div class="mt-1.5 flex flex-wrap items-center gap-1.5" data-testid="server-detail-groups-tags">
						{#each monitoringData?.overview.groups ?? [] as group (group.id)}
							<Badge variant="outline" class="text-[11px] font-medium">
								{group.name}
							</Badge>
						{/each}
						{#each monitoringData?.overview.tags ?? [] as tag (tag.id)}
							<Badge variant="secondary" class="text-[11px] font-normal">
								#{tag.name}
							</Badge>
						{/each}
					</div>
				{/if}
			</div>

			<div class="flex flex-wrap items-center gap-2">
				{#if canConnect}
					<Button variant="default" size="sm" onclick={handleTest} disabled={testing}>
						{#if testing}
							<Loader2 class="size-4 animate-spin" aria-hidden="true" />
							<span>Testing...</span>
						{:else}
							<span>Test Connection</span>
						{/if}
					</Button>
					<Button variant="outline" size="sm" onclick={() => goto(`/servers/${server?.id}/terminal`)}>
						<Terminal class="size-4" aria-hidden="true" />
						Terminal
					</Button>
				{/if}
				{#if canReadLogs}
					<Button variant="outline" size="sm" onclick={() => goto(`/servers/${server?.id}/logs`)}>
						<ScrollText class="size-4" aria-hidden="true" />
						Logs
					</Button>
				{/if}
				{#if canReadFiles}
					<Button variant="outline" size="sm" onclick={() => goto(`/servers/${server?.id}/files`)}>
						<FolderOpen class="size-4" aria-hidden="true" />
						Files
					</Button>
				{/if}
				{#if canUpdate}
					<Button variant="outline" size="sm" onclick={() => goto(`/servers/${server?.id}/edit`)}>
						<Edit class="size-4" aria-hidden="true" />
						Edit
					</Button>
				{/if}
				{#if canDelete}
					<Button
						variant="destructive"
						size="sm"
						onclick={() => {
							deleteError = null;
							showDeleteConfirm = true;
						}}
						disabled={deleting}
					>
						<Trash2 class="size-4" aria-hidden="true" />
						Delete
					</Button>
				{/if}
			</div>
		</div>
	{/if}

	{#if pageError}
		<div
			role="alert"
			class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-4 py-3 text-sm text-destructive"
		>
			<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
			<span>{pageError}</span>
		</div>
	{/if}

	{#if server && testResult}
		<!-- Test feedback alert -->
		<div
			role="status"
			class="rounded-md border p-4 {testResult.reachable ? 'border-emerald-500/30 bg-emerald-500/5 text-foreground dark:border-emerald-400/30 dark:bg-emerald-500/10' : 'border-destructive/30 bg-destructive/10 text-destructive'}"
		>
			<div class="flex items-center justify-between gap-2">
				<div class="flex items-center gap-2 font-medium">
					{#if testResult.reachable}
						<CheckCircle2 class="size-5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
						<span>Connection successful (<span class="font-mono tabular-nums">{testResult.latencyMs} ms</span>)</span>
					{:else}
						<AlertCircle class="size-5 text-destructive" aria-hidden="true" />
						<span>Connection attempt failed: {testResult.reason}</span>
					{/if}
				</div>
				<Badge variant={testResult.reachable ? 'default' : 'destructive'}>
					{testResult.reason}
				</Badge>
			</div>
			{#if testResult.storedFingerprint && testResult.candidateFingerprint}
				<div class="mt-3 space-y-1 font-mono text-xs">
					<div>Stored fingerprint: {testResult.storedFingerprint}</div>
					<div>Candidate fingerprint: {testResult.candidateFingerprint}</div>
				</div>
			{/if}
		</div>
	{/if}

	<ServerPostureStrip
		isOffline={isServerOffline}
		rebootRequired={serverRebootRequired}
		{watchlist}
		storage={storageSnapshot}
		network={networkSnapshot}
		probes={serverProbes}
		certificates={linkedCertificates}
		activeSnooze={serverActiveSnooze}
		onSelectTarget={handlePostureTarget}
		onSnoozeClick={() => {
			if (serverActiveSnooze && canManageAlerts) {
				void handleDetailUnsnooze(serverActiveSnooze.id);
			} else if (canManageAlerts) {
				snoozeModalOpen = true;
			}
		}}
	/>

	<div
		role="tablist"
		aria-label="Server detail sections"
		data-testid="server-detail-tabs"
		class="flex items-center gap-1 overflow-x-auto whitespace-nowrap border-b border-border"
	>
		{#each [
			{ id: 'telemetry', label: 'Telemetry & Uptime', dot: telemetryTabDot },
			{ id: 'services', label: 'Services & Probes', dot: servicesTabDot },
			{ id: 'posture', label: 'Network & Storage', dot: postureTabDot },
			{ id: 'security', label: 'Security', dot: securityTabDot },
			{ id: 'access', label: 'Access & Identity', dot: null }
		] as const as tab (tab.id)}
			<button
				type="button"
				role="tab"
				aria-selected={activeDetailTab === tab.id}
				data-testid={`server-tab-${tab.id}`}
				onclick={() => selectDetailTab(tab.id)}
				class={`relative inline-flex shrink-0 items-center gap-2 border-b-2 px-3.5 py-2.5 text-sm font-medium transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring ${
					activeDetailTab === tab.id
						? 'border-primary text-foreground'
						: 'border-transparent text-muted-foreground hover:border-border hover:text-foreground'
				}`}
			>
				<span>{tab.label}</span>
				{#if tab.id === 'security' && server?.security_grade}
					<span
						class="rounded border border-border px-1 py-0.5 font-mono text-[10px] leading-none text-foreground"
						data-testid="server-tab-security-grade"
					>
						{server.security_grade}
					</span>
				{/if}
				{#if tab.dot === 'critical'}
					<span
						class="size-2 rounded-full bg-destructive"
						aria-label="Critical anomaly"
						data-testid={`server-tab-dot-${tab.id}`}
					></span>
				{:else if tab.dot === 'warning'}
					<span
						class="size-2 rounded-full bg-amber-500"
						aria-label="Warning anomaly"
						data-testid={`server-tab-dot-${tab.id}`}
					></span>
				{/if}
			</button>
		{/each}
	</div>

	{#if activeDetailTab === 'telemetry'}
		<div class="space-y-5" role="tabpanel" data-testid="server-tabpanel-telemetry">
			<MonitoringPanel
				serverId={serverId}
				data={monitoringData}
				attempt={monitoringAttempt}
				{canRefresh}
				{canManageRuntime}
				{canReadLogs}
				{telemetryRefreshKey}
				{onRefresh}
				{onReloadMonitoring}
				{onRetryMonitoring}
				{onDeactivate}
			/>

			{#if serverId > 0}
				<ServerUptimePanel {serverId} />
			{/if}

			{#if serverRebootRequired}
				<Card.Root id="card-updates" class="border-amber-500/30 bg-amber-500/5">
					<Card.Content class="flex items-center gap-2.5 py-3 text-sm text-amber-800 dark:text-amber-300">
						<AlertTriangle class="size-4 shrink-0" aria-hidden="true" />
						<span>A system reboot is required to complete pending OS or kernel updates.</span>
					</Card.Content>
				</Card.Root>
			{/if}
		</div>
	{:else if activeDetailTab === 'services'}
		<div class="space-y-5" role="tabpanel" data-testid="server-tabpanel-services">
			{#if server}
				<div id="card-watchlist">
					<ServerWatchlistCard
						{watchlist}
						loading={watchlistLoading}
						canEdit={canUpdate}
						saving={watchlistSaving}
						error={watchlistError}
						onSave={handleWatchlistSave}
					/>
				</div>
				<div id="card-probes">
					<ServerProbesCard
						serverId={server.id}
						canManage={canUpdate}
						externalMode={true}
						initialProbes={serverProbes}
						externalLoading={probesLoading}
						externalError={probesError}
						onProbesChange={(next) => (serverProbes = next)}
					/>
				</div>
				{#if linkedCertificates.length > 0}
					<Card.Root id="card-certificates" data-testid="server-certificates-card">
						<Card.Header class="pb-2">
							<div class="flex items-center justify-between gap-2">
								<div class="flex items-center gap-2">
									<ShieldCheck class="size-4 text-muted-foreground" aria-hidden="true" />
									<Card.Title class="text-sm">SSL Certificates</Card.Title>
								</div>
								<a href="/probes?tab=tls" class="text-xs font-medium text-primary hover:underline">
									Manage
								</a>
							</div>
						</Card.Header>
						<Card.Content class="space-y-2 text-xs">
							{#each linkedCertificates as cert (cert.id)}
								<div class="flex items-center justify-between gap-2 rounded-md border border-border bg-muted/20 px-2.5 py-2">
									<div class="min-w-0">
										<p class="truncate font-medium text-foreground">{cert.name}</p>
										<p class="truncate font-mono text-[11px] text-muted-foreground">
											{cert.host}:{cert.port}
										</p>
									</div>
									<div class="flex shrink-0 items-center gap-2">
										<span class="font-mono tabular-nums text-muted-foreground">
											{formatDaysRemaining(cert.daysRemaining)}
										</span>
										<Badge
											variant={cert.status === 'expired' || cert.status === 'error' ? 'destructive' : 'outline'}
											class={cert.status === 'valid'
												? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
												: cert.status === 'expiring'
													? 'border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300'
													: ''}
										>
											{formatCertificateStatus(cert.status)}
										</Badge>
									</div>
								</div>
							{/each}
						</Card.Content>
					</Card.Root>
				{/if}
			{/if}
		</div>
	{:else if activeDetailTab === 'posture'}
		<div class="space-y-5" role="tabpanel" data-testid="server-tabpanel-posture">
			{#if server}
				<div id="card-network">
					<ServerNetworkCard
						serverId={server.id}
						canManage={canUpdate}
						externalMode={true}
						initialSnapshot={networkSnapshot}
						externalLoading={networkLoading}
						externalError={networkError}
						onSnapshotChange={(next) => (networkSnapshot = next)}
					/>
				</div>
				<div id="card-storage">
					<ServerStorageCard
						serverId={server.id}
						canManage={canUpdate}
						externalMode={true}
						initialSnapshot={storageSnapshot}
						externalLoading={storageLoading}
						externalError={storageError}
						onSnapshotChange={(next) => (storageSnapshot = next)}
					/>
				</div>
			{/if}
		</div>
	{:else if activeDetailTab === 'security'}
		<div class="space-y-5" role="tabpanel" data-testid="server-tabpanel-security">
			{#if server}
				<ServerSecurityPanel
					serverId={server.id}
					serverName={server.name}
					canAudit={canConnect}
					canManageWaivers={canUpdate}
					onUpdated={(res) => {
						if (!server || !res.snapshot) return;
						server = {
							...server,
							security_grade: res.snapshot.grade,
							security_score: res.snapshot.score,
							security_open_critical: res.snapshot.open_critical,
							security_open_high: res.snapshot.open_high,
							security_restricted_checks: res.snapshot.checks_restricted,
							security_updates_pending: res.snapshot.patch_exposure.security_updates,
							reboot_required_since: res.snapshot.patch_exposure.reboot_required_since ?? null,
							security_audited_at: res.snapshot.audited_at,
							security_drift_detected: res.snapshot.drift_detected,
							security_persistence_drift: res.snapshot.persistence_drift_detected,
							authorized_keys_count: res.snapshot.authorized_keys?.length ?? 0
						};
					}}
					onAuthWatchUpdated={(res) => {
						if (!server || !res.snapshot) return;
						server = {
							...server,
							auth_anomaly_detected: res.snapshot.anomaly_detected,
							auth_failed_logins_1h: res.snapshot.failed_logins_1h,
							auth_guard_engine: res.snapshot.guard_status.engine,
							auth_audited_at: res.snapshot.audited_at
						};
					}}
				/>
			{/if}
		</div>
	{:else}
		<div class="grid grid-cols-1 items-start gap-5 xl:grid-cols-12" role="tabpanel" data-testid="server-tabpanel-access">
			<div class="space-y-5 xl:col-span-8">
				{#if loading && !server}
				<Card.Root>
					<Card.Content class="flex items-center justify-center py-16">
						<div class="flex items-center gap-2 text-sm text-muted-foreground">
							<Loader2 class="size-5 animate-spin" aria-hidden="true" />
							<span>Loading server details...</span>
						</div>
					</Card.Content>
				</Card.Root>
			{:else if server}
				<!-- Capabilities Card -->
				<Card.Root>
					<Card.Header>
						<div class="flex items-center gap-2">
							<Terminal class="size-5 text-muted-foreground" aria-hidden="true" />
							<Card.Title>Detected commands</Card.Title>
						</div>
						<Card.Description>Commands found on PATH by `command -v`; this is not a service readiness check</Card.Description>
					</Card.Header>
					<Card.Content>
						{#if capabilities.length === 0}
							<p class="py-4 text-center text-sm text-muted-foreground">
								No capability detections recorded yet. Run a connection test to probe remote tools.
							</p>
						{:else}
							<div class="grid grid-cols-1 gap-2 sm:grid-cols-2 md:grid-cols-3">
								{#each capabilities as cap (cap.capability)}
									<div class="flex items-center justify-between rounded-md border border-border p-3 text-xs">
										<span class="font-mono font-medium">{cap.capability}</span>
										<div class="flex items-center gap-2">
											{#if cap.version}
												<span class="max-w-[120px] truncate font-mono text-[11px] text-muted-foreground">
													{cap.version}
												</span>
											{/if}
											<Badge variant={cap.available ? 'secondary' : 'outline'}>
												{cap.available ? 'Available' : 'Missing'}
											</Badge>
										</div>
									</div>
								{/each}
							</div>
						{/if}
					</Card.Content>
				</Card.Root>

				<!-- Overview / System Identity Card -->
				<Card.Root>
					<Card.Header>
						<div class="flex items-center gap-2">
							<Cpu class="size-5 text-muted-foreground" aria-hidden="true" />
							<Card.Title>System Information</Card.Title>
						</div>
						<Card.Description>Detected operating system and hardware architecture</Card.Description>
					</Card.Header>
					<Card.Content>
						<dl class="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2.5 text-sm">
							<dt class="text-muted-foreground">Operating System</dt>
							<dd class="font-medium">{displayOS ?? 'Not detected'}</dd>

							<dt class="text-muted-foreground">Kernel</dt>
							<dd class="font-mono text-xs">{displayKernel ?? 'Not detected'}</dd>

							<dt class="text-muted-foreground">Architecture</dt>
							<dd class="font-mono text-xs">{displayArch ?? 'Not detected'}</dd>

							<dt class="text-muted-foreground">Remote Hostname</dt>
							<dd class="font-mono text-xs">{displayHostname ?? 'Not detected'}</dd>

							<dt class="text-muted-foreground">System Updates</dt>
							<dd data-testid="server-system-updates" class="flex flex-wrap items-center gap-2 text-xs">
								{#if displayPendingUpdates === null && displayRebootRequired === null && !displayPackageManager}
									<span class="text-muted-foreground">Not checked yet</span>
								{:else}
									{#if displayPendingUpdates === 0}
										<span class="font-medium text-emerald-700 dark:text-emerald-300">Up to date</span>
									{:else if typeof displayPendingUpdates === 'number' && displayPendingUpdates > 0}
										<span class="font-medium tabular-nums text-foreground">
											{displayPendingUpdates} pending
											{#if typeof displaySecurityUpdates === 'number' && displaySecurityUpdates > 0}
												<span class="text-amber-700 dark:text-amber-300">
													({displaySecurityUpdates} security)
												</span>
											{/if}
										</span>
									{/if}
									{#if displayRebootRequired === true}
										<Badge
											variant="outline"
											data-testid="server-reboot-required-badge"
											class="border-amber-500/40 bg-amber-500/15 text-[11px] text-amber-800 dark:border-amber-400/40 dark:bg-amber-500/20 dark:text-amber-200"
										>
											Reboot required
										</Badge>
									{/if}
									{#if displayPackageManager}
										<span class="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground">
											{displayPackageManager}
										</span>
									{/if}
								{/if}
							</dd>

							{#if server.jumpHostId && server.jumpHostName}
								<dt class="text-muted-foreground">Jump Host</dt>
								<dd class="text-xs">
									<a
										href="/servers/{server.jumpHostId}"
										data-testid="server-jump-host-link"
										class="inline-flex items-center rounded bg-muted px-1.5 py-0.5 font-medium text-foreground hover:text-primary hover:underline"
									>
										via {server.jumpHostName}
									</a>
								</dd>
							{/if}

							<dt class="text-muted-foreground">Last Tested</dt>
							<dd class="text-xs text-muted-foreground">
								{#if server.lastTestedAt}
									<time
										datetime={server.lastTestedAt}
										title={formatUtcTime(server.lastTestedAt) ?? undefined}
									>
										{formatAbsoluteTime(server.lastTestedAt) ?? server.lastTestedAt}
									</time>
								{:else}
									Never
								{/if}
							</dd>

							<dt class="text-muted-foreground">Registered</dt>
							<dd class="text-xs text-muted-foreground">
								<time
									datetime={server.createdAt}
									title={formatUtcTime(server.createdAt) ?? undefined}
								>
									{formatAbsoluteTime(server.createdAt) ?? server.createdAt}
								</time>
							</dd>
						</dl>
					</Card.Content>
				</Card.Root>

				{#if showPowerCard}
					<!-- Power & Energy Usage Card -->
					<Card.Root data-testid="server-power-card">
					<Card.Header>
						<div class="flex items-center justify-between gap-2">
							<div class="flex items-center gap-2">
								<Zap class="size-5 text-muted-foreground" aria-hidden="true" />
								<Card.Title>Power &amp; Energy Usage</Card.Title>
							</div>
							{#if displayPowerBadge}
								<Badge
									variant="outline"
									data-testid="server-power-source-badge"
									title={displayPowerBadge.title}
									class={displayPowerBadge.estimated
										? 'border-amber-500/40 bg-amber-500/15 text-amber-800 dark:border-amber-400/40 dark:bg-amber-500/20 dark:text-amber-200'
										: ''}
								>
									{displayPowerBadge.label}
								</Badge>
							{/if}
						</div>
						<Card.Description>
							Instantaneous draw and accumulated consumption (kWh)
						</Card.Description>
					</Card.Header>
					<Card.Content>
						{#if displayPowerWatts === null && displayEnergy24h === null && displayEnergy7d === null && displayEnergy30d === null}
							<div class="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground" data-testid="server-power-empty">
								<span>
									{server.powerMode === 'disabled'
										? 'Power monitoring is disabled for this server.'
										: 'No readable hardware power sensor (e.g. RAPL requires root). Configure TDP in Power settings for estimated draw.'}
								</span>
								<a href="/servers/{serverId}/edit" class="font-medium text-primary hover:underline">
									Power settings
								</a>
							</div>
						{:else}
							<dl class="grid grid-cols-2 gap-4 sm:grid-cols-4">
								<div>
									<dt class="text-xs text-muted-foreground">Current Draw</dt>
									<dd class="mt-0.5 text-lg font-semibold tabular-nums" data-testid="server-power-watts">
										{formatWatts(displayPowerWatts) ?? '—'}
									</dd>
								</div>
								<div>
									<dt class="text-xs text-muted-foreground">24h Energy</dt>
									<dd class="mt-0.5 text-lg font-semibold tabular-nums" data-testid="server-energy-24h">
										{formatKWh(displayEnergy24h) ?? '—'}
									</dd>
								</div>
								<div>
									<dt class="text-xs text-muted-foreground">7d Energy</dt>
									<dd class="mt-0.5 text-lg font-semibold tabular-nums" data-testid="server-energy-7d">
										{formatKWh(displayEnergy7d) ?? '—'}
									</dd>
								</div>
								<div>
									<dt class="text-xs text-muted-foreground">30d Energy</dt>
									<dd class="mt-0.5 text-lg font-semibold tabular-nums" data-testid="server-energy-30d">
										{formatKWh(displayEnergy30d) ?? '—'}
									</dd>
								</div>
							</dl>
						{/if}
					</Card.Content>
				</Card.Root>
				{/if}
			{/if}
		</div>

		{#if server}
			<div class="space-y-5 xl:col-span-4">
				<!-- Credential Management Card -->
				<Card.Root>
					<Card.Header>
						<div class="flex items-center justify-between gap-2">
							<div class="flex items-center gap-2">
								<Key class="size-5 text-muted-foreground" aria-hidden="true" />
								<Card.Title>Credentials</Card.Title>
							</div>
							<Badge variant={server.credentialStatus === 'ok' ? 'secondary' : server.credentialStatus === 'unavailable' ? 'destructive' : 'outline'}>
								{server.credentialStatus === 'ok' ? 'configured' : server.credentialStatus}
							</Badge>
						</div>
						<Card.Description>
							Method: {server.authMethod === 'vault_key'
								? 'SSH Key Vault'
								: server.authMethod === 'ssh_key'
									? 'SSH Private Key'
									: 'Password'}
						</Card.Description>
					</Card.Header>
					<Card.Content class="space-y-4">
						{#if server.authMethod === 'vault_key' && server.sshKeyName}
							<div
								data-testid="server-vault-key-info"
								class="rounded-md border border-border bg-muted/20 p-3 text-xs space-y-1"
							>
								<div class="flex items-center justify-between gap-2">
									<span class="font-medium text-foreground">{server.sshKeyName}</span>
									<a href="/ssh-keys" class="font-medium text-primary hover:underline">
										SSH Key Vault
									</a>
								</div>
								{#if server.sshKeyFingerprint}
									<div class="truncate font-mono text-[11px] text-muted-foreground" title={server.sshKeyFingerprint}>
										{server.sshKeyFingerprint}
									</div>
								{/if}
							</div>
						{/if}
						{#if server.credentialStatus === 'ok'}
							<div class="flex items-start gap-2 rounded-md border border-emerald-500/25 bg-emerald-500/5 p-3 text-xs text-muted-foreground dark:border-emerald-400/25 dark:bg-emerald-500/10">
								<CheckCircle2 class="size-4 shrink-0 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
								<span>Encrypted credential is stored and decryptable by the vault.</span>
							</div>
						{:else if server.credentialStatus === 'unset'}
							<div class="flex items-start gap-2 rounded-md border border-border bg-muted/20 p-3 text-xs text-muted-foreground">
								<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
								<span>No credential is configured. Connectivity tests and SSH commands will fail.</span>
							</div>
						{:else}
							<div class="flex items-start gap-2 rounded-md border border-destructive/30 bg-destructive/10 p-3 text-xs text-destructive">
								<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
								<span>Master encryption key is unavailable or unable to decrypt the stored credential.</span>
							</div>
						{/if}

						{#if credSuccess}
							<div role="status" class="rounded-md border border-emerald-500/30 bg-emerald-500/10 p-2 text-xs text-emerald-700 dark:text-emerald-300">
								{credSuccess}
							</div>
						{/if}

						{#if canUpdate}
							{#if !showCredForm}
								<Button variant="outline" size="sm" onclick={openCredForm}>
									{server.credentialStatus === 'unset' ? 'Configure Credentials' : 'Replace Credentials'}
								</Button>
							{:else}
								<form onsubmit={handleUpdateCredentials} autocomplete="off" class="space-y-3 rounded-md border border-border bg-muted/20 p-3">
									<h3 class="text-xs font-semibold uppercase text-muted-foreground">
										{server.credentialStatus === 'unset' ? 'Set' : 'Replace'} {server.authMethod === 'vault_key'
											? 'Vault Key'
											: server.authMethod === 'ssh_key'
												? 'Private Key'
												: 'Password'}
									</h3>

									{#if credError}
										<p role="alert" class="text-xs text-destructive">{credError}</p>
									{/if}

									{#if server.authMethod === 'password'}
										<div class="space-y-1">
											<label for="update-pass" class="text-xs font-medium">New Password</label>
											<input
												id="update-pass"
												name="suar_ssh_secret"
												type="password"
												autocomplete="new-password"
												bind:value={credPassword}
												placeholder="Enter password"
												disabled={updatingCred}
												class="flex h-8 w-full rounded-md border border-input bg-background px-2 text-xs"
											/>
										</div>
									{:else if server.authMethod === 'vault_key'}
										<div class="space-y-2">
											<div class="flex items-center justify-between gap-2">
												<label for="update-vault-key" class="text-xs font-medium">Vault SSH Key</label>
												<a href="/ssh-keys" class="text-[11px] font-medium text-primary hover:underline">
													Manage Vault
												</a>
											</div>
											{#if !canReadSSHKeys}
												<p class="text-xs text-muted-foreground">
													You do not have permission to browse the SSH Key Vault.
												</p>
											{:else if loadingVaultKeys}
												<div class="flex items-center gap-1.5 text-xs text-muted-foreground">
													<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
													<span>Loading vault keys…</span>
												</div>
											{:else if vaultKeysError}
												<div class="flex items-center justify-between gap-2 rounded border border-destructive/30 bg-destructive/10 px-2 py-1.5 text-xs text-destructive">
													<span>{vaultKeysError}</span>
													<Button type="button" size="xs" variant="outline" onclick={loadVaultKeys}>
														Retry
													</Button>
												</div>
											{:else if vaultKeys.length === 0}
												<p class="text-xs text-muted-foreground">
													No keys available in the vault.
													<a href="/ssh-keys" class="font-medium text-primary hover:underline">Add one in SSH Keys</a>.
												</p>
											{:else}
												<Select
													id="update-vault-key"
													aria-label="Vault SSH Key"
													size="sm"
													wrapperClass="w-full"
													placeholder="Select an SSH key from vault…"
													options={vaultKeyOptions}
													bind:value={credSSHKeyId}
													disabled={updatingCred}
												/>
											{/if}
										</div>
									{:else}
										<div class="space-y-1">
											<label for="update-key" class="text-xs font-medium">OpenSSH/PEM Private Key</label>
											<textarea
												id="update-key"
												name="suar_ssh_private_key"
												autocomplete="off"
												spellcheck={false}
												bind:value={credPrivateKeyPEM}
												rows={4}
												placeholder="-----BEGIN OPENSSH PRIVATE KEY-----&#10;...&#10;-----END OPENSSH PRIVATE KEY-----"
												disabled={updatingCred}
												class="flex min-h-[80px] w-full rounded-md border border-input bg-background p-2 font-mono text-xs"
											></textarea>
										</div>
										<div class="space-y-1">
											<label for="update-phrase" class="text-xs font-medium">Passphrase (optional)</label>
											<input
												id="update-phrase"
												name="suar_ssh_key_passphrase"
												type="password"
												autocomplete="new-password"
												bind:value={credPassphrase}
												placeholder="Passphrase if encrypted"
												disabled={updatingCred}
												class="flex h-8 w-full rounded-md border border-input bg-background px-2 text-xs"
											/>
										</div>
									{/if}

									<div class="flex items-center justify-end gap-2 pt-2">
										<Button
											type="button"
											variant="ghost"
											size="sm"
											onclick={() => {
												showCredForm = false;
												credError = null;
											}}
											disabled={updatingCred}
										>
											Cancel
										</Button>
										<Button type="submit" size="sm" disabled={updatingCred}>
											{#if updatingCred}
												<Loader2 class="size-3 animate-spin" aria-hidden="true" />
												<span>Saving...</span>
											{:else}
												<span>Save Credential</span>
											{/if}
										</Button>
									</div>
								</form>
							{/if}
						{/if}
					</Card.Content>
				</Card.Root>

				<!-- Host Key Verification Card -->
				<Card.Root>
					<Card.Header>
						<div class="flex items-center justify-between gap-2">
							<div class="flex items-center gap-2">
								<Shield class="size-5 text-muted-foreground" aria-hidden="true" />
								<Card.Title>Host Key Verification</Card.Title>
							</div>
							<Badge
								variant={server.hostKeyStatus === 'trusted' ? 'outline' : server.hostKeyStatus === 'changed' ? 'destructive' : 'outline'}
								class={server.hostKeyStatus === 'trusted'
									? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:border-emerald-400/30 dark:bg-emerald-500/15 dark:text-emerald-300'
									: ''}
							>
								{#if server.hostKeyStatus === 'trusted'}
									<ShieldCheck class="mr-1 size-3" aria-hidden="true" />
								{:else if server.hostKeyStatus === 'changed'}
									<ShieldAlert class="mr-1 size-3" aria-hidden="true" />
								{/if}
								{server.hostKeyStatus}
							</Badge>
						</div>
						<Card.Description>
							Suar requires strict host-key verification to protect against man-in-the-middle attacks.
						</Card.Description>
					</Card.Header>
					<Card.Content class="space-y-4">
						{#if hostKeyActionMsg}
							<div role="status" class="rounded-md border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-700 dark:text-emerald-300">
								{hostKeyActionMsg}
							</div>
						{/if}

						{#if server.hostKeyStatus === 'trusted'}
							<div class="flex flex-col gap-3 rounded-md border border-border bg-muted/20 p-3.5 text-xs">
								<div>
									<div class="font-medium text-foreground">Host key is trusted and active</div>
									<div class="mt-0.5 text-muted-foreground">
										Approved on {#if server.hostKeyAddedAt}<time datetime={server.hostKeyAddedAt} title={formatUtcTime(server.hostKeyAddedAt) ?? undefined}>{formatAbsoluteTime(server.hostKeyAddedAt) ?? server.hostKeyAddedAt}</time>{:else}earlier date{/if}.
									</div>
								</div>
								{#if canUpdate}
									<div>
										<Button variant="outline" size="sm" onclick={handleRevoke} disabled={revoking}>
											{#if revoking}
												<Loader2 class="size-3 animate-spin" aria-hidden="true" />
											{/if}
											Revoke Trust
										</Button>
									</div>
								{/if}
							</div>
						{:else if server.hostKeyStatus === 'changed'}
							<div class="rounded-md border border-destructive/30 bg-destructive/10 p-3.5 text-xs text-destructive">
								<div class="flex items-center gap-2 font-semibold">
									<AlertTriangle class="size-4 shrink-0" aria-hidden="true" />
									<span>Host key changed warning!</span>
								</div>
								<p class="mt-1">
									The remote server presented a different host key than the approved key on record.
									If you did not reinstall or reconfigure the SSH daemon on this server, this could indicate a man-in-the-middle interception.
								</p>
							</div>
						{:else}
							<div class="rounded-md border border-border bg-muted/20 p-3 text-xs text-muted-foreground">
								No host key has been approved for this server. You must scan and verify its fingerprint before authenticated connections can succeed.
							</div>
						{/if}

						<!-- Scan & Trust action flow -->
						{#if canConnect}
							<div class="space-y-3 pt-1">
								<div class="flex items-center gap-2">
									<Button variant="outline" size="sm" onclick={handleScan} disabled={scanning}>
										{#if scanning}
											<Loader2 class="size-4 animate-spin" aria-hidden="true" />
											<span>Scanning...</span>
										{:else}
											<span>Scan Host Key</span>
										{/if}
									</Button>
								</div>

								{#if scanResult}
									<div class="space-y-3 rounded-md border border-border bg-muted/20 p-3.5">
										<h3 class="text-xs font-semibold uppercase text-muted-foreground">Wire Scan Result</h3>
										{#if scanResult.reason && scanResult.reason !== 'found'}
											<div role="alert" class="text-xs text-destructive">
												Scan outcome: {scanResult.reason}. Unable to capture candidate host key.
											</div>
										{:else if scanResult.sha256Fingerprint}
											<dl class="space-y-2 text-xs">
												<div>
													<dt class="text-muted-foreground">Key Algorithm</dt>
													<dd class="font-mono">{scanResult.algorithm ?? 'unknown'}</dd>
												</div>
												<div>
													<dt class="text-muted-foreground">SHA256 Fingerprint</dt>
													<dd class="break-all font-mono font-semibold text-foreground select-all">
														{scanResult.sha256Fingerprint}
													</dd>
												</div>
											</dl>
											<p class="text-xs text-muted-foreground">
												Verify this fingerprint out-of-band against the server host key (e.g. via console or known infrastructure fingerprints).
											</p>
											{#if canUpdate}
												<div class="pt-1">
													<Button
														size="sm"
														onclick={() => scanResult?.sha256Fingerprint && handleTrust(scanResult.sha256Fingerprint)}
														disabled={trusting}
													>
														{#if trusting}
															<Loader2 class="size-3 animate-spin" aria-hidden="true" />
															<span>Confirming...</span>
														{:else}
															<span>Approve & Trust This Key</span>
														{/if}
													</Button>
												</div>
											{/if}
										{/if}
									</div>
								{/if}
							</div>
						{/if}
					</Card.Content>
				</Card.Root>
			</div>
		{/if}
		</div>
	{/if}
</div>

<!-- Delete Confirmation Dialog -->
{#if snoozeModalOpen && server}
	<AlertSnoozeModal
		open={true}
		scopeType="server"
		targetId={server.id}
		targetName={server.name}
		busy={snoozeBusy}
		onClose={() => (snoozeModalOpen = false)}
		onSubmit={handleDetailSnoozeSubmit}
	/>
{/if}
{#if requestJITModalOpen && server}
	<RequestJITModal
		open={true}
		serverId={server.id}
		serverName={server.name}
		defaultCapability="webssh"
		maxDurationMinutes={server.jit_max_duration_minutes ?? 60}
		onClose={() => (requestJITModalOpen = false)}
		onCreated={() => void loadServerActiveJITGrants(server!.id)}
	/>
{/if}
{#if showDeleteConfirm && server}
	<ModalShell
		open={true}
		title="Delete Server"
		titleClass="text-destructive"
		size="sm"
		panelClass="border-destructive/30"
		busy={deleting}
		onClose={() => {
			showDeleteConfirm = false;
			deleteError = null;
		}}
	>
		{#snippet description()}
			Are you sure you want to delete <span class="font-semibold text-foreground">{server?.name}</span>?
		{/snippet}
		<Card.Content class="space-y-3 px-5 py-4">
			{#if deleteError}
				<div
					role="alert"
					data-testid="delete-server-error"
					class="rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
				>
					{deleteError}
				</div>
			{/if}
			<p class="text-xs text-muted-foreground">
				This will permanently remove the server registration, encrypted credentials, trusted host keys, and all capability records from Suar. This action cannot be undone.
			</p>
		</Card.Content>
		<Card.Footer class="flex items-center justify-end gap-2 border-t border-border px-5 py-3">
			<Button
				variant="outline"
				size="sm"
				onclick={() => {
					showDeleteConfirm = false;
					deleteError = null;
				}}
				disabled={deleting}
			>
				Cancel
			</Button>
			<Button variant="destructive" size="sm" onclick={handleDelete} disabled={deleting}>
				{#if deleting}
					<Loader2 class="size-4 animate-spin" aria-hidden="true" />
					<span>Deleting...</span>
				{:else}
					<span>Delete Server</span>
				{/if}
			</Button>
		</Card.Footer>
	</ModalShell>
{/if}
