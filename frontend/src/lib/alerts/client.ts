import { ApiError, fetchApi, type RequestOptions } from '$lib/api/client';
import type {
	AlertChannel,
	AlertChannelInput,
	AlertChannelKind,
	AlertChannelTestResult,
	AlertCondition,
	AlertDeliveriesQueryParams,
	AlertDeliveriesResponse,
	AlertIncident,
	AlertOverviewResponse,
	AlertRule,
	AlertRuleInput,
	AlertScopeType,
	AlertSeverity
} from './types';

type Fetch = typeof fetch;

function signalInit(options?: RequestOptions): RequestInit | undefined {
	return options?.signal ? { signal: options.signal } : undefined;
}

function buildDeliveriesQuery(params: AlertDeliveriesQueryParams): string {
	const query = new URLSearchParams();
	const values: Array<[string, string | number | undefined]> = [
		['page', params.page],
		['pageSize', params.pageSize],
		['status', params.status || undefined],
		['eventType', params.eventType || undefined],
		['ruleId', params.ruleId],
		['serverId', params.serverId]
	];
	for (const [key, value] of values) {
		if (value === undefined || value === '') continue;
		query.set(key, String(value));
	}
	const encoded = query.toString();
	return encoded ? `?${encoded}` : '';
}

export function getAlertOverview(
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<AlertOverviewResponse> {
	return fetchApi<AlertOverviewResponse>('/alerts/overview', fetchFn, {
		init: signalInit(options)
	});
}

export function listAlertDeliveries(
	params: AlertDeliveriesQueryParams = {},
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<AlertDeliveriesResponse> {
	return fetchApi<AlertDeliveriesResponse>(
		`/alerts/deliveries${buildDeliveriesQuery(params)}`,
		fetchFn,
		{ init: signalInit(options) }
	);
}

export async function acknowledgeAlertIncident(
	ruleId: number,
	serverId: number,
	fetchFn: Fetch = fetch
): Promise<AlertIncident> {
	const res = await fetchApi<{ incident: AlertIncident }>(
		`/alerts/states/${encodeURIComponent(ruleId)}/${encodeURIComponent(serverId)}/acknowledge`,
		fetchFn,
		{ init: { method: 'POST' } }
	);
	return res.incident;
}

export async function listAlertChannels(
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<AlertChannel[]> {
	const res = await fetchApi<{ channels: AlertChannel[] }>('/alerts/channels', fetchFn, {
		init: signalInit(options)
	});
	return res.channels ?? [];
}

export async function createAlertChannel(
	input: AlertChannelInput,
	fetchFn: Fetch = fetch
): Promise<AlertChannel> {
	const res = await fetchApi<{ channel: AlertChannel }>('/alerts/channels', fetchFn, {
		init: {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify(input)
		}
	});
	return res.channel;
}

export async function updateAlertChannel(
	id: number,
	input: AlertChannelInput,
	fetchFn: Fetch = fetch
): Promise<AlertChannel> {
	const res = await fetchApi<{ channel: AlertChannel }>(
		`/alerts/channels/${encodeURIComponent(id)}`,
		fetchFn,
		{
			init: {
				method: 'PATCH',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify(input)
			}
		}
	);
	return res.channel;
}

export async function deleteAlertChannel(id: number, fetchFn: Fetch = fetch): Promise<void> {
	await fetchApi<void>(`/alerts/channels/${encodeURIComponent(id)}`, fetchFn, {
		init: { method: 'DELETE' }
	});
}

export function testAlertChannel(
	id: number,
	fetchFn: Fetch = fetch
): Promise<AlertChannelTestResult> {
	return fetchApi<AlertChannelTestResult>(
		`/alerts/channels/${encodeURIComponent(id)}/test`,
		fetchFn,
		{ init: { method: 'POST' } }
	);
}

export async function listAlertRules(
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<AlertRule[]> {
	const res = await fetchApi<{ rules: AlertRule[] }>('/alerts/rules', fetchFn, {
		init: signalInit(options)
	});
	return res.rules ?? [];
}

export async function createAlertRule(
	input: AlertRuleInput,
	fetchFn: Fetch = fetch
): Promise<AlertRule> {
	const res = await fetchApi<{ rule: AlertRule }>('/alerts/rules', fetchFn, {
		init: {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify(input)
		}
	});
	return res.rule;
}

export async function updateAlertRule(
	id: number,
	input: AlertRuleInput,
	fetchFn: Fetch = fetch
): Promise<AlertRule> {
	const res = await fetchApi<{ rule: AlertRule }>(
		`/alerts/rules/${encodeURIComponent(id)}`,
		fetchFn,
		{
			init: {
				method: 'PATCH',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify(input)
			}
		}
	);
	return res.rule;
}

export async function deleteAlertRule(id: number, fetchFn: Fetch = fetch): Promise<void> {
	await fetchApi<void>(`/alerts/rules/${encodeURIComponent(id)}`, fetchFn, {
		init: { method: 'DELETE' }
	});
}

export function conditionUsesThreshold(condition: AlertCondition): boolean {
	return (
		condition === 'cpu_high' ||
		condition === 'memory_high' ||
		condition === 'disk_high' ||
		condition === 'disk_inode' ||
		condition === 'net_rx_high' ||
		condition === 'net_tx_high' ||
		condition === 'temp_high' ||
		condition === 'tls_expiring' ||
		condition === 'server_auth_failed_spike'
	);
}

export function conditionIsTlsDays(condition: AlertCondition): boolean {
	return condition === 'tls_expiring';
}

export function conditionIsAuthFailedSpike(condition: AlertCondition): boolean {
	return condition === 'server_auth_failed_spike';
}

export function conditionIsNetwork(condition: AlertCondition): boolean {
	return condition === 'net_rx_high' || condition === 'net_tx_high';
}

export function conditionIsTemperature(condition: AlertCondition): boolean {
	return condition === 'temp_high';
}

export function formatAlertCondition(
	condition: AlertCondition,
	threshold?: number | null
): string {
	const hasThreshold = typeof threshold === 'number' && Number.isFinite(threshold);
	switch (condition) {
		case 'server_offline':
			return 'Server offline';
		case 'server_degraded':
			return 'Server degraded';
		case 'service_down':
			return 'Service / container down';
		case 'probe_down':
			return 'Endpoint probe down';
		case 'tls_expiring':
			return hasThreshold ? `TLS certificate expiring <= ${threshold}d` : 'TLS certificate expiring';
		case 'probe_security_drift':
			return 'Probe Security Drift';
		case 'probe_tls_weak':
			return 'Probe Weak TLS / Grade';
		case 'zfs_degraded':
			return 'ZFS Pool Degraded';
		case 'raid_degraded':
			return 'RAID (mdadm) Degraded';
		case 'smart_failing':
			return 'SMART / NVMe Disk Failing';
		case 'public_port_drift':
			return 'New Public Port Exposed';
		case 'firewall_inactive':
			return 'Host Firewall Inactive';
		case 'server_security_posture_low':
			return 'Server Security Posture Low';
		case 'server_security_patches_overdue':
			return 'Security Patches / Reboot Overdue';
		case 'server_security_drift':
			return 'Server Security Drift';
		case 'server_persistence_changed':
			return 'Server Persistence Watch Changed';
		case 'server_auth_anomaly':
			return 'Server Auth / Login Anomaly';
		case 'server_auth_failed_spike':
			return hasThreshold
				? `Server SSH Failed Login Spike >= ${threshold}/h`
				: 'Server SSH Failed Login Spike';
		case 'cpu_high':
			return hasThreshold ? `CPU usage >= ${threshold}%` : 'High CPU usage';
		case 'memory_high':
			return hasThreshold ? `Memory usage >= ${threshold}%` : 'High memory usage';
		case 'disk_high':
			return hasThreshold ? `Disk usage >= ${threshold}%` : 'High disk usage';
		case 'disk_inode':
			return hasThreshold ? `Disk inode usage >= ${threshold}%` : 'High disk inode usage';
		case 'net_rx_high':
			return hasThreshold ? `Network RX >= ${threshold} MB/s` : 'High network RX';
		case 'net_tx_high':
			return hasThreshold ? `Network TX >= ${threshold} MB/s` : 'High network TX';
		case 'temp_high':
			return hasThreshold ? `Temperature >= ${threshold}°C` : 'High temperature';
	}
}

export function formatAlertScope(
	scopeType: AlertScopeType,
	scopeName?: string | null,
	scopeId?: number | null
): string {
	if (scopeType === 'all') return 'All servers';
	const target = scopeName?.trim() || (scopeId != null ? `#${scopeId}` : 'Unassigned');
	switch (scopeType) {
		case 'group':
			return `Group: ${target}`;
		case 'tag':
			return `Tag: ${target}`;
		case 'server':
			return `Server: ${target}`;
	}
}

export function formatChannelKind(kind: AlertChannelKind | string): string {
	if (kind === 'telegram') return 'Telegram';
	if (kind === 'webhook') return 'Webhook';
	if (kind === 'ntfy') return 'ntfy';
	if (kind === 'smtp') return 'SMTP';
	return kind;
}

export function formatSeverity(severity: AlertSeverity | string): string {
	switch (severity) {
		case 'critical':
			return 'Critical';
		case 'warning':
			return 'Warning';
		case 'info':
			return 'Info';
		default:
			return severity;
	}
}

export function formatDeliveryStatus(status: string): string {
	switch (status) {
		case 'sent':
			return 'Sent';
		case 'failed':
			return 'Failed';
		case 'suppressed_cooldown':
		case 'suppressed':
			return 'Suppressed';
		default:
			return status;
	}
}

export function formatEventType(eventType: string): string {
	switch (eventType) {
		case 'firing':
			return 'Firing';
		case 'resolved':
			return 'Resolved';
		case 'test':
			return 'Test';
		default:
			return eventType;
	}
}

export function formatAlertApiError(err: unknown, fallback: string): string {
	if (err instanceof ApiError) {
		switch (err.code) {
			case 'already_exists':
				return 'An alert resource with this name already exists.';
			case 'not_found':
				return 'The requested alert resource no longer exists.';
			case 'forbidden':
				return 'You do not have permission to perform this alerting action.';
			case 'audit_unavailable':
				return 'Audit logging is temporarily unavailable. Please try again shortly.';
			default:
				return err.message && !/^HTTP \d+$/.test(err.message) ? err.message : fallback;
		}
	}
	return fallback;
}
