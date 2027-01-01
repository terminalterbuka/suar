export type AlertSeverity = 'info' | 'warning' | 'critical';

export type AlertCondition =
	| 'server_offline'
	| 'server_degraded'
	| 'service_down'
	| 'probe_down'
	| 'tls_expiring'
	| 'probe_security_drift'
	| 'probe_tls_weak'
	| 'zfs_degraded'
	| 'raid_degraded'
	| 'smart_failing'
	| 'public_port_drift'
	| 'firewall_inactive'
	| 'server_security_posture_low'
	| 'server_security_patches_overdue'
	| 'server_security_drift'
	| 'server_persistence_changed'
	| 'server_auth_anomaly'
	| 'server_auth_failed_spike'
	| 'cpu_high'
	| 'memory_high'
	| 'disk_high'
	| 'disk_inode'
	| 'net_rx_high'
	| 'net_tx_high'
	| 'temp_high';

export type AlertScopeType = 'all' | 'group' | 'tag' | 'server';

export type AlertChannelKind = 'telegram' | 'webhook' | 'ntfy' | 'smtp';

export type NtfyAuthMode = 'none' | 'bearer' | 'basic';

export type SMTPTLSMode = 'starttls' | 'smtps' | 'none';

export type AlertIncidentStatus = 'ok' | 'firing';

export type AlertEventType = 'firing' | 'resolved' | 'test';

export type AlertDeliveryStatus = 'sent' | 'failed' | 'suppressed_cooldown';

export interface AlertOverviewSummary {
	firingCount: number;
	acknowledgedCount: number;
	enabledRules: number;
	totalRules: number;
	enabledChannels: number;
	totalChannels: number;
	deliveries24h: number;
	failed24h: number;
}

export interface AlertTopProcess {
	pid: number;
	user: string;
	comm: string;
	cpu_pct: number;
	mem_pct: number;
}

export interface AlertIncident {
	ruleId: number;
	ruleName: string;
	severity: AlertSeverity;
	condition: AlertCondition;
	threshold: number | null;
	serverId: number;
	serverName: string;
	status: AlertIncidentStatus;
	breachCount: number;
	lastValue: number | null;
	summary: string;
	firedAt: string | null;
	lastNotifiedAt: string | null;
	acknowledgedAt: string | null;
	acknowledgedBy: number | null;
	acknowledgedByUsername: string | null;
	top_processes?: AlertTopProcess[];
	top_processes_restricted?: boolean;
	updatedAt: string;
}

export interface AlertOverviewResponse {
	summary: AlertOverviewSummary;
	firing: AlertIncident[];
}

export interface AlertDelivery {
	id: number;
	ruleId: number | null;
	ruleName: string;
	serverId: number | null;
	serverName: string;
	channelId: number | null;
	channelName: string;
	channelKind: AlertChannelKind;
	eventType: AlertEventType;
	severity: AlertSeverity;
	summary: string;
	deliveryStatus: AlertDeliveryStatus;
	httpStatus: number | null;
	errorMessage: string;
	top_processes?: AlertTopProcess[];
	top_processes_restricted?: boolean;
	createdAt: string;
}

export interface AlertDeliveriesPagination {
	page: number;
	pageSize: number;
	total: number;
	totalPages: number;
}

export interface AlertDeliveriesQueryParams {
	page?: number;
	pageSize?: number;
	status?: AlertDeliveryStatus | '';
	eventType?: AlertEventType | '';
	ruleId?: number;
	serverId?: number;
}

export interface AlertDeliveriesResponse {
	items: AlertDelivery[];
	pagination: AlertDeliveriesPagination;
}

export interface AlertChannelNtfy {
	server_url: string;
	topic: string;
	auth_mode: NtfyAuthMode;
	username?: string;
	has_secret: boolean;
}

export interface AlertChannelSMTP {
	host: string;
	port: number;
	tls_mode: SMTPTLSMode;
	username?: string;
	has_password: boolean;
	from_address: string;
	to_addresses: string[];
	subject_prefix: string;
}

export interface AlertChannel {
	id: number;
	name: string;
	kind: AlertChannelKind;
	enabled: boolean;
	targetHint: string;
	hasSecret: boolean;
	customHeaderName: string;
	ntfy?: AlertChannelNtfy;
	smtp?: AlertChannelSMTP;
	createdAt: string;
	updatedAt: string;
}

export interface AlertChannelNtfyInput {
	server_url: string;
	topic: string;
	auth_mode: NtfyAuthMode;
	username?: string;
	secret?: string;
	clear_secret?: boolean;
}

export interface AlertChannelSMTPInput {
	host: string;
	port: number;
	tls_mode: SMTPTLSMode;
	username?: string;
	password?: string;
	clear_password?: boolean;
	from_address: string;
	to_addresses: string[];
	subject_prefix?: string;
}

export interface AlertChannelInput {
	name: string;
	kind: AlertChannelKind;
	enabled: boolean;
	telegram?: {
		botToken: string;
		chatId: string;
	};
	webhook?: {
		url: string;
		secret: string;
		customHeaderName: string;
		customHeaderValue: string;
	};
	ntfy?: AlertChannelNtfyInput;
	smtp?: AlertChannelSMTPInput;
}

export interface AlertChannelTestResult {
	ok: boolean;
	status: 'sent' | 'failed';
	httpStatus: number | null;
	latencyMs: number;
	error: string;
}

export interface AlertRuleChannelRef {
	id: number;
	name: string;
	kind: AlertChannelKind;
	enabled: boolean;
}

export interface AlertRule {
	id: number;
	name: string;
	enabled: boolean;
	severity: AlertSeverity;
	condition: AlertCondition;
	threshold: number | null;
	consecutiveSamples: number;
	cooldownMinutes: number;
	notifyOnResolve: boolean;
	scopeType: AlertScopeType;
	scopeId: number | null;
	scopeName: string;
	channelIds: number[];
	channels: AlertRuleChannelRef[];
	createdAt: string;
	updatedAt: string;
}

export interface AlertRuleInput {
	name: string;
	enabled: boolean;
	severity: AlertSeverity;
	condition: AlertCondition;
	threshold: number | null;
	consecutiveSamples: number;
	cooldownMinutes: number;
	notifyOnResolve: boolean;
	scopeType: AlertScopeType;
	scopeId: number | null;
	channelIds: number[];
}
