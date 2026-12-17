export type TriageCheckStatus = 'clean' | 'warning' | 'critical' | 'restricted';

export type TriageScheduleStatus = TriageCheckStatus | 'skipped' | 'failed';

export type TriageCheckID = 'dmesg' | 'bruteforce' | 'failed_services' | (string & {});

export type TriageTriggerSource = 'manual' | 'scheduled';

export type TriageScopeType = 'all' | 'group' | 'tag' | 'server';

export type TriageDeliveryMode = 'always' | 'only_on_findings';

export interface TriageCheckDescriptor {
	id: TriageCheckID;
	label: string;
	description: string;
}

export interface TriageCheckResult {
	checkId: TriageCheckID;
	label: string;
	status: TriageCheckStatus;
	summary: string;
	details?: Record<string, unknown>;
	hint?: string;
	findingsCount: number;
	windowHours: number;
	durationMs: number;
}

export interface RunServerTriageRequest {
	checks?: string[];
	windowHours?: number;
}

export interface TriageRun {
	id: number;
	serverId: number;
	serverName?: string;
	scheduleId?: number | null;
	triggerSource: TriageTriggerSource | string;
	triggeredByUserId?: number | null;
	overallStatus: TriageCheckStatus;
	windowHours: number;
	checksRequested: string[];
	results: TriageCheckResult[];
	summaryText: string;
	startedAt: string;
	completedAt: string;
	durationMs: number;
}

export interface TriageRunListPage {
	items: TriageRun[];
	total: number;
	limit: number;
	offset: number;
}

export interface TriageSchedule {
	id: number;
	name: string;
	enabled: boolean;
	scopeType: TriageScopeType;
	scopeId?: number | null;
	checks: string[];
	runTimes: string[];
	timezone: string;
	windowHours: number;
	deliveryMode: TriageDeliveryMode;
	channelIds: number[];
	lastRunAt?: string | null;
	nextRunAt?: string | null;
	lastStatus?: TriageScheduleStatus | null;
	createdAt: string;
	updatedAt: string;
}

export interface TriageScheduleInput {
	name: string;
	enabled: boolean;
	scopeType: TriageScopeType;
	scopeId?: number | null;
	checks: string[];
	runTimes: string[];
	timezone: string;
	windowHours: number;
	deliveryMode: TriageDeliveryMode;
	channelIds: number[];
}

export interface TriageScheduleRunSummary {
	scheduleId: number;
	scheduleName?: string;
	triggerSource?: string;
	overallStatus?: string;
	deliveryStatus?: string;
	totalTargets?: number;
	serverCount?: number;
	cleanCount?: number;
	warningCount?: number;
	criticalCount?: number;
	restrictedCount?: number;
	failedCount?: number;
	sentCount?: number;
	findingsCount?: number;
	message?: string;
	[key: string]: unknown;
}
