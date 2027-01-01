import type { ApprovalRequest } from '$lib/api/approvals';

export type RunbookInterpreter = 'sh' | 'bash';

export type RunbookDefaultScopeType = 'all' | 'group' | 'tag' | 'server';

export type RunbookExecuteScopeType = RunbookDefaultScopeType | 'custom';

export type RunbookRunStatus =
	| 'running'
	| 'completed'
	| 'partial_failed'
	| 'failed'
	| 'canceled'
	| 'timed_out'
	| 'skipped_overlap'
	| 'skipped_misfire';

export type RunbookScheduleType = 'once' | 'recurring';
export type RunbookScheduleScopeMode = 'inherit' | 'override';
export type RunbookOverlapPolicy = 'skip' | 'allow';
export type RunbookMisfirePolicy = 'skip' | 'run_once';
export type RunbookTriggerType = 'manual' | 'scheduled' | 'schedule_manual_now';

export type RunbookTargetStatus =
	| 'pending'
	| 'running'
	| 'succeeded'
	| 'failed'
	| 'timed_out'
	| 'canceled'
	| 'skipped';

export interface ParameterDef {
	name: string;
	label: string;
	defaultValue: string;
	required: boolean;
	secret: boolean;
}

export interface LastRunSummary {
	id: number;
	status: RunbookRunStatus;
	startedAt: string;
	finishedAt: string | null;
	targetCount?: number;
	succeededCount?: number;
	failedCount?: number;
	canceledCount?: number;
}

export interface Runbook {
	id: number;
	name: string;
	description: string;
	script: string;
	interpreter: RunbookInterpreter;
	timeoutSeconds: number;
	maxConcurrency: number;
	defaultScopeType: RunbookDefaultScopeType;
	defaultScopeId: number | null;
	parameters: ParameterDef[];
	mcp_allowed?: boolean;
	require_approval?: boolean;
	createdBy: number | null;
	updatedBy: number | null;
	createdAt: string;
	updatedAt: string;
	lastRun?: LastRunSummary | null;
}

export interface RunbookInput {
	name: string;
	description: string;
	script: string;
	interpreter: RunbookInterpreter;
	timeoutSeconds: number;
	maxConcurrency: number;
	defaultScopeType: RunbookDefaultScopeType;
	defaultScopeId: number | null;
	parameters: ParameterDef[];
	mcp_allowed?: boolean;
	require_approval?: boolean;
}

export interface RunbooksSummary {
	totalRunbooks: number;
	activeRuns: number;
	completed24h: number;
	failedOrPartial24h: number;
}

export interface RunbooksListResponse {
	items: Runbook[];
	summary: RunbooksSummary;
}

export interface ExecuteRunbookInput {
	scopeType: RunbookExecuteScopeType;
	scopeId?: number | null;
	serverIds?: number[];
	parameters?: Record<string, string>;
	approval_reason?: string;
}

export interface RunbookPendingApprovalResult {
	status: 'pending_approval';
	approval: ApprovalRequest;
}

export type ExecuteRunbookResult = RunDetail | RunbookPendingApprovalResult;

export function isRunbookPendingApproval(
	res: ExecuteRunbookResult
): res is RunbookPendingApprovalResult {
	return (
		typeof res === 'object' &&
		res !== null &&
		'status' in res &&
		res.status === 'pending_approval' &&
		'approval' in res
	);
}

export interface RunbookRun {
	id: number;
	runbookId: number | null;
	runbookName: string;
	scriptSnapshot: string;
	interpreter: string;
	timeoutSeconds: number;
	maxConcurrency: number;
	scopeType: RunbookExecuteScopeType;
	scopeId: number | null;
	targetCount: number;
	succeededCount: number;
	failedCount: number;
	canceledCount: number;
	status: RunbookRunStatus;
	parameterValues: Record<string, string>;
	triggeredBy: number | null;
	triggeredByUsername: string;
	scheduleId?: number | null;
	triggerType?: RunbookTriggerType;
	scheduledFor?: string | null;
	skipReason?: string;
	startedAt: string;
	finishedAt: string | null;
}

export interface RunbookRunTarget {
	id: number;
	runId: number;
	serverId: number | null;
	serverName: string;
	status: RunbookTargetStatus;
	exitCode: number | null;
	output: string;
	outputTruncated: boolean;
	errorMessage: string;
	startedAt: string | null;
	finishedAt: string | null;
}

export interface RunDetail {
	run: RunbookRun;
	targets: RunbookRunTarget[];
}

export interface RunbookRunsQueryParams {
	page?: number;
	pageSize?: number;
	status?: RunbookRunStatus | '';
	runbookId?: number;
	scheduleId?: number;
}

export interface RunbookRunsPagination {
	page: number;
	pageSize: number;
	total: number;
	totalPages: number;
}

export interface RunbookRunsListResponse {
	items: RunbookRun[];
	pagination: RunbookRunsPagination;
}

export interface RunbookSchedule {
	id: number;
	name: string;
	runbookId: number;
	runbookName: string;
	enabled: boolean;
	scheduleType: RunbookScheduleType;
	cronExpr: string | null;
	runAt: string | null;
	timezone: string;
	scopeMode: RunbookScheduleScopeMode;
	scopeType: RunbookExecuteScopeType;
	scopeId: number | null;
	serverIds: number[];
	parameterValues: Record<string, string>;
	overlapPolicy: RunbookOverlapPolicy;
	misfirePolicy: RunbookMisfirePolicy;
	timeoutSeconds: number;
	nextRunAt: string | null;
	lastRunAt: string | null;
	lastStatus: string | null;
	createdBy: number | null;
	updatedBy: number | null;
	createdAt: string;
	updatedAt: string;
}

export interface RunbookScheduleDetail {
	schedule: RunbookSchedule;
	recentRuns: RunbookRun[];
}

export interface RunbookScheduleInput {
	name: string;
	runbookId: number;
	enabled?: boolean;
	scheduleType: RunbookScheduleType;
	cronExpr?: string | null;
	runAt?: string | null;
	timezone: string;
	scopeMode: RunbookScheduleScopeMode;
	scopeType: RunbookExecuteScopeType;
	scopeId?: number | null;
	serverIds?: number[];
	parameterValues?: Record<string, string>;
	overlapPolicy: RunbookOverlapPolicy;
	misfirePolicy: RunbookMisfirePolicy;
	timeoutSeconds: number;
}

export interface RunbookSchedulePreviewTime {
	utc: string;
	local: string;
}

export interface RunbookSchedulePreviewResponse {
	timezone: string;
	nextRuns: RunbookSchedulePreviewTime[];
	effectiveTargetCount?: number;
	effectiveTargets?: string[];
	effectiveScopeType?: string;
	effectiveScopeId?: number | null;
	targetError?: string;
}

export interface RunbookSchedulesListResponse {
	items: RunbookSchedule[];
}
