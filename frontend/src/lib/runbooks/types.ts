export type RunbookInterpreter = 'sh' | 'bash';

export type RunbookDefaultScopeType = 'all' | 'group' | 'tag' | 'server';

export type RunbookExecuteScopeType = RunbookDefaultScopeType | 'custom';

export type RunbookRunStatus = 'running' | 'completed' | 'partial_failed' | 'failed' | 'canceled';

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
