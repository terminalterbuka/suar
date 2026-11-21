// Presentation state for the monitoring domain. Transport DTOs stay in
// $lib/fleet/types; these types only describe route/component coordination.

import type { ApiError, ServerMonitoringResponse, ServerOverviewResponse } from '$lib/api/client';

export type MonitoringReason = 'initial' | 'retry' | 'scheduled';

export interface MonitoringData {
	overview: ServerOverviewResponse;
	monitoring: ServerMonitoringResponse;
	loadedBy: MonitoringReason;
}

export interface MonitoringAttempt {
	status: 'idle' | 'loading' | 'error';
	reason: MonitoringReason | null;
	error: ApiError | null;
}

export interface MonitoringLoadResult {
	ok: boolean;
	error: ApiError | null;
}

export interface RefreshResult {
	ok: boolean;
	joinedExisting: boolean;
	error: ApiError | null;
}
