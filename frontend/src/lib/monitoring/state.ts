// Pure reducers for monitoring state. Keeping the atomic pair replacement in
// one function makes the retention contract directly testable.

import type { ApiError, ServerMonitoringResponse, ServerOverviewResponse } from '$lib/api/client';
import type { MonitoringAttempt, MonitoringData, MonitoringReason } from './types';

export interface MonitoringState {
	data: MonitoringData | null;
	attempt: MonitoringAttempt;
}

export function monitoringStateAfterSuccess(
	_data: MonitoringData | null,
	overview: ServerOverviewResponse,
	monitoring: ServerMonitoringResponse,
	reason: MonitoringReason
): MonitoringState {
	return {
		data: { overview, monitoring, loadedBy: reason },
		attempt: { status: 'idle', reason, error: null }
	};
}

export function monitoringStateAfterFailure(
	data: MonitoringData | null,
	reason: MonitoringReason,
	error: ApiError
): MonitoringState {
	return {
		data,
		attempt: { status: 'error', reason, error }
	};
}
