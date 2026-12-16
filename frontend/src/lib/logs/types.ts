// Shared wire types for the Suar log inspection REST and WebSocket endpoints.

export type LogSource = 'journald' | 'docker' | 'podman' | 'file';

export type LogUnavailableReason =
	| ''
	| 'not_installed'
	| 'not_running'
	| 'permission_denied'
	| 'unavailable';

export interface LogTarget {
	id: string;
	name: string;
	state: string;
	status: string;
	detail: string;
}

export interface LogTargetsResponse {
	source: LogSource;
	available: boolean;
	unavailableReason: LogUnavailableReason;
	message: string;
	targets: LogTarget[];
	truncated: boolean;
}

export interface LogLine {
	timestamp?: string;
	stream: 'stdout' | 'stderr' | string;
	text: string;
}

export type LogSincePreset = '15m' | '1h' | '6h' | '24h' | '7d' | '14d' | '30d';

export interface LogArchive {
	name: string;
	sizeBytes: number;
	modifiedAt: string;
	isGzip: boolean;
	isActive: boolean;
}

export interface LogArchivesResponse {
	target: string;
	available: boolean;
	unavailableReason: LogUnavailableReason;
	message: string;
	archives: LogArchive[];
	truncated: boolean;
}

export type LogPriority =
	| 'emerg'
	| 'alert'
	| 'crit'
	| 'err'
	| 'warning'
	| 'notice'
	| 'info'
	| 'debug';

export interface LogSnapshotParams {
	source: LogSource;
	target?: string;
	lines?: number;
	since?: LogSincePreset | string;
	until?: string;
	priority?: LogPriority;
	archive?: string;
	filter?: string;
}

export interface LogSnapshotResponse {
	source: LogSource;
	target: string;
	archive?: string;
	available: boolean;
	unavailableReason: LogUnavailableReason;
	message: string;
	lines: LogLine[];
	truncated: boolean;
	fetchedAt: string;
}

export interface LogStreamReadyFrame {
	type: 'ready';
	source: string;
	target: string;
	correlationId?: string;
}

export interface LogStreamLinesFrame {
	type: 'lines';
	lines: LogLine[];
}

export interface LogStreamLineFrame {
	type: 'line';
	line: LogLine;
}

export interface LogStreamErrorFrame {
	type: 'error';
	code: string;
	message: string;
}

export interface LogStreamEndFrame {
	type: 'end';
	reason: string;
}

export type LogStreamFrame =
	| LogStreamReadyFrame
	| LogStreamLinesFrame
	| LogStreamLineFrame
	| LogStreamErrorFrame
	| LogStreamEndFrame;

export interface LogStreamStopMessage {
	type: 'stop';
}
