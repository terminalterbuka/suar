// WebSocket live-follow client and bounded line buffer for remote server logs.

import { API_BASE } from '$lib/api/client';
import { buildLogQuery } from './client';
import type {
	LogLine,
	LogSnapshotParams,
	LogStreamEndFrame,
	LogStreamErrorFrame,
	LogStreamFrame,
	LogStreamReadyFrame,
	LogStreamStopMessage
} from './types';

export const DEFAULT_MAX_LOG_LINES = 2000;
const WS_READY_STATE_OPEN = 1;

export interface LogStreamCloseInfo {
	code: number;
	reason: string;
	wasConnecting: boolean;
	fallbackMessage?: string;
}

export interface LogStreamCallbacks {
	onReady?: (frame: LogStreamReadyFrame) => void;
	onLines?: (lines: LogLine[]) => void;
	onError?: (frame: LogStreamErrorFrame) => void;
	onEnd?: (frame: LogStreamEndFrame) => void;
	onClose?: (info: LogStreamCloseInfo) => void;
}

export interface LogStreamOptions extends LogStreamCallbacks {
	/** WebSocket constructor; injectable for unit and component tests. */
	webSocketFactory?: (url: string) => WebSocket;
}

export interface LogStreamHandle {
	readonly url: string;
	stop: () => void;
}

function normalizeLogLine(value: unknown): LogLine | null {
	if (value === null || typeof value !== 'object') return null;
	const candidate = value as Record<string, unknown>;
	if (typeof candidate.text !== 'string') return null;
	const line: LogLine = {
		stream: typeof candidate.stream === 'string' && candidate.stream ? candidate.stream : 'stdout',
		text: candidate.text
	};
	if (typeof candidate.timestamp === 'string' && candidate.timestamp) {
		line.timestamp = candidate.timestamp;
	}
	return line;
}

/**
 * Decodes one server JSON frame from the log stream WebSocket.
 * Malformed payloads or unknown frame types return null so forward-compatible
 * extensions never crash the viewer.
 */
export function decodeLogStreamFrame(raw: string): LogStreamFrame | null {
	if (!raw) return null;
	let parsed: unknown;
	try {
		parsed = JSON.parse(raw);
	} catch {
		return null;
	}
	if (parsed === null || typeof parsed !== 'object') return null;
	const obj = parsed as Record<string, unknown>;

	switch (obj.type) {
		case 'ready': {
			if (typeof obj.source !== 'string' || typeof obj.target !== 'string') return null;
			const frame: LogStreamReadyFrame = {
				type: 'ready',
				source: obj.source,
				target: obj.target
			};
			if (typeof obj.correlationId === 'string') {
				frame.correlationId = obj.correlationId;
			}
			return frame;
		}
		case 'lines': {
			if (!Array.isArray(obj.lines)) return null;
			const lines: LogLine[] = [];
			for (const entry of obj.lines) {
				const normalized = normalizeLogLine(entry);
				if (normalized) lines.push(normalized);
			}
			return { type: 'lines', lines };
		}
		case 'line': {
			const normalized = normalizeLogLine(obj.line);
			if (!normalized) return null;
			return { type: 'line', line: normalized };
		}
		case 'error': {
			if (typeof obj.code !== 'string' || typeof obj.message !== 'string') return null;
			return { type: 'error', code: obj.code, message: obj.message };
		}
		case 'end': {
			if (typeof obj.reason !== 'string') return null;
			return { type: 'end', reason: obj.reason };
		}
		default:
			return null;
	}
}

/**
 * Appends incoming log lines while keeping the in-memory buffer capped at
 * `maxLines`, tracking how many older lines were trimmed.
 */
export function appendBoundedLines(
	existing: LogLine[],
	incoming: LogLine[],
	droppedSoFar: number,
	maxLines = DEFAULT_MAX_LOG_LINES
): { lines: LogLine[]; droppedCount: number } {
	if (incoming.length === 0 && existing.length <= maxLines) {
		return { lines: existing, droppedCount: droppedSoFar };
	}
	const combined = existing.length === 0 ? incoming : [...existing, ...incoming];
	if (maxLines <= 0) {
		return { lines: [], droppedCount: droppedSoFar + combined.length };
	}
	if (combined.length <= maxLines) {
		return { lines: combined, droppedCount: droppedSoFar };
	}
	const overflow = combined.length - maxLines;
	return {
		lines: combined.slice(overflow),
		droppedCount: droppedSoFar + overflow
	};
}

/** Builds the WebSocket URL for streaming logs from the current origin. */
export function logStreamUrl(serverId: number, params: LogSnapshotParams): string {
	const secure = globalThis.location?.protocol === 'https:';
	const scheme = secure ? 'wss' : 'ws';
	const host = globalThis.location?.host ?? 'localhost';
	const query = buildLogQuery(params);
	return `${scheme}://${host}${API_BASE}/servers/${encodeURIComponent(serverId)}/logs/stream?${query}`;
}

function closeFallbackMessage(code: number, wasConnecting: boolean): string | undefined {
	if (code === 1006) {
		return wasConnecting
			? 'Unable to open live log stream. The target may be unreachable, at its concurrent session limit, or blocked by origin or reverse-proxy WebSocket policy.'
			: 'Live log stream disconnected unexpectedly. Check network reachability, session limits, or reverse-proxy WebSocket timeouts.';
	}
	if (code !== 1000 && code !== 1001) {
		return 'The live log stream closed unexpectedly.';
	}
	return undefined;
}

/**
 * Opens a WebSocket log follow session, dispatching decoded frames to hooks
 * and ensuring `stop()` sends `{ type: 'stop' }` and cleans up listeners.
 */
export function createLogStream(
	serverId: number,
	params: LogSnapshotParams,
	options: LogStreamOptions
): LogStreamHandle {
	const url = logStreamUrl(serverId, params);
	const factory = options.webSocketFactory ?? ((u: string) => new WebSocket(u));
	const ws = factory(url);

	let opened = false;
	let stopped = false;

	const onOpen = (): void => {
		if (stopped) return;
		opened = true;
	};

	const onMessage = (event: Event): void => {
		if (stopped) return;
		const data = (event as MessageEvent).data;
		if (typeof data !== 'string') return;
		const frame = decodeLogStreamFrame(data);
		if (!frame) return;

		switch (frame.type) {
			case 'ready':
				options.onReady?.(frame);
				break;
			case 'lines':
				if (frame.lines.length > 0) {
					options.onLines?.(frame.lines);
				}
				break;
			case 'line':
				options.onLines?.([frame.line]);
				break;
			case 'error':
				options.onError?.(frame);
				break;
			case 'end':
				options.onEnd?.(frame);
				break;
		}
	};

	const onClose = (event: Event): void => {
		detachListeners();
		if (stopped) return;
		const closeEvent = event as CloseEvent;
		const code = typeof closeEvent.code === 'number' ? closeEvent.code : 1006;
		const reason = typeof closeEvent.reason === 'string' ? closeEvent.reason : '';
		const wasConnecting = !opened;
		options.onClose?.({
			code,
			reason,
			wasConnecting,
			fallbackMessage: closeFallbackMessage(code, wasConnecting)
		});
	};

	const onError = (): void => {
		// Browsers always follow a WebSocket error with a close event without exposing raw details.
	};

	function detachListeners(): void {
		ws.removeEventListener('open', onOpen);
		ws.removeEventListener('message', onMessage);
		ws.removeEventListener('close', onClose);
		ws.removeEventListener('error', onError);
	}

	ws.addEventListener('open', onOpen);
	ws.addEventListener('message', onMessage);
	ws.addEventListener('close', onClose);
	ws.addEventListener('error', onError);

	return {
		url,
		stop: (): void => {
			if (stopped) return;
			stopped = true;
			detachListeners();
			try {
				if (ws.readyState === WS_READY_STATE_OPEN) {
					const payload: LogStreamStopMessage = { type: 'stop' };
					ws.send(JSON.stringify(payload));
				}
			} catch {
				// Ignore send failures if socket closed concurrently.
			}
			try {
				ws.close(1000, 'client_stop');
			} catch {
				// Ignore close failures on already-closed sockets.
			}
		}
	};
}
