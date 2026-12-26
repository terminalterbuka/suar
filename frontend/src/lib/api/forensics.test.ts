import { describe, expect, it, vi } from 'vitest';
import { ApiError } from './client';
import {
	exportEventPostmortemMarkdown,
	extractMarkdownFilename,
	formatByteSize,
	formatForensicsApiError,
	formatIncidentDuration,
	getEventForensics,
	getEventPostmortem,
	listAlertEvents,
	upsertEventPostmortem,
	type AlertEvent,
	type ForensicSnapshot,
	type IncidentPostmortem
} from './forensics';

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json' }
	});
}

const sampleEvent: AlertEvent = {
	id: 12,
	rule_id: 3,
	rule_name: 'High CPU',
	condition: 'cpu_high',
	severity: 'critical',
	server_id: 7,
	server_name: 'api-01',
	server_hostname: '10.0.0.7',
	summary: 'CPU 98%',
	fired_at: '2026-12-26T08:00:00Z',
	resolved_at: '2026-12-26T08:15:30Z',
	created_at: '2026-12-26T08:00:00Z',
	has_forensics: true,
	forensics_status: 'captured',
	has_postmortem: true,
	postmortem_status: 'final'
};

const sampleSnapshot: ForensicSnapshot = {
	id: 99,
	event_id: 12,
	server_id: 7,
	rule_name: 'High CPU',
	severity: 'critical',
	status: 'captured',
	captured_at: '2026-12-26T08:00:02Z',
	duration_ms: 350,
	truncated: false,
	byte_size: 2048,
	summary: 'Captured diagnostic snapshot',
	sections: [{ key: 'uptime_load', title: 'Load & Uptime', output: 'load 5.0', truncated: false }],
	created_at: '2026-12-26T08:00:02Z'
};

const samplePostmortem: IncidentPostmortem = {
	id: 55,
	event_id: 12,
	server_id: 7,
	status: 'final',
	summary: 'Runaway worker',
	root_cause: 'Missing backoff',
	impact: '15m spike',
	remediation: 'Patched',
	notes: 'Done',
	created_at: '2026-12-26T08:20:00Z',
	updated_at: '2026-12-26T08:25:00Z'
};

describe('forensics API client', () => {
	it('covers listAlertEvents with/without params, getEventForensics, getEventPostmortem, and upsertEventPostmortem', async () => {
		const fetchList = vi.fn().mockResolvedValue(jsonResponse({ events: [sampleEvent] }));
		const events = await listAlertEvents({ limit: 25, serverId: 7 }, undefined, fetchList);
		expect(events).toHaveLength(1);
		expect(fetchList).toHaveBeenCalledWith(
			'/api/v1/alerts/events?limit=25&serverId=7',
			expect.anything()
		);

		const fetchDefault = vi.fn().mockResolvedValue(jsonResponse({ events: [] }));
		await listAlertEvents({}, undefined, fetchDefault);
		expect(fetchDefault).toHaveBeenCalledWith('/api/v1/alerts/events', expect.anything());

		const fetchSnap = vi.fn().mockResolvedValue(jsonResponse({ snapshot: sampleSnapshot }));
		const snap = await getEventForensics(12, undefined, fetchSnap);
		expect(snap?.id).toBe(99);
		expect(fetchSnap).toHaveBeenCalledWith('/api/v1/alerts/events/12/forensics', expect.anything());

		const fetchDetail = vi.fn().mockResolvedValue(
			jsonResponse({ event: sampleEvent, postmortem: samplePostmortem, snapshot: sampleSnapshot })
		);
		const detail = await getEventPostmortem(12, undefined, fetchDetail);
		expect(detail.postmortem?.status).toBe('final');

		const fetchUpsert = vi.fn().mockResolvedValue(jsonResponse({ postmortem: samplePostmortem }));
		const saved = await upsertEventPostmortem(
			12,
			{
				status: 'final',
				summary: 'Runaway worker',
				root_cause: 'Missing backoff',
				impact: '15m spike',
				remediation: 'Patched',
				notes: 'Done'
			},
			undefined,
			fetchUpsert
		);
		expect(saved.id).toBe(55);
		expect(fetchUpsert).toHaveBeenCalledWith(
			'/api/v1/alerts/events/12/postmortem',
			expect.objectContaining({ method: 'PUT' })
		);
	});

	it('exports Markdown with Content-Disposition filename extraction and handles errors', async () => {
		const fetchExport = vi.fn().mockResolvedValue(
			new Response('# Incident Postmortem — Event #12\n', {
				status: 200,
				headers: {
					'Content-Type': 'text/markdown; charset=utf-8',
					'Content-Disposition': 'attachment; filename="suar-incident-12-postmortem.md"'
				}
			})
		);
		const res = await exportEventPostmortemMarkdown(12, undefined, fetchExport);
		expect(res.filename).toBe('suar-incident-12-postmortem.md');
		expect(res.markdown).toContain('Event #12');

		expect(extractMarkdownFilename(null, 42)).toBe('suar-incident-42-postmortem.md');
		expect(extractMarkdownFilename('attachment', 42)).toBe('suar-incident-42-postmortem.md');

		const fetchErr = vi
			.fn()
			.mockResolvedValue(jsonResponse({ error: { code: 'not_found', message: 'missing' } }, 404));
		await expect(exportEventPostmortemMarkdown(99, undefined, fetchErr)).rejects.toThrow(ApiError);
	});
});

describe('forensics formatting helpers', () => {
	it('formats byte sizes, incident durations, and API errors', () => {
		expect(formatByteSize(null)).toBe('0 B');
		expect(formatByteSize(0)).toBe('0 B');
		expect(formatByteSize(512)).toBe('512 B');
		expect(formatByteSize(12698)).toBe('12.4 KiB');

		expect(formatIncidentDuration('2026-12-26T08:00:00Z', null)).toBe('Ongoing');
		expect(formatIncidentDuration('2026-12-26T08:00:00Z', '2026-12-26T08:00:45Z')).toBe('45s');
		expect(formatIncidentDuration('2026-12-26T08:00:00Z', '2026-12-26T08:15:30Z')).toBe('15m 30s');
		expect(formatIncidentDuration('2026-12-26T08:00:00Z', '2026-12-26T10:05:00Z')).toBe('2h 5m');
		expect(formatIncidentDuration('bad', '2026-12-26T10:05:00Z')).toBe('—');

		expect(
			formatForensicsApiError(new ApiError(503, 'audit_unavailable', 'audit down'), 'fallback')
		).toContain('Audit logging is temporarily unavailable');
		expect(
			formatForensicsApiError(new ApiError(400, 'invalid_request', 'bad input'), 'fallback')
		).toBe('bad input');
		expect(formatForensicsApiError(new Error('boom'), 'fallback')).toBe('boom');
		expect(formatForensicsApiError(null, 'fallback')).toBe('fallback');
	});
});
