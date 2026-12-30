import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import IncidentPostmortemModal from './IncidentPostmortemModal.svelte';
import * as forensicsApi from '$lib/api/forensics';

const sampleEvent: forensicsApi.AlertEvent = {
	id: 21,
	rule_name: 'CPU High',
	condition: 'cpu_high',
	severity: 'critical',
	server_id: 4,
	server_name: 'prod-web-01',
	server_hostname: '10.0.1.4',
	summary: 'CPU at 99%',
	fired_at: '2026-12-26T08:00:00Z',
	resolved_at: '2026-12-26T08:10:00Z',
	created_at: '2026-12-26T08:00:00Z',
	has_forensics: true,
	forensics_status: 'captured',
	has_postmortem: false
};

const truncatedSnapshot: forensicsApi.ForensicSnapshot = {
	id: 301,
	event_id: 21,
	server_id: 4,
	rule_name: 'CPU High',
	severity: 'critical',
	status: 'captured',
	captured_at: '2026-12-26T08:00:03Z',
	duration_ms: 412,
	truncated: true,
	byte_size: 32768,
	summary: 'Captured diagnostic snapshot (truncated to 32 KiB)',
	sections: [
		{ key: 'uptime_load', title: 'Load & Uptime', output: 'load average: 9.20, 8.10, 5.00', truncated: false },
		{ key: 'top_cpu', title: 'Top CPU Processes', output: '101 worker 99.1%', truncated: true }
	],
	created_at: '2026-12-26T08:00:03Z'
};

describe('IncidentPostmortemModal', () => {
	beforeEach(() => {
		vi.restoreAllMocks();
	});

	it('renders snapshot sections with truncation banner, toggles collapsible section, saves postmortem, and exports markdown', async () => {
		vi.spyOn(forensicsApi, 'getEventPostmortem').mockResolvedValue({
			event: sampleEvent,
			postmortem: null,
			snapshot: truncatedSnapshot
		});
		const upsertSpy = vi.spyOn(forensicsApi, 'upsertEventPostmortem').mockResolvedValue({
			id: 88,
			event_id: 21,
			server_id: 4,
			status: 'draft',
			summary: 'Worker spike',
			root_cause: 'Retry storm',
			impact: '10m latency',
			remediation: 'Rate limited',
			notes: 'Checked ps output',
			created_at: '2026-12-26T08:30:00Z',
			updated_at: '2026-12-26T08:30:00Z'
		});
		const exportSpy = vi.spyOn(forensicsApi, 'exportEventPostmortemMarkdown').mockResolvedValue({
			markdown: '# Incident Postmortem — Event #21\n',
			filename: 'suar-incident-21-postmortem.md'
		});
		const downloadSpy = vi
			.spyOn(forensicsApi, 'downloadMarkdownFile')
			.mockImplementation(() => {});
		const onSaved = vi.fn();

		render(IncidentPostmortemModal, {
			props: {
				event: sampleEvent,
				canManageAlerts: true,
				onClose: vi.fn(),
				onSaved
			}
		});

		await waitFor(() => {
			expect(screen.getByTestId('forensics-truncated-banner')).toBeTruthy();
			expect(screen.getByTestId('forensics-section-output-uptime_load')).toHaveTextContent(
				'load average: 9.20'
			);
		});

		// Collapse & re-expand a forensic section
		await fireEvent.click(screen.getByTestId('forensics-section-toggle-uptime_load'));
		expect(screen.queryByTestId('forensics-section-output-uptime_load')).toBeNull();
		await fireEvent.click(screen.getByTestId('forensics-section-toggle-uptime_load'));
		expect(screen.getByTestId('forensics-section-output-uptime_load')).toBeTruthy();

		// Edit and save postmortem
		await fireEvent.input(screen.getByLabelText('Summary'), {
			target: { value: 'Worker spike' }
		});
		await fireEvent.input(screen.getByLabelText('Root Cause'), {
			target: { value: 'Retry storm' }
		});
		await fireEvent.click(screen.getByTestId('postmortem-save-button'));

		await waitFor(() => {
			expect(upsertSpy).toHaveBeenCalledWith(
				21,
				expect.objectContaining({
					status: 'draft',
					summary: 'Worker spike',
					root_cause: 'Retry storm'
				})
			);
			expect(screen.getByTestId('postmortem-save-notice')).toHaveTextContent('Postmortem saved.');
			expect(onSaved).toHaveBeenCalled();
		});

		// Export Markdown
		await fireEvent.click(screen.getByTestId('postmortem-export-button'));
		await waitFor(() => {
			expect(exportSpy).toHaveBeenCalledWith(21);
			expect(downloadSpy).toHaveBeenCalledWith(
				'# Incident Postmortem — Event #21\n',
				'suar-incident-21-postmortem.md'
			);
		});
	});

	it('renders read-only mode without Save button, handles null snapshot, and surfaces export error', async () => {
		vi.spyOn(forensicsApi, 'getEventPostmortem').mockResolvedValue({
			event: sampleEvent,
			postmortem: null,
			snapshot: null
		});
		vi.spyOn(forensicsApi, 'exportEventPostmortemMarkdown').mockRejectedValue(
			new Error('export failed')
		);

		render(IncidentPostmortemModal, {
			props: {
				event: sampleEvent,
				canManageAlerts: false,
				onClose: vi.fn()
			}
		});

		await waitFor(() => {
			expect(screen.getByTestId('forensics-empty-notice')).toBeTruthy();
		});

		// No Save button for read-only callers, but Export stays available
		expect(screen.queryByTestId('postmortem-save-button')).toBeNull();
		expect((screen.getByLabelText('Summary') as HTMLTextAreaElement).disabled).toBe(true);

		await fireEvent.click(screen.getByTestId('postmortem-export-button'));
		await waitFor(() => {
			expect(screen.getByTestId('postmortem-export-error')).toHaveTextContent('export failed');
		});
	});

	it('renders failed snapshot summary cleanly', async () => {
		vi.spyOn(forensicsApi, 'getEventPostmortem').mockResolvedValue({
			event: sampleEvent,
			postmortem: null,
			snapshot: {
				...truncatedSnapshot,
				status: 'failed',
				truncated: false,
				summary: 'Forensic capture timed out after 10s',
				sections: []
			}
		});

		render(IncidentPostmortemModal, {
			props: {
				event: sampleEvent,
				canManageAlerts: true,
				onClose: vi.fn()
			}
		});

		await waitFor(() => {
			expect(screen.getByTestId('forensics-snapshot-status')).toHaveTextContent('Failed');
			expect(screen.getByTestId('forensics-summary-notice')).toHaveTextContent(
				'Forensic capture timed out after 10s'
			);
		});
	});

	it('renders Top processes at trigger when present and hides it when absent', async () => {
		const eventWithProcs: forensicsApi.AlertEvent = {
			...sampleEvent,
			top_processes: [
				{ pid: 4040, user: 'postgres', comm: 'postgres', cpu_pct: 91.5, mem_pct: 33.2 }
			]
		};
		vi.spyOn(forensicsApi, 'getEventPostmortem').mockResolvedValueOnce({
			event: eventWithProcs,
			postmortem: null,
			snapshot: null
		});

		const { unmount } = render(IncidentPostmortemModal, {
			props: {
				event: eventWithProcs,
				canManageAlerts: true,
				onClose: vi.fn()
			}
		});

		await waitFor(() => {
			const panel = screen.getByTestId('incident-modal-top-processes');
			expect(panel).toHaveTextContent('Top processes at trigger');
			expect(panel).toHaveTextContent('postgres');
			expect(panel).toHaveTextContent('4040');
			expect(panel).toHaveTextContent('91.5%');
			expect(panel).toHaveTextContent('33.2%');
		});
		unmount();

		vi.spyOn(forensicsApi, 'getEventPostmortem').mockResolvedValueOnce({
			event: sampleEvent,
			postmortem: null,
			snapshot: null
		});
		render(IncidentPostmortemModal, {
			props: {
				event: sampleEvent,
				canManageAlerts: true,
				onClose: vi.fn()
			}
		});

		await waitFor(() => {
			expect(screen.getByTestId('forensics-empty-notice')).toBeTruthy();
		});
		expect(screen.queryByTestId('incident-modal-top-processes')).toBeNull();
	});

	it('renders hidepid restricted notice and partial qualifier in modal', async () => {
		const restrictedEmpty: forensicsApi.AlertEvent = {
			...sampleEvent,
			top_processes: [],
			top_processes_restricted: true
		};
		vi.spyOn(forensicsApi, 'getEventPostmortem').mockResolvedValueOnce({
			event: restrictedEmpty,
			postmortem: null,
			snapshot: null
		});

		const { unmount } = render(IncidentPostmortemModal, {
			props: {
				event: restrictedEmpty,
				canManageAlerts: true,
				onClose: vi.fn()
			}
		});

		await waitFor(() => {
			const panel = screen.getByTestId('incident-modal-top-processes');
			expect(panel).toHaveTextContent('Top processes unavailable');
			expect(panel).toHaveTextContent('hidepid');
		});
		unmount();

		const restrictedPartial: forensicsApi.AlertEvent = {
			...sampleEvent,
			top_processes: [
				{ pid: 4040, user: 'monitor', comm: 'worker', cpu_pct: 42.0, mem_pct: 14.5 }
			],
			top_processes_restricted: true
		};
		vi.spyOn(forensicsApi, 'getEventPostmortem').mockResolvedValueOnce({
			event: restrictedPartial,
			postmortem: null,
			snapshot: null
		});
		render(IncidentPostmortemModal, {
			props: {
				event: restrictedPartial,
				canManageAlerts: true,
				onClose: vi.fn()
			}
		});

		await waitFor(() => {
			const panel = screen.getByTestId('incident-modal-top-processes');
			expect(panel).toHaveTextContent('(partial — own user only)');
			expect(panel).toHaveTextContent('worker');
		});
	});
});
