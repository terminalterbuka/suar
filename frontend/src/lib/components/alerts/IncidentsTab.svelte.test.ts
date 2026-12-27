import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import IncidentsTab from './IncidentsTab.svelte';
import * as forensicsApi from '$lib/api/forensics';

const eventFixtures: forensicsApi.AlertEvent[] = [
	{
		id: 10,
		rule_name: 'CPU High',
		condition: 'cpu_high',
		severity: 'critical',
		server_id: 1,
		server_name: 'web-01',
		summary: 'CPU 97%',
		fired_at: '2026-12-26T08:00:00Z',
		resolved_at: '2026-12-26T08:05:00Z',
		created_at: '2026-12-26T08:00:00Z',
		has_forensics: true,
		forensics_status: 'captured',
		has_postmortem: false
	},
	{
		id: 11,
		rule_name: 'Server Offline',
		condition: 'server_offline',
		severity: 'warning',
		server_id: 2,
		server_name: 'db-01',
		summary: 'SSH unreachable',
		fired_at: '2026-12-26T09:00:00Z',
		resolved_at: null,
		created_at: '2026-12-26T09:00:00Z',
		has_forensics: true,
		forensics_status: 'skipped',
		has_postmortem: true,
		postmortem_status: 'final'
	}
];

describe('IncidentsTab', () => {
	beforeEach(() => {
		vi.restoreAllMocks();
	});

	it('renders incident list with forensics & postmortem badges and updates row badge after modal save', async () => {
		vi.spyOn(forensicsApi, 'listAlertEvents').mockResolvedValue(eventFixtures);
		vi.spyOn(forensicsApi, 'getEventPostmortem').mockResolvedValue({
			event: eventFixtures[0],
			postmortem: null,
			snapshot: null
		});
		vi.spyOn(forensicsApi, 'upsertEventPostmortem').mockResolvedValue({
			id: 1,
			event_id: 10,
			server_id: 1,
			status: 'draft',
			summary: 'Added notes',
			root_cause: '',
			impact: '',
			remediation: '',
			notes: '',
			created_at: '2026-12-26T09:10:00Z',
			updated_at: '2026-12-26T09:10:00Z'
		});
		const onNotice = vi.fn();

		render(IncidentsTab, {
			props: {
				canManageAlerts: true,
				onNotice
			}
		});

		await waitFor(() => {
			expect(screen.getByTestId('incident-forensics-badge-10')).toHaveTextContent('Captured');
			expect(screen.getByTestId('incident-postmortem-badge-10')).toHaveTextContent('None');
			expect(screen.getByTestId('incident-forensics-badge-11')).toHaveTextContent('Skipped');
			expect(screen.getByTestId('incident-postmortem-badge-11')).toHaveTextContent('Final');
		});

		// Open modal and save postmortem -> row badge updates to Draft
		await fireEvent.click(screen.getByTestId('incident-inspect-10'));
		await waitFor(() => {
			expect(screen.getByTestId('incident-postmortem-modal')).toBeTruthy();
		});
		await fireEvent.click(screen.getByTestId('postmortem-save-button'));

		await waitFor(() => {
			expect(screen.getByTestId('incident-postmortem-badge-10')).toHaveTextContent('Draft');
			expect(onNotice).toHaveBeenCalledWith('Saved postmortem for incident #10.');
		});
	});

	it('renders empty state and error retry state', async () => {
		vi.spyOn(forensicsApi, 'listAlertEvents').mockResolvedValue([]);
		const { unmount } = render(IncidentsTab, {
			props: { canManageAlerts: false }
		});
		await waitFor(() => {
			expect(screen.getByTestId('incidents-empty-state')).toHaveTextContent(
				'No recorded firing incidents yet.'
			);
		});
		unmount();

		vi.spyOn(forensicsApi, 'listAlertEvents').mockRejectedValue(new Error('api offline'));
		render(IncidentsTab, {
			props: { canManageAlerts: false }
		});
		await waitFor(() => {
			expect(screen.getByTestId('incidents-tab-error')).toHaveTextContent('api offline');
		});

		const docsLink = screen.getByTestId('incidents-docs-link');
		expect(docsLink).toHaveAttribute(
			'href',
			'https://suar.terminalterbuka.com/docs/incident-operations/'
		);
		expect(docsLink).toHaveAttribute('target', '_blank');
		expect(docsLink).toHaveAttribute('rel', 'noopener noreferrer');
	});
});
