import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { requestJITAccess } from '$lib/api/approvals';
import RequestJITModal from './RequestJITModal.svelte';

vi.mock('$lib/api/approvals', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/approvals')>();
	return {
		...actual,
		requestJITAccess: vi.fn()
	};
});

beforeEach(() => {
	vi.mocked(requestJITAccess).mockReset();
});

describe('RequestJITModal', () => {
	it('validates minimum reason length and max duration before submitting, then displays deep-link on success', async () => {
		vi.mocked(requestJITAccess).mockResolvedValueOnce({
			request: {
				id: 88,
				kind: 'jit_access',
				status: 'pending',
				requester_user_id: 2,
				target_server_ids: [12],
				capabilities: ['sftp_write'],
				reason: 'Deploying hotfix nginx config to prod-db',
				payload_summary: {},
				payload_digest: '',
				requested_duration_minutes: 30,
				pending_expires_at: new Date(Date.now() + 30 * 60_000).toISOString(),
				created_at: new Date().toISOString(),
				updated_at: new Date().toISOString()
			}
		});
		const onCreated = vi.fn();

		render(RequestJITModal, {
			props: {
				open: true,
				serverId: 12,
				serverName: 'prod-db',
				defaultCapability: 'sftp_write',
				maxDurationMinutes: 45,
				onClose: vi.fn(),
				onCreated
			}
		});

		// Exceeding maxDurationMinutes -> validation error
		await fireEvent.input(screen.getByTestId('jit-duration-input'), { target: { value: '90' } });
		await fireEvent.input(screen.getByTestId('jit-reason-input'), {
			target: { value: 'Deploying hotfix nginx config to prod-db' }
		});
		await fireEvent.click(screen.getByTestId('request-jit-submit-btn'));
		expect(screen.getByTestId('request-jit-error')).toHaveTextContent('between 5 and 45 minutes');
		expect(requestJITAccess).not.toHaveBeenCalled();

		// Reason < 10 chars -> validation error
		await fireEvent.input(screen.getByTestId('jit-duration-input'), { target: { value: '30' } });
		await fireEvent.input(screen.getByTestId('jit-reason-input'), { target: { value: 'short' } });
		await fireEvent.click(screen.getByTestId('request-jit-submit-btn'));
		expect(screen.getByTestId('request-jit-error')).toHaveTextContent('between 10 and 500 characters');
		expect(requestJITAccess).not.toHaveBeenCalled();

		// Valid submission
		await fireEvent.input(screen.getByTestId('jit-reason-input'), {
			target: { value: 'Deploying hotfix nginx config to prod-db' }
		});
		await fireEvent.click(screen.getByTestId('request-jit-submit-btn'));

		await waitFor(() => {
			expect(requestJITAccess).toHaveBeenCalledWith({
				server_id: 12,
				capabilities: ['sftp_write'],
				duration_minutes: 30,
				reason: 'Deploying hotfix nginx config to prod-db'
			});
			expect(onCreated).toHaveBeenCalledTimes(1);
		});

		const link = await screen.findByTestId('request-jit-review-link');
		expect(link).toHaveAttribute('href', '/security?tab=approvals&request=88');
	});
});
