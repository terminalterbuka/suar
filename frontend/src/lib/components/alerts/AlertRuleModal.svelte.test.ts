import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createAlertRule } from '$lib/alerts/client';
import AlertRuleModal from './AlertRuleModal.svelte';

vi.mock('$lib/alerts/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/alerts/client')>();
	return {
		...actual,
		createAlertRule: vi.fn(),
		updateAlertRule: vi.fn()
	};
});

describe('AlertRuleModal network conditions', () => {
	afterEach(() => {
		vi.clearAllMocks();
	});

	it('exposes all 25 conditions, treats auth anomaly as binary and failed spike as numeric (default 50)', async () => {
		vi.mocked(createAlertRule).mockResolvedValue({
			id: 10,
			name: 'Port drift watch',
			enabled: true,
			severity: 'warning',
			condition: 'public_port_drift',
			threshold: null,
			consecutiveSamples: 2,
			cooldownMinutes: 15,
			notifyOnResolve: true,
			scopeType: 'all',
			scopeId: null,
			scopeName: '',
			channelIds: [],
			channels: [],
			createdAt: '2026-12-25T10:00:00Z',
			updatedAt: '2026-12-25T10:00:00Z'
		});

		const onSuccess = vi.fn();
		render(AlertRuleModal, {
			props: {
				modal: { kind: 'create' },
				channels: [],
				onClose: vi.fn(),
				onSuccess
			}
		});

		const condCombo = screen.getByRole('combobox', { name: 'Condition' });
		await fireEvent.click(condCombo);
		const options = await screen.findAllByRole('option');
		expect(options).toHaveLength(25);

		// Select server_auth_failed_spike -> numeric threshold shown with default 50 failed/h
		await fireEvent.click(screen.getByRole('option', { name: 'Server SSH Failed Login Spike (failed/h)' }));
		const spikeThreshold = screen.getByLabelText('Threshold (failed/h)') as HTMLInputElement;
		expect(spikeThreshold).toBeInTheDocument();
		expect(spikeThreshold.value).toBe('50');
		expect(screen.getByTestId('alert-rule-condition-hint')).toHaveTextContent('default 50/h');

		// Select server_auth_anomaly -> binary rule (threshold hidden)
		await fireEvent.click(condCombo);
		await fireEvent.click(screen.getByRole('option', { name: 'Server Auth / Login Anomaly' }));
		expect(screen.queryByLabelText(/Threshold/)).not.toBeInTheDocument();
		expect(screen.getByTestId('alert-rule-condition-hint')).toHaveTextContent('new untrusted IP');

		// Select server_security_drift -> threshold hidden & hint shown
		await fireEvent.click(condCombo);
		await fireEvent.click(screen.getByRole('option', { name: 'Server Security Drift' }));
		expect(screen.queryByLabelText(/Threshold/)).not.toBeInTheDocument();
		expect(screen.getByTestId('alert-rule-condition-hint')).toHaveTextContent('accepted baseline');

		// Select server_persistence_changed -> threshold hidden & hint shown
		await fireEvent.click(condCombo);
		await fireEvent.click(screen.getByRole('option', { name: 'Server Persistence Watch Changed' }));
		expect(screen.queryByLabelText(/Threshold/)).not.toBeInTheDocument();
		expect(screen.getByTestId('alert-rule-condition-hint')).toHaveTextContent('ld.so.preload');

		// Select server_security_posture_low -> threshold hidden & hint shown
		await fireEvent.click(condCombo);
		await fireEvent.click(screen.getByRole('option', { name: 'Server Security Posture Low' }));
		expect(screen.queryByLabelText(/Threshold/)).not.toBeInTheDocument();
		expect(screen.getByTestId('alert-rule-condition-hint')).toHaveTextContent('grade D or F');

		// Select server_security_patches_overdue -> threshold hidden & hint shown
		await fireEvent.click(condCombo);
		await fireEvent.click(screen.getByRole('option', { name: 'Security Patches / Reboot Overdue' }));
		expect(screen.queryByLabelText(/Threshold/)).not.toBeInTheDocument();
		expect(screen.getByTestId('alert-rule-condition-hint')).toHaveTextContent('7 or more days');

		// Select probe_security_drift -> threshold hidden & hint shown
		await fireEvent.click(condCombo);
		await fireEvent.click(screen.getByRole('option', { name: 'Probe Security Drift' }));
		expect(screen.queryByLabelText(/Threshold/)).not.toBeInTheDocument();
		expect(screen.getByTestId('alert-rule-condition-hint')).toHaveTextContent('baseline');

		// Select probe_tls_weak -> threshold hidden & hint shown
		await fireEvent.click(condCombo);
		await fireEvent.click(screen.getByRole('option', { name: 'Probe Weak TLS / Grade' }));
		expect(screen.queryByLabelText(/Threshold/)).not.toBeInTheDocument();
		expect(screen.getByTestId('alert-rule-condition-hint')).toHaveTextContent('TLS 1.0/1.1');

		// Select firewall_inactive -> threshold hidden & hint shown
		await fireEvent.click(condCombo);
		await fireEvent.click(screen.getByRole('option', { name: 'Host Firewall Inactive' }));
		expect(screen.queryByLabelText(/Threshold/)).not.toBeInTheDocument();
		expect(screen.getByTestId('alert-rule-condition-hint')).toHaveTextContent('inactive');

		// Switch to public_port_drift -> threshold stays hidden & submits threshold: null
		await fireEvent.click(condCombo);
		await fireEvent.click(screen.getByRole('option', { name: 'New Public Port Exposed' }));
		expect(screen.queryByLabelText(/Threshold/)).not.toBeInTheDocument();
		expect(screen.getByTestId('alert-rule-condition-hint')).toHaveTextContent('baseline');

		await fireEvent.input(screen.getByLabelText('Rule name'), { target: { value: 'Port drift watch' } });
		await fireEvent.click(screen.getByRole('button', { name: /Create rule/i }));

		await waitFor(() => {
			expect(createAlertRule).toHaveBeenCalledWith(
				expect.objectContaining({
					name: 'Port drift watch',
					condition: 'public_port_drift',
					threshold: null
				})
			);
		});
		expect(onSuccess).toHaveBeenCalledTimes(1);
	});
});
