import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import AlertChannelModal from './AlertChannelModal.svelte';
import { createAlertChannel, updateAlertChannel } from '$lib/alerts/client';
import type { AlertChannel } from '$lib/alerts/types';
import { ApiError } from '$lib/api/client';

vi.mock('$lib/alerts/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/alerts/client')>();
	return {
		...actual,
		createAlertChannel: vi.fn(),
		updateAlertChannel: vi.fn()
	};
});

beforeEach(() => {
	vi.mocked(createAlertChannel).mockReset();
	vi.mocked(updateAlertChannel).mockReset();
});

describe('AlertChannelModal — ntfy & SMTP', () => {
	it('creates an ntfy channel with bearer auth and validates required fields', async () => {
		vi.mocked(createAlertChannel).mockResolvedValueOnce({
			id: 10,
			name: 'Prod ntfy',
			kind: 'ntfy',
			enabled: true,
			targetHint: 'https://ntfy.example.com/suar-prod',
			hasSecret: true,
			customHeaderName: '',
			ntfy: {
				server_url: 'https://ntfy.example.com',
				topic: 'suar-prod',
				auth_mode: 'bearer',
				has_secret: true
			},
			createdAt: '2026-12-01T00:00:00Z',
			updatedAt: '2026-12-01T00:00:00Z'
		});
		const onSuccess = vi.fn();

		render(AlertChannelModal, {
			props: { modal: { kind: 'create' }, onClose: vi.fn(), onSuccess }
		});

		const dialog = screen.getByTestId('alert-channel-modal');
		await fireEvent.click(within(dialog).getByRole('combobox', { name: 'Channel type' }));
		await fireEvent.click(screen.getByRole('option', { name: 'ntfy' }));

		// Empty name validation
		await fireEvent.click(within(dialog).getByTestId('alert-channel-submit'));
		expect(within(dialog).getByTestId('alert-channel-modal-error')).toHaveTextContent(
			'Channel name is required.'
		);

		await fireEvent.input(within(dialog).getByLabelText('Channel name'), {
			target: { value: 'Prod ntfy' }
		});
		await fireEvent.input(within(dialog).getByLabelText('Server URL'), {
			target: { value: 'ftp://invalid.local' }
		});
		await fireEvent.click(within(dialog).getByTestId('alert-channel-submit'));
		expect(within(dialog).getByTestId('alert-channel-modal-error')).toHaveTextContent(
			'ntfy Server URL must be a valid http:// or https:// URL.'
		);

		await fireEvent.input(within(dialog).getByLabelText('Server URL'), {
			target: { value: 'https://ntfy.example.com' }
		});
		await fireEvent.click(within(dialog).getByTestId('alert-channel-submit'));
		expect(within(dialog).getByTestId('alert-channel-modal-error')).toHaveTextContent(
			'ntfy topic is required.'
		);

		await fireEvent.input(within(dialog).getByLabelText('Topic'), {
			target: { value: 'suar-prod' }
		});

		// Switch to Basic Auth -> requires username
		await fireEvent.click(within(dialog).getByRole('combobox', { name: 'ntfy authentication mode' }));
		await fireEvent.click(screen.getByRole('option', { name: 'Basic Auth' }));
		await fireEvent.click(within(dialog).getByTestId('alert-channel-submit'));
		expect(within(dialog).getByTestId('alert-channel-modal-error')).toHaveTextContent(
			'Username is required for ntfy Basic Auth.'
		);

		// Switch to Bearer Token -> requires token
		await fireEvent.click(within(dialog).getByRole('combobox', { name: 'ntfy authentication mode' }));
		await fireEvent.click(screen.getByRole('option', { name: 'Bearer Token' }));
		await fireEvent.click(within(dialog).getByTestId('alert-channel-submit'));
		expect(within(dialog).getByTestId('alert-channel-modal-error')).toHaveTextContent(
			'Bearer token is required for ntfy Bearer auth.'
		);

		await fireEvent.input(within(dialog).getByLabelText('Bearer token'), {
			target: { value: 'tk_prod_secret' }
		});
		await fireEvent.click(within(dialog).getByTestId('alert-channel-submit'));

		await waitFor(() => {
			expect(vi.mocked(createAlertChannel)).toHaveBeenCalledWith({
				name: 'Prod ntfy',
				kind: 'ntfy',
				enabled: true,
				ntfy: {
					server_url: 'https://ntfy.example.com',
					topic: 'suar-prod',
					auth_mode: 'bearer',
					username: '',
					secret: 'tk_prod_secret',
					clear_secret: false
				}
			});
		});
		expect(onSuccess).toHaveBeenCalledWith('Created channel "Prod ntfy".');
	});

	it('edits an ntfy channel showing saved secret badge, preserving secret when blank, and allowing clear_secret', async () => {
		const existing: AlertChannel = {
			id: 12,
			name: 'Ops ntfy',
			kind: 'ntfy',
			enabled: true,
			targetHint: 'https://ntfy.sh/ops',
			hasSecret: true,
			customHeaderName: '',
			ntfy: {
				server_url: 'https://ntfy.sh',
				topic: 'ops',
				auth_mode: 'bearer',
				has_secret: true
			},
			createdAt: '2026-12-01T00:00:00Z',
			updatedAt: '2026-12-01T00:00:00Z'
		};
		vi.mocked(updateAlertChannel).mockResolvedValueOnce(existing);
		const onSuccess = vi.fn();

		render(AlertChannelModal, {
			props: { modal: { kind: 'edit', channel: existing }, onClose: vi.fn(), onSuccess }
		});

		const dialog = screen.getByTestId('alert-channel-modal');
		expect(within(dialog).getByTestId('ntfy-secret-configured')).toHaveTextContent('Secret saved');

		// Submitting without entering a new secret preserves existing secret
		await fireEvent.click(within(dialog).getByTestId('alert-channel-submit'));
		await waitFor(() => {
			expect(vi.mocked(updateAlertChannel)).toHaveBeenCalledWith(12, {
				name: 'Ops ntfy',
				kind: 'ntfy',
				enabled: true,
				ntfy: {
					server_url: 'https://ntfy.sh',
					topic: 'ops',
					auth_mode: 'bearer',
					username: '',
					secret: '',
					clear_secret: false
				}
			});
		});

		// Checking clear_secret while still bearer blocks submit because bearer requires a secret
		await fireEvent.click(within(dialog).getByTestId('ntfy-clear-secret'));
		await fireEvent.click(within(dialog).getByTestId('alert-channel-submit'));
		expect(within(dialog).getByTestId('alert-channel-modal-error')).toHaveTextContent(
			'Bearer token is required for ntfy Bearer auth.'
		);
	});

	it('creates an SMTP channel with TLS port auto-hinting, recipient parsing, and validation', async () => {
		vi.mocked(createAlertChannel).mockResolvedValueOnce({
			id: 15,
			name: 'Ops Mail',
			kind: 'smtp',
			enabled: true,
			targetHint: 'smtp.example.com:465',
			hasSecret: true,
			customHeaderName: '',
			smtp: {
				host: 'smtp.example.com',
				port: 465,
				tls_mode: 'smtps',
				username: 'mailer@example.com',
				from_address: 'alerts@example.com',
				to_addresses: ['oncall@example.com', 'sre@example.com'],
				subject_prefix: '[Prod]',
				has_password: true
			},
			createdAt: '2026-12-01T00:00:00Z',
			updatedAt: '2026-12-01T00:00:00Z'
		});
		const onSuccess = vi.fn();

		render(AlertChannelModal, {
			props: { modal: { kind: 'create' }, onClose: vi.fn(), onSuccess }
		});

		const dialog = screen.getByTestId('alert-channel-modal');
		await fireEvent.click(within(dialog).getByRole('combobox', { name: 'Channel type' }));
		await fireEvent.click(screen.getByRole('option', { name: 'SMTP' }));

		const portInput = within(dialog).getByLabelText('Port') as HTMLInputElement;
		expect(portInput.value).toBe('587');

		// Switching TLS mode updates default port cleanly
		await fireEvent.click(within(dialog).getByRole('combobox', { name: 'SMTP TLS mode' }));
		await fireEvent.click(screen.getByRole('option', { name: 'SMTPS (Implicit TLS)' }));
		expect(portInput.value).toBe('465');

		await fireEvent.click(within(dialog).getByRole('combobox', { name: 'SMTP TLS mode' }));
		await fireEvent.click(screen.getByRole('option', { name: 'None (Unencrypted)' }));
		expect(portInput.value).toBe('25');

		await fireEvent.click(within(dialog).getByRole('combobox', { name: 'SMTP TLS mode' }));
		await fireEvent.click(screen.getByRole('option', { name: 'SMTPS (Implicit TLS)' }));
		expect(portInput.value).toBe('465');

		await fireEvent.input(within(dialog).getByLabelText('Channel name'), {
			target: { value: 'Ops Mail' }
		});
		// Missing host
		await fireEvent.click(within(dialog).getByTestId('alert-channel-submit'));
		expect(within(dialog).getByTestId('alert-channel-modal-error')).toHaveTextContent(
			'SMTP host is required.'
		);

		await fireEvent.input(within(dialog).getByLabelText('SMTP Host'), {
			target: { value: 'smtp.example.com' }
		});
		// Invalid port
		await fireEvent.input(portInput, { target: { value: '70000' } });
		await fireEvent.click(within(dialog).getByTestId('alert-channel-submit'));
		expect(within(dialog).getByTestId('alert-channel-modal-error')).toHaveTextContent(
			'SMTP port must be a whole number between 1 and 65535.'
		);
		await fireEvent.input(portInput, { target: { value: '465' } });

		// Invalid From
		await fireEvent.input(within(dialog).getByLabelText('From Address'), {
			target: { value: 'not-an-email' }
		});
		await fireEvent.click(within(dialog).getByTestId('alert-channel-submit'));
		expect(within(dialog).getByTestId('alert-channel-modal-error')).toHaveTextContent(
			'A valid From email address is required.'
		);
		await fireEvent.input(within(dialog).getByLabelText('From Address'), {
			target: { value: 'alerts@example.com' }
		});

		// Invalid To
		await fireEvent.input(
			within(dialog).getByLabelText('To Addresses (comma or newline separated)'),
			{ target: { value: 'bad-recipient' } }
		);
		await fireEvent.click(within(dialog).getByTestId('alert-channel-submit'));
		expect(within(dialog).getByTestId('alert-channel-modal-error')).toHaveTextContent(
			'Enter at least one valid recipient email address.'
		);

		await fireEvent.input(
			within(dialog).getByLabelText('To Addresses (comma or newline separated)'),
			{ target: { value: 'oncall@example.com,\nsre@example.com' } }
		);
		await fireEvent.input(within(dialog).getByLabelText('Subject Prefix'), {
			target: { value: '[Prod]' }
		});
		await fireEvent.input(within(dialog).getByLabelText('Username (optional)'), {
			target: { value: 'mailer@example.com' }
		});
		await fireEvent.input(within(dialog).getByLabelText('Password (optional)'), {
			target: { value: 'smtp-secret' }
		});

		await fireEvent.click(within(dialog).getByTestId('alert-channel-submit'));

		await waitFor(() => {
			expect(vi.mocked(createAlertChannel)).toHaveBeenCalledWith({
				name: 'Ops Mail',
				kind: 'smtp',
				enabled: true,
				smtp: {
					host: 'smtp.example.com',
					port: 465,
					tls_mode: 'smtps',
					username: 'mailer@example.com',
					password: 'smtp-secret',
					clear_password: false,
					from_address: 'alerts@example.com',
					to_addresses: ['oncall@example.com', 'sre@example.com'],
					subject_prefix: '[Prod]'
				}
			});
		});
		expect(onSuccess).toHaveBeenCalledWith('Created channel "Ops Mail".');
	});

	it('edits an SMTP channel with saved password indicator, clear_password toggle, and API error handling', async () => {
		const existing: AlertChannel = {
			id: 19,
			name: 'Relay SMTP',
			kind: 'smtp',
			enabled: true,
			targetHint: 'relay.example.com:587',
			hasSecret: true,
			customHeaderName: '',
			smtp: {
				host: 'relay.example.com',
				port: 587,
				tls_mode: 'starttls',
				username: 'relay',
				from_address: 'alerts@example.com',
				to_addresses: ['ops@example.com'],
				subject_prefix: '[Suar]',
				has_password: true
			},
			createdAt: '2026-12-01T00:00:00Z',
			updatedAt: '2026-12-01T00:00:00Z'
		};
		vi.mocked(updateAlertChannel).mockRejectedValueOnce(
			new ApiError(503, 'audit_unavailable', 'Audit unavailable')
		);

		render(AlertChannelModal, {
			props: { modal: { kind: 'edit', channel: existing }, onClose: vi.fn(), onSuccess: vi.fn() }
		});

		const dialog = screen.getByTestId('alert-channel-modal');
		expect(within(dialog).getByTestId('smtp-password-configured')).toHaveTextContent(
			'Password saved'
		);

		await fireEvent.click(within(dialog).getByTestId('smtp-clear-password'));
		await fireEvent.click(within(dialog).getByTestId('alert-channel-submit'));

		await waitFor(() => {
			expect(vi.mocked(updateAlertChannel)).toHaveBeenCalledWith(
				19,
				expect.objectContaining({
					smtp: expect.objectContaining({
						password: '',
						clear_password: true
					})
				})
			);
		});
		expect(within(dialog).getByTestId('alert-channel-modal-error')).toHaveTextContent(
			'Audit logging is temporarily unavailable. Please try again shortly.'
		);
	});
});
