import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import AlertsPage from './+page.svelte';
import {
	acknowledgeAlertIncident,
	createAlertChannel,
	createAlertRule,
	deleteAlertChannel,
	deleteAlertRule,
	getAlertOverview,
	listAlertChannels,
	listAlertDeliveries,
	listAlertRules,
	testAlertChannel,
	updateAlertChannel,
	updateAlertRule
} from '$lib/alerts/client';
import type {
	AlertChannel,
	AlertDeliveriesResponse,
	AlertDelivery,
	AlertIncident,
	AlertOverviewResponse,
	AlertRule
} from '$lib/alerts/types';
import { listGroups, listServers, listTags } from '$lib/api/client';
import { listAlertRoutingRules } from '$lib/api/alertRouting';

const mocks = vi.hoisted(() => ({
	user: {
		id: 1,
		username: 'admin',
		role: 'admin' as 'admin' | 'operator' | 'viewer',
		createdAt: '2026-01-01T00:00:00Z',
		permissions: ['servers.read', 'alerts.read', 'alerts.manage', 'audit.read'],
		accessScope: undefined as 'all' | 'restricted' | undefined,
		allowedGroups: undefined as Array<{ id: number; name: string }> | undefined,
		allowedTags: undefined as Array<{ id: number; name: string }> | undefined
	}
}));

vi.mock('$app/navigation', () => ({ goto: vi.fn() }));
vi.mock('$app/state', () => ({
	page: {
		get data() {
			return { user: mocks.user };
		}
	}
}));
vi.mock('$lib/alerts/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/alerts/client')>();
	return {
		...actual,
		getAlertOverview: vi.fn(),
		listAlertDeliveries: vi.fn(),
		acknowledgeAlertIncident: vi.fn(),
		listAlertChannels: vi.fn(),
		createAlertChannel: vi.fn(),
		updateAlertChannel: vi.fn(),
		deleteAlertChannel: vi.fn(),
		testAlertChannel: vi.fn(),
		listAlertRules: vi.fn(),
		createAlertRule: vi.fn(),
		updateAlertRule: vi.fn(),
		deleteAlertRule: vi.fn()
	};
});
vi.mock('$lib/api/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/client')>();
	return {
		...actual,
		listGroups: vi.fn(),
		listTags: vi.fn(),
		listServers: vi.fn()
	};
});
vi.mock('$lib/api/alertRouting', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/alertRouting')>();
	return {
		...actual,
		listAlertRoutingRules: vi.fn()
	};
});

const sampleIncidents: AlertIncident[] = [
	{
		ruleId: 10,
		ruleName: 'High CPU',
		severity: 'critical',
		condition: 'cpu_high',
		threshold: 90,
		serverId: 42,
		serverName: 'prod-api-01',
		status: 'firing',
		breachCount: 3,
		lastValue: 95.4,
		summary: 'CPU usage at 95.4% (threshold 90%)',
		firedAt: '2026-12-10T10:00:00Z',
		lastNotifiedAt: '2026-12-10T10:05:00Z',
		acknowledgedAt: null,
		acknowledgedBy: null,
		acknowledgedByUsername: null,
		updatedAt: '2026-12-10T10:05:00Z'
	}
];

const sampleOverview: AlertOverviewResponse = {
	summary: {
		firingCount: 1,
		acknowledgedCount: 0,
		enabledRules: 2,
		totalRules: 2,
		enabledChannels: 2,
		totalChannels: 2,
		deliveries24h: 14,
		failed24h: 1
	},
	firing: sampleIncidents
};

const sampleDeliveries: AlertDelivery[] = [
	{
		id: 501,
		ruleId: 10,
		ruleName: 'High CPU',
		serverId: 42,
		serverName: 'prod-api-01',
		channelId: 1,
		channelName: 'Ops Telegram',
		channelKind: 'telegram',
		eventType: 'firing',
		severity: 'critical',
		summary: 'CPU usage at 95.4%',
		deliveryStatus: 'sent',
		httpStatus: 200,
		errorMessage: '',
		createdAt: '2026-12-10T10:05:00Z'
	},
	{
		id: 502,
		ruleId: 11,
		ruleName: 'Host Offline',
		serverId: 43,
		serverName: 'db-01',
		channelId: 2,
		channelName: 'Pager Webhook',
		channelKind: 'webhook',
		eventType: 'firing',
		severity: 'critical',
		summary: 'Server unreachable',
		deliveryStatus: 'failed',
		httpStatus: 502,
		errorMessage: 'upstream timeout',
		createdAt: '2026-12-10T09:50:00Z'
	}
];

const sampleDeliveriesResponse: AlertDeliveriesResponse = {
	items: sampleDeliveries,
	pagination: {
		page: 1,
		pageSize: 20,
		total: 25,
		totalPages: 2
	}
};

const sampleChannels: AlertChannel[] = [
	{
		id: 1,
		name: 'Ops Telegram',
		kind: 'telegram',
		enabled: true,
		targetHint: 'chat -1001234',
		hasSecret: true,
		customHeaderName: '',
		createdAt: '2026-12-01T00:00:00Z',
		updatedAt: '2026-12-01T00:00:00Z'
	},
	{
		id: 2,
		name: 'Pager Webhook',
		kind: 'webhook',
		enabled: true,
		targetHint: 'https://hooks.example.com/...',
		hasSecret: true,
		customHeaderName: 'X-Auth-Token',
		createdAt: '2026-12-02T00:00:00Z',
		updatedAt: '2026-12-02T00:00:00Z'
	}
];

const sampleRules: AlertRule[] = [
	{
		id: 10,
		name: 'High CPU',
		enabled: true,
		severity: 'critical',
		condition: 'cpu_high',
		threshold: 90,
		consecutiveSamples: 2,
		cooldownMinutes: 15,
		notifyOnResolve: true,
		scopeType: 'all',
		scopeId: null,
		scopeName: '',
		channelIds: [1],
		channels: [{ id: 1, name: 'Ops Telegram', kind: 'telegram', enabled: true }],
		createdAt: '2026-12-01T00:00:00Z',
		updatedAt: '2026-12-01T00:00:00Z'
	},
	{
		id: 11,
		name: 'Host Offline',
		enabled: true,
		severity: 'warning',
		condition: 'server_offline',
		threshold: null,
		consecutiveSamples: 1,
		cooldownMinutes: 30,
		notifyOnResolve: true,
		scopeType: 'group',
		scopeId: 7,
		scopeName: 'Production',
		channelIds: [2],
		channels: [{ id: 2, name: 'Pager Webhook', kind: 'webhook', enabled: true }],
		createdAt: '2026-12-02T00:00:00Z',
		updatedAt: '2026-12-02T00:00:00Z'
	}
];

beforeEach(() => {
	mocks.user = {
		id: 1,
		username: 'admin',
		role: 'admin',
		createdAt: '2026-01-01T00:00:00Z',
		permissions: ['servers.read', 'alerts.read', 'alerts.manage', 'audit.read'],
		accessScope: undefined,
		allowedGroups: undefined,
		allowedTags: undefined
	};
	vi.mocked(getAlertOverview).mockReset().mockResolvedValue(sampleOverview);
	vi.mocked(listAlertDeliveries).mockReset().mockResolvedValue(sampleDeliveriesResponse);
	vi.mocked(listAlertRules).mockReset().mockResolvedValue(sampleRules);
	vi.mocked(listAlertChannels).mockReset().mockResolvedValue(sampleChannels);
	vi.mocked(acknowledgeAlertIncident).mockReset();
	vi.mocked(createAlertChannel).mockReset();
	vi.mocked(updateAlertChannel).mockReset();
	vi.mocked(deleteAlertChannel).mockReset().mockResolvedValue(undefined);
	vi.mocked(testAlertChannel).mockReset();
	vi.mocked(createAlertRule).mockReset();
	vi.mocked(updateAlertRule).mockReset();
	vi.mocked(deleteAlertRule).mockReset().mockResolvedValue(undefined);
	vi.mocked(listGroups).mockReset().mockResolvedValue([
		{ id: 7, name: 'Production', description: null, createdAt: '', updatedAt: '' }
	]);
	vi.mocked(listTags).mockReset().mockResolvedValue([
		{ id: 3, name: 'web', createdAt: '' }
	]);
	vi.mocked(listServers).mockReset().mockResolvedValue([]);
	vi.mocked(listAlertRoutingRules).mockReset().mockResolvedValue([]);
});

describe('alerts page', () => {
	it('renders access denied without calling alert APIs when alerts.read is missing', () => {
		mocks.user = {
			...mocks.user,
			role: 'viewer',
			permissions: ['servers.read']
		};
		render(AlertsPage);
		expect(screen.getByTestId('alerts-access-denied')).toBeTruthy();
		expect(screen.getByText('Access denied')).toBeTruthy();
		expect(vi.mocked(getAlertOverview)).not.toHaveBeenCalled();
		expect(vi.mocked(listAlertDeliveries)).not.toHaveBeenCalled();
		expect(vi.mocked(listAlertRules)).not.toHaveBeenCalled();
		expect(vi.mocked(listAlertChannels)).not.toHaveBeenCalled();
	});

	it('renders KPI strip, firing incidents, delivery history filters, and pagination', async () => {
		render(AlertsPage);
		await waitFor(() => expect(screen.getByTestId('incident-row-10-42')).toBeTruthy());

		const summarySection = screen.getByRole('region', { name: 'Alert summary' });
		expect(within(summarySection).getByText('Firing Incidents')).toBeTruthy();
		expect(within(summarySection).getByText('Enabled Rules')).toBeTruthy();
		expect(within(summarySection).getByText('Active Channels')).toBeTruthy();
		expect(within(summarySection).getByText('Deliveries (24h)')).toBeTruthy();
		expect(within(summarySection).getByText('Failed (24h)')).toBeTruthy();
		expect(within(summarySection).getByText('14')).toBeTruthy();

		const incidentRow = screen.getByTestId('incident-row-10-42');
		expect(within(incidentRow).getByText('Critical')).toBeTruthy();
		expect(within(incidentRow).getByText('High CPU')).toBeTruthy();
		expect(within(incidentRow).getByRole('link', { name: 'prod-api-01' })).toHaveAttribute(
			'href',
			'/servers/42'
		);
		expect(within(incidentRow).getByText('95.4%')).toBeTruthy();

		expect(screen.getByTestId('delivery-row-501')).toHaveTextContent('Sent');
		expect(screen.getByTestId('delivery-row-502')).toHaveTextContent('upstream timeout');

		await fireEvent.click(screen.getByRole('combobox', { name: 'Filter by delivery status' }));
		await fireEvent.click(screen.getByRole('option', { name: 'Suppressed' }));
		await waitFor(() => {
			expect(vi.mocked(listAlertDeliveries)).toHaveBeenLastCalledWith(
				{ page: 1, pageSize: 20, status: 'suppressed_cooldown', eventType: undefined },
				undefined,
				expect.any(Object)
			);
		});

		await fireEvent.click(screen.getByRole('combobox', { name: 'Filter by event type' }));
		await fireEvent.click(screen.getByRole('option', { name: 'Test' }));
		await waitFor(() => {
			expect(vi.mocked(listAlertDeliveries)).toHaveBeenLastCalledWith(
				{ page: 1, pageSize: 20, status: 'suppressed_cooldown', eventType: 'test' },
				undefined,
				expect.any(Object)
			);
		});

		await fireEvent.click(screen.getByRole('button', { name: 'Next' }));
		await waitFor(() => {
			expect(vi.mocked(listAlertDeliveries)).toHaveBeenLastCalledWith(
				{ page: 2, pageSize: 20, status: 'suppressed_cooldown', eventType: 'test' },
				undefined,
				expect.any(Object)
			);
		});
	});

	it('acknowledges a firing incident for admins', async () => {
		const ackedIncident: AlertIncident = {
			...sampleIncidents[0],
			acknowledgedAt: '2026-12-10T10:10:00Z',
			acknowledgedBy: 1,
			acknowledgedByUsername: 'admin'
		};
		vi.mocked(acknowledgeAlertIncident).mockResolvedValue(ackedIncident);
		vi.mocked(getAlertOverview)
			.mockResolvedValueOnce(sampleOverview)
			.mockResolvedValueOnce({
				summary: { ...sampleOverview.summary, acknowledgedCount: 1 },
				firing: [ackedIncident]
			});

		render(AlertsPage);
		await waitFor(() => expect(screen.getByTestId('incident-row-10-42')).toBeTruthy());

		await fireEvent.click(
			within(screen.getByTestId('incident-row-10-42')).getByRole('button', { name: 'Acknowledge' })
		);

		await waitFor(() => {
			expect(vi.mocked(acknowledgeAlertIncident)).toHaveBeenCalledWith(10, 42);
		});
		expect(screen.getByTestId('alerts-status-notice')).toHaveTextContent(
			'Acknowledged "High CPU" on prod-api-01.'
		);
		expect(within(screen.getByTestId('incident-row-10-42')).getByText('Acknowledged')).toBeTruthy();
	});

	it('hides management actions across all tabs when alerts.manage is missing', async () => {
		mocks.user = {
			...mocks.user,
			role: 'operator',
			permissions: ['servers.read', 'alerts.read']
		};

		render(AlertsPage);
		await waitFor(() => expect(screen.getByTestId('incident-row-10-42')).toBeTruthy());

		expect(screen.queryByRole('button', { name: 'Acknowledge' })).toBeNull();
		expect(within(screen.getByTestId('incident-row-10-42')).getByText('Firing')).toBeTruthy();

		await fireEvent.click(screen.getByRole('tab', { name: 'Alert Rules' }));
		expect(screen.queryByRole('button', { name: 'Create rule' })).toBeNull();
		expect(screen.queryByRole('switch')).toBeNull();
		expect(screen.queryByRole('columnheader', { name: 'Actions' })).toBeNull();
		expect(screen.queryByTestId('rule-actions-btn-10')).toBeNull();

		await fireEvent.click(screen.getByRole('tab', { name: 'Notification Channels' }));
		expect(screen.queryByRole('button', { name: 'Create channel' })).toBeNull();
		expect(screen.queryByRole('button', { name: /Send test/i })).toBeNull();
		expect(screen.queryByRole('columnheader', { name: 'Actions' })).toBeNull();
		expect(screen.queryByTestId('channel-actions-btn-1')).toBeNull();
	});

	it('renders calm restricted-scope empty states when no servers are assigned to user scope', async () => {
		mocks.user = {
			...mocks.user,
			role: 'viewer',
			permissions: ['servers.read', 'alerts.read'],
			accessScope: 'restricted',
			allowedGroups: [],
			allowedTags: []
		};
		vi.mocked(getAlertOverview).mockResolvedValueOnce({
			summary: {
				firingCount: 0,
				acknowledgedCount: 0,
				enabledRules: 0,
				totalRules: 0,
				enabledChannels: 0,
				totalChannels: 0,
				deliveries24h: 0,
				failed24h: 0
			},
			firing: []
		});
		vi.mocked(listAlertDeliveries).mockResolvedValueOnce({
			items: [],
			pagination: { page: 1, pageSize: 20, total: 0, totalPages: 1 }
		});
		vi.mocked(listAlertRules).mockResolvedValueOnce([]);
		vi.mocked(listAlertChannels).mockResolvedValueOnce([]);

		render(AlertsPage);
		await waitFor(() =>
			expect(screen.getAllByText('No servers assigned to your scope')).toHaveLength(2)
		);
		expect(
			screen.getByText(/Alert incidents for assigned server groups or tags will appear here/i)
		).toBeTruthy();
		expect(
			screen.getByText(/Alert deliveries for assigned server groups or tags will appear here/i)
		).toBeTruthy();

		await fireEvent.click(screen.getByRole('tab', { name: 'Alert Rules' }));
		expect(screen.getByText('No servers assigned to your scope')).toBeTruthy();
		expect(
			screen.getByText(/Alert rules for assigned server groups or tags will appear here/i)
		).toBeTruthy();
		expect(screen.queryByRole('button', { name: 'Create rule' })).toBeNull();

		await fireEvent.click(screen.getByRole('tab', { name: 'Notification Channels' }));
		expect(screen.queryByRole('button', { name: 'Create channel' })).toBeNull();
	});

	it('supports rule creation with threshold validation and dynamic group scope, toggling, and deletion', async () => {
		const createdRule: AlertRule = {
			id: 12,
			name: 'Prod Memory High',
			enabled: true,
			severity: 'warning',
			condition: 'memory_high',
			threshold: 85,
			consecutiveSamples: 2,
			cooldownMinutes: 15,
			notifyOnResolve: true,
			scopeType: 'group',
			scopeId: 7,
			scopeName: 'Production',
			channelIds: [1],
			channels: [{ id: 1, name: 'Ops Telegram', kind: 'telegram', enabled: true }],
			createdAt: '2026-12-10T10:20:00Z',
			updatedAt: '2026-12-10T10:20:00Z'
		};
		vi.mocked(createAlertRule).mockResolvedValue(createdRule);
		vi.mocked(updateAlertRule).mockResolvedValue({ ...sampleRules[0], enabled: false });

		render(AlertsPage);
		await waitFor(() => expect(screen.getByTestId('incident-row-10-42')).toBeTruthy());

		await fireEvent.click(screen.getByRole('tab', { name: 'Alert Rules' }));
		await waitFor(() => expect(screen.getByTestId('rule-row-10')).toBeTruthy());

		expect(screen.getByTestId('rule-row-10')).toHaveTextContent('CPU usage >= 90%');
		expect(screen.getByTestId('rule-row-11')).toHaveTextContent('Group: Production');

		await fireEvent.click(screen.getByRole('switch', { name: 'Toggle rule High CPU' }));
		await waitFor(() => {
			expect(vi.mocked(updateAlertRule)).toHaveBeenCalledWith(
				10,
				expect.objectContaining({ enabled: false })
			);
		});

		await fireEvent.click(screen.getByRole('button', { name: 'Create rule' }));
		const dialog = screen.getByRole('dialog');

		await fireEvent.input(within(dialog).getByLabelText('Rule name'), {
			target: { value: 'Prod Memory High' }
		});
		await fireEvent.click(within(dialog).getByRole('combobox', { name: 'Condition' }));
		await fireEvent.click(screen.getByRole('option', { name: 'Memory usage high (%)' }));

		// Invalid threshold (>100) blocked by client validation
		await fireEvent.input(within(dialog).getByLabelText('Threshold (%)'), {
			target: { value: '120' }
		});
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Create rule' }));
		expect(within(dialog).getByTestId('alert-rule-modal-error')).toHaveTextContent(
			'Threshold must be a number between 0 and 100.'
		);
		expect(vi.mocked(createAlertRule)).not.toHaveBeenCalled();

		await fireEvent.input(within(dialog).getByLabelText('Threshold (%)'), {
			target: { value: '85' }
		});

		await fireEvent.click(within(dialog).getByRole('combobox', { name: 'Scope' }));
		await fireEvent.click(screen.getByRole('option', { name: 'Server group' }));
		await waitFor(() => expect(vi.mocked(listGroups)).toHaveBeenCalled());

		await fireEvent.click(within(dialog).getByRole('combobox', { name: 'Server group' }));
		await fireEvent.click(screen.getByRole('option', { name: 'Production' }));

		await fireEvent.click(within(dialog).getByLabelText(/Ops Telegram/));
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Create rule' }));

		await waitFor(() => {
			expect(vi.mocked(createAlertRule)).toHaveBeenCalledWith({
				name: 'Prod Memory High',
				enabled: true,
				severity: 'warning',
				condition: 'memory_high',
				threshold: 85,
				consecutiveSamples: 2,
				cooldownMinutes: 15,
				notifyOnResolve: true,
				scopeType: 'group',
				scopeId: 7,
				channelIds: [1]
			});
		});
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.getByTestId('alerts-status-notice')).toHaveTextContent(
			'Created rule "Prod Memory High".'
		);

		// Delete rule via ActionMenu + confirmation modal
		const ruleRow11 = screen.getByTestId('rule-row-11');
		await fireEvent.click(within(ruleRow11).getByTestId('rule-actions-btn-11'));
		await fireEvent.click(within(ruleRow11).getByRole('menuitem', { name: 'Delete' }));
		const deleteDialog = screen.getByRole('dialog');
		await fireEvent.click(within(deleteDialog).getByRole('button', { name: 'Delete' }));
		await waitFor(() => expect(vi.mocked(deleteAlertRule)).toHaveBeenCalledWith(11));
	});

	it('handles channel Send Test success and failure, and Telegram/Webhook creation and editing', async () => {
		vi.mocked(testAlertChannel)
			.mockResolvedValueOnce({
				ok: true,
				status: 'sent',
				httpStatus: 200,
				latencyMs: 84,
				error: ''
			})
			.mockResolvedValueOnce({
				ok: false,
				status: 'failed',
				httpStatus: 502,
				latencyMs: 120,
				error: 'Bad gateway'
			});

		vi.mocked(createAlertChannel)
			.mockResolvedValueOnce({
				id: 3,
				name: 'Sec Telegram',
				kind: 'telegram',
				enabled: true,
				targetHint: 'chat -10099',
				hasSecret: true,
				customHeaderName: '',
				createdAt: '2026-12-10T10:30:00Z',
				updatedAt: '2026-12-10T10:30:00Z'
			})
			.mockResolvedValueOnce({
				id: 4,
				name: 'Slack Bridge',
				kind: 'webhook',
				enabled: true,
				targetHint: 'https://hooks.slack.com/...',
				hasSecret: true,
				customHeaderName: 'X-Custom',
				createdAt: '2026-12-10T10:31:00Z',
				updatedAt: '2026-12-10T10:31:00Z'
			});

		vi.mocked(updateAlertChannel).mockResolvedValue({
			...sampleChannels[1],
			name: 'Pager Webhook Updated'
		});

		render(AlertsPage);
		await waitFor(() => expect(screen.getByTestId('incident-row-10-42')).toBeTruthy());

		await fireEvent.click(screen.getByRole('tab', { name: 'Notification Channels' }));
		await waitFor(() => expect(screen.getByTestId('channel-row-1')).toBeTruthy());

		// Send Test success on channel 1
		await fireEvent.click(screen.getByRole('button', { name: 'Send test to Ops Telegram' }));
		await waitFor(() => {
			expect(screen.getByTestId('channel-test-result-1')).toHaveTextContent(
				'Test sent (HTTP 200) · 84 ms'
			);
		});

		// Send Test failure on channel 2
		await fireEvent.click(screen.getByRole('button', { name: 'Send test to Pager Webhook' }));
		await waitFor(() => {
			expect(screen.getByTestId('channel-test-result-2')).toHaveTextContent(
				'Failed: HTTP 502: Bad gateway'
			);
		});

		// Create Telegram channel
		await fireEvent.click(screen.getByRole('button', { name: 'Create channel' }));
		let dialog = screen.getByRole('dialog');
		await fireEvent.input(within(dialog).getByLabelText('Channel name'), {
			target: { value: 'Sec Telegram' }
		});
		await fireEvent.input(within(dialog).getByLabelText('Bot token'), {
			target: { value: '999:secret-token' }
		});
		await fireEvent.input(within(dialog).getByLabelText('Chat ID'), {
			target: { value: '-10099' }
		});
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Create channel' }));
		await waitFor(() => {
			expect(vi.mocked(createAlertChannel)).toHaveBeenCalledWith({
				name: 'Sec Telegram',
				kind: 'telegram',
				enabled: true,
				telegram: {
					botToken: '999:secret-token',
					chatId: '-10099'
				}
			});
		});

		// Create Webhook channel
		await fireEvent.click(screen.getByRole('button', { name: 'Create channel' }));
		dialog = screen.getByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('combobox', { name: 'Channel type' }));
		await fireEvent.click(screen.getByRole('option', { name: 'Webhook' }));
		await fireEvent.input(within(dialog).getByLabelText('Channel name'), {
			target: { value: 'Slack Bridge' }
		});
		await fireEvent.input(within(dialog).getByLabelText('Webhook URL'), {
			target: { value: 'https://hooks.slack.com/services/T0/B0/XYZ' }
		});
		await fireEvent.input(within(dialog).getByLabelText('Signing secret'), {
			target: { value: 'hmac-secret' }
		});
		await fireEvent.input(within(dialog).getByLabelText('Custom header name'), {
			target: { value: 'X-Custom' }
		});
		await fireEvent.input(within(dialog).getByLabelText('Custom header value'), {
			target: { value: 'header-secret' }
		});
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Create channel' }));
		await waitFor(() => {
			expect(vi.mocked(createAlertChannel)).toHaveBeenCalledWith({
				name: 'Slack Bridge',
				kind: 'webhook',
				enabled: true,
				webhook: {
					url: 'https://hooks.slack.com/services/T0/B0/XYZ',
					secret: 'hmac-secret',
					customHeaderName: 'X-Custom',
					customHeaderValue: 'header-secret'
				}
			});
		});

		// Edit Webhook channel via ActionMenu preserves blank encrypted fields & keeps kind fixed
		const channelRow2 = screen.getByTestId('channel-row-2');
		await fireEvent.click(within(channelRow2).getByTestId('channel-actions-btn-2'));
		await fireEvent.click(within(channelRow2).getByRole('menuitem', { name: 'Edit' }));
		dialog = screen.getByRole('dialog');
		expect(within(dialog).queryByRole('combobox', { name: 'Channel type' })).toBeNull();
		expect(dialog).toHaveTextContent(
			'Leave credential or secret fields blank to preserve the existing encrypted values.'
		);
		await fireEvent.input(within(dialog).getByLabelText('Channel name'), {
			target: { value: 'Pager Webhook Updated' }
		});
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save channel' }));
		await waitFor(() => {
			expect(vi.mocked(updateAlertChannel)).toHaveBeenCalledWith(2, {
				name: 'Pager Webhook Updated',
				kind: 'webhook',
				enabled: true,
				webhook: {
					url: '',
					secret: '',
					customHeaderName: 'X-Auth-Token',
					customHeaderValue: ''
				}
			});
		});

		// Delete channel via ActionMenu
		const channelRow1 = screen.getByTestId('channel-row-1');
		await fireEvent.click(within(channelRow1).getByTestId('channel-actions-btn-1'));
		await fireEvent.click(within(channelRow1).getByRole('menuitem', { name: 'Delete' }));
		await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Delete' }));
		await waitFor(() => expect(vi.mocked(deleteAlertChannel)).toHaveBeenCalledWith(1));
	});

	it('supports temp_high rule creation with °C threshold validation and Scheduled Reports tab', async () => {
		const createdTempRule: AlertRule = {
			id: 15,
			name: 'High CPU Temp',
			enabled: true,
			severity: 'critical',
			condition: 'temp_high',
			threshold: 85.5,
			consecutiveSamples: 2,
			cooldownMinutes: 15,
			notifyOnResolve: true,
			scopeType: 'all',
			scopeId: null,
			scopeName: '',
			channelIds: [1],
			channels: [{ id: 1, name: 'Ops Telegram', kind: 'telegram', enabled: true }],
			createdAt: '2026-12-10T10:35:00Z',
			updatedAt: '2026-12-10T10:35:00Z'
		};
		vi.mocked(createAlertRule).mockResolvedValueOnce(createdTempRule);

		render(AlertsPage);
		await waitFor(() => expect(screen.getByTestId('incident-row-10-42')).toBeTruthy());

		await fireEvent.click(screen.getByRole('tab', { name: 'Alert Rules' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Create rule' }));
		const dialog = screen.getByRole('dialog');

		await fireEvent.input(within(dialog).getByLabelText('Rule name'), {
			target: { value: 'High CPU Temp' }
		});
		await fireEvent.click(within(dialog).getByRole('combobox', { name: 'Condition' }));
		await fireEvent.click(screen.getByRole('option', { name: 'Temperature high (°C)' }));

		// Invalid > 150 °C
		await fireEvent.input(within(dialog).getByLabelText('Threshold (°C)'), {
			target: { value: '180' }
		});
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Create rule' }));
		expect(within(dialog).getByTestId('alert-rule-modal-error')).toHaveTextContent(
			'Threshold must be greater than 0 and at most 150 °C.'
		);
		expect(vi.mocked(createAlertRule)).not.toHaveBeenCalled();

		await fireEvent.input(within(dialog).getByLabelText('Threshold (°C)'), {
			target: { value: '85.5' }
		});
		await fireEvent.click(within(dialog).getByRole('combobox', { name: 'Severity' }));
		await fireEvent.click(screen.getByRole('option', { name: 'Critical' }));
		await fireEvent.click(within(dialog).getByLabelText(/Ops Telegram/));
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Create rule' }));

		await waitFor(() => {
			expect(vi.mocked(createAlertRule)).toHaveBeenCalledWith(
				expect.objectContaining({
					name: 'High CPU Temp',
					condition: 'temp_high',
					threshold: 85.5,
					severity: 'critical'
				})
			);
		});

		// Verify Scheduled Reports tab is present alongside Alert Rules and Notification Channels
		const schedulesTab = screen.getByRole('tab', { name: 'Scheduled Reports' });
		expect(schedulesTab).toBeTruthy();
	});

	it('renders ntfy and SMTP channels with Send Test results and Alert Routing section', async () => {
		const ntfyAndSmtpChannels: AlertChannel[] = [
			{
				id: 21,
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
			},
			{
				id: 22,
				name: 'Ops SMTP',
				kind: 'smtp',
				enabled: true,
				targetHint: 'smtp.example.com:587 (2 recipients)',
				hasSecret: true,
				customHeaderName: '',
				smtp: {
					host: 'smtp.example.com',
					port: 587,
					tls_mode: 'starttls',
					from_address: 'alerts@example.com',
					to_addresses: ['a@example.com', 'b@example.com'],
					subject_prefix: '[Suar]',
					has_password: true
				},
				createdAt: '2026-12-01T00:00:00Z',
				updatedAt: '2026-12-01T00:00:00Z'
			}
		];
		vi.mocked(listAlertChannels).mockResolvedValue(ntfyAndSmtpChannels);
		vi.mocked(testAlertChannel)
			.mockResolvedValueOnce({
				ok: true,
				status: 'sent',
				httpStatus: 200,
				latencyMs: 142,
				error: ''
			})
			.mockResolvedValueOnce({
				ok: false,
				status: 'failed',
				httpStatus: 0,
				latencyMs: 95,
				error: 'STARTTLS required by configuration'
			});

		render(AlertsPage);
		await waitFor(() => expect(screen.getByTestId('incident-row-10-42')).toBeTruthy());

		await fireEvent.click(screen.getByRole('tab', { name: 'Notification Channels' }));
		await waitFor(() => expect(screen.getByTestId('channel-row-21')).toBeTruthy());

		expect(screen.getByTestId('channel-row-21')).toHaveTextContent('ntfy');
		expect(screen.getByTestId('channel-row-22')).toHaveTextContent('SMTP');
		expect(screen.getByTestId('channel-row-22')).toHaveTextContent('starttls');
		expect(screen.getByTestId('alert-routing-section')).toBeTruthy();

		await fireEvent.click(screen.getByRole('button', { name: 'Send test to Ops ntfy' }));
		await waitFor(() => {
			expect(screen.getByTestId('channel-test-result-21')).toHaveTextContent(
				'Test sent (HTTP 200) · 142 ms'
			);
		});

		await fireEvent.click(screen.getByRole('button', { name: 'Send test to Ops SMTP' }));
		await waitFor(() => {
			expect(screen.getByTestId('channel-test-result-22')).toHaveTextContent(
				'Failed: STARTTLS required by configuration'
			);
		});
	});

	it('renders Top processes at trigger for CPU/Memory alerts and omits it when empty', async () => {
		const cpuProcs = [
			{ pid: 1234, user: 'mysql', comm: 'mysqld', cpu_pct: 84.2, mem_pct: 12.1 },
			{ pid: 2201, user: 'www-data', comm: 'php-fpm', cpu_pct: 23.5, mem_pct: 8.4 }
		];
		vi.mocked(getAlertOverview).mockResolvedValueOnce({
			...sampleOverview,
			summary: { ...sampleOverview.summary, firingCount: 2 },
			firing: [
				{
					...sampleIncidents[0],
					top_processes: cpuProcs
				},
				{
					...sampleIncidents[0],
					ruleId: 12,
					ruleName: 'Disk High',
					condition: 'disk_high',
					serverId: 43,
					serverName: 'db-01',
					summary: 'Disk usage at 92.0%',
					top_processes: []
				}
			]
		});
		vi.mocked(listAlertDeliveries).mockResolvedValueOnce({
			...sampleDeliveriesResponse,
			items: [
				{
					...sampleDeliveries[0],
					top_processes: cpuProcs
				},
				sampleDeliveries[1]
			]
		});

		render(AlertsPage);
		await waitFor(() => expect(screen.getByTestId('incident-row-10-42')).toBeTruthy());

		const incidentProcs = screen.getByTestId('incident-top-processes-10-42');
		expect(incidentProcs).toHaveTextContent('Top processes at trigger');
		expect(incidentProcs).toHaveTextContent('mysqld');
		expect(incidentProcs).toHaveTextContent('1234');
		expect(incidentProcs).toHaveTextContent('mysql');
		expect(incidentProcs).toHaveTextContent('84.2%');
		expect(incidentProcs).toHaveTextContent('12.1%');
		expect(incidentProcs).toHaveTextContent('php-fpm');
		expect(screen.queryByTestId('incident-top-processes-12-43')).toBeNull();

		const deliveryProcs = screen.getByTestId('delivery-top-processes-501');
		expect(deliveryProcs).toHaveTextContent('Top processes at trigger');
		expect(deliveryProcs).toHaveTextContent('mysqld');
		expect(screen.queryByTestId('delivery-top-processes-502')).toBeNull();
	});

	it('renders hidepid restricted unavailable notice and partial own-user qualifier cleanly', async () => {
		vi.mocked(getAlertOverview).mockResolvedValueOnce({
			...sampleOverview,
			summary: { ...sampleOverview.summary, firingCount: 2 },
			firing: [
				{
					...sampleIncidents[0],
					top_processes: [],
					top_processes_restricted: true
				},
				{
					...sampleIncidents[0],
					ruleId: 13,
					ruleName: 'Memory High',
					condition: 'memory_high',
					serverId: 44,
					serverName: 'shared-01',
					summary: 'Memory usage at 91.0%',
					top_processes: [
						{ pid: 3001, user: 'monitor', comm: 'java', cpu_pct: 64.5, mem_pct: 18.2 }
					],
					top_processes_restricted: true
				}
			]
		});
		vi.mocked(listAlertDeliveries).mockResolvedValueOnce({
			...sampleDeliveriesResponse,
			items: [
				{
					...sampleDeliveries[0],
					top_processes: [],
					top_processes_restricted: true
				},
				sampleDeliveries[1]
			]
		});

		render(AlertsPage);
		await waitFor(() => expect(screen.getByTestId('incident-row-10-42')).toBeTruthy());

		const unavailablePanel = screen.getByTestId('incident-top-processes-10-42');
		expect(unavailablePanel).toHaveTextContent('Top processes unavailable');
		expect(unavailablePanel).toHaveTextContent('hidepid');
		expect(unavailablePanel).toHaveTextContent('CageFS');

		const partialPanel = screen.getByTestId('incident-top-processes-13-44');
		expect(partialPanel).toHaveTextContent('Top processes at trigger');
		expect(partialPanel).toHaveTextContent('(partial — own user only)');
		expect(partialPanel).toHaveTextContent('java');

		const deliveryUnavailable = screen.getByTestId('delivery-top-processes-501');
		expect(deliveryUnavailable).toHaveTextContent('Top processes unavailable');
		expect(screen.queryByTestId('delivery-top-processes-502')).toBeNull();
	});
});
