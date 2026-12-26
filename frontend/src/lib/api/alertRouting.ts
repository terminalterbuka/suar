import { fetchApi, initForOptions, type RequestOptions } from './client';
import type { AlertChannelKind, AlertSeverity } from '$lib/alerts/types';

export interface AlertRoutingRule {
	id: number;
	name: string;
	enabled: boolean;
	priority: number;
	channel_id: number;
	channel_name?: string;
	channel_kind?: AlertChannelKind | string;
	severities: AlertSeverity[];
	group_id?: number | null;
	group_name?: string;
	stop_on_match: boolean;
	created_by?: number | null;
	created_at: string;
	updated_at: string;
}

export interface AlertRoutingRuleInput {
	name: string;
	enabled: boolean;
	priority: number;
	channel_id: number;
	severities: AlertSeverity[];
	group_id: number | null;
	stop_on_match: boolean;
}

export async function listAlertRoutingRules(
	options?: RequestOptions,
	fetchFn: typeof fetch = fetch
): Promise<AlertRoutingRule[]> {
	const res = await fetchApi<{ rules: AlertRoutingRule[] }>('/alerts/routing-rules', fetchFn, {
		init: initForOptions(options)
	});
	return res.rules ?? [];
}

export async function createAlertRoutingRule(
	input: AlertRoutingRuleInput,
	options?: RequestOptions,
	fetchFn: typeof fetch = fetch
): Promise<AlertRoutingRule> {
	const baseInit = initForOptions(options) ?? {};
	const res = await fetchApi<{ rule: AlertRoutingRule }>('/alerts/routing-rules', fetchFn, {
		init: {
			...baseInit,
			method: 'POST',
			body: JSON.stringify(input)
		}
	});
	return res.rule;
}

export async function updateAlertRoutingRule(
	id: number,
	input: AlertRoutingRuleInput,
	options?: RequestOptions,
	fetchFn: typeof fetch = fetch
): Promise<AlertRoutingRule> {
	const baseInit = initForOptions(options) ?? {};
	const res = await fetchApi<{ rule: AlertRoutingRule }>(
		`/alerts/routing-rules/${encodeURIComponent(String(id))}`,
		fetchFn,
		{
			init: {
				...baseInit,
				method: 'PUT',
				body: JSON.stringify(input)
			}
		}
	);
	return res.rule;
}

export async function deleteAlertRoutingRule(
	id: number,
	options?: RequestOptions,
	fetchFn: typeof fetch = fetch
): Promise<void> {
	const baseInit = initForOptions(options) ?? {};
	await fetchApi<void>(`/alerts/routing-rules/${encodeURIComponent(String(id))}`, fetchFn, {
		init: {
			...baseInit,
			method: 'DELETE'
		}
	});
}
