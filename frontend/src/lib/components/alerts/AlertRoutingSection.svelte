<script lang="ts">
	import { onDestroy } from 'svelte';
	import {
		AlertCircle,
		ExternalLink,
		GitBranch,
		Info,
		Loader2,
		Pencil,
		Plus,
		RefreshCw,
		Trash2
	} from '@lucide/svelte';
	import { formatAlertApiError, formatChannelKind, formatSeverity } from '$lib/alerts/client';
	import type { AlertChannel } from '$lib/alerts/types';
	import { ApiError } from '$lib/api/client';
	import { DOCS_URLS } from '$lib/docs/links';
	import {
		deleteAlertRoutingRule,
		listAlertRoutingRules,
		updateAlertRoutingRule,
		type AlertRoutingRule
	} from '$lib/api/alertRouting';
	import AlertRoutingRuleModal, {
		type AlertRoutingRuleModalState
	} from '$lib/components/alerts/AlertRoutingRuleModal.svelte';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import ModalShell from '$lib/components/ui/ModalShell.svelte';

	interface Props {
		channels: AlertChannel[];
		canManageAlerts: boolean;
		allowAllScope?: boolean;
		refreshSignal?: number;
		onNotice?: (msg: string) => void;
		onUnauthorized?: () => Promise<void> | void;
	}

	const {
		channels,
		canManageAlerts,
		allowAllScope = true,
		refreshSignal = 0,
		onNotice,
		onUnauthorized
	}: Props = $props();

	let loading = $state(true);
	let errorMsg = $state<string | null>(null);
	let rules = $state<AlertRoutingRule[]>([]);

	let modal = $state<AlertRoutingRuleModalState | null>(null);
	let togglingId = $state<number | null>(null);
	let deleteTarget = $state<AlertRoutingRule | null>(null);
	let deleteBusy = $state(false);
	let deleteError = $state<string | null>(null);

	let abortController: AbortController | null = null;
	let loadSeq = 0;

	const enabledCount = $derived(rules.filter((r) => r.enabled).length);

	async function loadRules(): Promise<void> {
		const seq = ++loadSeq;
		abortController?.abort();
		const controller = new AbortController();
		abortController = controller;
		loading = true;
		errorMsg = null;

		try {
			const list = await listAlertRoutingRules({ signal: controller.signal });
			if (seq !== loadSeq || controller.signal.aborted) return;
			rules = list;
		} catch (err) {
			if (seq !== loadSeq || controller.signal.aborted) return;
			if (err instanceof ApiError && err.status === 401) {
				await onUnauthorized?.();
				return;
			}
			errorMsg = formatAlertApiError(err, 'Failed to load alert routing rules.');
		} finally {
			if (seq === loadSeq) {
				loading = false;
			}
		}
	}

	async function handleToggle(rule: AlertRoutingRule): Promise<void> {
		if (!canManageAlerts || togglingId !== null) return;
		togglingId = rule.id;
		errorMsg = null;
		try {
			await updateAlertRoutingRule(rule.id, {
				name: rule.name,
				enabled: !rule.enabled,
				priority: rule.priority,
				channel_id: rule.channel_id,
				severities: rule.severities ?? [],
				group_id: rule.group_id ?? null,
				stop_on_match: rule.stop_on_match
			});
			onNotice?.(
				!rule.enabled
					? `Enabled routing rule "${rule.name}".`
					: `Disabled routing rule "${rule.name}".`
			);
			await loadRules();
		} catch (err) {
			errorMsg = formatAlertApiError(err, 'Unable to update routing rule.');
		} finally {
			togglingId = null;
		}
	}

	async function confirmDelete(): Promise<void> {
		if (!deleteTarget || deleteBusy) return;
		deleteBusy = true;
		deleteError = null;
		try {
			const name = deleteTarget.name;
			await deleteAlertRoutingRule(deleteTarget.id);
			deleteTarget = null;
			onNotice?.(`Deleted routing rule "${name}".`);
			await loadRules();
		} catch (err) {
			deleteError = formatAlertApiError(err, 'Unable to delete routing rule.');
		} finally {
			deleteBusy = false;
		}
	}

	async function handleModalSuccess(notice: string): Promise<void> {
		modal = null;
		onNotice?.(notice);
		await loadRules();
	}

	$effect(() => {
		void refreshSignal;
		void loadRules();
	});

	onDestroy(() => {
		abortController?.abort();
	});
</script>

<section class="space-y-3 border-t border-border pt-6" data-testid="alert-routing-section" aria-label="Alert Routing Rules">
	<div class="flex flex-wrap items-center justify-between gap-3">
		<div>
			<div class="flex items-center gap-2">
				<h2 class="text-sm font-semibold text-foreground">Alert Routing Rules</h2>
				<a
					href={DOCS_URLS.alertsRouting}
					target="_blank"
					rel="noopener noreferrer"
					data-testid="routing-docs-link"
					class="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded"
				>
					<span>View docs</span>
					<ExternalLink class="size-3 shrink-0" aria-hidden="true" />
				</a>
			</div>
			<p class="text-xs text-muted-foreground">
				Route firing alerts by severity and server group to specific channels in priority order.
			</p>
		</div>
		<div class="flex items-center gap-2">
			<Button
				type="button"
				variant="outline"
				size="sm"
				class="h-8"
				disabled={loading}
				onclick={() => void loadRules()}
			>
				<RefreshCw class="mr-1.5 size-3.5 {loading ? 'animate-spin' : ''}" aria-hidden="true" />
				Refresh
			</Button>
			{#if canManageAlerts}
				<Button
					type="button"
					size="sm"
					class="h-8"
					data-testid="routing-new-button"
					onclick={() => (modal = { kind: 'create' })}
				>
					<Plus class="mr-1.5 size-3.5" aria-hidden="true" />
					New Routing Rule
				</Button>
			{/if}
		</div>
	</div>

	{#if !loading && !errorMsg}
		{#if enabledCount === 0}
			<div
				data-testid="routing-fallback-banner"
				class="flex items-start gap-2 rounded-md border border-border bg-muted/30 px-3.5 py-2.5 text-xs text-muted-foreground"
			>
				<Info class="mt-0.5 size-4 shrink-0 text-foreground" aria-hidden="true" />
				<span>
					No active routing rules — alerts are currently dispatched to all rule-linked enabled channels. Add an active routing rule to enable priority-based routing.
				</span>
			</div>
		{:else}
			<div
				data-testid="routing-active-banner"
				class="flex items-start gap-2 rounded-md border border-sky-500/30 bg-sky-500/10 px-3.5 py-2.5 text-xs text-sky-900 dark:text-sky-200"
			>
				<GitBranch class="mt-0.5 size-4 shrink-0" aria-hidden="true" />
				<span>
					Priority-based routing is active ({enabledCount} enabled {enabledCount === 1 ? 'rule' : 'rules'}) — rules are evaluated top-to-bottom (lowest priority number first).
				</span>
			</div>
		{/if}
	{/if}

	{#if errorMsg}
		<div
			role="alert"
			data-testid="routing-section-error"
			class="flex items-center justify-between gap-3 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
		>
			<div class="flex items-center gap-2">
				<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
				<span>{errorMsg}</span>
			</div>
			<Button type="button" variant="outline" size="sm" class="h-7 text-xs" onclick={() => void loadRules()}>
				Retry
			</Button>
		</div>
	{/if}

	{#if loading && rules.length === 0}
		<div class="flex items-center gap-2 rounded-lg border border-border bg-card px-4 py-6 text-xs text-muted-foreground">
			<Loader2 class="size-4 animate-spin" aria-hidden="true" />
			<span>Loading alert routing rules…</span>
		</div>
	{:else if rules.length > 0}
		<div class="overflow-x-auto rounded-lg border border-border bg-card">
			<table class="w-full text-left text-xs">
				<thead class="border-b border-border bg-muted/40 text-muted-foreground">
					<tr>
						<th class="px-4 py-2.5 font-medium">Priority</th>
						<th class="px-3 py-2.5 font-medium">Rule</th>
						<th class="px-3 py-2.5 font-medium">Status</th>
						<th class="px-3 py-2.5 font-medium">Severities</th>
						<th class="px-3 py-2.5 font-medium">Server Group</th>
						<th class="px-3 py-2.5 font-medium">Target Channel</th>
						{#if canManageAlerts}
							<th class="px-4 py-2.5 text-right font-medium">Actions</th>
						{/if}
					</tr>
				</thead>
				<tbody class="divide-y divide-border">
					{#each rules as rule (rule.id)}
						<tr class="hover:bg-muted/20" data-testid={`routing-row-${rule.id}`}>
							<td class="whitespace-nowrap px-4 py-2.5 font-mono font-semibold tabular-nums text-foreground">
								{rule.priority}
							</td>
							<td class="px-3 py-2.5">
								<div class="flex flex-wrap items-center gap-1.5">
									<span class="font-medium text-foreground">{rule.name}</span>
									{#if rule.stop_on_match}
										<Badge variant="outline" class="border-amber-500/30 bg-amber-500/10 text-[10px] text-amber-800 dark:text-amber-300">
											Stop on match
										</Badge>
									{/if}
								</div>
							</td>
							<td class="whitespace-nowrap px-3 py-2.5">
								<Badge
									variant="outline"
									class="text-[11px] {rule.enabled
										? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
										: 'border-border bg-muted/60 text-muted-foreground'}"
								>
									{rule.enabled ? 'Enabled' : 'Disabled'}
								</Badge>
							</td>
							<td class="px-3 py-2.5">
								{#if !rule.severities || rule.severities.length === 0}
									<span class="text-muted-foreground">All severities</span>
								{:else}
									<div class="flex flex-wrap gap-1">
										{#each rule.severities as sev (sev)}
											<Badge variant="outline" class="text-[10px]">{formatSeverity(sev)}</Badge>
										{/each}
									</div>
								{/if}
							</td>
							<td class="whitespace-nowrap px-3 py-2.5 text-foreground">
								{rule.group_id == null ? 'All groups' : rule.group_name || `Group #${rule.group_id}`}
							</td>
							<td class="whitespace-nowrap px-3 py-2.5">
								<div class="flex items-center gap-1.5">
									<span class="font-medium text-foreground">
										{rule.channel_name || `Channel #${rule.channel_id}`}
									</span>
									{#if rule.channel_kind}
										<Badge variant="outline" class="text-[10px]">
											{formatChannelKind(rule.channel_kind)}
										</Badge>
									{/if}
								</div>
							</td>
							{#if canManageAlerts}
								<td class="whitespace-nowrap px-4 py-2.5 text-right">
									<div class="inline-flex items-center gap-1.5">
										<Button
											type="button"
											variant="outline"
											size="sm"
											class="h-7 px-2 text-[11px]"
											disabled={togglingId === rule.id}
											data-testid={`routing-toggle-${rule.id}`}
											onclick={() => void handleToggle(rule)}
										>
											{rule.enabled ? 'Disable' : 'Enable'}
										</Button>
										<Button
											type="button"
											variant="ghost"
											size="icon-sm"
											aria-label={`Edit ${rule.name}`}
											data-testid={`routing-edit-${rule.id}`}
											onclick={() => (modal = { kind: 'edit', rule })}
										>
											<Pencil class="size-3.5" aria-hidden="true" />
										</Button>
										<Button
											type="button"
											variant="ghost"
											size="icon-sm"
											aria-label={`Delete ${rule.name}`}
											data-testid={`routing-delete-${rule.id}`}
											class="text-destructive hover:text-destructive"
											onclick={() => {
												deleteError = null;
												deleteTarget = rule;
											}}
										>
											<Trash2 class="size-3.5" aria-hidden="true" />
										</Button>
									</div>
								</td>
							{/if}
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	{/if}
</section>

<AlertRoutingRuleModal
	{modal}
	{channels}
	{allowAllScope}
	onClose={() => (modal = null)}
	onSuccess={handleModalSuccess}
/>

<ModalShell
	open={deleteTarget !== null}
	title="Delete Routing Rule"
	titleClass="text-destructive"
	size="sm"
	role="alertdialog"
	busy={deleteBusy}
	testId="routing-delete-modal"
	onClose={() => {
		if (!deleteBusy) deleteTarget = null;
	}}
>
	<Card.Content class="space-y-3 px-5 py-4 text-sm text-foreground">
		{#if deleteError}
			<div role="alert" class="rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive">
				{deleteError}
			</div>
		{/if}
		<p>
			Delete alert routing rule <span class="font-semibold">{deleteTarget?.name}</span>?
		</p>
	</Card.Content>
	<Card.Footer class="flex justify-end gap-2 border-t border-border px-5 py-3">
		<Button type="button" variant="outline" size="sm" disabled={deleteBusy} onclick={() => (deleteTarget = null)}>
			Cancel
		</Button>
		<Button
			type="button"
			variant="destructive"
			size="sm"
			disabled={deleteBusy}
			data-testid="routing-delete-confirm"
			onclick={() => void confirmDelete()}
		>
			{#if deleteBusy}
				<Loader2 class="mr-1.5 size-3.5 animate-spin" aria-hidden="true" />
			{/if}
			Delete
		</Button>
	</Card.Footer>
</ModalShell>
