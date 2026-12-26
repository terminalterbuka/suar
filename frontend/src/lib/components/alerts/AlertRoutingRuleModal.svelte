<script lang="ts" module>
	import type { AlertRoutingRule } from '$lib/api/alertRouting';

	export type AlertRoutingRuleModalState =
		| { kind: 'create' }
		| { kind: 'edit'; rule: AlertRoutingRule };
</script>

<script lang="ts">
	import { AlertCircle, Loader2 } from '@lucide/svelte';
	import { formatAlertApiError, formatChannelKind } from '$lib/alerts/client';
	import type { AlertChannel, AlertSeverity } from '$lib/alerts/types';
	import { listGroups, type Group } from '$lib/api/client';
	import {
		createAlertRoutingRule,
		updateAlertRoutingRule,
		type AlertRoutingRuleInput
	} from '$lib/api/alertRouting';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import ModalShell from '$lib/components/ui/ModalShell.svelte';
	import { Select, type SelectOption } from '$lib/components/ui/select';

	interface Props {
		modal: AlertRoutingRuleModalState | null;
		channels: AlertChannel[];
		allowAllScope?: boolean;
		onClose: () => void;
		onSuccess: (notice: string) => Promise<void> | void;
	}

	const {
		modal,
		channels,
		allowAllScope = true,
		onClose,
		onSuccess
	}: Props = $props();

	const SEVERITY_CHOICES: Array<{ value: AlertSeverity; label: string }> = [
		{ value: 'info', label: 'Info' },
		{ value: 'warning', label: 'Warning' },
		{ value: 'critical', label: 'Critical' }
	];

	let busy = $state(false);
	let errorMsg = $state<string | null>(null);

	let name = $state('');
	let enabled = $state(true);
	let priority = $state<string | number>('100');
	let channelIdValue = $state('');
	let severities = $state<AlertSeverity[]>([]);
	let groupIdValue = $state('');
	let stopOnMatch = $state(false);

	let groups = $state<Group[]>([]);
	let groupsLoading = $state(false);
	let groupSeq = 0;

	const channelOptions = $derived<SelectOption[]>(
		channels.map((ch) => ({
			value: String(ch.id),
			label: `${ch.name} (${formatChannelKind(ch.kind)})`
		}))
	);

	const groupOptions = $derived.by<SelectOption[]>(() => {
		const opts: SelectOption[] = [];
		if (allowAllScope) {
			opts.push({ value: '', label: 'All server groups' });
		}
		for (const g of groups) {
			opts.push({ value: String(g.id), label: g.name });
		}
		return opts;
	});

	async function loadGroups(): Promise<void> {
		const seq = ++groupSeq;
		groupsLoading = true;
		try {
			const res = await listGroups();
			if (seq !== groupSeq) return;
			groups = res;
			if (!allowAllScope && groupIdValue === '' && res.length > 0) {
				groupIdValue = String(res[0].id);
			}
		} catch {
			if (seq !== groupSeq) return;
			groups = [];
		} finally {
			if (seq === groupSeq) {
				groupsLoading = false;
			}
		}
	}

	function toggleSeverity(sev: AlertSeverity): void {
		if (severities.includes(sev)) {
			severities = severities.filter((s) => s !== sev);
		} else {
			severities = [...severities, sev];
		}
	}

	$effect(() => {
		const cur = modal;
		if (!cur) return;
		errorMsg = null;
		busy = false;
		if (cur.kind === 'create') {
			name = '';
			enabled = true;
			priority = '100';
			channelIdValue = channels.length > 0 ? String(channels[0].id) : '';
			severities = [];
			groupIdValue = '';
			stopOnMatch = false;
		} else {
			const r = cur.rule;
			name = r.name;
			enabled = r.enabled;
			priority = String(r.priority);
			channelIdValue = String(r.channel_id);
			severities = [...(r.severities ?? [])];
			groupIdValue = r.group_id != null ? String(r.group_id) : '';
			stopOnMatch = r.stop_on_match;
		}
		void loadGroups();
	});

	async function handleSubmit(e: SubmitEvent): Promise<void> {
		e.preventDefault();
		if (!modal || busy) return;
		errorMsg = null;

		const cleanName = name.trim();
		if (!cleanName) {
			errorMsg = 'Rule name is required.';
			return;
		}
		const parsedPriority = Number(priority);
		if (!Number.isInteger(parsedPriority) || parsedPriority < 0 || parsedPriority > 10000) {
			errorMsg = 'Priority must be a whole number between 0 and 10000.';
			return;
		}
		const parsedChannelId = Number(channelIdValue);
		if (!Number.isInteger(parsedChannelId) || parsedChannelId <= 0) {
			errorMsg = 'Select a target notification channel.';
			return;
		}

		let parsedGroupId: number | null = null;
		if (groupIdValue.trim() !== '') {
			const g = Number(groupIdValue);
			if (!Number.isInteger(g) || g <= 0) {
				errorMsg = 'Select a valid server group.';
				return;
			}
			parsedGroupId = g;
		} else if (!allowAllScope) {
			errorMsg = 'Select a server group within your access scope.';
			return;
		}

		const payload: AlertRoutingRuleInput = {
			name: cleanName,
			enabled,
			priority: parsedPriority,
			channel_id: parsedChannelId,
			severities,
			group_id: parsedGroupId,
			stop_on_match: stopOnMatch
		};

		busy = true;
		try {
			if (modal.kind === 'create') {
				await createAlertRoutingRule(payload);
				await onSuccess(`Created routing rule "${cleanName}".`);
			} else {
				await updateAlertRoutingRule(modal.rule.id, payload);
				await onSuccess(`Updated routing rule "${cleanName}".`);
			}
		} catch (err) {
			errorMsg = formatAlertApiError(err, 'Unable to save routing rule.');
		} finally {
			busy = false;
		}
	}
</script>

<ModalShell
	open={modal !== null}
	title={modal?.kind === 'edit' ? 'Edit Alert Routing Rule' : 'New Alert Routing Rule'}
	descriptionText="Route alerts by severity and server group to a target notification channel in priority order."
	size="md"
	{busy}
	testId="routing-rule-modal"
	{onClose}
>
	<form autocomplete="off" novalidate onsubmit={handleSubmit}>
		<Card.Content class="max-h-[75vh] space-y-4 overflow-y-auto px-5 py-4">
			{#if errorMsg}
				<div
					role="alert"
					data-testid="routing-modal-error"
					class="flex items-start gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
				>
					<AlertCircle class="mt-0.5 size-4 shrink-0" aria-hidden="true" />
					<span>{errorMsg}</span>
				</div>
			{/if}

			{#if channels.length === 0}
				<div
					data-testid="routing-no-channels-warning"
					class="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-900 dark:text-amber-200"
				>
					No notification channels exist yet. Create a channel before adding routing rules.
				</div>
			{/if}

			<div class="grid grid-cols-1 gap-3 sm:grid-cols-3">
				<div class="space-y-1.5 sm:col-span-2">
					<label for="rr-name" class="block text-xs font-medium text-foreground">
						Rule name
					</label>
					<input
						id="rr-name"
						type="text"
						maxlength="120"
						bind:value={name}
						disabled={busy}
						placeholder="e.g. Prod Critical -> ntfy"
						class="h-8 w-full rounded-md border border-input bg-background px-2.5 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
					/>
				</div>
				<div class="space-y-1.5">
					<label for="rr-priority" class="block text-xs font-medium text-foreground">
						Priority
					</label>
					<input
						id="rr-priority"
						type="number"
						min="0"
						max="10000"
						bind:value={priority}
						disabled={busy}
						class="h-8 w-full rounded-md border border-input bg-background px-2.5 font-mono text-xs tabular-nums text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
					/>
				</div>
			</div>

			<div class="space-y-1.5">
				<label for="rr-channel" class="block text-xs font-medium text-foreground">
					Target Channel
				</label>
				<Select
					id="rr-channel"
					aria-label="Target Channel"
					class="w-full"
					options={channelOptions}
					value={channelIdValue}
					disabled={busy || channelOptions.length === 0}
					onchange={(v) => (channelIdValue = v)}
				/>
			</div>

			<div class="space-y-1.5">
				<span class="block text-xs font-medium text-foreground">
					Severities <span class="font-normal text-muted-foreground">(leave unchecked for all)</span>
				</span>
				<div class="flex flex-wrap gap-2">
					{#each SEVERITY_CHOICES as choice (choice.value)}
						<label class="inline-flex items-center gap-1.5 rounded-md border border-border bg-muted/20 px-2.5 py-1 text-xs text-foreground">
							<input
								type="checkbox"
								checked={severities.includes(choice.value)}
								disabled={busy}
								data-testid={`rr-sev-${choice.value}`}
								onchange={() => toggleSeverity(choice.value)}
								class="size-3.5 rounded border border-input"
							/>
							<span>{choice.label}</span>
						</label>
					{/each}
				</div>
			</div>

			<div class="space-y-1.5">
				<label for="rr-group" class="block text-xs font-medium text-foreground">
					Server Group
				</label>
				<Select
					id="rr-group"
					aria-label="Server Group"
					class="w-full"
					options={groupOptions}
					value={groupIdValue}
					disabled={busy || groupsLoading || groupOptions.length === 0}
					onchange={(v) => (groupIdValue = v)}
				/>
			</div>

			<div class="space-y-2 rounded-md border border-border bg-muted/20 p-3">
				<label class="flex items-center gap-2 text-xs text-foreground">
					<input type="checkbox" bind:checked={enabled} disabled={busy} class="rounded border-input" />
					<span class="font-medium">Rule enabled</span>
				</label>
				<label class="flex items-center gap-2 text-xs text-foreground">
					<input
						type="checkbox"
						bind:checked={stopOnMatch}
						disabled={busy}
						data-testid="rr-stop-on-match"
						class="rounded border-input"
					/>
					<span>Stop evaluating lower-priority rules on match</span>
				</label>
			</div>
		</Card.Content>

		<Card.Footer class="flex justify-end gap-2 border-t border-border px-5 py-3">
			<Button type="button" variant="outline" size="sm" disabled={busy} onclick={onClose}>
				Cancel
			</Button>
			<Button
				type="submit"
				size="sm"
				disabled={busy || channels.length === 0}
				data-testid="routing-modal-submit"
			>
				{#if busy}
					<Loader2 class="mr-1.5 size-3.5 animate-spin" aria-hidden="true" />
				{/if}
				{modal?.kind === 'edit' ? 'Save Rule' : 'Create Rule'}
			</Button>
		</Card.Footer>
	</form>
</ModalShell>
