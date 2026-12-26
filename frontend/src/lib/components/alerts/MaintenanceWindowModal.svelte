<script lang="ts" module>
	import type { MaintenanceWindow } from '$lib/api/maintenance';

	export type MaintenanceWindowModalState =
		| { kind: 'create' }
		| { kind: 'edit'; window: MaintenanceWindow };
</script>

<script lang="ts">
	import { AlertCircle, Loader2 } from '@lucide/svelte';
	import { listGroups, listServers, listTags } from '$lib/api/client';
	import {
		createMaintenanceWindow,
		formatMaintenanceApiError,
		fromLocalDateTimeInput,
		toLocalDateTimeInput,
		updateMaintenanceWindow,
		type MaintenanceScheduleType,
		type MaintenanceTargetType,
		type MaintenanceWindowInput
	} from '$lib/api/maintenance';
	import TargetScopePicker from '$lib/components/shared/TargetScopePicker.svelte';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import ModalShell from '$lib/components/ui/ModalShell.svelte';
	import { Select, type SelectOption } from '$lib/components/ui/select';

	interface Props {
		modal: MaintenanceWindowModalState | null;
		allowAllScope?: boolean;
		onClose: () => void;
		onSuccess: (notice: string) => Promise<void> | void;
	}

	const {
		modal,
		allowAllScope = true,
		onClose,
		onSuccess
	}: Props = $props();

	const CRON_PRESETS: Array<{ label: string; expr: string }> = [
		{ label: 'Daily 02:00', expr: '0 2 * * *' },
		{ label: 'Weekly Sun 03:00', expr: '0 3 * * 0' },
		{ label: 'Monthly 1st 02:00', expr: '0 2 1 * *' }
	];

	const COMMON_TIMEZONES = [
		'UTC',
		'America/New_York',
		'America/Chicago',
		'America/Denver',
		'America/Los_Angeles',
		'Europe/London',
		'Europe/Berlin',
		'Asia/Singapore',
		'Asia/Jakarta',
		'Asia/Tokyo',
		'Australia/Sydney'
	];

	function detectBrowserTimezone(): string {
		try {
			const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
			return tz && tz.trim() !== '' ? tz : 'UTC';
		} catch {
			return 'UTC';
		}
	}

	const browserTimezone = detectBrowserTimezone();

	const scopeTypeOptions = $derived.by<SelectOption[]>(() => {
		const opts: SelectOption[] = [];
		if (allowAllScope) {
			opts.push({ value: 'all', label: 'All servers' });
		}
		opts.push(
			{ value: 'group', label: 'Server group' },
			{ value: 'tag', label: 'Server tag' },
			{ value: 'server', label: 'Specific server' }
		);
		return opts;
	});

	const timezoneOptions = $derived.by<SelectOption[]>(() => {
		const set = new Set<string>(COMMON_TIMEZONES);
		set.add(browserTimezone);
		if (timezone && timezone.trim() !== '') {
			set.add(timezone.trim());
		}
		const list = Array.from(set).map((tz) => ({
			value: tz,
			label: tz === browserTimezone && tz !== 'UTC' ? `${tz} (Local)` : tz
		}));
		list.push({ value: '__custom__', label: 'Custom IANA timezone…' });
		return list;
	});

	let busy = $state(false);
	let errorMsg = $state<string | null>(null);

	let name = $state('');
	let description = $state('');
	let enabled = $state(true);
	let scheduleType = $state<MaintenanceScheduleType>('one_time');
	let startsAtLocal = $state('');
	let endsAtLocal = $state('');
	let cronExpr = $state('0 2 * * *');
	let durationMinutes = $state<string | number>('60');
	let timezone = $state('UTC');
	let useCustomTimezone = $state(false);
	let customTimezone = $state('');
	let targetType = $state<MaintenanceTargetType>('all');
	let targetIdValue = $state('');
	let suppressAlerts = $state(true);
	let excludeFromSLA = $state(true);

	let scopeOptions = $state<SelectOption[]>([]);
	let scopeLoading = $state(false);
	let scopeError = $state<string | null>(null);
	let scopeLoadSeq = 0;

	async function loadScopeTargets(type: MaintenanceTargetType): Promise<void> {
		if (type === 'all') {
			scopeOptions = [];
			scopeLoading = false;
			scopeError = null;
			return;
		}
		const seq = ++scopeLoadSeq;
		scopeLoading = true;
		scopeError = null;
		try {
			if (type === 'group') {
				const groups = await listGroups();
				if (seq !== scopeLoadSeq) return;
				scopeOptions = groups.map((g) => ({ value: String(g.id), label: g.name }));
			} else if (type === 'tag') {
				const tags = await listTags();
				if (seq !== scopeLoadSeq) return;
				scopeOptions = tags.map((t) => ({ value: String(t.id), label: t.name }));
			} else {
				const servers = await listServers();
				if (seq !== scopeLoadSeq) return;
				scopeOptions = servers.map((s) => ({ value: String(s.id), label: s.name }));
			}
			if (targetIdValue === '' && scopeOptions.length > 0) {
				targetIdValue = scopeOptions[0].value;
			}
		} catch (err) {
			if (seq !== scopeLoadSeq) return;
			scopeOptions = [];
			scopeError = formatMaintenanceApiError(err, 'Failed to load targets.');
		} finally {
			if (seq === scopeLoadSeq) {
				scopeLoading = false;
			}
		}
	}

	function handleScopeTypeChange(next: string): void {
		const typed = next as MaintenanceTargetType;
		targetType = typed;
		targetIdValue = '';
		void loadScopeTargets(typed);
	}

	function handleTimezoneSelect(next: string): void {
		if (next === '__custom__') {
			useCustomTimezone = true;
			customTimezone = timezone;
		} else {
			useCustomTimezone = false;
			timezone = next;
		}
	}

	$effect(() => {
		const current = modal;
		if (!current) return;
		errorMsg = null;
		busy = false;
		useCustomTimezone = false;
		customTimezone = '';

		if (current.kind === 'create') {
			const now = new Date();
			const defaultStart = new Date(now.getTime() + 60 * 60 * 1000);
			const defaultEnd = new Date(defaultStart.getTime() + 60 * 60 * 1000);
			name = '';
			description = '';
			enabled = true;
			scheduleType = 'one_time';
			startsAtLocal = toLocalDateTimeInput(defaultStart.toISOString());
			endsAtLocal = toLocalDateTimeInput(defaultEnd.toISOString());
			cronExpr = '0 2 * * *';
			durationMinutes = '60';
			timezone = 'UTC';
			targetType = allowAllScope ? 'all' : 'group';
			targetIdValue = '';
			suppressAlerts = true;
			excludeFromSLA = true;
			void loadScopeTargets(targetType);
		} else {
			const w = current.window;
			name = w.name;
			description = w.description ?? '';
			enabled = w.enabled;
			scheduleType = w.schedule_type;
			startsAtLocal = toLocalDateTimeInput(w.starts_at);
			endsAtLocal = toLocalDateTimeInput(w.ends_at);
			cronExpr = w.cron_expr ?? '0 2 * * *';
			durationMinutes = w.duration_minutes != null ? String(w.duration_minutes) : '60';
			timezone = w.timezone || 'UTC';
			targetType = w.target_type;
			targetIdValue = w.target_id != null ? String(w.target_id) : '';
			suppressAlerts = w.suppress_alerts;
			excludeFromSLA = w.exclude_from_sla;
			void loadScopeTargets(w.target_type);
		}
	});

	async function handleSubmit(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		if (!modal || busy) return;
		errorMsg = null;

		const trimmedName = name.trim();
		if (!trimmedName) {
			errorMsg = 'Name is required.';
			return;
		}

		let startsAtISO: string | null = null;
		let endsAtISO: string | null = null;
		let cronValue: string | null = null;
		let durationValue: number | null = null;
		const effectiveTimezone = (useCustomTimezone ? customTimezone : timezone).trim() || 'UTC';

		if (scheduleType === 'one_time') {
			startsAtISO = fromLocalDateTimeInput(startsAtLocal);
			endsAtISO = fromLocalDateTimeInput(endsAtLocal);
			if (!startsAtISO || !endsAtISO) {
				errorMsg = 'Start and end timestamps are required for a one-time window.';
				return;
			}
			if (new Date(endsAtISO).getTime() <= new Date(startsAtISO).getTime()) {
				errorMsg = 'End time must be after start time.';
				return;
			}
		} else {
			cronValue = cronExpr.trim();
			if (!cronValue) {
				errorMsg = 'A 5-field cron expression is required for a recurring window.';
				return;
			}
			const parsedDur = Number(durationMinutes);
			if (!Number.isInteger(parsedDur) || parsedDur < 1 || parsedDur > 10080) {
				errorMsg = 'Duration must be a whole number between 1 and 10080 minutes.';
				return;
			}
			durationValue = parsedDur;
		}

		let targetId: number | null = null;
		if (targetType !== 'all') {
			const parsedId = Number(targetIdValue);
			if (!Number.isInteger(parsedId) || parsedId <= 0) {
				errorMsg = `Select a ${targetType} target.`;
				return;
			}
			targetId = parsedId;
		}

		const payload: MaintenanceWindowInput = {
			name: trimmedName,
			description: description.trim(),
			enabled,
			schedule_type: scheduleType,
			starts_at: startsAtISO,
			ends_at: endsAtISO,
			cron_expr: cronValue,
			duration_minutes: durationValue,
			timezone: effectiveTimezone,
			target_type: targetType,
			target_id: targetId,
			suppress_alerts: suppressAlerts,
			exclude_from_sla: excludeFromSLA
		};

		busy = true;
		try {
			if (modal.kind === 'create') {
				await createMaintenanceWindow(payload);
				await onSuccess(`Created maintenance window "${trimmedName}".`);
			} else {
				await updateMaintenanceWindow(modal.window.id, payload);
				await onSuccess(`Updated maintenance window "${trimmedName}".`);
			}
		} catch (err) {
			errorMsg = formatMaintenanceApiError(
				err,
				modal.kind === 'create'
					? 'Unable to create maintenance window.'
					: 'Unable to update maintenance window.'
			);
		} finally {
			busy = false;
		}
	}

	const targetLabel = $derived(
		targetType === 'group' ? 'Group' : targetType === 'tag' ? 'Tag' : 'Server'
	);
</script>

<ModalShell
	open={modal !== null}
	title={modal?.kind === 'edit' ? 'Edit Maintenance Window' : 'New Maintenance Window'}
	descriptionText="Schedule planned maintenance to suppress firing alerts and exclude downtime from Uptime SLA."
	size="lg"
	{busy}
	testId="maintenance-window-modal"
	{onClose}
>
	<form autocomplete="off" novalidate onsubmit={handleSubmit}>
		<Card.Content class="max-h-[75vh] space-y-4 overflow-y-auto px-5 py-4">
			{#if errorMsg}
				<div
					role="alert"
					data-testid="maintenance-modal-error"
					class="flex items-start gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
				>
					<AlertCircle class="mt-0.5 size-4 shrink-0" aria-hidden="true" />
					<span>{errorMsg}</span>
				</div>
			{/if}

			<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
				<div class="space-y-1.5 sm:col-span-2">
					<label for="mw-name" class="block text-xs font-medium text-foreground">
						Name <span class="text-destructive">*</span>
					</label>
					<input
						id="mw-name"
						type="text"
						maxlength="120"
						required
						bind:value={name}
						disabled={busy}
						placeholder="e.g. Monthly kernel patching"
						class="h-8 w-full rounded-md border border-input bg-background px-2.5 text-sm text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
					/>
				</div>

				<div class="space-y-1.5 sm:col-span-2">
					<label for="mw-description" class="block text-xs font-medium text-foreground">
						Description
					</label>
					<input
						id="mw-description"
						type="text"
						maxlength="500"
						bind:value={description}
						disabled={busy}
						placeholder="Optional notes for operators"
						class="h-8 w-full rounded-md border border-input bg-background px-2.5 text-sm text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
					/>
				</div>
			</div>

			<div class="space-y-1.5">
				<span class="block text-xs font-medium text-foreground">Schedule Type</span>
				<div class="inline-flex rounded-md border border-input bg-muted/30 p-0.5" role="group" aria-label="Schedule type">
					<button
						type="button"
						data-testid="mw-schedule-one-time"
						disabled={busy}
						onclick={() => (scheduleType = 'one_time')}
						class="rounded px-3 py-1 text-xs font-medium transition-colors {scheduleType === 'one_time'
							? 'bg-background text-foreground shadow-xs'
							: 'text-muted-foreground hover:text-foreground'}"
					>
						One-time
					</button>
					<button
						type="button"
						data-testid="mw-schedule-recurring"
						disabled={busy}
						onclick={() => (scheduleType = 'recurring')}
						class="rounded px-3 py-1 text-xs font-medium transition-colors {scheduleType === 'recurring'
							? 'bg-background text-foreground shadow-xs'
							: 'text-muted-foreground hover:text-foreground'}"
					>
						Recurring
					</button>
				</div>
			</div>

			{#if scheduleType === 'one_time'}
				<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
					<div class="space-y-1.5">
						<label for="mw-starts-at" class="block text-xs font-medium text-foreground">
							Starts at (local time)
						</label>
						<input
							id="mw-starts-at"
							type="datetime-local"
							bind:value={startsAtLocal}
							disabled={busy}
							class="h-8 w-full rounded-md border border-input bg-background px-2.5 font-mono text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
						/>
					</div>
					<div class="space-y-1.5">
						<label for="mw-ends-at" class="block text-xs font-medium text-foreground">
							Ends at (local time)
						</label>
						<input
							id="mw-ends-at"
							type="datetime-local"
							bind:value={endsAtLocal}
							disabled={busy}
							class="h-8 w-full rounded-md border border-input bg-background px-2.5 font-mono text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
						/>
					</div>
				</div>
			{:else}
				<div class="space-y-3">
					<div class="space-y-1.5">
						<div class="flex flex-wrap items-center justify-between gap-2">
							<label for="mw-cron" class="block text-xs font-medium text-foreground">
								5-Field Cron Expression
							</label>
							<div class="flex flex-wrap gap-1.5">
								{#each CRON_PRESETS as preset (preset.expr)}
									<button
										type="button"
										disabled={busy}
										onclick={() => (cronExpr = preset.expr)}
										class="rounded border border-border bg-muted/40 px-2 py-0.5 text-[11px] font-medium text-foreground hover:bg-muted"
									>
										{preset.label}
									</button>
								{/each}
							</div>
						</div>
						<input
							id="mw-cron"
							type="text"
							bind:value={cronExpr}
							disabled={busy}
							placeholder="0 2 * * *"
							class="h-8 w-full rounded-md border border-input bg-background px-2.5 font-mono text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
						/>
						<p class="text-[11px] text-muted-foreground">
							Standard 5 fields: minute hour day-of-month month day-of-week (e.g. <code class="font-mono">30 23 * * *</code>).
						</p>
					</div>

					<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
						<div class="space-y-1.5">
							<label for="mw-duration" class="block text-xs font-medium text-foreground">
								Duration (minutes)
							</label>
							<input
								id="mw-duration"
								type="number"
								min="1"
								max="10080"
								step="1"
								bind:value={durationMinutes}
								disabled={busy}
								class="h-8 w-full rounded-md border border-input bg-background px-2.5 font-mono text-xs tabular-nums text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
							/>
						</div>

						<div class="space-y-1.5">
							<label for="mw-timezone" class="block text-xs font-medium text-foreground">
								IANA Timezone
							</label>
							{#if useCustomTimezone}
								<div class="flex gap-1.5">
									<input
										id="mw-timezone"
										type="text"
										bind:value={customTimezone}
										disabled={busy}
										placeholder="e.g. Asia/Jakarta"
										class="h-8 w-full rounded-md border border-input bg-background px-2.5 font-mono text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
									/>
									<Button
										type="button"
										variant="outline"
										size="sm"
										class="h-8 shrink-0 text-xs"
										onclick={() => (useCustomTimezone = false)}
									>
										List
									</Button>
								</div>
							{:else}
								<Select
									id="mw-timezone"
									aria-label="IANA Timezone"
									class="w-full"
									options={timezoneOptions}
									value={timezone}
									disabled={busy}
									onchange={handleTimezoneSelect}
								/>
							{/if}
						</div>
					</div>
				</div>
			{/if}

			<TargetScopePicker
				scopeTypeId="mw-target-type"
				scopeTargetId="mw-target-id"
				scopeTypeLabel="Target Scope"
				{scopeTypeOptions}
				scopeType={targetType}
				{targetLabel}
				targetOptions={scopeOptions}
				targetValue={targetIdValue}
				loading={scopeLoading}
				error={scopeError}
				disabled={busy}
				showTarget={targetType !== 'all'}
				onScopeTypeChange={handleScopeTypeChange}
				onTargetChange={(v) => (targetIdValue = v)}
				onRetry={() => void loadScopeTargets(targetType)}
			/>

			<div class="space-y-2 rounded-md border border-border bg-muted/20 p-3">
				<label class="flex items-center gap-2 text-xs text-foreground">
					<input type="checkbox" bind:checked={enabled} disabled={busy} class="rounded border-input" />
					<span class="font-medium">Window enabled</span>
				</label>
				<label class="flex items-center gap-2 text-xs text-foreground">
					<input type="checkbox" bind:checked={suppressAlerts} disabled={busy} class="rounded border-input" />
					<span>Suppress firing alerts while active</span>
				</label>
				<label class="flex items-center gap-2 text-xs text-foreground">
					<input type="checkbox" bind:checked={excludeFromSLA} disabled={busy} class="rounded border-input" />
					<span>Exclude downtime from Uptime SLA (24h / 7d / 30d)</span>
				</label>
			</div>
		</Card.Content>

		<Card.Footer class="flex justify-end gap-2 border-t border-border px-5 py-3">
			<Button type="button" variant="outline" size="sm" disabled={busy} onclick={onClose}>
				Cancel
			</Button>
			<Button type="submit" size="sm" disabled={busy} data-testid="maintenance-modal-submit">
				{#if busy}
					<Loader2 class="mr-1.5 size-3.5 animate-spin" aria-hidden="true" />
				{/if}
				{modal?.kind === 'edit' ? 'Save Changes' : 'Create Window'}
			</Button>
		</Card.Footer>
	</form>
</ModalShell>
