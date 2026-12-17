<script lang="ts" module>
	import type { TriageSchedule } from '$lib/triage/types';

	export type TriageScheduleModalState =
		| { kind: 'create' }
		| { kind: 'edit'; schedule: TriageSchedule };
</script>

<script lang="ts">
	import { untrack } from 'svelte';
	import { AlertCircle, Loader2, Plus, Trash2, X } from '@lucide/svelte';
	import { formatAlertApiError, formatChannelKind } from '$lib/alerts/client';
	import type { AlertChannel } from '$lib/alerts/types';
	import { listGroups, listServers, listTags } from '$lib/api/client';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import { Select, type SelectOption } from '$lib/components/ui/select';
	import {
		DEFAULT_TRIAGE_CHECKS,
		createTriageSchedule,
		formatTriageApiError,
		updateTriageSchedule
	} from '$lib/triage/client';
	import type {
		TriageCheckDescriptor,
		TriageDeliveryMode,
		TriageScheduleInput,
		TriageScopeType
	} from '$lib/triage/types';
	import { getBrowserTimeZone } from '$lib/utils/datetime';

	let {
		modal,
		channels,
		checks = DEFAULT_TRIAGE_CHECKS,
		onClose,
		onSuccess
	}: {
		modal: TriageScheduleModalState | null;
		channels: AlertChannel[];
		checks?: TriageCheckDescriptor[];
		onClose: () => void;
		onSuccess: (notice: string) => Promise<void> | void;
	} = $props();

	const BASE_TIMEZONES = [
		'Asia/Jakarta',
		'Asia/Singapore',
		'Asia/Tokyo',
		'UTC',
		'America/New_York',
		'America/Los_Angeles',
		'Europe/London',
		'Europe/Berlin'
	];

	const CUSTOM_TZ_VALUE = '__custom__';
	const TIME_24H_RE = /^([01]\d|2[0-3]):[0-5]\d$/;

	const SCOPE_TYPE_OPTIONS: SelectOption[] = [
		{ value: 'all', label: 'All servers' },
		{ value: 'group', label: 'Server group' },
		{ value: 'tag', label: 'Server tag' },
		{ value: 'server', label: 'Specific server' }
	];

	const WINDOW_OPTIONS: SelectOption[] = [
		{ value: '24', label: '24 hours (24h)' },
		{ value: '72', label: '72 hours (72h)' },
		{ value: '168', label: '7 days (7d)' }
	];

	const DELIVERY_MODE_OPTIONS: SelectOption[] = [
		{ value: 'always', label: 'Always send' },
		{ value: 'only_on_findings', label: 'Only on findings' }
	];

	let busy = $state(false);
	let errorMsg = $state<string | null>(null);

	let name = $state('');
	let enabled = $state(true);
	let runTimes = $state<string[]>(['08:00']);
	let timezoneChoice = $state('Asia/Jakarta');
	let customTimezone = $state('');
	let scopeType = $state<TriageScopeType>('all');
	let scopeIdValue = $state('');
	let selectedChecks = $state<string[]>([]);
	let windowHoursValue = $state('24');
	let deliveryMode = $state<TriageDeliveryMode>('always');
	let selectedChannelIds = $state<number[]>([]);

	let scopeOptions = $state<SelectOption[]>([]);
	let scopeLoading = $state(false);
	let scopeError = $state<string | null>(null);
	let scopeLoadSeq = 0;

	const availableChecks = $derived(checks.length > 0 ? checks : DEFAULT_TRIAGE_CHECKS);

	const timezoneOptions = $derived.by((): SelectOption[] => {
		const browserTz = getBrowserTimeZone();
		const list = BASE_TIMEZONES.includes(browserTz)
			? BASE_TIMEZONES
			: [browserTz, ...BASE_TIMEZONES];
		return [
			...list.map((tz) => ({ value: tz, label: tz })),
			{ value: CUSTOM_TZ_VALUE, label: 'Custom IANA timezone…' }
		];
	});

	const isEdit = $derived(modal?.kind === 'edit');
	const title = $derived(isEdit ? 'Edit scheduled report' : 'Create scheduled report');
	const scopeTargetLabel = $derived(
		scopeType === 'group' ? 'Server group' : scopeType === 'tag' ? 'Server tag' : 'Server'
	);

	async function loadScopeTargets(type: TriageScopeType): Promise<void> {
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
				scopeOptions = servers.map((s) => ({
					value: String(s.id),
					label: `${s.name} (${s.hostname})`
				}));
			}
		} catch (err) {
			if (seq !== scopeLoadSeq) return;
			scopeOptions = [];
			scopeError = formatAlertApiError(err, 'Unable to load scope targets.');
		} finally {
			if (seq === scopeLoadSeq) {
				scopeLoading = false;
			}
		}
	}

	function applyTimezoneState(tz: string) {
		const trimmed = tz.trim() || getBrowserTimeZone();
		const hasPreset = timezoneOptions.some((o) => o.value === trimmed && o.value !== CUSTOM_TZ_VALUE);
		if (hasPreset) {
			timezoneChoice = trimmed;
			customTimezone = '';
		} else {
			timezoneChoice = CUSTOM_TZ_VALUE;
			customTimezone = trimmed;
		}
	}

	$effect(() => {
		const currentModal = modal;
		if (!currentModal) return;
		untrack(() => {
			errorMsg = null;
			busy = false;
			if (currentModal.kind === 'create') {
				name = '';
				enabled = true;
				runTimes = ['08:00'];
				applyTimezoneState(getBrowserTimeZone());
				scopeType = 'all';
				scopeIdValue = '';
				selectedChecks = availableChecks.map((c) => c.id);
				windowHoursValue = '24';
				deliveryMode = 'always';
				selectedChannelIds = [];
				scopeOptions = [];
				scopeLoading = false;
				scopeError = null;
			} else {
				const s = currentModal.schedule;
				name = s.name;
				enabled = s.enabled;
				runTimes = s.runTimes?.length ? [...s.runTimes] : ['08:00'];
				applyTimezoneState(s.timezone || getBrowserTimeZone());
				scopeType = s.scopeType;
				scopeIdValue = s.scopeId !== null && s.scopeId !== undefined ? String(s.scopeId) : '';
				selectedChecks = s.checks?.length ? [...s.checks] : availableChecks.map((c) => c.id);
				windowHoursValue = String(s.windowHours || 24);
				deliveryMode = s.deliveryMode || 'always';
				selectedChannelIds = [...(s.channelIds ?? [])];
				void loadScopeTargets(s.scopeType);
			}
		});
	});

	function handleScopeTypeChange(next: string) {
		const nextType = next as TriageScopeType;
		if (nextType === scopeType) return;
		scopeType = nextType;
		scopeIdValue = '';
		void loadScopeTargets(nextType);
	}

	function addTimeSlot() {
		if (runTimes.length >= 6) return;
		runTimes = [...runTimes, '20:00'];
	}

	function removeTimeSlot(index: number) {
		if (runTimes.length <= 1) return;
		runTimes = runTimes.filter((_, idx) => idx !== index);
	}

	function updateTimeSlot(index: number, value: string) {
		runTimes = runTimes.map((item, idx) => (idx === index ? value : item));
	}

	function toggleCheck(checkId: string) {
		if (selectedChecks.includes(checkId)) {
			selectedChecks = selectedChecks.filter((id) => id !== checkId);
		} else {
			selectedChecks = [...selectedChecks, checkId];
		}
	}

	function toggleChannel(channelId: number) {
		if (selectedChannelIds.includes(channelId)) {
			selectedChannelIds = selectedChannelIds.filter((id) => id !== channelId);
		} else {
			selectedChannelIds = [...selectedChannelIds, channelId];
		}
	}

	function isValidIanaTimeZone(tz: string): boolean {
		if (!tz) return false;
		try {
			Intl.DateTimeFormat(undefined, { timeZone: tz });
			return true;
		} catch {
			return false;
		}
	}

	async function handleSubmit(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		if (!modal || busy) return;
		errorMsg = null;

		const cleanName = name.trim();
		if (!cleanName) {
			errorMsg = 'Schedule name is required.';
			return;
		}

		const normalizedTimes = runTimes.map((t) => t.trim());
		if (normalizedTimes.length < 1 || normalizedTimes.length > 6) {
			errorMsg = 'Provide between 1 and 6 daily run times.';
			return;
		}
		for (const t of normalizedTimes) {
			if (!TIME_24H_RE.test(t)) {
				errorMsg = `Invalid time "${t || '(empty)'}". Use 24-hour HH:MM format (00:00–23:59).`;
				return;
			}
		}
		if (new Set(normalizedTimes).size !== normalizedTimes.length) {
			errorMsg = 'Daily run times must be unique.';
			return;
		}

		const resolvedTimezone =
			timezoneChoice === CUSTOM_TZ_VALUE ? customTimezone.trim() : timezoneChoice.trim();
		if (!isValidIanaTimeZone(resolvedTimezone)) {
			errorMsg = 'Please enter a valid IANA timezone (e.g. Asia/Jakarta or UTC).';
			return;
		}

		if (selectedChecks.length === 0) {
			errorMsg = 'Select at least one diagnostic check.';
			return;
		}

		let parsedScopeId: number | null = null;
		if (scopeType !== 'all') {
			const num = Number(scopeIdValue);
			if (!scopeIdValue || !Number.isInteger(num) || num <= 0) {
				errorMsg = `Please select a ${scopeTargetLabel.toLowerCase()}.`;
				return;
			}
			parsedScopeId = num;
		}

		const windowHours = Number(windowHoursValue);
		if (!Number.isInteger(windowHours) || windowHours < 1 || windowHours > 168) {
			errorMsg = 'Lookback window must be between 1 and 168 hours.';
			return;
		}

		const payload: TriageScheduleInput = {
			name: cleanName,
			enabled,
			scopeType,
			scopeId: parsedScopeId,
			checks: [...selectedChecks],
			runTimes: normalizedTimes,
			timezone: resolvedTimezone,
			windowHours,
			deliveryMode,
			channelIds: [...selectedChannelIds]
		};

		busy = true;
		try {
			if (modal.kind === 'create') {
				const created = await createTriageSchedule(payload);
				await onSuccess(`Created scheduled report "${created.name}".`);
			} else {
				const updated = await updateTriageSchedule(modal.schedule.id, payload);
				await onSuccess(`Updated scheduled report "${updated.name}".`);
			}
		} catch (err) {
			errorMsg = formatTriageApiError(err, 'Unable to save scheduled report.');
		} finally {
			busy = false;
		}
	}

	const inputClass =
		'h-8 w-full rounded-md border border-input bg-background px-2.5 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring';
</script>

<svelte:window
	onkeydown={(event) => {
		if (modal && event.key === 'Escape' && !busy) {
			onClose();
		}
	}}
/>

{#if modal}
	<div
		role="dialog"
		aria-modal="true"
		aria-labelledby="triage-schedule-modal-title"
		class="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-xs dark:bg-black/70"
	>
		<Card.Root class="w-full max-w-xl gap-0 py-0 shadow-lg">
			<Card.Header class="flex flex-row items-start justify-between gap-4 border-b border-border px-5 py-4">
				<div>
					<Card.Title id="triage-schedule-modal-title" class="text-base">{title}</Card.Title>
					<Card.Description class="mt-0.5 text-xs">
						Run diagnostics automatically across servers and send summary reports to notification channels.
					</Card.Description>
				</div>
				<Button
					type="button"
					variant="ghost"
					size="icon-sm"
					onclick={onClose}
					disabled={busy}
					aria-label="Close"
				>
					<X class="size-4" aria-hidden="true" />
				</Button>
			</Card.Header>

			<form onsubmit={handleSubmit} novalidate>
				<Card.Content class="max-h-[75vh] space-y-3.5 overflow-y-auto px-5 py-4">
					{#if errorMsg}
						<div
							role="alert"
							data-testid="triage-schedule-modal-error"
							class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
						>
							<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
							<span>{errorMsg}</span>
						</div>
					{/if}

					<div class="space-y-1.5">
						<label for="schedule-name" class="block text-xs font-medium text-foreground">
							Schedule name
						</label>
						<input
							id="schedule-name"
							type="text"
							autocomplete="off"
							placeholder="Daily Morning Security & Kernel Check"
							bind:value={name}
							disabled={busy}
							class={inputClass}
						/>
					</div>

					<div class="space-y-1.5">
						<div class="flex items-center justify-between gap-2">
							<span class="block text-xs font-medium text-foreground">
								Daily run times (24h HH:MM)
							</span>
							{#if runTimes.length < 6}
								<Button
									type="button"
									variant="outline"
									size="xs"
									onclick={addTimeSlot}
									disabled={busy}
									data-testid="add-run-time-btn"
								>
									<Plus class="size-3" aria-hidden="true" />
									<span>Add time</span>
								</Button>
							{/if}
						</div>
						<div class="grid grid-cols-2 gap-2 sm:grid-cols-3">
							{#each runTimes as timeVal, idx (idx)}
								<div class="flex items-center gap-1">
									<input
										type="text"
										inputmode="numeric"
										placeholder="08:00"
										aria-label={`Run time ${idx + 1}`}
										value={timeVal}
										oninput={(e) => updateTimeSlot(idx, (e.currentTarget as HTMLInputElement).value)}
										disabled={busy}
										class={`${inputClass} font-mono`}
									/>
									{#if runTimes.length > 1}
										<Button
											type="button"
											variant="ghost"
											size="icon-sm"
											onclick={() => removeTimeSlot(idx)}
											disabled={busy}
											aria-label={`Remove run time ${idx + 1}`}
											class="size-8 shrink-0 text-muted-foreground hover:text-destructive"
										>
											<Trash2 class="size-3.5" aria-hidden="true" />
										</Button>
									{/if}
								</div>
							{/each}
						</div>
					</div>

					<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
						<div class="space-y-1.5">
							<label for="schedule-timezone" class="block text-xs font-medium text-foreground">
								Timezone (IANA)
							</label>
							<Select
								id="schedule-timezone"
								aria-label="Timezone"
								class="w-full"
								options={timezoneOptions}
								value={timezoneChoice}
								disabled={busy}
								onchange={(val) => (timezoneChoice = val)}
							/>
						</div>

						{#if timezoneChoice === CUSTOM_TZ_VALUE}
							<div class="space-y-1.5">
								<label for="schedule-custom-timezone" class="block text-xs font-medium text-foreground">
									Custom IANA timezone
								</label>
								<input
									id="schedule-custom-timezone"
									type="text"
									placeholder="Asia/Bangkok"
									bind:value={customTimezone}
									disabled={busy}
									class={`${inputClass} font-mono`}
								/>
							</div>
						{:else}
							<div class="space-y-1.5">
								<label for="schedule-window" class="block text-xs font-medium text-foreground">
									Lookback window
								</label>
								<Select
									id="schedule-window"
									aria-label="Lookback window"
									class="w-full"
									options={WINDOW_OPTIONS}
									value={windowHoursValue}
									disabled={busy}
									onchange={(val) => (windowHoursValue = val)}
								/>
							</div>
						{/if}
					</div>

					{#if timezoneChoice === CUSTOM_TZ_VALUE}
						<div class="space-y-1.5">
							<label for="schedule-window-custom" class="block text-xs font-medium text-foreground">
								Lookback window
							</label>
							<Select
								id="schedule-window-custom"
								aria-label="Lookback window"
								class="w-full"
								options={WINDOW_OPTIONS}
								value={windowHoursValue}
								disabled={busy}
								onchange={(val) => (windowHoursValue = val)}
							/>
						</div>
					{/if}

					<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
						<div class="space-y-1.5">
							<label for="schedule-scope-type" class="block text-xs font-medium text-foreground">
								Scope
							</label>
							<Select
								id="schedule-scope-type"
								aria-label="Scope"
								class="w-full"
								options={SCOPE_TYPE_OPTIONS}
								value={scopeType}
								disabled={busy}
								onchange={handleScopeTypeChange}
							/>
						</div>

						{#if scopeType !== 'all'}
							<div class="space-y-1.5">
								<label for="schedule-scope-target" class="block text-xs font-medium text-foreground">
									{scopeTargetLabel}
								</label>
								{#if scopeLoading}
									<div class="flex h-8 items-center gap-2 rounded-md border border-input bg-muted/30 px-2.5 text-xs text-muted-foreground">
										<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
										<span>Loading options…</span>
									</div>
								{:else if scopeError}
									<div class="flex items-center justify-between gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-2.5 py-1.5 text-xs text-destructive">
										<span class="truncate">{scopeError}</span>
										<button
											type="button"
											class="shrink-0 underline"
											onclick={() => loadScopeTargets(scopeType)}
										>
											Retry
										</button>
									</div>
								{:else}
									<Select
										id="schedule-scope-target"
										aria-label={scopeTargetLabel}
										class="w-full"
										placeholder={scopeOptions.length === 0 ? `No ${scopeTargetLabel.toLowerCase()}s available` : `Select ${scopeTargetLabel.toLowerCase()}…`}
										options={scopeOptions}
										value={scopeIdValue}
										disabled={busy || scopeOptions.length === 0}
										onchange={(val) => (scopeIdValue = val)}
									/>
								{/if}
							</div>
						{/if}

						<div class="space-y-1.5">
							<label for="schedule-delivery-mode" class="block text-xs font-medium text-foreground">
								Delivery mode
							</label>
							<Select
								id="schedule-delivery-mode"
								aria-label="Delivery mode"
								class="w-full"
								options={DELIVERY_MODE_OPTIONS}
								value={deliveryMode}
								disabled={busy}
								onchange={(val) => (deliveryMode = val as TriageDeliveryMode)}
							/>
						</div>
					</div>

					<div class="space-y-1.5">
						<span class="block text-xs font-medium text-foreground">Diagnostic checks</span>
						<div class="space-y-1.5 rounded-md border border-border bg-muted/20 p-2.5">
							{#each availableChecks as check (check.id)}
								<label class="flex cursor-pointer items-start gap-2 rounded px-1.5 py-1 text-xs hover:bg-muted/50">
									<input
										type="checkbox"
										checked={selectedChecks.includes(check.id)}
										onchange={() => toggleCheck(check.id)}
										disabled={busy}
										class="mt-0.5 size-3.5 rounded border border-input accent-primary"
									/>
									<span class="min-w-0">
										<span class="block font-medium text-foreground">{check.label}</span>
										{#if check.description}
											<span class="block text-[11px] text-muted-foreground">{check.description}</span>
										{/if}
									</span>
								</label>
							{/each}
						</div>
					</div>

					<div class="space-y-1.5">
						<span class="block text-xs font-medium text-foreground">Notification channels</span>
						{#if channels.length === 0}
							<p class="rounded-md border border-border bg-muted/40 px-3 py-2 text-xs text-muted-foreground">
								No notification channels configured yet. Create channels in the Notification Channels tab.
							</p>
						{:else}
							<div class="max-h-36 space-y-1.5 overflow-y-auto rounded-md border border-border bg-muted/20 p-2.5">
								{#each channels as channel (channel.id)}
									<label class="flex cursor-pointer items-center justify-between gap-2 rounded px-1.5 py-1 text-xs hover:bg-muted/50">
										<span class="flex items-center gap-2">
											<input
												type="checkbox"
												checked={selectedChannelIds.includes(channel.id)}
												onchange={() => toggleChannel(channel.id)}
												disabled={busy}
												class="size-3.5 rounded border border-input accent-primary"
											/>
											<span class="font-medium text-foreground">{channel.name}</span>
										</span>
										<span class="flex items-center gap-1.5 text-[11px] text-muted-foreground">
											<span>{formatChannelKind(channel.kind)}</span>
											{#if !channel.enabled}
												<span class="text-amber-700 dark:text-amber-300">(disabled)</span>
											{/if}
										</span>
									</label>
								{/each}
							</div>
						{/if}
					</div>

					<div class="pt-1">
						<label class="flex items-center gap-2 text-xs text-foreground">
							<input
								type="checkbox"
								bind:checked={enabled}
								disabled={busy}
								class="size-3.5 rounded border border-input accent-primary"
							/>
							<span>Schedule enabled</span>
						</label>
					</div>
				</Card.Content>

				<Card.Footer class="flex justify-end gap-2 border-t border-border px-5 py-3.5 [.border-t]:pt-3.5">
					<Button type="button" variant="outline" size="sm" onclick={onClose} disabled={busy}>
						Cancel
					</Button>
					<Button type="submit" size="sm" disabled={busy}>
						{#if busy}
							<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
						{/if}
						<span>{isEdit ? 'Save schedule' : 'Create schedule'}</span>
					</Button>
				</Card.Footer>
			</form>
		</Card.Root>
	</div>
{/if}
