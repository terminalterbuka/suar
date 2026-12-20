<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import { AlertCircle, CalendarClock, Loader2, X } from '@lucide/svelte';
	import {
		getFleetOverview,
		listGroups,
		listTags,
		type Group,
		type Tag
	} from '$lib/api/client';
	import { Button } from '$lib/components/ui/button';
	import {
		createRunbookSchedule,
		formatRunbookApiError,
		formatRunbookScope,
		previewRunbookSchedule,
		updateRunbookSchedule
	} from '$lib/runbooks/client';
	import type {
		Runbook,
		RunbookExecuteScopeType,
		RunbookMisfirePolicy,
		RunbookOverlapPolicy,
		RunbookSchedule,
		RunbookScheduleInput,
		RunbookSchedulePreviewTime,
		RunbookScheduleScopeMode,
		RunbookScheduleType
	} from '$lib/runbooks/types';
	import { formatUtcTime, getBrowserTimeZone } from '$lib/utils/datetime';

	let {
		open,
		schedule = null,
		runbooks,
		onClose,
		onSaved
	}: {
		open: boolean;
		schedule?: RunbookSchedule | null;
		runbooks: Runbook[];
		onClose: () => void;
		onSaved: (saved: RunbookSchedule) => void;
	} = $props();

	const CRON_PRESETS: Array<{ label: string; expr: string }> = [
		{ label: 'Hourly', expr: '0 * * * *' },
		{ label: 'Daily (02:00)', expr: '0 2 * * *' },
		{ label: 'Weekly (Sun 03:00)', expr: '0 3 * * 0' },
		{ label: 'Monthly (1st 04:00)', expr: '0 4 1 * *' }
	];

	const COMMON_TIMEZONES = [
		'Asia/Jakarta',
		'Asia/Makassar',
		'Asia/Jayapura',
		'Asia/Singapore',
		'Asia/Tokyo',
		'UTC',
		'Europe/London',
		'Europe/Berlin',
		'America/New_York',
		'America/Chicago',
		'America/Los_Angeles',
		'Australia/Sydney'
	];

	let name = $state('');
	let runbookId = $state<number>(0);
	let enabled = $state(true);
	let scheduleType = $state<RunbookScheduleType>('recurring');
	let cronExpr = $state('0 2 * * *');
	let runAtLocal = $state('');
	let timezone = $state('UTC');
	let tzFilter = $state('');
	let scopeMode = $state<RunbookScheduleScopeMode>('inherit');
	let scopeType = $state<RunbookExecuteScopeType>('all');
	let scopeId = $state<number | null>(null);
	let selectedServerIds = $state<number[]>([]);
	let overlapPolicy = $state<RunbookOverlapPolicy>('skip');
	let misfirePolicy = $state<RunbookMisfirePolicy>('skip');
	let timeoutSeconds = $state(60);

	let groups = $state<Group[]>([]);
	let tags = $state<Tag[]>([]);
	let servers = $state<Array<{ id: number; name: string }>>([]);

	let previewRuns = $state<RunbookSchedulePreviewTime[]>([]);
	let effectiveTargetCount = $state<number | null>(null);
	let effectiveTargets = $state<string[]>([]);
	let targetError = $state<string | null>(null);
	let previewError = $state<string | null>(null);

	const selectedRunbook = $derived(runbooks.find((r) => r.id === runbookId) ?? null);
	let previewLoading = $state(false);
	let submitError = $state<string | null>(null);
	let saving = $state(false);

	let previewTimer: ReturnType<typeof setTimeout> | null = null;
	let previewAbort: AbortController | null = null;
	let initializedForKey = '';

	const availableTimezones = $derived.by(() => {
		const browserTz = getBrowserTimeZone();
		const base = Array.from(new Set([browserTz, timezone, ...COMMON_TIMEZONES].filter(Boolean)));
		const q = tzFilter.trim().toLowerCase();
		if (!q) return base;
		return base.filter((tz) => tz.toLowerCase().includes(q));
	});

	function toLocalDateTimeInput(iso?: string | null): string {
		if (!iso) {
			const d = new Date(Date.now() + 3600_000);
			d.setSeconds(0, 0);
			return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}T${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
		}
		const d = new Date(iso);
		if (Number.isNaN(d.getTime())) return '';
		return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}T${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
	}

	function parseRunAtIso(): string | null {
		if (!runAtLocal) return null;
		const parsed = new Date(runAtLocal);
		if (Number.isNaN(parsed.getTime())) return null;
		return parsed.toISOString();
	}

	function resetForm() {
		submitError = null;
		previewError = null;
		previewRuns = [];
		effectiveTargetCount = null;
		effectiveTargets = [];
		targetError = null;
		tzFilter = '';
		if (schedule) {
			name = schedule.name;
			runbookId = schedule.runbookId;
			enabled = schedule.enabled;
			scheduleType = schedule.scheduleType;
			cronExpr = schedule.cronExpr ?? '0 2 * * *';
			runAtLocal = toLocalDateTimeInput(schedule.runAt);
			timezone = schedule.timezone || getBrowserTimeZone() || 'UTC';
			scopeMode = schedule.scopeMode || 'override';
			scopeType = schedule.scopeType;
			scopeId = schedule.scopeId ?? null;
			selectedServerIds = [...(schedule.serverIds ?? [])];
			overlapPolicy = schedule.overlapPolicy;
			misfirePolicy = schedule.misfirePolicy;
			timeoutSeconds = schedule.timeoutSeconds;
		} else {
			name = '';
			runbookId = runbooks[0]?.id ?? 0;
			enabled = true;
			scheduleType = 'recurring';
			cronExpr = '0 2 * * *';
			runAtLocal = toLocalDateTimeInput(null);
			timezone = getBrowserTimeZone() || 'Asia/Jakarta';
			scopeMode = 'inherit';
			scopeType = 'all';
			scopeId = null;
			selectedServerIds = [];
			overlapPolicy = 'skip';
			misfirePolicy = 'skip';
			timeoutSeconds = runbooks[0]?.timeoutSeconds ?? 60;
		}
	}

	$effect(() => {
		if (!open) {
			initializedForKey = '';
			return;
		}
		const key = schedule ? `edit:${schedule.id}` : 'create';
		if (initializedForKey !== key) {
			initializedForKey = key;
			resetForm();
			queuePreview();
		}
	});

	function queuePreview() {
		if (!open) return;
		if (previewTimer) clearTimeout(previewTimer);
		previewTimer = setTimeout(() => {
			void runPreview();
		}, 250);
	}

	async function runPreview() {
		if (previewAbort) previewAbort.abort();
		previewAbort = new AbortController();
		previewError = null;
		if (!timezone.trim()) {
			previewRuns = [];
			previewError = 'Select an IANA timezone.';
			return;
		}
		if (scheduleType === 'recurring' && !cronExpr.trim()) {
			previewRuns = [];
			previewError = 'Enter a 5-field cron expression.';
			return;
		}
		const runAtIso = scheduleType === 'once' ? parseRunAtIso() : null;
		if (scheduleType === 'once' && !runAtIso) {
			previewRuns = [];
			previewError = 'Select a valid date and time.';
			return;
		}

		previewLoading = true;
		try {
			const res = await previewRunbookSchedule(
				{
					scheduleType,
					cronExpr: scheduleType === 'recurring' ? cronExpr.trim() : undefined,
					runAt: runAtIso,
					timezone: timezone.trim(),
					count: 5,
					runbookId: runbookId || undefined,
					scopeMode,
					scopeType: scopeMode === 'override' ? scopeType : undefined,
					scopeId: scopeMode === 'override' && scopeType !== 'all' && scopeType !== 'custom' ? scopeId : undefined,
					serverIds: scopeMode === 'override' && scopeType === 'custom' ? selectedServerIds : undefined
				},
				fetch,
				{ signal: previewAbort.signal }
			);
			previewRuns = res.nextRuns ?? [];
			effectiveTargetCount = res.effectiveTargetCount ?? null;
			effectiveTargets = res.effectiveTargets ?? [];
			targetError = res.targetError ?? null;
		} catch (err) {
			if (previewAbort?.signal.aborted) return;
			previewRuns = [];
			previewError = formatRunbookApiError(err, 'Invalid schedule expression or timezone.');
		} finally {
			if (!previewAbort?.signal.aborted) {
				previewLoading = false;
			}
		}
	}

	onMount(async () => {
		try {
			const [g, t, ov] = await Promise.all([
				listGroups(),
				listTags(),
				getFleetOverview({ pageSize: 200 })
			]);
			groups = g;
			tags = t;
			servers = ov.servers.map((s) => ({ id: s.id, name: s.name }));
		} catch {
			// Best-effort options loading; form remains usable for All scope.
		}
	});

	onDestroy(() => {
		if (previewTimer) clearTimeout(previewTimer);
		if (previewAbort) previewAbort.abort();
	});

	async function handleSubmit(event: SubmitEvent) {
		event.preventDefault();
		submitError = null;
		if (!name.trim()) {
			submitError = 'Schedule name is required.';
			return;
		}
		if (!runbookId) {
			submitError = 'Select a runbook.';
			return;
		}
		const payload: RunbookScheduleInput = {
			name: name.trim(),
			runbookId,
			enabled,
			scheduleType,
			timezone: timezone.trim(),
			scopeMode,
			scopeType: scopeMode === 'override' ? scopeType : (selectedRunbook?.defaultScopeType ?? 'all'),
			scopeId:
				scopeMode === 'override'
					? scopeType === 'all' || scopeType === 'custom'
						? null
						: scopeId
					: (selectedRunbook?.defaultScopeId ?? null),
			serverIds: scopeMode === 'override' && scopeType === 'custom' ? selectedServerIds : undefined,
			overlapPolicy,
			misfirePolicy,
			timeoutSeconds: Number(timeoutSeconds) || 60
		};
		if (scheduleType === 'recurring') {
			payload.cronExpr = cronExpr.trim();
			payload.runAt = null;
		} else {
			const iso = parseRunAtIso();
			if (!iso) {
				submitError = 'Select a valid future date and time.';
				return;
			}
			payload.runAt = iso;
			payload.cronExpr = null;
		}

		saving = true;
		try {
			const saved = schedule
				? await updateRunbookSchedule(schedule.id, payload)
				: await createRunbookSchedule(payload);
			onSaved(saved);
			onClose();
		} catch (err) {
			submitError = formatRunbookApiError(err, 'Failed to save schedule.');
		} finally {
			saving = false;
		}
	}
</script>

{#if open}
	<div
		class="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4"
		role="dialog"
		aria-modal="true"
		aria-labelledby="schedule-modal-title"
		data-testid="runbook-schedule-modal"
	>
		<div class="max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-lg border border-border bg-card shadow-xl">
			<div class="flex items-center justify-between border-b border-border px-5 py-3.5">
				<div class="flex items-center gap-2">
					<CalendarClock class="size-4 text-muted-foreground" aria-hidden="true" />
					<h2 id="schedule-modal-title" class="text-sm font-semibold text-foreground">
						{schedule ? 'Edit Runbook Schedule' : 'New Runbook Schedule'}
					</h2>
				</div>
				<Button type="button" variant="ghost" size="icon-sm" onclick={onClose} aria-label="Close">
					<X class="size-4" />
				</Button>
			</div>

			<form onsubmit={handleSubmit} autocomplete="off" class="space-y-4 p-5">
				{#if submitError}
					<div class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive" role="alert">
						<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
						<span>{submitError}</span>
					</div>
				{/if}

				<div class="grid gap-3 sm:grid-cols-2">
					<div>
						<label for="sched-name" class="mb-1 block text-xs font-medium text-foreground">Name</label>
						<input
							id="sched-name"
							name="suar_schedule_name"
							autocomplete="off"
							type="text"
							bind:value={name}
							placeholder="Nightly health check"
							class="w-full rounded-md border border-input bg-background px-3 py-1.5 text-xs text-foreground"
						/>
					</div>
					<div>
						<label for="sched-runbook" class="mb-1 block text-xs font-medium text-foreground">Runbook</label>
						<select
							id="sched-runbook"
							bind:value={runbookId}
							onchange={queuePreview}
							class="w-full rounded-md border border-input bg-background px-3 py-1.5 text-xs text-foreground"
						>
							{#each runbooks as rb (rb.id)}
								<option value={rb.id}>{rb.name}</option>
							{/each}
						</select>
					</div>
				</div>

				<div class="space-y-2 rounded-md border border-border bg-muted/20 p-3">
					<div class="flex flex-wrap items-center justify-between gap-2">
						<span class="text-xs font-medium text-foreground">Schedule Type</span>
						<div class="inline-flex rounded-md border border-border bg-background p-0.5 text-xs">
							<button
								type="button"
								class={`rounded px-2.5 py-1 ${scheduleType === 'recurring' ? 'bg-primary text-primary-foreground' : 'text-muted-foreground hover:text-foreground'}`}
								onclick={() => {
									scheduleType = 'recurring';
									queuePreview();
								}}
							>
								Recurring
							</button>
							<button
								type="button"
								class={`rounded px-2.5 py-1 ${scheduleType === 'once' ? 'bg-primary text-primary-foreground' : 'text-muted-foreground hover:text-foreground'}`}
								onclick={() => {
									scheduleType = 'once';
									queuePreview();
								}}
							>
								One-time
							</button>
						</div>
					</div>

					{#if scheduleType === 'recurring'}
						<div class="flex flex-wrap gap-1.5">
							{#each CRON_PRESETS as preset (preset.expr)}
								<button
									type="button"
									class="rounded border border-border bg-background px-2 py-0.5 text-[11px] text-muted-foreground hover:border-foreground/40 hover:text-foreground"
									onclick={() => {
										cronExpr = preset.expr;
										queuePreview();
									}}
								>
									{preset.label}
								</button>
							{/each}
						</div>
						<div class="grid gap-3 sm:grid-cols-2">
							<div>
								<label for="sched-cron" class="mb-1 block text-xs font-medium text-foreground">
									Cron (5-field: min hour dom month dow)
								</label>
								<input
									id="sched-cron"
									name="suar_schedule_cron"
									autocomplete="off"
									type="text"
									bind:value={cronExpr}
									oninput={queuePreview}
									placeholder="0 2 * * *"
									class="w-full rounded-md border border-input bg-background px-3 py-1.5 font-mono text-xs text-foreground"
								/>
							</div>
							<div>
								<label for="sched-tz" class="mb-1 block text-xs font-medium text-foreground">Timezone (IANA)</label>
								<input
									type="text"
									autocomplete="off"
									name="suar_schedule_tz_filter"
									placeholder="Filter timezone…"
									bind:value={tzFilter}
									class="mb-1 w-full rounded-md border border-input bg-background px-2 py-1 text-[11px] text-foreground"
								/>
								<select
									id="sched-tz"
									bind:value={timezone}
									onchange={queuePreview}
									class="w-full rounded-md border border-input bg-background px-3 py-1.5 text-xs text-foreground"
								>
									{#each availableTimezones as tz (tz)}
										<option value={tz}>{tz}</option>
									{/each}
								</select>
							</div>
						</div>
					{:else}
						<div class="grid gap-3 sm:grid-cols-2">
							<div>
								<label for="sched-run-at" class="mb-1 block text-xs font-medium text-foreground">Run At</label>
								<input
									id="sched-run-at"
									name="suar_schedule_run_at"
									autocomplete="off"
									type="datetime-local"
									bind:value={runAtLocal}
									onchange={queuePreview}
									class="w-full rounded-md border border-input bg-background px-3 py-1.5 text-xs text-foreground"
								/>
							</div>
							<div>
								<label for="sched-tz-once" class="mb-1 block text-xs font-medium text-foreground">Timezone (IANA)</label>
								<select
									id="sched-tz-once"
									bind:value={timezone}
									onchange={queuePreview}
									class="w-full rounded-md border border-input bg-background px-3 py-1.5 text-xs text-foreground"
								>
									{#each availableTimezones as tz (tz)}
										<option value={tz}>{tz}</option>
									{/each}
								</select>
							</div>
						</div>
					{/if}

					<div class="rounded border border-border/70 bg-background/70 p-2.5 text-[11px]" data-testid="schedule-preview-box">
						<div class="mb-1 flex items-center justify-between font-medium text-foreground">
							<span>Next runs preview ({timezone})</span>
							{#if previewLoading}
								<Loader2 class="size-3 animate-spin text-muted-foreground" />
							{/if}
						</div>
						{#if previewError}
							<p class="text-destructive" data-testid="schedule-preview-error">{previewError}</p>
						{:else if previewRuns.length === 0}
							<p class="text-muted-foreground">No upcoming runs to display.</p>
						{:else}
							<ul class="space-y-0.5 font-mono text-muted-foreground">
								{#each previewRuns as item (item.utc)}
									<li title={formatUtcTime(item.utc) ?? item.utc}>{item.local}</li>
								{/each}
							</ul>
						{/if}
					</div>
				</div>

				<div class="space-y-2.5 rounded-md border border-border bg-muted/20 p-3" data-testid="schedule-scope-section">
					<div class="flex flex-wrap items-center justify-between gap-2">
						<span class="text-xs font-medium text-foreground">Target Scope</span>
						{#if selectedRunbook}
							<span class="text-[11px] text-muted-foreground" data-testid="runbook-default-scope-summary">
								Runbook default: <strong class="text-foreground">{formatRunbookScope(selectedRunbook.defaultScopeType, selectedRunbook.defaultScopeId)}</strong>
							</span>
						{/if}
					</div>
					<div class="flex flex-col gap-1.5 text-xs">
						<label class="flex items-center gap-2 text-foreground">
							<input
								type="radio"
								name="suar_schedule_scope_mode"
								value="inherit"
								bind:group={scopeMode}
								onchange={queuePreview}
								class="size-3.5"
							/>
							<span>Follow runbook default scope</span>
						</label>
						<label class="flex items-center gap-2 text-foreground">
							<input
								type="radio"
								name="suar_schedule_scope_mode"
								value="override"
								bind:group={scopeMode}
								onchange={queuePreview}
								class="size-3.5"
							/>
							<span>Override target scope for this schedule</span>
						</label>
					</div>

					{#if scopeMode === 'override'}
						<p class="text-[10px] text-muted-foreground">
							Replaces the runbook's default scope for this schedule only (does not merge targets).
						</p>
						<div class="grid gap-3 sm:grid-cols-2">
							<div>
								<label for="sched-scope-type" class="mb-1 block text-xs font-medium text-foreground">Override Scope</label>
								<select
									id="sched-scope-type"
									bind:value={scopeType}
									onchange={() => {
										scopeId = null;
										queuePreview();
									}}
									class="w-full rounded-md border border-input bg-background px-3 py-1.5 text-xs text-foreground"
								>
									<option value="all">All servers</option>
									<option value="group">Group</option>
									<option value="tag">Tag</option>
									<option value="server">Single server</option>
								</select>
							</div>
							{#if scopeType === 'group'}
								<div>
									<label for="sched-scope-group" class="mb-1 block text-xs font-medium text-foreground">Group</label>
									<select
										id="sched-scope-group"
										bind:value={scopeId}
										onchange={queuePreview}
										class="w-full rounded-md border border-input bg-background px-3 py-1.5 text-xs text-foreground"
									>
										<option value={null}>Select group…</option>
										{#each groups as g (g.id)}
											<option value={g.id}>{g.name}</option>
										{/each}
									</select>
								</div>
							{:else if scopeType === 'tag'}
								<div>
									<label for="sched-scope-tag" class="mb-1 block text-xs font-medium text-foreground">Tag</label>
									<select
										id="sched-scope-tag"
										bind:value={scopeId}
										onchange={queuePreview}
										class="w-full rounded-md border border-input bg-background px-3 py-1.5 text-xs text-foreground"
									>
										<option value={null}>Select tag…</option>
										{#each tags as t (t.id)}
											<option value={t.id}>#{t.name}</option>
										{/each}
									</select>
								</div>
							{:else if scopeType === 'server'}
								<div>
									<label for="sched-scope-srv" class="mb-1 block text-xs font-medium text-foreground">Server</label>
									<select
										id="sched-scope-srv"
										bind:value={scopeId}
										onchange={queuePreview}
										class="w-full rounded-md border border-input bg-background px-3 py-1.5 text-xs text-foreground"
									>
										<option value={null}>Select server…</option>
										{#each servers as s (s.id)}
											<option value={s.id}>{s.name}</option>
										{/each}
									</select>
								</div>
							{/if}
						</div>
					{/if}

					<div class="rounded border border-border/70 bg-background/70 px-2.5 py-2 text-[11px]" data-testid="schedule-effective-targets">
						{#if targetError}
							<span class="text-destructive">{targetError}</span>
						{:else if effectiveTargetCount === null}
							<span class="text-muted-foreground">Effective targets: pending preview…</span>
						{:else if effectiveTargetCount === 0}
							<span class="text-amber-700 dark:text-amber-300">Effective targets: 0 servers</span>
						{:else}
							<span class="text-foreground">
								Effective targets: <strong>{effectiveTargetCount} {effectiveTargetCount === 1 ? 'server' : 'servers'}</strong>
								{#if effectiveTargets.length > 0}
									<span class="text-muted-foreground"> ({effectiveTargets.join(', ')}{effectiveTargetCount > effectiveTargets.length ? ', …' : ''})</span>
								{/if}
							</span>
						{/if}
					</div>
				</div>

				<div class="grid gap-3 sm:grid-cols-3">
					<div>
						<label for="sched-overlap" class="mb-1 block text-xs font-medium text-foreground">Overlap Policy</label>
						<select
							id="sched-overlap"
							bind:value={overlapPolicy}
							class="w-full rounded-md border border-input bg-background px-3 py-1.5 text-xs text-foreground"
						>
							<option value="skip">Skip if still running</option>
							<option value="allow">Allow concurrent</option>
						</select>
						<p class="mt-0.5 text-[10px] text-muted-foreground">Recommended: skip prevents SSH pile-up.</p>
					</div>
					<div>
						<label for="sched-misfire" class="mb-1 block text-xs font-medium text-foreground">Misfire Policy</label>
						<select
							id="sched-misfire"
							bind:value={misfirePolicy}
							class="w-full rounded-md border border-input bg-background px-3 py-1.5 text-xs text-foreground"
						>
							<option value="skip">Skip missed</option>
							<option value="run_once">Run once</option>
						</select>
					</div>
					<div>
						<label for="sched-timeout" class="mb-1 block text-xs font-medium text-foreground">Timeout (seconds)</label>
						<input
							id="sched-timeout"
							name="suar_schedule_timeout"
							autocomplete="off"
							type="number"
							min="5"
							max="3600"
							bind:value={timeoutSeconds}
							class="w-full rounded-md border border-input bg-background px-3 py-1.5 text-xs tabular-nums text-foreground"
						/>
					</div>
				</div>

				<label class="flex items-center gap-2 text-xs text-foreground">
					<input type="checkbox" bind:checked={enabled} class="size-3.5 rounded border-input" />
					<span>Schedule enabled</span>
				</label>

				<div class="flex items-center justify-end gap-2 border-t border-border pt-3">
					<Button type="button" variant="ghost" size="sm" onclick={onClose} disabled={saving}>Cancel</Button>
					<Button type="submit" size="sm" disabled={saving || Boolean(previewError)}>
						{#if saving}
							<Loader2 class="size-3.5 animate-spin" />
						{/if}
						<span>{schedule ? 'Save Changes' : 'Create Schedule'}</span>
					</Button>
				</div>
			</form>
		</div>
	</div>
{/if}
