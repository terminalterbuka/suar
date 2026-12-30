<script lang="ts">
	import { onDestroy } from 'svelte';
	import {
		AlertCircle,
		AlertTriangle,
		ChevronDown,
		ChevronRight,
		Download,
		FileText,
		Loader2,
		RefreshCw,
		Terminal
	} from '@lucide/svelte';
	import {
		downloadMarkdownFile,
		exportEventPostmortemMarkdown,
		formatByteSize,
		formatForensicsApiError,
		formatIncidentDuration,
		getEventPostmortem,
		upsertEventPostmortem,
		type AlertEvent,
		type ForensicSnapshot,
		type ForensicsStatus,
		type IncidentPostmortem,
		type PostmortemStatus
	} from '$lib/api/forensics';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import ModalShell from '$lib/components/ui/ModalShell.svelte';
	import { Select, type SelectOption } from '$lib/components/ui/select';
	import TopProcessesTable from '$lib/components/alerts/TopProcessesTable.svelte';

	interface Props {
		event: AlertEvent | null;
		canManageAlerts: boolean;
		onClose: () => void;
		onSaved?: (postmortem: IncidentPostmortem) => Promise<void> | void;
	}

	const { event, canManageAlerts, onClose, onSaved }: Props = $props();

	const STATUS_OPTIONS: SelectOption[] = [
		{ value: 'draft', label: 'Draft' },
		{ value: 'final', label: 'Final' }
	];

	let loading = $state(false);
	let loadError = $state<string | null>(null);
	let detailEvent = $state<AlertEvent | null>(null);
	let snapshot = $state<ForensicSnapshot | null>(null);
	let postmortem = $state<IncidentPostmortem | null>(null);

	let collapsedSections = $state<Record<string, boolean>>({});

	let pmStatus = $state<PostmortemStatus>('draft');
	let summary = $state('');
	let rootCause = $state('');
	let impact = $state('');
	let remediation = $state('');
	let notes = $state('');

	let saving = $state(false);
	let saveError = $state<string | null>(null);
	let saveNotice = $state<string | null>(null);

	let exporting = $state(false);
	let exportError = $state<string | null>(null);

	let abortController: AbortController | null = null;
	let loadSeq = 0;

	function snapshotStatusClass(status: ForensicsStatus): string {
		switch (status) {
			case 'captured':
				return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300';
			case 'partial':
				return 'border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300';
			case 'failed':
				return 'border-destructive/30 bg-destructive/10 text-destructive';
			case 'pending':
			case 'skipped':
				return 'border-border bg-muted/40 text-muted-foreground';
		}
	}

	function snapshotStatusLabel(status: ForensicsStatus): string {
		switch (status) {
			case 'captured':
				return 'Captured';
			case 'partial':
				return 'Partial';
			case 'pending':
				return 'Pending';
			case 'failed':
				return 'Failed';
			case 'skipped':
				return 'Skipped';
		}
	}

	function severityBadgeClass(sev: string): string {
		if (sev === 'critical') return 'border-destructive/30 bg-destructive/10 text-destructive';
		if (sev === 'warning') {
			return 'border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300';
		}
		return 'border-border bg-muted/40 text-muted-foreground';
	}

	function formatTime(iso: string | null | undefined): string {
		if (!iso) return '—';
		const d = new Date(iso);
		return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
	}

	function toggleSection(key: string): void {
		collapsedSections = {
			...collapsedSections,
			[key]: !collapsedSections[key]
		};
	}

	async function loadDetail(eventId: number): Promise<void> {
		const seq = ++loadSeq;
		abortController?.abort();
		const controller = new AbortController();
		abortController = controller;
		loading = true;
		loadError = null;
		saveError = null;
		saveNotice = null;
		exportError = null;

		try {
			const res = await getEventPostmortem(eventId, { signal: controller.signal });
			if (seq !== loadSeq || controller.signal.aborted) return;
			detailEvent = res.event;
			snapshot = res.snapshot;
			postmortem = res.postmortem;
			collapsedSections = {};

			pmStatus = res.postmortem?.status ?? 'draft';
			summary = res.postmortem?.summary ?? '';
			rootCause = res.postmortem?.root_cause ?? '';
			impact = res.postmortem?.impact ?? '';
			remediation = res.postmortem?.remediation ?? '';
			notes = res.postmortem?.notes ?? '';
		} catch (err) {
			if (seq !== loadSeq || controller.signal.aborted) return;
			loadError = formatForensicsApiError(err, 'Failed to load incident details.');
		} finally {
			if (seq === loadSeq) {
				loading = false;
			}
		}
	}

	async function handleSave(e: SubmitEvent): Promise<void> {
		e.preventDefault();
		const target = detailEvent ?? event;
		if (!target || !canManageAlerts || saving) return;

		saving = true;
		saveError = null;
		saveNotice = null;
		try {
			const saved = await upsertEventPostmortem(target.id, {
				status: pmStatus,
				summary: summary.trim(),
				root_cause: rootCause.trim(),
				impact: impact.trim(),
				remediation: remediation.trim(),
				notes: notes.trim()
			});
			postmortem = saved;
			pmStatus = saved.status;
			saveNotice = 'Postmortem saved.';
			await onSaved?.(saved);
		} catch (err) {
			saveError = formatForensicsApiError(err, 'Unable to save postmortem.');
		} finally {
			saving = false;
		}
	}

	async function handleExport(): Promise<void> {
		const target = detailEvent ?? event;
		if (!target || exporting) return;
		exporting = true;
		exportError = null;
		try {
			const { markdown, filename } = await exportEventPostmortemMarkdown(target.id);
			downloadMarkdownFile(markdown, filename);
		} catch (err) {
			exportError = formatForensicsApiError(err, 'Unable to export Markdown postmortem.');
		} finally {
			exporting = false;
		}
	}

	$effect(() => {
		const cur = event;
		if (!cur) {
			abortController?.abort();
			detailEvent = null;
			snapshot = null;
			postmortem = null;
			return;
		}
		detailEvent = cur;
		void loadDetail(cur.id);
	});

	onDestroy(() => {
		abortController?.abort();
	});

	const activeEvent = $derived(detailEvent ?? event);
</script>

<ModalShell
	open={event !== null}
	title={activeEvent ? `Incident #${activeEvent.id} — ${activeEvent.rule_name}` : 'Incident Postmortem'}
	descriptionText={activeEvent ? `${activeEvent.server_name}${activeEvent.server_hostname ? ` (${activeEvent.server_hostname})` : ''}` : undefined}
	size="2xl"
	busy={saving}
	testId="incident-postmortem-modal"
	{onClose}
>
	<form autocomplete="off" novalidate onsubmit={handleSave}>
		<Card.Content class="max-h-[76vh] space-y-5 overflow-y-auto px-5 py-4">
			{#if activeEvent}
				<div class="flex flex-wrap items-center justify-between gap-3 rounded-md border border-border bg-muted/20 px-3.5 py-2.5 text-xs">
					<div class="flex flex-wrap items-center gap-2">
						<Badge variant="outline" class="text-[11px] font-medium {severityBadgeClass(activeEvent.severity)}">
							{activeEvent.severity}
						</Badge>
						{#if activeEvent.condition}
							<code class="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] text-foreground">
								{activeEvent.condition}
							</code>
						{/if}
						<span class="font-mono text-[11px] tabular-nums text-muted-foreground">
							Fired: {formatTime(activeEvent.fired_at)}
						</span>
						<span class="font-mono text-[11px] tabular-nums text-muted-foreground">
							· Duration: {formatIncidentDuration(activeEvent.fired_at, activeEvent.resolved_at)}
						</span>
					</div>

					<Button
						type="button"
						variant="outline"
						size="sm"
						class="h-8 text-xs"
						disabled={exporting}
						data-testid="postmortem-export-button"
						onclick={() => void handleExport()}
					>
						{#if exporting}
							<Loader2 class="mr-1.5 size-3.5 animate-spin" aria-hidden="true" />
						{:else}
							<Download class="mr-1.5 size-3.5" aria-hidden="true" />
						{/if}
						Export Markdown Postmortem
					</Button>
				</div>
			{/if}

			{#if exportError}
				<div
					role="alert"
					data-testid="postmortem-export-error"
					class="flex items-start gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
				>
					<AlertCircle class="mt-0.5 size-4 shrink-0" aria-hidden="true" />
					<span>{exportError}</span>
				</div>
			{/if}

			{#if loading}
				<div class="flex items-center gap-2 py-8 text-xs text-muted-foreground">
					<Loader2 class="size-4 animate-spin" aria-hidden="true" />
					<span>Loading forensic snapshot and postmortem…</span>
				</div>
			{:else if loadError}
				<div
					role="alert"
					data-testid="postmortem-load-error"
					class="flex items-center justify-between gap-3 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
				>
					<span>{loadError}</span>
					{#if activeEvent}
						<Button type="button" variant="outline" size="sm" class="h-7 text-xs" onclick={() => void loadDetail(activeEvent.id)}>
							<RefreshCw class="mr-1 size-3" aria-hidden="true" />
							Retry
						</Button>
					{/if}
				</div>
			{:else}
				{#if (activeEvent?.top_processes && activeEvent.top_processes.length > 0) || activeEvent?.top_processes_restricted}
					<TopProcessesTable
						processes={activeEvent.top_processes}
						restricted={activeEvent.top_processes_restricted}
						testId="incident-modal-top-processes"
					/>
				{/if}

				<!-- Auto-Forensics Snapshot Section -->
				<section class="space-y-3" aria-label="Auto-Forensics Snapshot">
					<div class="flex flex-wrap items-center justify-between gap-2">
						<div class="flex items-center gap-2">
							<Terminal class="size-4 text-muted-foreground" aria-hidden="true" />
							<h3 class="text-sm font-semibold text-foreground">Auto-Forensics Snapshot</h3>
							{#if snapshot}
								<Badge
									variant="outline"
									data-testid="forensics-snapshot-status"
									class="text-[11px] font-medium {snapshotStatusClass(snapshot.status)}"
								>
									{snapshotStatusLabel(snapshot.status)}
								</Badge>
							{/if}
						</div>
						{#if snapshot}
							<div class="font-mono text-[11px] tabular-nums text-muted-foreground">
								{formatTime(snapshot.captured_at)} · {snapshot.duration_ms} ms · {formatByteSize(snapshot.byte_size)}
							</div>
						{/if}
					</div>

					{#if !snapshot}
						<div
							data-testid="forensics-empty-notice"
							class="rounded-md border border-dashed border-border bg-muted/20 px-3.5 py-3 text-xs text-muted-foreground"
						>
							No forensic snapshot was captured for this incident.
						</div>
					{:else}
						{#if snapshot.truncated}
							<div
								data-testid="forensics-truncated-banner"
								class="flex items-center gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-900 dark:text-amber-200"
							>
								<AlertTriangle class="size-4 shrink-0" aria-hidden="true" />
								<span>Diagnostic output was truncated to the 32 KiB safety cap.</span>
							</div>
						{/if}

						{#if snapshot.status === 'failed' || snapshot.status === 'skipped' || snapshot.sections.length === 0}
							<div
								data-testid="forensics-summary-notice"
								class="rounded-md border border-border bg-muted/20 px-3.5 py-2.5 text-xs text-muted-foreground"
							>
								{snapshot.summary || 'No diagnostic sections captured.'}
							</div>
						{:else}
							<div class="space-y-2">
								{#each snapshot.sections as sec (sec.key)}
									{@const isCollapsed = Boolean(collapsedSections[sec.key])}
									<div class="overflow-hidden rounded-md border border-border bg-card">
										<button
											type="button"
											data-testid={`forensics-section-toggle-${sec.key}`}
											aria-expanded={!isCollapsed}
											onclick={() => toggleSection(sec.key)}
											class="flex w-full items-center justify-between gap-2 bg-muted/30 px-3 py-2 text-left text-xs font-medium text-foreground hover:bg-muted/50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
										>
											<span class="flex items-center gap-1.5">
												{#if isCollapsed}
													<ChevronRight class="size-3.5 text-muted-foreground" aria-hidden="true" />
												{:else}
													<ChevronDown class="size-3.5 text-muted-foreground" aria-hidden="true" />
												{/if}
												<span>{sec.title || sec.key}</span>
											</span>
											{#if sec.truncated}
												<Badge variant="outline" class="border-amber-500/30 bg-amber-500/10 text-[10px] text-amber-800 dark:text-amber-300">
													Truncated
												</Badge>
											{/if}
										</button>
										{#if !isCollapsed}
											<pre
												data-testid={`forensics-section-output-${sec.key}`}
												class="max-h-56 overflow-auto border-t border-border bg-muted/10 p-3 font-mono text-[11px] leading-relaxed text-foreground"
											><code>{sec.output || '(no output)'}</code></pre>
										{/if}
									</div>
								{/each}
							</div>
						{/if}
					{/if}
				</section>

				<!-- Incident Postmortem Editor -->
				<section class="space-y-3 border-t border-border pt-4" aria-label="Incident Postmortem">
					<div class="flex flex-wrap items-center justify-between gap-2">
						<div class="flex items-center gap-2">
							<FileText class="size-4 text-muted-foreground" aria-hidden="true" />
							<h3 class="text-sm font-semibold text-foreground">Incident Postmortem</h3>
							{#if postmortem}
								<Badge variant="outline" class="text-[11px]">
									{postmortem.status === 'final' ? 'Final' : 'Draft'}
								</Badge>
							{/if}
						</div>
						<div class="w-36">
							<Select
								id="pm-status"
								aria-label="Postmortem status"
								class="w-full"
								options={STATUS_OPTIONS}
								value={pmStatus}
								disabled={!canManageAlerts || saving}
								onchange={(v) => (pmStatus = v as PostmortemStatus)}
							/>
						</div>
					</div>

					{#if saveError}
						<div
							role="alert"
							data-testid="postmortem-save-error"
							class="flex items-start gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
						>
							<AlertCircle class="mt-0.5 size-4 shrink-0" aria-hidden="true" />
							<span>{saveError}</span>
						</div>
					{/if}

					{#if saveNotice}
						<div
							role="status"
							data-testid="postmortem-save-notice"
							class="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-800 dark:text-emerald-300"
						>
							{saveNotice}
						</div>
					{/if}

					<div class="space-y-3">
						<div class="space-y-1">
							<label for="pm-summary" class="block text-xs font-medium text-foreground">Summary</label>
							<textarea
								id="pm-summary"
								rows="2"
								maxlength="2000"
								bind:value={summary}
								disabled={!canManageAlerts || saving}
								placeholder="Concise summary of what happened"
								class="w-full rounded-md border border-input bg-background px-2.5 py-2 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-70"
							></textarea>
						</div>

						<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
							<div class="space-y-1">
								<label for="pm-root-cause" class="block text-xs font-medium text-foreground">Root Cause</label>
								<textarea
									id="pm-root-cause"
									rows="3"
									maxlength="8000"
									bind:value={rootCause}
									disabled={!canManageAlerts || saving}
									placeholder="Underlying technical cause"
									class="w-full rounded-md border border-input bg-background px-2.5 py-2 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-70"
								></textarea>
							</div>
							<div class="space-y-1">
								<label for="pm-impact" class="block text-xs font-medium text-foreground">Impact</label>
								<textarea
									id="pm-impact"
									rows="3"
									maxlength="8000"
									bind:value={impact}
									disabled={!canManageAlerts || saving}
									placeholder="Affected services, users, or duration"
									class="w-full rounded-md border border-input bg-background px-2.5 py-2 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-70"
								></textarea>
							</div>
						</div>

						<div class="space-y-1">
							<label for="pm-remediation" class="block text-xs font-medium text-foreground">Remediation</label>
							<textarea
								id="pm-remediation"
								rows="2"
								maxlength="8000"
								bind:value={remediation}
								disabled={!canManageAlerts || saving}
								placeholder="Immediate fix and follow-up actions"
								class="w-full rounded-md border border-input bg-background px-2.5 py-2 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-70"
							></textarea>
						</div>

						<div class="space-y-1">
							<label for="pm-notes" class="block text-xs font-medium text-foreground">Operator Notes</label>
							<textarea
								id="pm-notes"
								rows="3"
								maxlength="8000"
								bind:value={notes}
								disabled={!canManageAlerts || saving}
								placeholder="Timeline entries, commands run, and observations"
								class="w-full rounded-md border border-input bg-background px-2.5 py-2 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-70"
							></textarea>
						</div>
					</div>
				</section>
			{/if}
		</Card.Content>

		<Card.Footer class="flex justify-end gap-2 border-t border-border px-5 py-3">
			<Button type="button" variant="outline" size="sm" disabled={saving} onclick={onClose}>
				Close
			</Button>
			{#if canManageAlerts}
				<Button
					type="submit"
					size="sm"
					disabled={loading || saving || Boolean(loadError)}
					data-testid="postmortem-save-button"
				>
					{#if saving}
						<Loader2 class="mr-1.5 size-3.5 animate-spin" aria-hidden="true" />
					{/if}
					Save Postmortem
				</Button>
			{/if}
		</Card.Footer>
	</form>
</ModalShell>
