<script lang="ts">
	import { onDestroy } from 'svelte';
	import {
		AlertCircle,
		Download,
		ExternalLink,
		FileText,
		Loader2,
		RefreshCw,
		Search,
		ShieldAlert
	} from '@lucide/svelte';
	import { ApiError } from '$lib/api/client';
	import { DOCS_URLS } from '$lib/docs/links';
	import {
		downloadMarkdownFile,
		exportEventPostmortemMarkdown,
		formatForensicsApiError,
		formatIncidentDuration,
		listAlertEvents,
		type AlertEvent,
		type ForensicsStatus,
		type IncidentPostmortem
	} from '$lib/api/forensics';
	import IncidentPostmortemModal from '$lib/components/alerts/IncidentPostmortemModal.svelte';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';

	interface Props {
		canManageAlerts: boolean;
		refreshSignal?: number;
		onNotice?: (msg: string) => void;
		onUnauthorized?: () => Promise<void> | void;
	}

	const {
		canManageAlerts,
		refreshSignal = 0,
		onNotice,
		onUnauthorized
	}: Props = $props();

	let loading = $state(true);
	let errorMsg = $state<string | null>(null);
	let events = $state<AlertEvent[]>([]);
	let query = $state('');
	let selectedEvent = $state<AlertEvent | null>(null);
	let exportingId = $state<number | null>(null);

	let abortController: AbortController | null = null;
	let loadSeq = 0;

	const filteredEvents = $derived.by(() => {
		const q = query.trim().toLowerCase();
		if (!q) return events;
		return events.filter(
			(ev) =>
				ev.rule_name.toLowerCase().includes(q) ||
				ev.server_name.toLowerCase().includes(q) ||
				ev.summary.toLowerCase().includes(q) ||
				ev.severity.toLowerCase().includes(q)
		);
	});

	function severityClass(sev: string): string {
		if (sev === 'critical') return 'border-destructive/30 bg-destructive/10 text-destructive';
		if (sev === 'warning') {
			return 'border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300';
		}
		return 'border-border bg-muted/40 text-muted-foreground';
	}

	function forensicsBadgeClass(status: ForensicsStatus | '' | undefined): string {
		switch (status) {
			case 'captured':
				return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300';
			case 'partial':
				return 'border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300';
			case 'failed':
				return 'border-destructive/30 bg-destructive/10 text-destructive';
			default:
				return 'border-border bg-muted/40 text-muted-foreground';
		}
	}

	function forensicsLabel(ev: AlertEvent): string {
		if (!ev.has_forensics || !ev.forensics_status) return 'None';
		switch (ev.forensics_status) {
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

	function formatTime(iso: string): string {
		const d = new Date(iso);
		return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
	}

	async function loadEvents(): Promise<void> {
		const seq = ++loadSeq;
		abortController?.abort();
		const controller = new AbortController();
		abortController = controller;
		loading = true;
		errorMsg = null;

		try {
			const list = await listAlertEvents({ limit: 50 }, { signal: controller.signal });
			if (seq !== loadSeq || controller.signal.aborted) return;
			events = list;
		} catch (err) {
			if (seq !== loadSeq || controller.signal.aborted) return;
			if (err instanceof ApiError && err.status === 401) {
				await onUnauthorized?.();
				return;
			}
			errorMsg = formatForensicsApiError(err, 'Failed to load alert incidents.');
		} finally {
			if (seq === loadSeq) {
				loading = false;
			}
		}
	}

	async function handleQuickExport(ev: AlertEvent): Promise<void> {
		if (exportingId !== null) return;
		exportingId = ev.id;
		errorMsg = null;
		try {
			const { markdown, filename } = await exportEventPostmortemMarkdown(ev.id);
			downloadMarkdownFile(markdown, filename);
			onNotice?.(`Exported postmortem for incident #${ev.id}.`);
		} catch (err) {
			errorMsg = formatForensicsApiError(err, 'Unable to export Markdown postmortem.');
		} finally {
			exportingId = null;
		}
	}

	function handlePostmortemSaved(pm: IncidentPostmortem): void {
		events = events.map((ev) =>
			ev.id === pm.event_id
				? { ...ev, has_postmortem: true, postmortem_status: pm.status }
				: ev
		);
		onNotice?.(`Saved postmortem for incident #${pm.event_id}.`);
	}

	$effect(() => {
		void refreshSignal;
		void loadEvents();
	});

	onDestroy(() => {
		abortController?.abort();
	});
</script>

<div class="space-y-4" data-testid="incidents-tab">
	<div class="flex flex-wrap items-center justify-between gap-3">
		<div>
			<div class="flex items-center gap-2">
				<h2 class="text-sm font-semibold text-foreground">Recorded Incidents &amp; Forensics</h2>
				<a
					href={DOCS_URLS.incidentOperations}
					target="_blank"
					rel="noopener noreferrer"
					data-testid="incidents-docs-link"
					class="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded"
				>
					<span>View docs</span>
					<ExternalLink class="size-3 shrink-0" aria-hidden="true" />
				</a>
			</div>
			<p class="text-xs text-muted-foreground">
				Inspect auto-captured diagnostic snapshots, write postmortems, and export Markdown reports.
			</p>
		</div>
		<div class="flex flex-wrap items-center gap-2">
			<div class="relative">
				<Search class="pointer-events-none absolute top-2 left-2.5 size-3.5 text-muted-foreground" aria-hidden="true" />
				<input
					type="search"
					aria-label="Filter incidents"
					bind:value={query}
					placeholder="Filter by rule or server…"
					class="h-8 w-52 rounded-md border border-input bg-background pr-2.5 pl-8 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
				/>
			</div>
			<Button
				type="button"
				variant="outline"
				size="sm"
				class="h-8"
				disabled={loading}
				onclick={() => void loadEvents()}
			>
				<RefreshCw class="mr-1.5 size-3.5 {loading ? 'animate-spin' : ''}" aria-hidden="true" />
				Refresh
			</Button>
		</div>
	</div>

	{#if errorMsg}
		<div
			role="alert"
			data-testid="incidents-tab-error"
			class="flex items-center justify-between gap-3 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
		>
			<div class="flex items-center gap-2">
				<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
				<span>{errorMsg}</span>
			</div>
			<Button type="button" variant="outline" size="sm" class="h-7 text-xs" onclick={() => void loadEvents()}>
				Retry
			</Button>
		</div>
	{/if}

	{#if loading && events.length === 0}
		<div class="flex items-center gap-2 rounded-lg border border-border bg-card px-4 py-8 text-xs text-muted-foreground">
			<Loader2 class="size-4 animate-spin" aria-hidden="true" />
			<span>Loading recorded incidents…</span>
		</div>
	{:else if filteredEvents.length === 0}
		<div
			data-testid="incidents-empty-state"
			class="rounded-lg border border-dashed border-border bg-card px-6 py-10 text-center"
		>
			<ShieldAlert class="mx-auto size-7 text-muted-foreground" aria-hidden="true" />
			<p class="mt-2 text-sm font-medium text-foreground">
				{events.length === 0 ? 'No recorded firing incidents yet.' : 'No incidents match your filter.'}
			</p>
			<p class="mt-1 text-xs text-muted-foreground">
				When an alert transitions to firing, Suar automatically records the incident and captures a read-only forensic snapshot.
			</p>
		</div>
	{:else}
		<div class="overflow-x-auto rounded-lg border border-border bg-card">
			<table class="w-full text-left text-xs">
				<thead class="border-b border-border bg-muted/40 text-muted-foreground">
					<tr>
						<th class="px-4 py-2.5 font-medium">Incident</th>
						<th class="px-3 py-2.5 font-medium">Server</th>
						<th class="px-3 py-2.5 font-medium">Timeline</th>
						<th class="px-3 py-2.5 font-medium">Forensics</th>
						<th class="px-3 py-2.5 font-medium">Postmortem</th>
						<th class="px-4 py-2.5 text-right font-medium">Actions</th>
					</tr>
				</thead>
				<tbody class="divide-y divide-border">
					{#each filteredEvents as ev (ev.id)}
						<tr class="hover:bg-muted/20" data-testid={`incident-row-${ev.id}`}>
							<td class="px-4 py-3 align-top">
								<div class="flex items-center gap-2">
									<Badge variant="outline" class="text-[10px] font-medium {severityClass(ev.severity)}">
										{ev.severity}
									</Badge>
									<span class="font-medium text-foreground">{ev.rule_name}</span>
								</div>
								{#if ev.summary}
									<div class="mt-0.5 text-[11px] text-muted-foreground">{ev.summary}</div>
								{/if}
							</td>
							<td class="whitespace-nowrap px-3 py-3 align-top font-medium text-foreground">
								{ev.server_name}
							</td>
							<td class="whitespace-nowrap px-3 py-3 align-top font-mono text-[11px] tabular-nums">
								<div class="text-foreground">{formatTime(ev.fired_at)}</div>
								<div class="mt-0.5 text-muted-foreground">
									{#if ev.resolved_at}
										Resolved · {formatIncidentDuration(ev.fired_at, ev.resolved_at)}
									{:else}
										<span class="font-sans font-medium text-destructive">Ongoing</span>
									{/if}
								</div>
							</td>
							<td class="whitespace-nowrap px-3 py-3 align-top">
								<Badge
									variant="outline"
									data-testid={`incident-forensics-badge-${ev.id}`}
									class="text-[11px] font-medium {forensicsBadgeClass(ev.forensics_status)}"
								>
									{forensicsLabel(ev)}
								</Badge>
							</td>
							<td class="whitespace-nowrap px-3 py-3 align-top">
								<Badge
									variant="outline"
									data-testid={`incident-postmortem-badge-${ev.id}`}
									class="text-[11px] font-medium {ev.postmortem_status === 'final'
										? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
										: ev.postmortem_status === 'draft'
											? 'border-sky-500/30 bg-sky-500/10 text-sky-800 dark:text-sky-300'
											: 'border-border bg-muted/40 text-muted-foreground'}"
								>
									{ev.postmortem_status === 'final'
										? 'Final'
										: ev.postmortem_status === 'draft'
											? 'Draft'
											: 'None'}
								</Badge>
							</td>
							<td class="whitespace-nowrap px-4 py-3 text-right align-top">
								<div class="inline-flex items-center gap-1.5">
									<Button
										type="button"
										variant="outline"
										size="sm"
										class="h-7 px-2 text-[11px]"
										data-testid={`incident-inspect-${ev.id}`}
										onclick={() => (selectedEvent = ev)}
									>
										<FileText class="mr-1 size-3" aria-hidden="true" />
										Inspect &amp; Postmortem
									</Button>
									<Button
										type="button"
										variant="ghost"
										size="sm"
										class="h-7 px-2 text-[11px]"
										disabled={exportingId === ev.id}
										data-testid={`incident-export-${ev.id}`}
										onclick={() => void handleQuickExport(ev)}
									>
										<Download class="mr-1 size-3" aria-hidden="true" />
										Export .md
									</Button>
								</div>
							</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	{/if}
</div>

<IncidentPostmortemModal
	event={selectedEvent}
	{canManageAlerts}
	onClose={() => (selectedEvent = null)}
	onSaved={handlePostmortemSaved}
/>
