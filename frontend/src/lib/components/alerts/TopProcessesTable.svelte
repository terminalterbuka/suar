<script lang="ts">
	import type { AlertTopProcess } from '$lib/alerts/types';

	interface Props {
		processes: AlertTopProcess[] | null | undefined;
		restricted?: boolean;
		compact?: boolean;
		testId?: string;
	}

	const {
		processes,
		restricted = false,
		compact = false,
		testId = 'top-processes-panel'
	}: Props = $props();

	function formatPct(value: number): string {
		if (!Number.isFinite(value)) return '0.0%';
		return `${value.toFixed(1)}%`;
	}

	const hasProcesses = $derived(Boolean(processes && processes.length > 0));
</script>

{#if hasProcesses && processes}
	<div
		data-testid={testId}
		class="rounded-md border border-border bg-muted/20 {compact ? 'px-3 py-2' : 'p-3'}"
	>
		<div class="mb-1.5 flex flex-wrap items-center justify-between gap-2">
			<div class="flex flex-wrap items-center gap-1.5">
				<span class="text-[11px] font-semibold tracking-wide text-foreground">
					Top processes at trigger
				</span>
				{#if restricted}
					<span
						data-testid={`${testId}-partial-note`}
						class="text-[11px] font-normal text-muted-foreground"
					>
						(partial — own user only)
					</span>
				{/if}
			</div>
			<span class="font-mono text-[11px] tabular-nums text-muted-foreground">
				{processes.length} process{processes.length === 1 ? '' : 'es'}
			</span>
		</div>
		<div class="overflow-x-auto">
			<table class="w-full text-left text-xs">
				<thead class="border-b border-border/80 text-[10px] uppercase tracking-wider text-muted-foreground">
					<tr>
						<th scope="col" class="py-1 pr-3 font-medium">Process</th>
						<th scope="col" class="py-1 pr-3 font-medium">PID</th>
						<th scope="col" class="py-1 pr-3 font-medium">User</th>
						<th scope="col" class="py-1 pr-3 text-right font-medium">CPU %</th>
						<th scope="col" class="py-1 text-right font-medium">MEM %</th>
					</tr>
				</thead>
				<tbody class="divide-y divide-border/50">
					{#each processes as proc (`${proc.pid}-${proc.comm}`)}
						<tr>
							<td class="py-1 pr-3 font-mono font-medium text-foreground">{proc.comm}</td>
							<td class="py-1 pr-3 font-mono tabular-nums text-muted-foreground">{proc.pid}</td>
							<td class="py-1 pr-3 text-muted-foreground">{proc.user}</td>
							<td class="py-1 pr-3 text-right font-mono tabular-nums text-foreground">
								{formatPct(proc.cpu_pct)}
							</td>
							<td class="py-1 text-right font-mono tabular-nums text-foreground">
								{formatPct(proc.mem_pct)}
							</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	</div>
{:else if restricted}
	<div
		data-testid={testId}
		class="rounded-md border border-border/80 bg-muted/20 text-xs text-muted-foreground {compact ? 'px-3 py-2' : 'px-3.5 py-2.5'}"
	>
		Top processes unavailable: monitoring user is restricted by <code class="font-mono text-foreground">/proc</code> (<code class="font-mono text-foreground">hidepid</code>) or CageFS.
	</div>
{/if}
