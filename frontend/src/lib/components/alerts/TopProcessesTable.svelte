<script lang="ts">
	import type { AlertTopProcess } from '$lib/alerts/types';

	interface Props {
		processes: AlertTopProcess[] | null | undefined;
		compact?: boolean;
		testId?: string;
	}

	const { processes, compact = false, testId = 'top-processes-panel' }: Props = $props();

	function formatPct(value: number): string {
		if (!Number.isFinite(value)) return '0.0%';
		return `${value.toFixed(1)}%`;
	}
</script>

{#if processes && processes.length > 0}
	<div
		data-testid={testId}
		class="rounded-md border border-border bg-muted/20 {compact ? 'px-3 py-2' : 'p-3'}"
	>
		<div class="mb-1.5 flex items-center justify-between gap-2">
			<span class="text-[11px] font-semibold tracking-wide text-foreground">
				Top processes at trigger
			</span>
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
{/if}
