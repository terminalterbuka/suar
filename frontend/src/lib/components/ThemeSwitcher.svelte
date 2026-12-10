<script lang="ts">
	import { Monitor, Moon, Sun } from '@lucide/svelte';
	import { setThemeMode, theme, type ThemeMode } from '$lib/theme.svelte';

	let { compact = false }: { compact?: boolean } = $props();

	const options: Array<{ value: ThemeMode; label: string; icon: typeof Monitor }> = [
		{ value: 'system', label: 'System', icon: Monitor },
		{ value: 'light', label: 'Light', icon: Sun },
		{ value: 'dark', label: 'Dark', icon: Moon }
	];
</script>

<div
	role="group"
	aria-label="Theme"
	class="inline-flex items-center rounded-md border border-border bg-background/70 p-0.5"
>
	{#each options as opt (opt.value)}
		{@const active = theme.mode === opt.value}
		<button
			type="button"
			onclick={() => setThemeMode(opt.value)}
			aria-label={opt.label}
			aria-pressed={active}
			title={`Theme: ${opt.label}${opt.value === 'system' ? ` (${theme.resolved})` : ''}`}
			class="inline-flex items-center gap-1 rounded px-2 py-1 text-xs font-medium transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring {active
				? 'bg-accent text-foreground shadow-2xs'
				: 'text-muted-foreground hover:text-foreground'}"
		>
			<opt.icon class="size-3.5 shrink-0" aria-hidden="true" />
			{#if !compact}
				<span>{opt.label}</span>
			{:else}
				<span class="sr-only">{opt.label}</span>
			{/if}
		</button>
	{/each}
</div>
