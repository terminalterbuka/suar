<script lang="ts">
	import { ExternalLink, Loader2, Sparkles } from '@lucide/svelte';
	import {
		DEFAULT_RELEASES_URL,
		type ReleaseEntry,
		type ReleaseNotesResponse
	} from '$lib/api/updates';
	import ModalShell from '$lib/components/ui/ModalShell.svelte';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';

	interface Props {
		open: boolean;
		releaseNotes: ReleaseNotesResponse | null;
		loading?: boolean;
		onClose: () => void;
	}

	let { open, releaseNotes, loading = false, onClose }: Props = $props();

	const currentEntry = $derived<ReleaseEntry | null>(
		releaseNotes?.current ?? releaseNotes?.releases?.[0] ?? null
	);

	const previousEntries = $derived<ReleaseEntry[]>(
		(releaseNotes?.releases ?? []).filter((entry) => entry.version !== currentEntry?.version)
	);

	function categoryBadgeClass(category: string): string {
		const norm = category.toLowerCase();
		if (norm.includes('security')) {
			return 'border-amber-500/35 bg-amber-500/10 text-amber-800 dark:text-amber-300';
		}
		if (norm.includes('performance') || norm.includes('reliability')) {
			return 'border-sky-500/35 bg-sky-500/10 text-sky-800 dark:text-sky-300';
		}
		if (norm.includes('ui') || norm.includes('ux') || norm.includes('feature')) {
			return 'border-emerald-500/35 bg-emerald-500/10 text-emerald-800 dark:text-emerald-300';
		}
		return 'border-border bg-muted text-muted-foreground';
	}
</script>

<ModalShell
	{open}
	title="What's New in Suar"
	size="2xl"
	closeOnBackdrop={true}
	testId="whats-new-modal"
	{onClose}
>
	{#snippet headerIcon()}
		<Sparkles class="size-4 text-primary" aria-hidden="true" />
	{/snippet}

	<Card.Content class="max-h-[65vh] space-y-5 overflow-y-auto px-5 py-4">
		{#if loading && !releaseNotes}
			<div class="flex items-center gap-2 py-8 text-xs text-muted-foreground" data-testid="whats-new-loading">
				<Loader2 class="size-4 animate-spin" aria-hidden="true" />
				<span>Loading release notes…</span>
			</div>
		{:else if !currentEntry && previousEntries.length === 0}
			<div class="py-8 text-center text-xs text-muted-foreground" data-testid="whats-new-empty">
				No release notes available for this build.
			</div>
		{:else}
			{#if currentEntry}
				<section class="space-y-3" data-testid="whats-new-current">
					<div class="flex flex-wrap items-baseline justify-between gap-2">
						<div class="flex flex-wrap items-center gap-2">
							<span
								class="inline-flex items-center rounded-md border border-primary/30 bg-primary/10 px-2 py-0.5 text-xs font-semibold font-mono tabular-nums text-primary"
								data-testid="whats-new-current-version"
							>
								v{currentEntry.version}
							</span>
							<h3 class="text-sm font-semibold text-foreground">{currentEntry.title}</h3>
						</div>
						{#if currentEntry.date}
							<span class="text-xs font-mono tabular-nums text-muted-foreground">
								{currentEntry.date}
							</span>
						{/if}
					</div>

					<ul class="space-y-2.5">
						{#each currentEntry.highlights as item, idx (`${currentEntry.version}-${idx}`)}
							<li class="flex items-start gap-2.5 text-xs leading-relaxed text-foreground">
								<span
									class="mt-0.5 inline-flex shrink-0 items-center rounded border px-1.5 py-0.5 text-[10px] font-medium {categoryBadgeClass(
										item.category
									)}"
								>
									{item.category}
								</span>
								<span>{item.text}</span>
							</li>
						{/each}
					</ul>
				</section>
			{/if}

			{#if previousEntries.length > 0}
				<section class="space-y-4 border-t border-border pt-4" data-testid="whats-new-previous">
					<h4 class="text-xs font-semibold tracking-wider uppercase text-muted-foreground">
						Previous releases
					</h4>
					{#each previousEntries as entry (entry.version)}
						<div class="space-y-2">
							<div class="flex flex-wrap items-baseline justify-between gap-2">
								<div class="flex flex-wrap items-center gap-2">
									<span
										class="inline-flex items-center rounded border border-border bg-muted px-1.5 py-0.5 text-[11px] font-medium font-mono tabular-nums text-foreground"
									>
										v{entry.version}
									</span>
									<span class="text-xs font-medium text-foreground">{entry.title}</span>
								</div>
								{#if entry.date}
									<span class="text-[11px] font-mono tabular-nums text-muted-foreground">
										{entry.date}
									</span>
								{/if}
							</div>
							<ul class="space-y-1.5 pl-1">
								{#each entry.highlights as item, idx (`${entry.version}-${idx}`)}
									<li class="flex items-start gap-2 text-xs text-muted-foreground">
										<span
											class="mt-0.5 inline-flex shrink-0 items-center rounded border px-1.5 py-0.5 text-[10px] font-medium {categoryBadgeClass(
												item.category
											)}"
										>
											{item.category}
										</span>
										<span>{item.text}</span>
									</li>
								{/each}
							</ul>
						</div>
					{/each}
				</section>
			{/if}
		{/if}
	</Card.Content>

	<Card.Footer class="flex items-center justify-between gap-2 border-t border-border px-5 py-3.5">
		<a
			href={DEFAULT_RELEASES_URL}
			target="_blank"
			rel="noopener noreferrer"
			data-testid="whats-new-github-link"
			class="inline-flex items-center gap-1.5 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-xs"
		>
			<span>Full changelog on GitHub</span>
			<ExternalLink class="size-3.5" aria-hidden="true" />
		</a>
		<Button type="button" size="sm" class="h-8" data-testid="whats-new-close-btn" onclick={onClose}>
			Got it
		</Button>
	</Card.Footer>
</ModalShell>
