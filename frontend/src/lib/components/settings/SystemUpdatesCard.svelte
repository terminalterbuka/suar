<script lang="ts">
	import { AlertCircle, CheckCircle2, ExternalLink, Loader2, RefreshCw, Sparkles } from '@lucide/svelte';
	import { DEFAULT_RELEASES_URL } from '$lib/api/updates';
	import { Button } from '$lib/components/ui/button';
	import { updatesStore, type UpdatesStore } from '$lib/stores/updates.svelte';

	interface Props {
		isAdmin: boolean;
		fallbackVersion?: string | null;
		store?: UpdatesStore;
	}

	let { isAdmin, fallbackVersion = null, store = updatesStore }: Props = $props();

	const displayVersion = $derived(
		store.currentVersion || fallbackVersion || ''
	);

	const status = $derived(store.updateStatus);
	const releaseLink = $derived(store.safeReleaseUrl ?? DEFAULT_RELEASES_URL);

	function formatTimestamp(iso?: string): string {
		if (!iso) return '';
		const ts = Date.parse(iso);
		if (!Number.isFinite(ts)) return iso;
		return new Date(ts).toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
	}
</script>

<section
	aria-labelledby="about-updates-heading"
	class="rounded-lg border border-border bg-card"
	data-testid="system-updates-card"
>
	<div class="flex flex-wrap items-center justify-between gap-3 border-b border-border px-4 py-3">
		<div class="flex items-center gap-2">
			<Sparkles class="size-4 text-muted-foreground" aria-hidden="true" />
			<h3 id="about-updates-heading" class="text-sm font-semibold text-foreground">
				About &amp; Updates
			</h3>
		</div>
		<Button
			type="button"
			variant="outline"
			size="sm"
			class="h-8 gap-1.5 text-xs"
			data-testid="settings-whats-new-btn"
			onclick={() => store.openModal()}
		>
			<Sparkles class="size-3.5" aria-hidden="true" />
			<span>What's new</span>
		</Button>
	</div>

	<div class="space-y-3 px-4 py-3 text-sm">
		<div class="flex flex-wrap items-center justify-between gap-2">
			<span class="text-muted-foreground">Installed version</span>
			<span class="font-mono tabular-nums font-medium text-foreground" data-testid="settings-installed-version">
				{displayVersion ? `v${displayVersion}` : 'unknown'}
			</span>
		</div>

		{#if isAdmin}
			<div class="border-t border-border pt-3" data-testid="admin-update-status-block">
				{#if store.loadingStatus && !status && !store.statusError}
					<div class="flex items-center gap-2 text-xs text-muted-foreground" data-testid="update-status-loading">
						<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
						<span>Checking for updates…</span>
					</div>
				{:else if store.statusError || status?.status === 'error'}
					<div
						role="alert"
						data-testid="update-status-error"
						class="flex flex-wrap items-center justify-between gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
					>
						<span class="flex items-center gap-1.5">
							<AlertCircle class="size-3.5 shrink-0" aria-hidden="true" />
							<span>{store.statusError ?? status?.error ?? 'Unable to check for updates.'}</span>
						</span>
						<Button
							type="button"
							variant="outline"
							size="sm"
							class="h-8 gap-1.5 text-xs"
							disabled={store.loadingStatus}
							data-testid="update-status-retry"
							onclick={() => void store.refreshUpdateStatus()}
						>
							<RefreshCw class="size-3.5 {store.loadingStatus ? 'animate-spin' : ''}" aria-hidden="true" />
							<span>Retry</span>
						</Button>
					</div>
				{:else if status?.status === 'update_available' && status.latestVersion}
					<div
						class="flex flex-wrap items-center justify-between gap-3 rounded-md border border-amber-500/35 bg-amber-500/10 px-3 py-2.5 text-xs"
						data-testid="update-status-available"
					>
						<div class="space-y-0.5">
							<div class="flex items-center gap-2">
								<span class="font-semibold font-mono tabular-nums text-amber-800 dark:text-amber-300">
									v{status.latestVersion} available
								</span>
							</div>
							{#if status.publishedAt}
								<div class="font-mono tabular-nums text-[11px] text-muted-foreground">
									Published {formatTimestamp(status.publishedAt)}
								</div>
							{/if}
						</div>
						<a
							href={releaseLink}
							target="_blank"
							rel="noopener noreferrer"
							data-testid="update-status-view-release"
							class="inline-flex h-8 items-center gap-1.5 rounded-md border border-amber-500/40 bg-background px-2.5 text-xs font-medium text-foreground transition-colors hover:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
						>
							<span>View release</span>
							<ExternalLink class="size-3.5" aria-hidden="true" />
						</a>
					</div>
				{:else if status?.status === 'up_to_date'}
					<div
						class="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground"
						data-testid="update-status-up-to-date"
					>
						<span class="flex items-center gap-1.5 text-foreground">
							<CheckCircle2 class="size-3.5 text-emerald-500" aria-hidden="true" />
							<span>You're running the latest release.</span>
						</span>
						{#if status.checkedAt}
							<span class="font-mono tabular-nums text-[11px]">
								Checked {formatTimestamp(status.checkedAt)}
							</span>
						{/if}
					</div>
				{:else if status?.status === 'disabled'}
					<p class="text-xs text-muted-foreground" data-testid="update-status-disabled">
						Update checks are disabled via <code class="font-mono">SUAR_UPDATE_CHECK=false</code>.
					</p>
				{/if}
			</div>
		{/if}
	</div>
</section>
