<script lang="ts">
	import { goto } from '$app/navigation';
	import { onMount } from 'svelte';
	import { AlertCircle, Loader2 } from '@lucide/svelte';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import {
		ApiError,
		getHealth,
		getVersion,
		type HealthReport,
		type VersionInfo
	} from '$lib/api/client';

	let health = $state<HealthReport | null>(null);
	let version = $state<VersionInfo | null>(null);
	let error = $state<string | null>(null);
	let loading = $state(false);

	async function load() {
		loading = true;
		error = null;
		try {
			[health, version] = await Promise.all([getHealth(), getVersion()]);
		} catch (e) {
			health = null;
			version = null;
			if (e instanceof ApiError && e.status === 401) {
				await goto('/login?reason=expired');
				return;
			}
			error = e instanceof ApiError ? e.message : 'Unexpected error';
		} finally {
			loading = false;
		}
	}

	onMount(load);
</script>

<svelte:head>
	<title>Settings · Suar</title>
</svelte:head>

<div class="mx-auto max-w-4xl space-y-6">
	<div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
		<div>
			<h1 class="text-2xl font-semibold tracking-tight">Settings</h1>
			<p class="mt-1 text-sm text-muted-foreground">Service and deployment information.</p>
		</div>
		<Button variant="outline" size="sm" onclick={load} disabled={loading}>
			{#if loading}
				<Loader2 class="size-4 animate-spin" aria-hidden="true" />
			{/if}
			Reload
		</Button>
	</div>

	{#if error}
		<div
			role="alert"
			class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-4 py-3 text-sm text-destructive"
		>
			<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
			<span>{error}</span>
		</div>
	{/if}

	<section aria-labelledby="service-health-heading" class="rounded-md border bg-card">
		<div class="flex items-center justify-between gap-3 border-b px-4 py-3">
			<h2 id="service-health-heading" class="text-sm font-semibold">Service health</h2>
			{#if health}
				<Badge variant={health.status === 'ok' ? 'secondary' : 'destructive'}>{health.status}</Badge>
			{:else}
				<Badge variant="outline">{loading ? 'checking' : 'unknown'}</Badge>
			{/if}
		</div>
		<div class="px-4 py-3">
			{#if health && Object.keys(health.checks).length}
				<dl class="divide-y text-sm">
					{#each Object.entries(health.checks) as [name, check] (name)}
						<div class="flex items-center justify-between gap-3 py-2">
							<dt class="capitalize">{name}</dt>
							<dd>
								<Badge variant={check.status === 'ok' ? 'secondary' : 'destructive'}>
									{check.status}
								</Badge>
							</dd>
						</div>
					{/each}
				</dl>
			{:else}
				<p class="py-4 text-sm text-muted-foreground">No check results.</p>
			{/if}
		</div>
	</section>

	<section aria-labelledby="build-heading" class="rounded-md border bg-card">
		<h2 id="build-heading" class="border-b px-4 py-3 text-sm font-semibold">Build</h2>
		<div class="px-4 py-3">
			{#if version}
				<dl class="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2 text-sm">
					<dt class="text-muted-foreground">Version</dt>
					<dd class="font-mono">v{version.version}</dd>
					<dt class="text-muted-foreground">Commit</dt>
					<dd class="truncate font-mono">{version.commit}</dd>
					<dt class="text-muted-foreground">Built</dt>
					<dd class="font-mono">{version.buildDate}</dd>
					<dt class="text-muted-foreground">Go</dt>
					<dd class="font-mono">{version.goVersion}</dd>
				</dl>
			{:else}
				<p class="py-4 text-sm text-muted-foreground">Version information unavailable.</p>
			{/if}
		</div>
	</section>
</div>
