<script lang="ts">
	import { goto } from '$app/navigation';
	import { onMount } from 'svelte';
	import { RefreshCw } from '@lucide/svelte';
	import * as Card from '$lib/components/ui/card';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import { ApiError, getHealth, getVersion, type HealthReport, type VersionInfo } from '$lib/api/client';

	let health = $state<HealthReport | null>(null);
	let version = $state<VersionInfo | null>(null);
	let error = $state<string | null>(null);
	let loading = $state(false);

	async function refresh() {
		loading = true;
		error = null;
		try {
			[health, version] = await Promise.all([getHealth(), getVersion()]);
		} catch (e) {
			health = null;
			version = null;
			// An expired session is the backend's decision; hand over to login.
			if (e instanceof ApiError && e.status === 401) {
				await goto('/login?reason=expired');
				return;
			}
			error = e instanceof ApiError ? e.message : 'Unexpected error';
		} finally {
			loading = false;
		}
	}

	onMount(refresh);
</script>

<div class="mx-auto max-w-5xl space-y-6">
	<div class="flex items-center justify-between gap-4">
		<div>
			<h1 class="text-2xl font-semibold tracking-tight">Dashboard</h1>
			<p class="text-sm text-muted-foreground">Suar service status.</p>
		</div>
		<Button variant="outline" size="sm" onclick={refresh} disabled={loading}>
			<RefreshCw class={loading ? 'animate-spin' : ''} aria-hidden="true" />
			Refresh
		</Button>
	</div>

	{#if error}
		<div
			role="alert"
			class="rounded-md border border-destructive/30 bg-destructive/10 px-4 py-3 text-sm text-destructive"
		>
			{error}
		</div>
	{/if}

	<div class="grid gap-4 md:grid-cols-2">
		<Card.Root>
			<Card.Header>
				<Card.Title>Service health</Card.Title>
				<Card.Description>Backend and dependency checks</Card.Description>
				<Card.Action>
					{#if health}
						<Badge variant={health.status === 'ok' ? 'default' : 'destructive'}>{health.status}</Badge>
					{:else}
						<Badge variant="outline">{loading ? 'checking' : 'unknown'}</Badge>
					{/if}
				</Card.Action>
			</Card.Header>
			<Card.Content>
				{#if health && Object.keys(health.checks).length}
					<ul class="space-y-2 text-sm">
						{#each Object.entries(health.checks) as [name, check] (name)}
							<li class="flex items-center justify-between">
								<span class="capitalize">{name}</span>
								<Badge variant={check.status === 'ok' ? 'secondary' : 'destructive'}>{check.status}</Badge>
							</li>
						{/each}
					</ul>
				{:else}
					<p class="text-sm text-muted-foreground">No check results.</p>
				{/if}
			</Card.Content>
		</Card.Root>

		<Card.Root>
			<Card.Header>
				<Card.Title>Build</Card.Title>
				<Card.Description>Running Suar version</Card.Description>
			</Card.Header>
			<Card.Content>
				{#if version}
					<dl class="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-sm">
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
					<p class="text-sm text-muted-foreground">Version information unavailable.</p>
				{/if}
			</Card.Content>
		</Card.Root>
	</div>
</div>
