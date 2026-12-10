<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { onMount } from 'svelte';
	import { AlertCircle, Check, Key, Loader2, Lock, Monitor, RefreshCw, Shield } from '@lucide/svelte';
	import ThemeSwitcher from '$lib/components/ThemeSwitcher.svelte';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import {
		ApiError,
		getHealth,
		getVersion,
		type CurrentUserWithPermissions,
		type HealthReport,
		type VersionInfo
	} from '$lib/api/client';
	import { theme } from '$lib/theme.svelte';

	const currentUser = $derived(
		(page.data?.user as CurrentUserWithPermissions | null | undefined) ?? null
	);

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

<div class="w-full space-y-5">
	<div class="flex flex-col gap-3 border-b border-border pb-4 sm:flex-row sm:items-center sm:justify-between">
		<div>
			<h1 class="text-2xl font-semibold tracking-tight text-foreground">Settings</h1>
			<p class="mt-1 text-sm text-muted-foreground">
				Appearance, session security, and service diagnostics.
			</p>
		</div>
		<Button variant="outline" size="sm" onclick={load} disabled={loading}>
			{#if loading}
				<Loader2 class="size-4 animate-spin" aria-hidden="true" />
			{:else}
				<RefreshCw class="size-4" aria-hidden="true" />
			{/if}
			<span>Reload</span>
		</Button>
	</div>

	{#if error}
		<div
			role="alert"
			class="flex items-center gap-2 rounded-lg border border-destructive/30 bg-destructive/10 px-4 py-3 text-sm text-destructive"
		>
			<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
			<span>{error}</span>
		</div>
	{/if}

	<div class="grid grid-cols-1 gap-5 lg:grid-cols-2">
		<!-- Appearance -->
		<section aria-labelledby="appearance-heading" class="rounded-lg border border-border bg-card">
			<div class="flex items-center justify-between gap-3 border-b border-border px-4 py-3">
				<div class="flex items-center gap-2">
					<Monitor class="size-4 text-muted-foreground" aria-hidden="true" />
					<h2 id="appearance-heading" class="text-sm font-semibold text-foreground">Appearance</h2>
				</div>
				<Badge variant="outline" class="text-[11px] capitalize">
					{theme.resolved} active
				</Badge>
			</div>
			<div class="space-y-4 px-4 py-4">
				<div class="flex flex-wrap items-center justify-between gap-3">
					<div class="space-y-0.5">
						<p class="text-sm font-medium text-foreground">Theme preference</p>
						<p class="text-xs text-muted-foreground">
							Synced with the top bar switcher across your browser.
						</p>
					</div>
					<ThemeSwitcher />
				</div>
				<div class="rounded-md border border-border bg-muted/30 px-3 py-2.5 text-xs text-muted-foreground">
					{#if theme.mode === 'system'}
						Following your operating system preference (currently resolved to
						<span class="font-medium text-foreground">{theme.resolved}</span>).
					{:else}
						Locked to <span class="font-medium text-foreground">{theme.mode}</span> mode. Select
						<span class="font-medium text-foreground">System</span> to follow OS changes automatically.
					{/if}
				</div>
			</div>
		</section>

		<!-- Account & Security -->
		<section aria-labelledby="account-security-heading" class="rounded-lg border border-border bg-card">
			<div class="flex items-center justify-between gap-3 border-b border-border px-4 py-3">
				<div class="flex items-center gap-2">
					<Shield class="size-4 text-muted-foreground" aria-hidden="true" />
					<h2 id="account-security-heading" class="text-sm font-semibold text-foreground">
						Account &amp; Security
					</h2>
				</div>
				{#if currentUser}
					<Badge variant="secondary" class="text-[11px] capitalize">{currentUser.role}</Badge>
				{/if}
			</div>
			<div class="space-y-4 px-4 py-4">
				{#if currentUser}
					<div class="space-y-2.5">
						<div class="flex flex-wrap items-center justify-between gap-2 text-sm">
							<span class="text-muted-foreground">Signed in as</span>
							<span class="font-mono font-medium text-foreground">{currentUser.username}</span>
						</div>
						<div class="space-y-1.5">
							<div class="flex items-center justify-between text-xs text-muted-foreground">
								<span>Effective permissions</span>
								<span class="tabular-nums">{currentUser.permissions.length} granted</span>
							</div>
							{#if currentUser.permissions.length > 0}
								<div class="flex flex-wrap gap-1.5">
									{#each currentUser.permissions as perm (perm)}
										<Badge variant="outline" class="font-mono text-[11px]">{perm}</Badge>
									{/each}
								</div>
							{:else}
								<p class="text-xs text-muted-foreground">No permissions granted.</p>
							{/if}
						</div>
					</div>
				{:else}
					<p class="text-xs text-muted-foreground">
						Session identity and permissions are active when signed in through the workspace shell.
					</p>
				{/if}

				<div class="divide-y divide-border border-t border-border pt-2 text-xs">
					<div class="flex items-start gap-2.5 py-2">
						<Shield class="mt-0.5 size-3.5 shrink-0 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
						<div>
							<p class="font-medium text-foreground">Strict Host-Key Trust</p>
							<p class="text-muted-foreground">
								SSH host keys are verified against approved fingerprints before terminal, log, or SFTP sessions.
							</p>
						</div>
					</div>
					<div class="flex items-start gap-2.5 py-2">
						<Key class="mt-0.5 size-3.5 shrink-0 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
						<div>
							<p class="font-medium text-foreground">AES-256-GCM Credential Vault</p>
							<p class="text-muted-foreground">
								Stored SSH passwords and private keys remain encrypted at rest on the server.
							</p>
						</div>
					</div>
					<div class="flex items-start gap-2.5 py-2 pb-0">
						<Lock class="mt-0.5 size-3.5 shrink-0 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
						<div>
							<p class="font-medium text-foreground">HttpOnly Session Cookies</p>
							<p class="text-muted-foreground">
								Authentication relies on server-managed HttpOnly cookies rather than browser token storage.
							</p>
						</div>
					</div>
				</div>
			</div>
		</section>

		<!-- Service Health -->
		<section aria-labelledby="service-health-heading" class="rounded-lg border border-border bg-card">
			<div class="flex items-center justify-between gap-3 border-b border-border px-4 py-3">
				<div class="flex items-center gap-2">
					<Check class="size-4 text-muted-foreground" aria-hidden="true" />
					<h2 id="service-health-heading" class="text-sm font-semibold text-foreground">
						Service health
					</h2>
				</div>
				{#if health}
					<Badge variant={health.status === 'ok' ? 'secondary' : 'destructive'}>{health.status}</Badge>
				{:else}
					<Badge variant="outline">{loading ? 'checking' : 'unknown'}</Badge>
				{/if}
			</div>
			<div class="px-4 py-3">
				{#if loading && !health}
					<div class="space-y-2 py-2" aria-label="Loading service health">
						<div class="h-8 animate-pulse rounded bg-muted"></div>
						<div class="h-8 animate-pulse rounded bg-muted"></div>
					</div>
				{:else if health && Object.keys(health.checks).length}
					<dl class="divide-y divide-border text-sm">
						{#each Object.entries(health.checks) as [name, check] (name)}
							<div class="flex items-center justify-between gap-3 py-2.5">
								<dt class="capitalize text-foreground">{name}</dt>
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

		<!-- Build Information -->
		<section aria-labelledby="build-heading" class="rounded-lg border border-border bg-card">
			<h2 id="build-heading" class="border-b border-border px-4 py-3 text-sm font-semibold text-foreground">
				Build information
			</h2>
			<div class="px-4 py-3">
				{#if loading && !version}
					<div class="space-y-2 py-2" aria-label="Loading build information">
						<div class="h-5 animate-pulse rounded bg-muted"></div>
						<div class="h-5 animate-pulse rounded bg-muted"></div>
						<div class="h-5 animate-pulse rounded bg-muted"></div>
					</div>
				{:else if version}
					<dl class="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2.5 text-sm">
						<dt class="text-muted-foreground">Version</dt>
						<dd class="font-mono text-foreground">v{version.version}</dd>
						<dt class="text-muted-foreground">Commit</dt>
						<dd class="truncate font-mono text-foreground">{version.commit}</dd>
						<dt class="text-muted-foreground">Built</dt>
						<dd class="font-mono text-foreground">{version.buildDate}</dd>
						<dt class="text-muted-foreground">Go</dt>
						<dd class="font-mono text-foreground">{version.goVersion}</dd>
					</dl>
				{:else}
					<p class="py-4 text-sm text-muted-foreground">Version information unavailable.</p>
				{/if}
			</div>
		</section>
	</div>
</div>
