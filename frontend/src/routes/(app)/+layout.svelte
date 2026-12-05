<script lang="ts">
	import { goto, invalidateAll } from '$app/navigation';
	import { page } from '$app/state';
	import { onMount } from 'svelte';
	import { AlertCircle, LayoutDashboard, Loader2, RadioTower, Server, Settings } from '@lucide/svelte';
	import { getVersion, logout } from '$lib/api/client';
	import { hasPermission } from '$lib/auth/permissions';
	import { clearAuthenticatedSession } from '$lib/auth/session-marker';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import type { PageData } from './$types';

	let { data, children }: { data: PageData; children: import('svelte').Snippet } = $props();

	const nav = $derived(
		data.user
			? [
					{ href: '/', label: 'Fleet', icon: LayoutDashboard },
					...(hasPermission(data.user, 'servers.read')
						? [{ href: '/servers', label: 'Servers', icon: Server }]
						: []),
					{ href: '/settings', label: 'Settings', icon: Settings }
				]
			: []
	);

	const bootstrapMessage = $derived(
		data.bootstrapIssue === 'network'
			? 'Connection unavailable. Check your connection and try again.'
			: data.bootstrapIssue === 'service'
				? 'The service is temporarily unavailable. Please try again shortly.'
				: 'Unable to verify your session. Please try again.'
	);

	let version = $state<string | null>(null);
	let signingOut = $state(false);
	let retrying = $state(false);

	// A path is active only on an exact match or a child segment, so
	// /server-tools cannot light up the /servers link.
	function isActive(href: string, pathname: string): boolean {
		if (href === '/') return pathname === '/';
		return pathname === href || pathname.startsWith(href + '/');
	}

	const active = (href: string) => isActive(href, page.url.pathname);

	onMount(() => {
		if (!data.user || data.bootstrapIssue) return;
		getVersion()
			.then((v) => (version = v.version))
			.catch(() => (version = null));
	});

	async function retryBootstrap() {
		if (retrying) return;
		retrying = true;
		try {
			await invalidateAll();
		} finally {
			retrying = false;
		}
	}

	async function signOut() {
		signingOut = true;
		try {
			await logout();
		} catch {
			// Server-side invalidation failed (e.g. offline); the login page is
			// still the right destination and retrying from there covers it.
		} finally {
			clearAuthenticatedSession();
			await goto('/login', { replaceState: true });
		}
	}
</script>

{#snippet navLinks()}
	{#each nav as item (item.href)}
		<a
			href={item.href}
			aria-current={active(item.href) ? 'page' : undefined}
			class="flex shrink-0 items-center gap-2 rounded-md px-3 py-2 text-sm transition-colors hover:bg-muted {active(item.href)
				? 'bg-muted font-medium text-foreground'
				: 'text-muted-foreground'}"
		>
			<item.icon class="size-4" aria-hidden="true" />
			{item.label}
		</a>
	{/each}
{/snippet}

{#if !data.user || data.bootstrapIssue}
	<main class="flex min-h-svh items-center justify-center bg-muted/30 px-4">
		<Card.Root class="w-full max-w-md" role="alert" data-testid="app-bootstrap-error">
			<Card.Header>
				<div class="flex items-center gap-2">
					<AlertCircle class="size-5 text-destructive" aria-hidden="true" />
					<Card.Title>Unable to load Suar</Card.Title>
				</div>
				<Card.Description>{bootstrapMessage}</Card.Description>
			</Card.Header>
			<Card.Footer class="flex flex-wrap items-center gap-2">
				<Button onclick={retryBootstrap} disabled={retrying}>
					{#if retrying}
						<Loader2 class="animate-spin" aria-hidden="true" />
					{/if}
					Retry
				</Button>
				<Button variant="outline" href="/login">Sign in</Button>
			</Card.Footer>
		</Card.Root>
	</main>
{:else}
	<div class="flex min-h-svh bg-muted/30">
		<aside class="hidden w-60 shrink-0 flex-col border-r bg-background md:flex">
			<div class="flex h-14 items-center gap-2 border-b px-4">
				<RadioTower class="size-5 text-primary" aria-hidden="true" />
				<div class="leading-tight">
					<div class="text-sm font-semibold">Suar</div>
					<div class="text-[11px] text-muted-foreground">Observe. Access. Operate.</div>
				</div>
			</div>

			<nav class="flex-1 space-y-1 p-2" aria-label="Main">
				{@render navLinks()}
			</nav>

			<div class="space-y-3 border-t px-4 py-3" data-testid="user-info">
				<div class="flex items-center justify-between gap-2">
					<div class="min-w-0">
						<div class="truncate text-sm font-medium" data-testid="user-username">
							{data.user.username}
						</div>
						<div class="text-[11px] text-muted-foreground" data-testid="user-role">
							{data.user.role}
						</div>
					</div>
					<Button variant="outline" size="sm" onclick={signOut} disabled={signingOut}>
						{#if signingOut}
							<Loader2 class="animate-spin" aria-hidden="true" />
						{/if}
						Sign out
					</Button>
				</div>
			</div>

			<div class="border-t px-4 py-2 text-xs text-muted-foreground" data-testid="app-version">
				{version ? `v${version}` : 'version unknown'}
			</div>
		</aside>

		<div class="flex min-w-0 flex-1 flex-col">
			<header class="flex h-14 items-center justify-between gap-2 border-b bg-background px-4 md:hidden">
				<div class="flex items-center gap-2">
					<RadioTower class="size-5 text-primary" aria-hidden="true" />
					<span class="text-sm font-semibold">Suar</span>
				</div>
				<div class="flex items-center gap-2" data-testid="user-info-mobile">
					<span class="text-xs text-muted-foreground" data-testid="user-username">
						{data.user.username}
					</span>
					<Button variant="outline" size="sm" onclick={signOut} disabled={signingOut}>
						{#if signingOut}
							<Loader2 class="animate-spin" aria-hidden="true" />
						{/if}
						Sign out
					</Button>
				</div>
			</header>
			<nav class="flex gap-1 overflow-x-auto border-b bg-background px-2 py-1 md:hidden" aria-label="Mobile">
				{@render navLinks()}
			</nav>
			<main class="flex-1 p-4 md:p-8">
				{@render children()}
			</main>
		</div>
	</div>
{/if}
