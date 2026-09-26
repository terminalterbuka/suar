<script lang="ts">
	import './layout.css';
	import favicon from '$lib/assets/favicon.svg';
	import { page } from '$app/state';
	import { onMount } from 'svelte';
	import { LayoutDashboard, RadioTower } from '@lucide/svelte';
	import { getVersion } from '$lib/api/client';

	let { children } = $props();

	// Navigation grows with each roadmap phase; only implemented areas are listed.
	const nav = [{ href: '/', label: 'Dashboard', icon: LayoutDashboard }];

	let version = $state<string | null>(null);

	onMount(() => {
		getVersion()
			.then((v) => (version = v.version))
			.catch(() => (version = null));
	});
</script>

<svelte:head>
	<link rel="icon" href={favicon} />
	<title>Suar</title>
</svelte:head>

<div class="flex min-h-svh bg-muted/30">
	<aside class="hidden w-60 shrink-0 flex-col border-r bg-background md:flex">
		<div class="flex h-14 items-center gap-2 border-b px-4">
			<RadioTower class="size-5 text-primary" />
			<div class="leading-tight">
				<div class="text-sm font-semibold">Suar</div>
				<div class="text-[11px] text-muted-foreground">Observe. Access. Operate.</div>
			</div>
		</div>

		<nav class="flex-1 space-y-1 p-2" aria-label="Main">
			{#each nav as item (item.href)}
				{@const active = page.url.pathname === item.href}
				<a
					href={item.href}
					aria-current={active ? 'page' : undefined}
					class="flex items-center gap-2 rounded-md px-3 py-2 text-sm transition-colors hover:bg-muted {active
						? 'bg-muted font-medium text-foreground'
						: 'text-muted-foreground'}"
				>
					<item.icon class="size-4" />
					{item.label}
				</a>
			{/each}
		</nav>

		<div class="border-t px-4 py-3 text-xs text-muted-foreground" data-testid="app-version">
			{version ? `v${version}` : 'version unknown'}
		</div>
	</aside>

	<div class="flex min-w-0 flex-1 flex-col">
		<header class="flex h-14 items-center gap-2 border-b bg-background px-4 md:hidden">
			<RadioTower class="size-5 text-primary" />
			<span class="text-sm font-semibold">Suar</span>
		</header>
		<main class="flex-1 p-4 md:p-8">
			{@render children()}
		</main>
	</div>
</div>
