<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { onMount } from 'svelte';
	import {
		AlertCircle,
		CheckCircle2,
		Loader2,
		Plus,
		RefreshCw,
		Server as ServerIcon,
		ShieldAlert,
		ShieldCheck,
		XCircle
	} from '@lucide/svelte';
	import * as Card from '$lib/components/ui/card';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import {
		ApiError,
		listServers,
		testServer,
		type ServerResponse,
		type TestResultResponse
	} from '$lib/api/client';
	import { hasPermission } from '$lib/auth/permissions';

	let servers = $state<ServerResponse[]>([]);
	let loading = $state(true);
	let error = $state<string | null>(null);
	let testingId = $state<number | null>(null);
	let testFeedback = $state<Record<number, TestResultResponse>>({});

	const canCreate = $derived(hasPermission(page.data.user, 'servers.create'));
	const canConnect = $derived(hasPermission(page.data.user, 'servers.connect'));

	async function load() {
		loading = true;
		error = null;
		try {
			servers = await listServers();
		} catch (e) {
			servers = [];
			if (e instanceof ApiError && e.status === 401) {
				await goto('/login?reason=expired');
				return;
			}
			error = e instanceof ApiError ? e.message : 'Failed to load servers.';
		} finally {
			loading = false;
		}
	}

	async function handleTest(server: ServerResponse) {
		if (testingId !== null) return;
		testingId = server.id;
		try {
			const res = await testServer(server.id);
			testFeedback[server.id] = res;
			// Refresh list in background to update status / specs
			const updated = await listServers();
			servers = updated;
		} catch (e) {
			error = e instanceof ApiError ? e.message : 'Connectivity test failed.';
		} finally {
			testingId = null;
		}
	}

	function statusVariant(status: string): 'default' | 'secondary' | 'destructive' | 'outline' {
		switch (status) {
			case 'reachable':
				return 'default';
			case 'unreachable':
				return 'destructive';
			default:
				return 'outline';
		}
	}

	function hostKeyVariant(status: string): 'default' | 'secondary' | 'destructive' | 'outline' {
		switch (status) {
			case 'trusted':
				return 'secondary';
			case 'changed':
				return 'destructive';
			default:
				return 'outline';
		}
	}

	function credentialVariant(status: string): 'default' | 'secondary' | 'destructive' | 'outline' {
		switch (status) {
			case 'ok':
				return 'secondary';
			case 'unavailable':
				return 'destructive';
			default:
				return 'outline';
		}
	}

	onMount(load);
</script>

<svelte:head>
	<title>Servers · Suar</title>
</svelte:head>

<div class="mx-auto max-w-6xl space-y-6">
	<div class="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
		<div>
			<h1 class="text-2xl font-semibold tracking-tight">Servers</h1>
			<p class="text-sm text-muted-foreground">Managed Linux server inventory and connection status.</p>
		</div>
		<div class="flex items-center gap-2">
			<Button variant="outline" size="sm" onclick={load} disabled={loading}>
				<RefreshCw class="size-4 {loading ? 'animate-spin' : ''}" aria-hidden="true" />
				Refresh
			</Button>
			{#if canCreate}
				<Button size="sm" onclick={() => goto('/servers/new')}>
					<Plus class="size-4" aria-hidden="true" />
					Register Server
				</Button>
			{/if}
		</div>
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

	{#if loading && servers.length === 0}
		<Card.Root>
			<Card.Content class="flex items-center justify-center py-16">
				<div class="flex items-center gap-2 text-sm text-muted-foreground">
					<Loader2 class="size-5 animate-spin" aria-hidden="true" />
					<span>Loading server inventory...</span>
				</div>
			</Card.Content>
		</Card.Root>
	{:else if servers.length === 0}
		<Card.Root>
			<Card.Content class="flex flex-col items-center justify-center py-16 text-center">
				<div class="mb-4 rounded-full bg-muted p-3 text-muted-foreground">
					<ServerIcon class="size-6" aria-hidden="true" />
				</div>
				<h2 class="text-lg font-medium">No servers registered</h2>
				<p class="mt-1 max-w-md text-sm text-muted-foreground">
					Add your remote Linux servers to monitor reachability, verify SSH host keys, and inspect system capabilities.
				</p>
				{#if canCreate}
					<Button class="mt-6" size="sm" onclick={() => goto('/servers/new')}>
						<Plus class="size-4" aria-hidden="true" />
						Register Server
					</Button>
				{/if}
			</Card.Content>
		</Card.Root>
	{:else}
		<div class="overflow-hidden rounded-md border bg-card">
			<div class="overflow-x-auto">
				<table class="w-full text-left text-sm">
					<thead class="border-b bg-muted/40 text-xs text-muted-foreground uppercase">
						<tr>
							<th scope="col" class="px-4 py-3 font-medium">Server</th>
							<th scope="col" class="px-4 py-3 font-medium">Endpoint</th>
							<th scope="col" class="px-4 py-3 font-medium">Status</th>
							<th scope="col" class="px-4 py-3 font-medium">Host Key</th>
							<th scope="col" class="px-4 py-3 font-medium">Credentials</th>
							<th scope="col" class="px-4 py-3 font-medium">OS / Arch</th>
							<th scope="col" class="px-4 py-3 text-right font-medium">Actions</th>
						</tr>
					</thead>
					<tbody class="divide-y divide-border">
						{#each servers as s (s.id)}
							<tr class="transition-colors hover:bg-muted/20">
								<td class="px-4 py-3">
									<a
										href="/servers/{s.id}"
										class="font-medium text-foreground hover:underline focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
									>
										{s.name}
									</a>
								</td>
								<td class="px-4 py-3 font-mono text-xs text-muted-foreground">
									{s.username}@{s.hostname}:{s.port}
								</td>
								<td class="px-4 py-3">
									<Badge variant={statusVariant(s.status)}>
										{#if s.status === 'reachable'}
											<CheckCircle2 class="mr-1 size-3" aria-hidden="true" />
										{:else if s.status === 'unreachable'}
											<XCircle class="mr-1 size-3" aria-hidden="true" />
										{/if}
										{s.status}
									</Badge>
									{#if testFeedback[s.id]}
										<div class="mt-1 text-[11px] text-muted-foreground">
											{testFeedback[s.id].reason} ({testFeedback[s.id].latencyMs}ms)
										</div>
									{/if}
								</td>
								<td class="px-4 py-3">
									<Badge variant={hostKeyVariant(s.hostKeyStatus)}>
										{#if s.hostKeyStatus === 'trusted'}
											<ShieldCheck class="mr-1 size-3" aria-hidden="true" />
										{:else if s.hostKeyStatus === 'changed'}
											<ShieldAlert class="mr-1 size-3" aria-hidden="true" />
										{/if}
										{s.hostKeyStatus}
									</Badge>
								</td>
								<td class="px-4 py-3">
									<Badge variant={credentialVariant(s.credentialStatus)}>
										{s.credentialStatus === 'ok' ? 'configured' : s.credentialStatus}
									</Badge>
								</td>
								<td class="px-4 py-3 text-xs text-muted-foreground">
									{#if s.os}
										<span>{s.os} ({s.architecture ?? 'unknown'})</span>
									{:else}
										<span class="text-muted-foreground/60">Not detected</span>
									{/if}
								</td>
								<td class="px-4 py-3 text-right">
									<div class="flex items-center justify-end gap-2">
										{#if canConnect}
											<Button
												variant="outline"
												size="sm"
												onclick={() => handleTest(s)}
												disabled={testingId === s.id}
											>
												{#if testingId === s.id}
													<Loader2 class="size-3 animate-spin" aria-hidden="true" />
													<span>Testing...</span>
												{:else}
													<span>Test</span>
												{/if}
											</Button>
										{/if}
										<Button variant="ghost" size="sm" onclick={() => goto(`/servers/${s.id}`)}>
											Details
										</Button>
									</div>
								</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
		</div>
	{/if}
</div>
