<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { onDestroy } from 'svelte';
	import {
		ArrowLeft,
		Key,
		Loader2,
		ScrollText,
		ShieldAlert
	} from '@lucide/svelte';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import {
		ApiError,
		getServer,
		getServerCapabilities,
		type Capability,
		type ServerResponse
	} from '$lib/api/client';
	import { hasPermission } from '$lib/auth/permissions';
	import LogViewer from '$lib/components/logs/LogViewer.svelte';

	const serverId = $derived(Number(page.params.id));
	const canReadLogs = $derived(hasPermission(page.data?.user, 'logs.read'));
	const initialUnit = $derived(page.url?.searchParams?.get('unit')?.trim() ?? '');

	let server = $state<ServerResponse | null>(null);
	let capabilities = $state<Capability[]>([]);
	let loading = $state(true);
	let pageError = $state<string | null>(null);

	let loadController: AbortController | null = null;
	let loadSeq = 0;

	async function load(id: number): Promise<void> {
		const seq = ++loadSeq;
		loadController?.abort();
		const controller = new AbortController();
		loadController = controller;

		loading = true;
		pageError = null;
		server = null;
		capabilities = [];

		try {
			const [srv, caps] = await Promise.all([
				getServer(id, undefined, { signal: controller.signal }),
				getServerCapabilities(id, undefined, { signal: controller.signal }).catch((err) => {
					if (err instanceof ApiError && err.code === 'aborted') throw err;
					return [] as Capability[];
				})
			]);
			if (seq !== loadSeq) return;
			server = srv;
			capabilities = caps;
		} catch (err) {
			if (seq !== loadSeq) return;
			if (err instanceof ApiError && err.code === 'aborted') return;
			if (err instanceof ApiError && err.status === 401) {
				await goto('/login?reason=expired');
				return;
			}
			pageError =
				err instanceof ApiError && err.status === 404
					? 'Server not found.'
					: 'Unable to load the server. Please try again.';
		} finally {
			if (seq === loadSeq) {
				loading = false;
			}
		}
	}

	// Permission gating runs before any request so a viewer never probes
	// server or log endpoints; the backend remains the authority.
	$effect(() => {
		const id = serverId;
		if (!canReadLogs) {
			loadSeq++;
			loadController?.abort();
			loadController = null;
			server = null;
			capabilities = [];
			loading = false;
			pageError = null;
			return;
		}
		void load(id);
	});

	onDestroy(() => {
		loadSeq++;
		loadController?.abort();
		loadController = null;
	});
</script>

<svelte:head>
	<title>{server ? `${server.name} · Logs` : 'Server Logs'} · Suar</title>
</svelte:head>

<div class="flex min-h-[calc(100svh-6rem)] w-full flex-col gap-3">
	<div class="flex flex-wrap items-center justify-between gap-2 border-b border-border pb-2.5">
		<div class="flex min-w-0 items-center gap-2.5">
			<Button variant="ghost" size="sm" class="h-7 px-2" onclick={() => goto(`/servers/${serverId}`)}>
				<ArrowLeft class="size-4" aria-hidden="true" />
				<span>Back to server</span>
			</Button>
			{#if canReadLogs && server}
				<span class="h-4 w-px bg-border" aria-hidden="true"></span>
				<div class="flex min-w-0 items-center gap-2">
					<ScrollText class="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
					<h1 class="truncate text-base font-semibold tracking-tight text-foreground">
						Server logs
					</h1>
				</div>
			{/if}
		</div>

		{#if canReadLogs && server}
			<div class="flex min-w-0 items-center gap-2 text-xs text-muted-foreground">
				<Badge variant="secondary" class="font-medium">{server.name}</Badge>
				<span class="hidden truncate font-mono sm:inline">
					{server.username}@{server.hostname}:{server.port}
				</span>
			</div>
		{/if}
	</div>

	{#if !canReadLogs}
		<div
			class="flex flex-1 flex-col items-center justify-center gap-3 rounded-lg border border-border bg-card py-16 text-center"
			data-testid="logs-access-denied"
		>
			<ShieldAlert class="size-8 text-destructive" aria-hidden="true" />
			<div class="space-y-1">
				<h1 class="text-base font-semibold text-foreground">Access denied</h1>
				<p class="text-sm text-muted-foreground">
					You do not have permission to view server logs.
				</p>
			</div>
			<Button variant="outline" size="sm" onclick={() => goto(`/servers/${serverId}`)}>
				<span>Back to server</span>
			</Button>
		</div>
	{:else if loading}
		<div class="flex flex-1 items-center justify-center gap-2 rounded-lg border border-border bg-card py-16 text-sm text-muted-foreground">
			<Loader2 class="size-4 animate-spin" aria-hidden="true" />
			<span>Loading server…</span>
		</div>
	{:else if pageError}
		<div class="flex flex-1 flex-col items-center justify-center gap-3 rounded-lg border border-border bg-card py-16 text-center">
			<ShieldAlert class="size-8 text-destructive" aria-hidden="true" />
			<p class="text-sm text-muted-foreground">{pageError}</p>
			<Button variant="outline" size="sm" onclick={() => goto('/servers')}>
				<span>Back to servers</span>
			</Button>
		</div>
	{:else if server}
		{#if server.hostKeyStatus !== 'trusted'}
			{@const configPath = `/servers/${server.id}`}
			<div
				role="alert"
				data-testid="logs-preflight-blocked"
				class="flex flex-col items-start gap-3 rounded-lg border border-destructive/30 bg-destructive/5 p-5 text-sm"
			>
				<div class="flex items-start gap-2.5">
					<ShieldAlert class="mt-0.5 size-4 shrink-0 text-destructive" aria-hidden="true" />
					<div class="space-y-1">
						<p class="font-medium text-foreground">
							{server.hostKeyStatus === 'changed'
								? 'Host key changed'
								: 'Host key not trusted'}
						</p>
						<p class="text-xs text-muted-foreground">
							{server.hostKeyStatus === 'changed'
								? 'The server host key has changed since it was last approved. Review and re-approve the host key before inspecting logs.'
								: 'The server host key is untrusted. Scan and approve the host key before inspecting logs.'}
						</p>
					</div>
				</div>
				<Button variant="outline" size="sm" onclick={() => goto(configPath)}>
					Go to server configuration
				</Button>
			</div>
		{:else if server.credentialStatus !== 'ok'}
			{@const configPath = `/servers/${server.id}`}
			<div
				role="alert"
				data-testid="logs-preflight-blocked"
				class="flex flex-col items-start gap-3 rounded-lg border border-border bg-card p-5 text-sm"
			>
				<div class="flex items-start gap-2.5">
					<Key class="mt-0.5 size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
					<div class="space-y-1">
						<p class="font-medium text-foreground">
							{server.credentialStatus === 'unset'
								? 'Credentials not configured'
								: 'Credentials unavailable'}
						</p>
						<p class="text-xs text-muted-foreground">
							{server.credentialStatus === 'unset'
								? 'Server credentials are unset. Configure authentication credentials before inspecting logs.'
								: 'Stored credentials are unavailable because the vault encryption key is unavailable or cannot decrypt them.'}
						</p>
					</div>
				</div>
				<Button variant="outline" size="sm" onclick={() => goto(configPath)}>
					Go to server configuration
				</Button>
			</div>
		{:else}
			<div class="flex min-h-0 flex-1 flex-col">
				<LogViewer {serverId} {capabilities} {initialUnit} />
			</div>
		{/if}
	{/if}
</div>
