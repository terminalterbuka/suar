<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { onDestroy } from 'svelte';
	import { AlertCircle, ArrowLeft, Key, Loader2, ShieldAlert, Terminal as TerminalIcon } from '@lucide/svelte';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import { ApiError, getServer, type ServerResponse } from '$lib/api/client';
	import {
		isActiveJITGrant,
		listApprovals,
		type ApprovalRequest
	} from '$lib/api/approvals';
	import { hasPermission } from '$lib/auth/permissions';
	import RequestJITModal from '$lib/components/security/RequestJITModal.svelte';
	import TerminalTabs from '$lib/terminal/TerminalTabs.svelte';

	const serverId = $derived(Number(page.params.id));
	const currentUser = $derived(page.data.user ?? null);
	const canConnect = $derived(hasPermission(currentUser, 'servers.connect'));
	const canRequestJIT = $derived(
		Boolean(currentUser && (currentUser.role === 'admin' || currentUser.role === 'operator'))
	);

	let server = $state<ServerResponse | null>(null);
	let loading = $state(true);
	let pageError = $state<string | null>(null);
	let activeGrants = $state<ApprovalRequest[]>([]);
	let requestJITOpen = $state(false);

	const requiresWebSSHJIT = $derived.by(() => {
		if (!server?.jit_approval_required || !currentUser) return false;
		if (currentUser.role === 'admin' && !server.jit_enforce_for_admins) return false;
		const hasGrant = activeGrants.some(
			(g) =>
				isActiveJITGrant(g) &&
				g.requester_user_id === currentUser.id &&
				g.capabilities.includes('webssh')
		);
		return !hasGrant;
	});

	let reloadTick = $state(0);
	let loadSeq = 0;
	let loadController: AbortController | null = null;
	let destroyed = false;

	onDestroy(() => {
		destroyed = true;
		loadSeq++;
		loadController?.abort();
	});

	async function loadForServer(targetServerId: number, signal: AbortSignal) {
		const seq = ++loadSeq;
		loading = true;
		pageError = null;
		try {
			const srv = await getServer(targetServerId, fetch, { signal });
			if (signal.aborted || destroyed || seq !== loadSeq || targetServerId !== serverId) return;
			server = srv;
			if (srv.jit_approval_required) {
				try {
					const grantsRes = await listApprovals({ active_grants: true, server_id: targetServerId });
					if (signal.aborted || destroyed || seq !== loadSeq || targetServerId !== serverId) return;
					activeGrants = grantsRes.requests ?? [];
				} catch {
					if (signal.aborted || destroyed || seq !== loadSeq || targetServerId !== serverId) return;
					activeGrants = [];
				}
			} else {
				activeGrants = [];
			}
		} catch (err) {
			if (signal.aborted || destroyed || seq !== loadSeq || targetServerId !== serverId) return;
			if (err instanceof ApiError && err.code === 'aborted') return;
			if (err instanceof ApiError && err.status === 401) {
				goto('/login?reason=expired');
				return;
			}
			pageError =
				err instanceof ApiError && err.status === 404
					? 'Server not found.'
					: 'Unable to load the server. Please try again.';
		} finally {
			if (!signal.aborted && !destroyed && seq === loadSeq && targetServerId === serverId) {
				loading = false;
			}
		}
	}

	function triggerReload(): void {
		reloadTick += 1;
	}

	// Permission gating happens before any request so a viewer never
	// even probes the endpoint; the backend remains the authority.
	$effect(() => {
		const targetServerId = serverId;
		void reloadTick;
		server = null;
		activeGrants = [];
		requestJITOpen = false;
		loadController?.abort();

		if (currentUser && !canConnect) {
			loading = false;
			pageError = 'You do not have permission to open terminal sessions.';
			return;
		}
		if (!Number.isFinite(targetServerId) || targetServerId <= 0) {
			loading = false;
			pageError = 'Server not found.';
			return;
		}

		const controller = new AbortController();
		loadController = controller;
		void loadForServer(targetServerId, controller.signal);
		return () => {
			controller.abort();
		};
	});
</script>

<svelte:head>
	<title>{server ? `${server.name} · Terminal` : 'Interactive Terminal'} · Suar</title>
</svelte:head>

<div class="flex h-[calc(100svh-6rem)] min-h-[520px] w-full flex-col gap-3">
	<div class="flex flex-wrap items-center justify-between gap-2 border-b border-border pb-2.5">
		<div class="flex min-w-0 items-center gap-2.5">
			<Button variant="ghost" size="sm" class="h-7 px-2" onclick={() => goto(`/servers/${serverId}`)}>
				<ArrowLeft class="size-4" aria-hidden="true" />
				<span>Back to server</span>
			</Button>
			{#if server}
				<span class="h-4 w-px bg-border" aria-hidden="true"></span>
				<div class="flex min-w-0 items-center gap-2">
					<TerminalIcon class="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
					<h1 class="truncate text-base font-semibold tracking-tight text-foreground">
						Interactive terminal
					</h1>
				</div>
			{/if}
		</div>

		{#if server}
			<div class="flex min-w-0 items-center gap-2 text-xs text-muted-foreground">
				<Badge variant="secondary" class="font-medium">{server.name}</Badge>
				<span class="hidden truncate font-mono sm:inline">
					{server.username}@{server.hostname}:{server.port}
				</span>
				<Button
					variant="outline"
					size="sm"
					class="h-7 px-2 text-xs"
					href="/terminal?server={server.id}"
				>
					Open in Workspace
				</Button>
			</div>
		{/if}
	</div>

	{#if loading}
		<div class="flex flex-1 items-center justify-center gap-2 rounded-lg border border-border bg-card py-16 text-sm text-muted-foreground">
			<Loader2 class="size-4 animate-spin" aria-hidden="true" />
			<span>Loading server…</span>
		</div>
	{:else if pageError}
		<div
			data-testid={!canConnect ? 'terminal-access-denied' : undefined}
			class="flex flex-1 flex-col items-center justify-center gap-3 rounded-lg border border-border bg-card p-6 text-center"
		>
			<ShieldAlert class="size-8 text-destructive" aria-hidden="true" />
			<p class="text-sm text-muted-foreground">{pageError}</p>
			<Button variant="outline" size="sm" onclick={() => goto('/servers')}>
				<span>Back to servers</span>
			</Button>
		</div>
	{:else if server}
		{#if !canConnect}
			<div
				data-testid="terminal-access-denied"
				class="flex items-center gap-2 rounded-lg border border-border bg-card p-6 text-sm text-muted-foreground"
			>
				<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
				<span>You do not have permission to open terminal sessions.</span>
			</div>
		{:else if server.hostKeyStatus !== 'trusted'}
			{@const configPath = `/servers/${server.id}`}
			<div
				role="alert"
				data-testid="terminal-preflight-blocked"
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
								? 'The server host key has changed since it was last approved. Review and re-approve the host key before opening a terminal session.'
								: 'The server host key is untrusted. Scan and approve the host key before opening a terminal session.'}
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
				data-testid="terminal-preflight-blocked"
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
								? 'Server credentials are unset. Configure authentication credentials before opening a terminal session.'
								: 'Stored credentials are unavailable because the vault encryption key is unavailable or cannot decrypt them.'}
						</p>
					</div>
				</div>
				<Button variant="outline" size="sm" onclick={() => goto(configPath)}>
					Go to server configuration
				</Button>
			</div>
		{:else if requiresWebSSHJIT}
			<div
				role="alert"
				data-testid="terminal-jit-required-banner"
				class="flex flex-col items-start gap-3 rounded-lg border border-amber-500/40 bg-amber-500/10 p-5 text-sm"
			>
				<div class="flex items-start gap-2.5">
					<ShieldAlert class="mt-0.5 size-4 shrink-0 text-amber-700 dark:text-amber-300" aria-hidden="true" />
					<div class="space-y-1">
						<p class="font-medium text-foreground">Just-in-Time approval required for WebSSH</p>
						<p class="text-xs text-muted-foreground">
							This server requires an active administrator-approved JIT grant (up to {server.jit_max_duration_minutes ?? 60} minutes) before opening an interactive terminal session.
						</p>
					</div>
				</div>
				<div class="flex flex-wrap items-center gap-2">
					{#if canRequestJIT}
						<Button
							type="button"
							size="sm"
							data-testid="terminal-request-jit-btn"
							onclick={() => (requestJITOpen = true)}
						>
							Request JIT Access
						</Button>
					{/if}
					<Button variant="outline" size="sm" onclick={triggerReload}>
						Re-check Grant
					</Button>
				</div>
			</div>
		{:else}
			<div class="flex min-h-0 flex-1 flex-col">
				<TerminalTabs {serverId} />
			</div>
		{/if}
	{/if}
</div>

{#if requestJITOpen && server}
	<RequestJITModal
		open={true}
		serverId={server.id}
		serverName={server.name}
		defaultCapability="webssh"
		maxDurationMinutes={server.jit_max_duration_minutes ?? 60}
		onClose={() => (requestJITOpen = false)}
	/>
{/if}
