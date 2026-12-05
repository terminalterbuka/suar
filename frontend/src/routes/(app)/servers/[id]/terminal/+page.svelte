<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { onMount } from 'svelte';
	import { AlertCircle, ArrowLeft, Key, Loader2, ShieldAlert, Terminal as TerminalIcon } from '@lucide/svelte';
	import * as Card from '$lib/components/ui/card';
	import { Button } from '$lib/components/ui/button';
	import { ApiError, getServer, type ServerResponse } from '$lib/api/client';
	import { hasPermission } from '$lib/auth/permissions';
	import TerminalTabs from '$lib/terminal/TerminalTabs.svelte';

	const serverId = $derived(Number(page.params.id));
	const canConnect = $derived(hasPermission(page.data.user, 'servers.connect'));

	let server = $state<ServerResponse | null>(null);
	let loading = $state(true);
	let pageError = $state<string | null>(null);

	// Permission gating happens before any request so a viewer never
	// even probes the endpoint; the backend remains the authority.
	$effect(() => {
		if (!loading && !canConnect && !pageError) {
			pageError = 'You do not have permission to open terminal sessions.';
		}
	});

	async function load() {
		loading = true;
		pageError = null;
		try {
			server = await getServer(serverId);
		} catch (err) {
			if (err instanceof ApiError && err.status === 401) {
				goto('/login?reason=expired');
				return;
			}
			pageError =
				err instanceof ApiError && err.status === 404
					? 'Server not found.'
					: 'Unable to load the server. Please try again.';
		} finally {
			loading = false;
		}
	}

	onMount(load);
</script>

<div class="mx-auto w-full max-w-5xl space-y-4 p-4 md:p-6">
	<div class="flex items-center gap-2">
		<Button variant="ghost" size="sm" onclick={() => goto(`/servers/${serverId}`)}>
			<ArrowLeft class="size-4" aria-hidden="true" />
			<span>Back to server</span>
		</Button>
	</div>

	{#if loading}
		<Card.Root>
			<Card.Content class="flex items-center justify-center gap-2 py-16 text-muted-foreground">
				<Loader2 class="size-4 animate-spin" aria-hidden="true" />
				<span>Loading server…</span>
			</Card.Content>
		</Card.Root>
	{:else if pageError}
		<Card.Root>
			<Card.Content class="flex flex-col items-center gap-3 py-16 text-center">
				<ShieldAlert class="size-8 text-destructive" aria-hidden="true" />
				<p class="text-sm text-muted-foreground">{pageError}</p>
				<Button variant="outline" size="sm" onclick={() => goto('/servers')}>
					<span>Back to servers</span>
				</Button>
			</Card.Content>
		</Card.Root>
	{:else if server}
		<Card.Root>
			<Card.Header>
				<div class="flex items-center gap-2">
					<TerminalIcon class="size-5 text-muted-foreground" aria-hidden="true" />
					<Card.Title role="heading" aria-level={1}>Interactive terminal</Card.Title>
				</div>
				<Card.Description>
					{server.name} · {server.hostname}:{server.port} as {server.username}
				</Card.Description>
			</Card.Header>
			<Card.Content>
				{#if !canConnect}
					<div class="flex items-center gap-2 py-8 text-sm text-muted-foreground">
						<AlertCircle class="size-4" aria-hidden="true" />
						<span>You do not have permission to open terminal sessions.</span>
					</div>
				{:else if server.hostKeyStatus !== 'trusted'}
					{@const configPath = `/servers/${server.id}`}
					<div
						role="alert"
						data-testid="terminal-preflight-blocked"
						class="flex flex-col items-start gap-3 rounded-md border border-destructive/30 bg-destructive/5 p-4 text-sm"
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
						class="flex flex-col items-start gap-3 rounded-md border border-border bg-muted/30 p-4 text-sm"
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
				{:else}
					<TerminalTabs {serverId} />
				{/if}
			</Card.Content>
		</Card.Root>
	{/if}
</div>
