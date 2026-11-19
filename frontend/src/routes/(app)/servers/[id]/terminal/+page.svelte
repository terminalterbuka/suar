<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { onMount } from 'svelte';
	import { AlertCircle, ArrowLeft, Loader2, ShieldAlert, Terminal as TerminalIcon } from '@lucide/svelte';
	import * as Card from '$lib/components/ui/card';
	import { Button } from '$lib/components/ui/button';
	import { ApiError, getServer, type ServerResponse } from '$lib/api/client';
	import { hasPermission } from '$lib/auth/permissions';
	import { describeClose } from '$lib/terminal/protocol';
	import type { TerminalCloseInfo, TerminalStatus } from '$lib/terminal/client';
	import TerminalView from '$lib/terminal/TerminalView.svelte';

	const serverId = $derived(Number(page.params.id));
	const canConnect = $derived(hasPermission(page.data.user, 'servers.connect'));

	let server = $state<ServerResponse | null>(null);
	let loading = $state(true);
	let pageError = $state<string | null>(null);

	let status = $state<TerminalStatus>('connecting');
	let closeInfo = $state<TerminalCloseInfo | null>(null);
	let reopenKey = $state(0);
	// Focus target for the terminal's keyboard escape (Ctrl+Shift+E): the
	// terminal consumes Tab as input, so keyboard users need an explicit
	// way out of the terminal area (WCAG 2.1.2).
	let escapeTarget = $state<HTMLButtonElement | null>(null);

	const closeText = $derived(closeInfo ? describeClose(closeInfo.code, closeInfo.reason) : null);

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
		<Button
			bind:ref={escapeTarget}
			variant="ghost"
			size="sm"
			onclick={() => goto(`/servers/${serverId}`)}
		>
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
				{:else if closeInfo}
					<div class="flex flex-col items-center gap-3 py-12 text-center" role="status">
						<AlertCircle class="size-8 text-muted-foreground" aria-hidden="true" />
						<p class="font-medium">{closeText?.title}</p>
						<p class="max-w-md text-sm text-muted-foreground">{closeText?.detail}</p>
						<Button
							variant="outline"
							size="sm"
							onclick={() => {
								// Reset the page-level close state before remounting,
								// otherwise the close card stays visible and the new
								// session (and its terminal) never renders.
								closeInfo = null;
								status = 'connecting';
								reopenKey += 1;
							}}
						>
							<span>Open new session</span>
						</Button>
					</div>
				{:else}
					<div class="h-[60vh] min-h-[420px]">
						{#key reopenKey}
							<TerminalView
								{serverId}
								onStatusChange={(s) => (status = s)}
								onClose={(info) => (closeInfo = info)}
								onEscape={() => escapeTarget?.focus()}
							/>
						{/key}
					</div>
					<p class="mt-2 text-xs text-muted-foreground" role="status" aria-live="polite">
						{#if status === 'connecting'}
							Connecting to the server…
						{:else if status === 'open'}
							Connected. Terminal input is sent to the remote shell; every keystroke is
							authorized with the servers.connect permission for as long as the session lives.
						{/if}
					</p>
				{/if}
			</Card.Content>
		</Card.Root>
	{/if}
</div>
