<script lang="ts">
	import type { ServerAuthWatchResponse, ServerSecurityResponse } from '$lib/api/security';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import ModalShell from '$lib/components/ui/ModalShell.svelte';
	import ServerSecurityPanel from './ServerSecurityPanel.svelte';

	let {
		server,
		canAudit = false,
		canManageWaivers = false,
		onClose,
		onUpdated,
		onAuthWatchUpdated
	}: {
		server: { id: number; name: string; hostname: string } | null;
		canAudit?: boolean;
		canManageWaivers?: boolean;
		onClose: () => void;
		onUpdated?: (res: ServerSecurityResponse) => void;
		onAuthWatchUpdated?: (res: ServerAuthWatchResponse) => void;
	} = $props();
</script>

<ModalShell
	open={Boolean(server)}
	title={server ? `Security Posture — ${server.name}` : 'Security Posture'}
	titleId="server-security-modal-title"
	descriptionText={server ? server.hostname : ''}
	size="2xl"
	testId="server-security-modal"
	{onClose}
>
	{#if server}
		<Card.Content class="max-h-[75vh] overflow-y-auto pt-2">
			<ServerSecurityPanel
				serverId={server.id}
				serverName={server.name}
				{canAudit}
				{canManageWaivers}
				compact={true}
				{onUpdated}
				{onAuthWatchUpdated}
			/>
		</Card.Content>
		<Card.Footer class="flex justify-end gap-2 border-t border-border pt-3">
			<a
				href={`/servers/${server.id}?tab=security`}
				class="inline-flex h-8 items-center rounded-md border border-input bg-background px-3 text-xs font-medium text-foreground transition-colors hover:bg-accent hover:text-accent-foreground"
			>
				Open Server Tab
			</a>
			<Button type="button" variant="outline" size="sm" onclick={onClose}>
				Close
			</Button>
		</Card.Footer>
	{/if}
</ModalShell>
