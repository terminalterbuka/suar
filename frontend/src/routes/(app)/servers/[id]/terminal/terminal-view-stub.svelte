<script lang="ts">
	import type { TerminalCloseInfo } from '$lib/terminal/client';

	let {
		serverId,
		onClose,
		onEscape
	}: {
		serverId: number;
		onStatusChange?: (status: 'connecting' | 'open' | 'closed') => void;
		onClose?: (info: TerminalCloseInfo) => void;
		onEscape?: () => void;
	} = $props();
</script>

<div data-testid="terminal-stub" data-server-id={serverId}>
	<button data-testid="terminal-stub-escape" onclick={() => onEscape?.()}>stub escape</button>
	<button
		data-testid="terminal-stub-close"
		onclick={() => onClose?.({ code: 4000, reason: 'exit' })}>stub close</button
	>
</div>
