<script lang="ts">
	import type { TerminalCloseInfo, TerminalStatus } from '$lib/terminal/client';

	let {
		serverId,
		active = true,
		focusNonce = 0,
		onStatusChange,
		onClose,
		onErrorFrame,
		onEscape,
		onStale
	}: {
		serverId: number;
		active?: boolean;
		focusNonce?: number;
		onStatusChange?: (status: TerminalStatus) => void;
		onClose?: (info: TerminalCloseInfo) => void;
		onErrorFrame?: (message: string) => void;
		onEscape?: () => void;
		onStale?: () => void;
	} = $props();

	let outputCount = $state(0);
</script>

<div
	data-testid="terminal-stub"
	data-server-id={serverId}
	data-active={active}
	data-focus-nonce={focusNonce}
>
	<button data-testid="stub-output" onclick={() => (outputCount += 1)}>
		stub output ({outputCount})
	</button>
	<button data-testid="stub-open" onclick={() => onStatusChange?.('open')}>stub open</button>
	<button data-testid="stub-connecting" onclick={() => onStatusChange?.('connecting')}>
		stub connecting
	</button>
	<button data-testid="stub-close-session" onclick={() => onClose?.({ code: 4000, reason: 'exit' })}>
		stub close session
	</button>
	<button data-testid="stub-error" onclick={() => onClose?.({ code: 1006, reason: '' })}>
		stub error
	</button>
	<button
		data-testid="stub-error-frame"
		onclick={() => onErrorFrame?.('ssh_connect_failed')}
	>
		stub error frame
	</button>
	<button data-testid="stub-stale" onclick={() => onStale?.()}>stub stale</button>
	<button data-testid="stub-escape" onclick={() => onEscape?.()}>stub escape</button>
</div>
