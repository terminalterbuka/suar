<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { Plus, X } from '@lucide/svelte';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import ModalShell from '$lib/components/ui/ModalShell.svelte';
	import TerminalView from '$lib/terminal/TerminalView.svelte';
	import type { TerminalCloseInfo, TerminalStatus } from '$lib/terminal/client';
	import { describeClose, describeErrorFrame } from '$lib/terminal/protocol';
	import {
		addTab,
		classifyClose,
		createTab,
		reconnectTab,
		removeTab,
		requestTerminalFocus,
		statusText,
		tabMessage,
		updateTab,
		TabErrorReason,
		type TerminalTab
	} from '$lib/terminal/tabs';

	let { serverId }: { serverId: number } = $props();

	let tabs = $state<TerminalTab[]>([]);
	let activeId = $state<string | null>(null);
	let confirmCloseId = $state<string | null>(null);
	let sessionCounter = 0;

	let newTabButton: HTMLButtonElement | null = $state(null);
	let cancelButton: HTMLButtonElement | null = $state(null);
	let confirmButton: HTMLButtonElement | null = $state(null);

	const activeTab = $derived(tabs.find((tab) => tab.id === activeId) ?? null);
	const confirmingTab = $derived(tabs.find((tab) => tab.id === confirmCloseId) ?? null);

	function tabById(id: string): TerminalTab | undefined {
		return tabs.find((tab) => tab.id === id);
	}

	function focusTabButton(id: string): void {
		document.getElementById(`tab-${id}`)?.focus();
	}

	function focusCloseButton(id: string): void {
		document.querySelector<HTMLButtonElement>(`[data-close-for="tab-${id}"]`)?.focus();
	}

	function activate(id: string, focus: 'none' | 'tab' | 'terminal'): void {
		activeId = id;
		if (focus === 'terminal') tabs = requestTerminalFocus(tabs, id);
	}

	async function newTab(): Promise<void> {
		const seq = ++sessionCounter;
		const tab = createTab(seq);
		tabs = addTab(tabs, tab);
		activeId = tab.id;
		await tick();
		tabs = requestTerminalFocus(tabs, tab.id);
	}

	function onTabKeydown(event: KeyboardEvent, id: string): void {
		const index = tabs.findIndex((tab) => tab.id === id);
		if (index === -1) return;
		let next = index;
		switch (event.key) {
			case 'ArrowRight':
				next = (index + 1) % tabs.length;
				break;
			case 'ArrowLeft':
				next = (index - 1 + tabs.length) % tabs.length;
				break;
			case 'Home':
				next = 0;
				break;
			case 'End':
				next = tabs.length - 1;
				break;
			default:
				return;
		}
		event.preventDefault();
		const nextId = tabs[next].id;
		activate(nextId, 'tab');
		focusTabButton(nextId);
	}

	async function removeTabNow(id: string): Promise<void> {
		const index = tabs.findIndex((tab) => tab.id === id);
		if (index === -1) return;
		const wasActive = activeId === id;
		const result = removeTab(tabs, id);
		tabs = result.tabs;
		if (wasActive) activeId = result.nextActiveId;
		await tick();

		if (tabs.length === 0) {
			newTabButton?.focus();
		} else if (wasActive) {
			focusTabButton(activeId ?? tabs[0].id);
		} else {
			focusCloseButton(result.nextActiveId ?? tabs[0].id);
		}
	}

	function requestClose(id: string): void {
		const tab = tabById(id);
		if (tab?.status === 'open') {
			confirmCloseId = id;
			void tick().then(() => cancelButton?.focus());
			return;
		}
		void removeTabNow(id);
	}

	function cancelClose(): void {
		const id = confirmCloseId;
		confirmCloseId = null;
		if (id) void tick().then(() => focusCloseButton(id));
	}

	function confirmClose(): void {
		const id = confirmCloseId;
		confirmCloseId = null;
		if (id) void removeTabNow(id);
	}

	function onDialogKeydown(event: KeyboardEvent): void {
		if (event.key === 'Escape') {
			event.preventDefault();
			cancelClose();
			return;
		}
		if (event.key !== 'Tab') return;
		event.preventDefault();
		if (document.activeElement === cancelButton) confirmButton?.focus();
		else cancelButton?.focus();
	}

	function onStatusChange(id: string, status: TerminalStatus): void {
		const tab = tabById(id);
		if (!tab) return;
		tabs = updateTab(tabs, id, {
			status,
			closeInfo: status === 'connecting' ? null : tab.closeInfo,
			errorFrameMessage: status === 'connecting' ? null : tab.errorFrameMessage
		});
	}

	function onClose(id: string, info: TerminalCloseInfo): void {
		const tab = tabById(id);
		if (!tab) return;
		const classification = classifyClose(info.code, info.reason, tab.status === 'connecting');
		tabs = updateTab(tabs, id, {
			status: classification.status,
			closeInfo: classification.closeInfo
		});
	}

	function onErrorFrame(id: string, message: string): void {
		if (!tabById(id)) return;
		tabs = updateTab(tabs, id, { errorFrameMessage: message });
	}

	function onStale(id: string): void {
		const classification = classifyClose(1006, '', false);
		tabs = updateTab(tabs, id, {
			status: 'error',
			closeInfo: classification.closeInfo
		});
	}

	function reconnect(id: string): void {
		tabs = reconnectTab(tabs, id);
		activeId = id;
	}

	function statusClass(status: TerminalTab['status']): string {
		switch (status) {
			case 'open':
				return 'bg-emerald-500';
			case 'connecting':
				return 'bg-amber-500';
			case 'error':
				return 'bg-destructive';
			case 'closed':
				return 'bg-muted-foreground';
		}
	}

	function detailFor(tab: TerminalTab): string {
		if ((tab.status === 'closed' || tab.status === 'error') && tab.errorFrameMessage) {
			const info = describeErrorFrame(tab.errorFrameMessage);
			return `${info.title} — ${info.detail}`;
		}
		if (tab.status === 'error') return tabMessage(tab);
		if (!tab.closeInfo) return '';
		const info = describeClose(tab.closeInfo.code, tab.closeInfo.reason);
		return `${info.title} — ${info.detail}`;
	}

	onMount(() => {
		void newTab();
	});
</script>

<div class="flex min-h-0 flex-1 flex-col gap-2.5">
	<div class="tabbar flex flex-wrap items-center gap-2 rounded-t-lg rounded-b-md border border-border bg-card px-2.5 py-1.5">
		{#if tabs.length > 0}
			<div
				role="tablist"
				aria-label="Terminal sessions"
				aria-orientation="horizontal"
				class="flex min-w-0 flex-1 items-center gap-1.5 overflow-x-auto"
			>
				{#each tabs as tab (tab.id)}
					<div
						role="presentation"
						data-tab-container={tab.id}
						class="inline-flex shrink-0 items-center rounded-md border transition-colors"
						class:border-primary={tab.id === activeId}
						class:bg-muted={tab.id === activeId}
						class:text-foreground={tab.id === activeId}
						class:border-border={tab.id !== activeId}
						class:bg-background={tab.id !== activeId}
						class:text-muted-foreground={tab.id !== activeId}
						class:hover:border-ring={tab.id !== activeId}
					>
						<button
							type="button"
							role="tab"
							id={`tab-${tab.id}`}
							aria-controls={`panel-${tab.id}`}
							aria-selected={tab.id === activeId}
							tabindex={tab.id === activeId ? 0 : -1}
							onclick={() => activate(tab.id, 'none')}
							onkeydown={(event) => onTabKeydown(event, tab.id)}
							class="inline-flex items-center gap-1.5 rounded-l-md py-1.5 pl-2.5 pr-1.5 text-xs font-medium outline-none focus-visible:ring-2 focus-visible:ring-ring"
						>
							<span>{tab.label}</span>
							<span class={`size-1.5 rounded-full ${statusClass(tab.status)}`} aria-hidden="true"></span>
							<span class="sr-only"> — {statusText(tab)}</span>
						</button>
						<button
							type="button"
							data-close-for={`tab-${tab.id}`}
							aria-label={`Close ${tab.label}`}
							title={`Close ${tab.label}`}
							onclick={() => requestClose(tab.id)}
							class="mr-1 inline-flex size-5 items-center justify-center rounded text-muted-foreground outline-none hover:bg-background/80 hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring"
						>
							<X class="size-3" aria-hidden="true" />
						</button>
					</div>
				{/each}
			</div>
		{:else}
			<div class="flex-1 text-xs text-muted-foreground">Terminal sessions</div>
		{/if}

		<Button bind:ref={newTabButton} variant="outline" size="sm" class="h-7 px-2.5 text-xs" onclick={() => void newTab()}>
			<Plus class="size-3.5" aria-hidden="true" />
			<span>New tab</span>
		</Button>
	</div>

	{#if tabs.length === 0}
		<div class="flex flex-1 flex-col items-center justify-center gap-2.5 rounded-lg border border-dashed border-border bg-card/50 py-12 text-center text-sm text-muted-foreground">
			<span>No terminal sessions are open.</span>
			<Button variant="outline" size="sm" onclick={() => void newTab()}>Open a session</Button>
		</div>
	{:else}
		{#each tabs as tab (tab.id)}
			<div
				role="tabpanel"
				id={`panel-${tab.id}`}
				aria-labelledby={`tab-${tab.id}`}
				hidden={tab.id !== activeId}
				class={tab.id === activeId ? 'flex min-h-0 flex-1 flex-col gap-2' : 'hidden'}
			>
				<div class="min-h-0 flex-1">
					{#key `${tab.id}:${tab.sessionKey}`}
						<TerminalView
							{serverId}
							active={tab.id === activeId}
							focusNonce={tab.focusNonce}
							onStatusChange={(status) => onStatusChange(tab.id, status)}
							onClose={(info) => onClose(tab.id, info)}
							onErrorFrame={(message) => onErrorFrame(tab.id, message)}
							onEscape={() => focusTabButton(activeId ?? tab.id)}
							onStale={() => onStale(tab.id)}
						/>
					{/key}
				</div>

				{#if tab.status === 'closed' || tab.status === 'error'}
					<div
						class="flex shrink-0 flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-card px-3 py-2 text-xs"
						role="status"
					>
						<span class="text-muted-foreground">{detailFor(tab)}</span>
						<span class="flex gap-2">
							<Button variant="outline" size="xs" onclick={() => reconnect(tab.id)}>Reconnect</Button>
							<Button variant="ghost" size="xs" onclick={() => void removeTabNow(tab.id)}>
								Close tab
							</Button>
						</span>
					</div>
				{/if}
			</div>
		{/each}
	{/if}

	<p class="sr-only" role="status" aria-live="polite">
		{activeTab ? `${activeTab.label}: ${statusText(activeTab)}` : 'No terminal sessions'}
	</p>
</div>

{#if confirmingTab}
	<ModalShell
		open={true}
		role="alertdialog"
		title={`Close ${confirmingTab.label}?`}
		titleId="close-dialog-title"
		ariaDescribedBy="close-dialog-description"
		size="sm"
		hideCloseButton={true}
		onClose={cancelClose}
	>
		<!-- svelte-ignore a11y_no_static_element_interactions -->
		<div onkeydown={onDialogKeydown}>
			<Card.Content class="px-5 py-4">
				<p id="close-dialog-description" class="text-xs text-muted-foreground">
					The active shell session will be terminated. This cannot be undone.
				</p>
			</Card.Content>
			<Card.Footer class="flex justify-end gap-2 border-t border-border px-5 py-3">
				<Button bind:ref={cancelButton} variant="outline" size="sm" onclick={cancelClose}>Cancel</Button>
				<Button bind:ref={confirmButton} variant="destructive" size="sm" onclick={confirmClose}>
					Close session
				</Button>
			</Card.Footer>
		</div>
	</ModalShell>
{/if}
