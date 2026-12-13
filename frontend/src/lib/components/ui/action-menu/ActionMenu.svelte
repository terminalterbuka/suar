<script lang="ts" module>
	export interface ActionMenuItem {
		id: string;
		label: string;
		disabled?: boolean;
		title?: string;
		variant?: 'default' | 'destructive';
		separatorBefore?: boolean;
		onclick: () => void;
	}
</script>

<script lang="ts">
	import { Ellipsis } from '@lucide/svelte';
	import { tick } from 'svelte';
	import { cn } from '$lib/utils.js';

	let {
		items = [],
		label = 'More actions',
		disabled = false,
		align = 'right',
		triggerTestId,
		menuTestId,
		class: className
	}: {
		items: ActionMenuItem[];
		label?: string;
		disabled?: boolean;
		align?: 'right' | 'left';
		triggerTestId?: string;
		menuTestId?: string;
		class?: string;
	} = $props();

	const uid = $props.id();
	const menuId = $derived(`${uid}-menu`);

	let open = $state(false);
	let highlightedIndex = $state(-1);
	let triggerRef = $state<HTMLButtonElement | null>(null);
	let menuRef = $state<HTMLDivElement | null>(null);
	let menuStyle = $state('');

	function findFirstEnabledIndex(): number {
		for (let i = 0; i < items.length; i++) {
			if (!items[i]?.disabled) return i;
		}
		return -1;
	}

	function findLastEnabledIndex(): number {
		for (let i = items.length - 1; i >= 0; i--) {
			if (!items[i]?.disabled) return i;
		}
		return -1;
	}

	function findNextEnabledIndex(current: number, delta: 1 | -1): number {
		if (items.length === 0) return -1;
		for (let step = 1; step <= items.length; step++) {
			const idx = (current + delta * step + items.length) % items.length;
			if (!items[idx]?.disabled) return idx;
		}
		return -1;
	}

	function updatePosition(): void {
		if (!triggerRef || typeof window === 'undefined') return;
		const rect = triggerRef.getBoundingClientRect();
		const viewportW = window.innerWidth || 1024;
		const viewportH = window.innerHeight || 768;
		const estimatedHeight = Math.min(items.length * 34 + 12, 320);
		const estimatedWidth = 176;
		const spaceBelow = viewportH - rect.bottom - 8;
		const spaceAbove = rect.top - 8;
		const openUpward = spaceBelow < estimatedHeight && spaceAbove > spaceBelow;

		const parts: string[] = ['position:fixed'];
		if (align === 'right') {
			const right = Math.max(8, viewportW - rect.right);
			parts.push(`right:${right}px`);
		} else {
			const left = Math.max(8, Math.min(rect.left, Math.max(8, viewportW - estimatedWidth - 8)));
			parts.push(`left:${left}px`);
		}

		if (openUpward) {
			const bottom = Math.max(8, viewportH - rect.top + 4);
			const maxHeight = Math.min(320, Math.max(100, spaceAbove));
			parts.push(`bottom:${bottom}px`, `max-height:${maxHeight}px`);
		} else {
			const top = Math.max(4, rect.bottom + 4);
			const maxHeight = Math.min(320, Math.max(120, spaceBelow));
			parts.push(`top:${top}px`, `max-height:${maxHeight}px`);
		}

		menuStyle = parts.join(';');
	}

	async function openMenu(preferLast = false): Promise<void> {
		if (disabled || items.length === 0) return;
		highlightedIndex = preferLast ? findLastEnabledIndex() : findFirstEnabledIndex();
		updatePosition();
		open = true;
		await tick();
		focusHighlightedItem();
	}

	function closeMenu(restoreFocus = false): void {
		if (!open) return;
		open = false;
		highlightedIndex = -1;
		if (restoreFocus) {
			triggerRef?.focus();
		}
	}

	function toggleMenu(): void {
		if (open) {
			closeMenu(false);
		} else {
			void openMenu(false);
		}
	}

	function focusHighlightedItem(): void {
		if (!menuRef || highlightedIndex < 0) return;
		const el = menuRef.querySelector<HTMLButtonElement>(
			`#${CSS.escape(`${menuId}-item-${highlightedIndex}`)}`
		);
		el?.focus();
	}

	function activateItem(item: ActionMenuItem): void {
		if (item.disabled) return;
		closeMenu(false);
		item.onclick();
	}

	function handleTriggerKeydown(event: KeyboardEvent): void {
		if (disabled) return;
		switch (event.key) {
			case 'ArrowDown':
				event.preventDefault();
				void openMenu(false);
				break;
			case 'ArrowUp':
				event.preventDefault();
				void openMenu(true);
				break;
			case 'Escape':
				if (open) {
					event.preventDefault();
					event.stopPropagation();
					closeMenu(true);
				}
				break;
		}
	}

	function handleMenuKeydown(event: KeyboardEvent): void {
		switch (event.key) {
			case 'Escape':
				event.preventDefault();
				event.stopPropagation();
				closeMenu(true);
				break;
			case 'ArrowDown': {
				event.preventDefault();
				const next =
					highlightedIndex < 0
						? findFirstEnabledIndex()
						: findNextEnabledIndex(highlightedIndex, 1);
				if (next >= 0) {
					highlightedIndex = next;
					focusHighlightedItem();
				}
				break;
			}
			case 'ArrowUp': {
				event.preventDefault();
				const prev =
					highlightedIndex < 0
						? findLastEnabledIndex()
						: findNextEnabledIndex(highlightedIndex, -1);
				if (prev >= 0) {
					highlightedIndex = prev;
					focusHighlightedItem();
				}
				break;
			}
			case 'Home': {
				event.preventDefault();
				const first = findFirstEnabledIndex();
				if (first >= 0) {
					highlightedIndex = first;
					focusHighlightedItem();
				}
				break;
			}
			case 'End': {
				event.preventDefault();
				const last = findLastEnabledIndex();
				if (last >= 0) {
					highlightedIndex = last;
					focusHighlightedItem();
				}
				break;
			}
			case 'Tab':
				closeMenu(false);
				break;
		}
	}

	$effect(() => {
		if (!open || typeof window === 'undefined') return;

		function handlePointerDown(event: PointerEvent): void {
			const target = event.target as Node | null;
			if (!target) return;
			if (triggerRef?.contains(target) || menuRef?.contains(target)) return;
			closeMenu(false);
		}

		function handleScroll(event: Event): void {
			const target = event.target as Node | null;
			if (target && menuRef?.contains(target)) return;
			closeMenu(false);
		}

		function handleResize(): void {
			closeMenu(false);
		}

		window.addEventListener('pointerdown', handlePointerDown, true);
		window.addEventListener('scroll', handleScroll, true);
		window.addEventListener('resize', handleResize);
		return () => {
			window.removeEventListener('pointerdown', handlePointerDown, true);
			window.removeEventListener('scroll', handleScroll, true);
			window.removeEventListener('resize', handleResize);
		};
	});
</script>

{#if items.length > 0}
	<button
		bind:this={triggerRef}
		type="button"
		aria-haspopup="menu"
		aria-expanded={open}
		aria-controls={open ? menuId : undefined}
		aria-label={label}
		title={label}
		data-testid={triggerTestId}
		{disabled}
		onclick={toggleMenu}
		onkeydown={handleTriggerKeydown}
		class={cn(
			'inline-flex h-7 w-7 items-center justify-center rounded-md border border-input bg-background text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:pointer-events-none disabled:opacity-50',
			className
		)}
	>
		<Ellipsis class="size-3.5" aria-hidden="true" />
	</button>

	{#if open}
		<div
			bind:this={menuRef}
			id={menuId}
			role="menu"
			aria-label={label}
			data-testid={menuTestId}
			tabindex="-1"
			style={menuStyle}
			onkeydown={handleMenuKeydown}
			class="z-50 min-w-[10.5rem] overflow-y-auto rounded-md border border-border bg-popover p-1 text-popover-foreground shadow-md focus:outline-none"
		>
			{#each items as item, index (item.id)}
				{#if item.separatorBefore && index > 0}
					<div role="separator" class="my-1 border-t border-border"></div>
				{/if}
				<button
					type="button"
					role="menuitem"
					id={`${menuId}-item-${index}`}
					disabled={item.disabled}
					title={item.title}
					onpointerenter={() => {
						if (!item.disabled) highlightedIndex = index;
					}}
					onclick={() => activateItem(item)}
					class={cn(
						'flex w-full items-center rounded-sm px-2.5 py-1.5 text-left text-xs font-medium transition-colors focus-visible:outline-none',
						item.variant === 'destructive'
							? 'text-destructive hover:bg-destructive/10 focus-visible:bg-destructive/10'
							: 'text-popover-foreground hover:bg-accent hover:text-accent-foreground focus-visible:bg-accent focus-visible:text-accent-foreground',
						item.disabled ? 'cursor-not-allowed opacity-50' : 'cursor-pointer'
					)}
				>
					<span class="truncate">{item.label}</span>
				</button>
			{/each}
		</div>
	{/if}
{/if}
