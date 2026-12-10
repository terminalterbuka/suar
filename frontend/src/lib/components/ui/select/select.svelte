<script lang="ts" module>
	import { type VariantProps, tv } from 'tailwind-variants';
	import { cn } from '$lib/utils.js';
	import type { HTMLButtonAttributes } from 'svelte/elements';

	export const selectVariants = tv({
		base: 'inline-flex items-center justify-between gap-2 rounded-md border border-input bg-background text-foreground transition-colors hover:border-ring/50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-50',
		variants: {
			size: {
				xs: 'h-7 px-2 text-xs',
				sm: 'h-8 px-2.5 text-xs',
				md: 'h-9 w-full px-3 text-sm shadow-xs'
			}
		},
		defaultVariants: {
			size: 'sm'
		}
	});

	export type SelectSize = VariantProps<typeof selectVariants>['size'];

	export interface SelectOption {
		value: string;
		label: string;
		disabled?: boolean;
	}

	export type SelectProps = Omit<
		HTMLButtonAttributes,
		'type' | 'value' | 'onchange' | 'size'
	> & {
		options: SelectOption[];
		value?: string;
		size?: SelectSize;
		placeholder?: string;
		wrapperClass?: string;
		ref?: HTMLButtonElement | null;
		onchange?: (value: string) => void;
	};
</script>

<script lang="ts">
	import { Check, ChevronDown } from '@lucide/svelte';
	import { tick } from 'svelte';

	let {
		options = [],
		value = $bindable(''),
		size = 'sm',
		placeholder = 'Select…',
		class: className,
		wrapperClass,
		ref = $bindable<HTMLButtonElement | null>(null),
		disabled = false,
		id,
		onchange,
		onkeydown,
		...restProps
	}: SelectProps = $props();

	const uid = $props.id();
	const triggerId = $derived(id ?? `${uid}-trigger`);
	const listboxId = $derived(`${uid}-listbox`);

	let open = $state(false);
	let highlightedIndex = $state(-1);
	let listboxEl = $state<HTMLDivElement | null>(null);
	let menuStyle = $state('');

	const selectedOption = $derived(options.find((opt) => opt.value === value));
	const displayLabel = $derived(selectedOption?.label ?? placeholder);
	const isPlaceholder = $derived(!selectedOption);
	const optionTextSize = $derived(size === 'md' ? 'text-sm' : 'text-xs');

	function findFirstEnabledIndex(from = 0): number {
		for (let i = from; i < options.length; i++) {
			if (!options[i]?.disabled) return i;
		}
		return -1;
	}

	function findLastEnabledIndex(): number {
		for (let i = options.length - 1; i >= 0; i--) {
			if (!options[i]?.disabled) return i;
		}
		return -1;
	}

	function findNextEnabledIndex(current: number, delta: 1 | -1): number {
		if (options.length === 0) return -1;
		for (let step = 1; step <= options.length; step++) {
			const idx = (current + delta * step + options.length) % options.length;
			if (!options[idx]?.disabled) return idx;
		}
		return -1;
	}

	function updatePosition(): void {
		if (!ref || typeof window === 'undefined') return;
		const rect = ref.getBoundingClientRect();
		const viewportW = window.innerWidth || 1024;
		const viewportH = window.innerHeight || 768;
		const minWidth = Math.max(rect.width, 0);
		const estimatedHeight = Math.min(options.length * 32 + 10, 260);
		const spaceBelow = viewportH - rect.bottom - 8;
		const spaceAbove = rect.top - 8;
		const openUpward = spaceBelow < estimatedHeight && spaceAbove > spaceBelow;
		const maxWidth = Math.max(160, viewportW - 16);
		const maxLeft = Math.max(8, viewportW - Math.max(minWidth, 160) - 8);
		const left = Math.max(8, Math.min(rect.left, maxLeft));

		if (openUpward) {
			const bottom = Math.max(8, viewportH - rect.top + 4);
			const maxHeight = Math.min(260, Math.max(100, spaceAbove));
			menuStyle = `position:fixed;left:${left}px;bottom:${bottom}px;min-width:${minWidth}px;max-width:${maxWidth}px;max-height:${maxHeight}px;`;
		} else {
			const top = Math.max(4, rect.bottom + 4);
			const maxHeight = Math.min(260, Math.max(120, spaceBelow));
			menuStyle = `position:fixed;left:${left}px;top:${top}px;min-width:${minWidth}px;max-width:${maxWidth}px;max-height:${maxHeight}px;`;
		}
	}

	async function openMenu(preferLast = false): Promise<void> {
		if (disabled || options.length === 0) return;
		const selectedIdx = options.findIndex((opt) => opt.value === value && !opt.disabled);
		highlightedIndex =
			selectedIdx >= 0
				? selectedIdx
				: preferLast
					? findLastEnabledIndex()
					: findFirstEnabledIndex();
		updatePosition();
		open = true;
		await tick();
		scrollHighlightedIntoView();
	}

	function closeMenu(restoreFocus = false): void {
		if (!open) return;
		open = false;
		highlightedIndex = -1;
		if (restoreFocus) {
			ref?.focus();
		}
	}

	function toggleMenu(): void {
		if (open) {
			closeMenu(false);
		} else {
			void openMenu(false);
		}
	}

	function selectOption(opt: SelectOption): void {
		if (opt.disabled) return;
		const changed = value !== opt.value;
		value = opt.value;
		closeMenu(true);
		if (changed) {
			onchange?.(opt.value);
		}
	}

	function scrollHighlightedIntoView(): void {
		if (!listboxEl || highlightedIndex < 0) return;
		const el = listboxEl.querySelector<HTMLElement>(`#${CSS.escape(`${listboxId}-opt-${highlightedIndex}`)}`);
		el?.scrollIntoView?.({ block: 'nearest' });
	}

	function handleTriggerKeydown(
		event: KeyboardEvent & { currentTarget: EventTarget & HTMLButtonElement }
	): void {
		onkeydown?.(event);
		if (event.defaultPrevented || disabled) return;

		switch (event.key) {
			case 'ArrowDown': {
				event.preventDefault();
				if (!open) {
					void openMenu(false);
				} else {
					const next =
						highlightedIndex < 0
							? findFirstEnabledIndex()
							: findNextEnabledIndex(highlightedIndex, 1);
					if (next >= 0) {
						highlightedIndex = next;
						scrollHighlightedIntoView();
					}
				}
				break;
			}
			case 'ArrowUp': {
				event.preventDefault();
				if (!open) {
					void openMenu(true);
				} else {
					const prev =
						highlightedIndex < 0
							? findLastEnabledIndex()
							: findNextEnabledIndex(highlightedIndex, -1);
					if (prev >= 0) {
						highlightedIndex = prev;
						scrollHighlightedIntoView();
					}
				}
				break;
			}
			case 'Home': {
				if (open) {
					event.preventDefault();
					const first = findFirstEnabledIndex();
					if (first >= 0) {
						highlightedIndex = first;
						scrollHighlightedIntoView();
					}
				}
				break;
			}
			case 'End': {
				if (open) {
					event.preventDefault();
					const last = findLastEnabledIndex();
					if (last >= 0) {
						highlightedIndex = last;
						scrollHighlightedIntoView();
					}
				}
				break;
			}
			case 'Enter':
			case ' ': {
				event.preventDefault();
				if (!open) {
					void openMenu(false);
				} else if (highlightedIndex >= 0 && options[highlightedIndex]) {
					selectOption(options[highlightedIndex]);
				} else {
					closeMenu(true);
				}
				break;
			}
			case 'Escape': {
				if (open) {
					event.preventDefault();
					event.stopPropagation();
					closeMenu(true);
				}
				break;
			}
			case 'Tab': {
				if (open) {
					closeMenu(false);
				}
				break;
			}
		}
	}

	$effect(() => {
		if (!open || typeof window === 'undefined') return;

		function handlePointerDown(event: PointerEvent): void {
			const target = event.target as Node | null;
			if (!target) return;
			if (ref?.contains(target) || listboxEl?.contains(target)) return;
			closeMenu(false);
		}

		function handleScroll(event: Event): void {
			const target = event.target as Node | null;
			if (target && listboxEl?.contains(target)) return;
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

<button
	bind:this={ref}
	id={triggerId}
	type="button"
	role="combobox"
	aria-haspopup="listbox"
	aria-expanded={open}
	aria-controls={listboxId}
	aria-activedescendant={open && highlightedIndex >= 0 ? `${listboxId}-opt-${highlightedIndex}` : undefined}
	data-slot="select"
	{disabled}
	onclick={toggleMenu}
	onkeydown={handleTriggerKeydown}
	class={cn(selectVariants({ size }), wrapperClass, className)}
	{...restProps}
>
	<span class="min-w-0 flex-1 truncate text-left {isPlaceholder ? 'text-muted-foreground' : ''}">
		{displayLabel}
	</span>
	<ChevronDown
		class="size-3.5 shrink-0 text-muted-foreground transition-transform duration-150 {open ? 'rotate-180' : ''}"
		aria-hidden="true"
	/>
</button>

{#if open}
	<div
		bind:this={listboxEl}
		id={listboxId}
		role="listbox"
		tabindex="-1"
		style={menuStyle}
		class="z-50 overflow-y-auto rounded-md border border-border bg-popover p-1 text-popover-foreground shadow-md focus:outline-none"
	>
		{#each options as option, index (option.value)}
			{@const isSelected = option.value === value}
			{@const isHighlighted = index === highlightedIndex}
			<button
				type="button"
				role="option"
				id={`${listboxId}-opt-${index}`}
				aria-selected={isSelected}
				disabled={option.disabled}
				onpointerenter={() => {
					if (!option.disabled) highlightedIndex = index;
				}}
				onclick={() => selectOption(option)}
				class={cn(
					'flex w-full items-center justify-between gap-3 rounded-sm px-2.5 py-1.5 text-left transition-colors',
					optionTextSize,
					isHighlighted && !option.disabled ? 'bg-accent text-accent-foreground' : 'hover:bg-accent hover:text-accent-foreground',
					isSelected ? 'font-medium' : 'font-normal',
					option.disabled ? 'cursor-not-allowed opacity-50' : 'cursor-pointer'
				)}
			>
				<span class="min-w-0 flex-1 truncate">{option.label}</span>
				{#if isSelected}
					<Check class="size-3.5 shrink-0 text-foreground" aria-hidden="true" />
				{:else}
					<span class="size-3.5 shrink-0" aria-hidden="true"></span>
				{/if}
			</button>
		{/each}
	</div>
{/if}
