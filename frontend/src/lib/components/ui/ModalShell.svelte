<script lang="ts">
	import type { Snippet } from 'svelte';
	import * as Card from '$lib/components/ui/card';
	import { Button } from '$lib/components/ui/button';
	import { X } from '@lucide/svelte';

	type ModalSize = 'sm' | 'md' | 'lg' | 'xl' | '2xl' | '3xl' | '4xl' | '5xl' | '6xl';

	interface Props {
		open: boolean;
		title: string;
		titleId?: string;
		titleSlot?: Snippet;
		titleClass?: string;
		description?: Snippet;
		descriptionText?: string;
		size?: ModalSize;
		panelClass?: string;
		role?: 'dialog' | 'alertdialog';
		ariaDescribedBy?: string;
		busy?: boolean;
		closeOnBackdrop?: boolean;
		closeOnEscape?: boolean;
		closeLabel?: string;
		hideCloseButton?: boolean;
		hideHeader?: boolean;
		testId?: string;
		onClose: () => void;
		headerIcon?: Snippet;
		children: Snippet;
	}

	const instanceId = $props.id();
	const defaultTitleId = `modal-title-${instanceId}`;

	const {
		open,
		title,
		titleId = defaultTitleId,
		titleSlot,
		titleClass = '',
		description,
		descriptionText,
		size = 'md',
		panelClass = '',
		role = 'dialog',
		ariaDescribedBy,
		busy = false,
		closeOnBackdrop = false,
		closeOnEscape = true,
		closeLabel = 'Close',
		hideCloseButton = false,
		hideHeader = false,
		testId,
		onClose,
		headerIcon,
		children
	}: Props = $props();

	const SIZE_CLASS: Record<ModalSize, string> = {
		sm: 'max-w-md',
		md: 'max-w-lg',
		lg: 'max-w-xl',
		xl: 'max-w-2xl',
		'2xl': 'max-w-3xl',
		'3xl': 'max-w-4xl',
		'4xl': 'max-w-5xl',
		'5xl': 'max-w-6xl',
		'6xl': 'w-[95vw] max-w-6xl'
	};

	function handleBackdropClick(event: MouseEvent): void {
		if (!closeOnBackdrop || busy) return;
		if (event.target === event.currentTarget) {
			onClose();
		}
	}
</script>

<svelte:window
	onkeydown={(event) => {
		if (open && closeOnEscape && event.key === 'Escape' && !busy) {
			onClose();
		}
	}}
/>

{#if open}
	<!-- svelte-ignore a11y_click_events_have_key_events -->
	<!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
	<div
		{role}
		aria-modal="true"
		aria-labelledby={titleId}
		aria-describedby={ariaDescribedBy}
		tabindex="-1"
		data-testid={testId}
		onclick={handleBackdropClick}
		class="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-xs dark:bg-black/70"
	>
		<Card.Root class={`w-full ${SIZE_CLASS[size]} gap-0 py-0 shadow-lg ${panelClass}`}>
			{#if !hideHeader}
				<Card.Header class="flex flex-row items-start justify-between gap-4 border-b border-border px-5 py-4">
				<div class="flex min-w-0 items-start gap-2">
					{#if headerIcon}
						<span class="mt-0.5 shrink-0 text-muted-foreground">
							{@render headerIcon()}
						</span>
					{/if}
					<div class="min-w-0">
						{#if titleSlot}
							<div id={titleId} class={`text-base font-semibold leading-none tracking-tight ${titleClass}`}>
								{@render titleSlot()}
							</div>
						{:else}
							<Card.Title id={titleId} class={`truncate text-base ${titleClass}`}>{title}</Card.Title>
						{/if}
						{#if description}
							<Card.Description class="mt-0.5 text-xs">
								{@render description()}
							</Card.Description>
						{:else if descriptionText}
							<Card.Description class="mt-0.5 text-xs">
								{descriptionText}
							</Card.Description>
						{/if}
					</div>
				</div>
				{#if !hideCloseButton}
					<Button
						type="button"
						variant="ghost"
						size="icon-sm"
						onclick={onClose}
						disabled={busy}
						aria-label={closeLabel}
					>
						<X class="size-4" aria-hidden="true" />
					</Button>
				{/if}
				</Card.Header>
			{/if}

			{@render children()}
		</Card.Root>
	</div>
{/if}
