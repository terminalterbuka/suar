<script lang="ts">
	import { CircleHelp, ExternalLink } from '@lucide/svelte';

	interface HelpLink {
		label: string;
		href: string;
	}

	const HELP_LINKS: HelpLink[] = [
		{
			label: 'Documentation',
			href: 'https://github.com/terminalterbuka/suar/tree/main/docs'
		},
		{
			label: 'Security Model',
			href: 'https://github.com/terminalterbuka/suar/blob/main/docs/SECURITY_MODEL.md'
		},
		{
			label: 'MCP Guide',
			href: 'https://github.com/terminalterbuka/suar/blob/main/docs/MCP.md'
		},
		{
			label: 'Report Issue / Feedback',
			href: 'https://github.com/terminalterbuka/suar/issues'
		},
		{
			label: 'Support Suar',
			href: 'https://saweria.co/terminalterbuka'
		}
	];

	const uid = $props.id();
	const menuId = $derived(`${uid}-help-menu`);

	let open = $state(false);
	let containerRef = $state<HTMLDivElement | null>(null);
	let triggerRef = $state<HTMLButtonElement | null>(null);

	function toggleMenu(): void {
		open = !open;
	}

	function closeMenu(restoreFocus = false): void {
		if (!open) return;
		open = false;
		if (restoreFocus) {
			triggerRef?.focus();
		}
	}

	$effect(() => {
		if (!open) return;

		const handleKeydown = (event: KeyboardEvent) => {
			if (event.key === 'Escape') {
				event.preventDefault();
				closeMenu(true);
			}
		};

		const handleOutside = (event: Event) => {
			if (
				event.target instanceof Node &&
				containerRef &&
				!containerRef.contains(event.target)
			) {
				closeMenu(false);
			}
		};

		window.addEventListener('keydown', handleKeydown);
		window.addEventListener('click', handleOutside);
		window.addEventListener('pointerdown', handleOutside);

		return () => {
			window.removeEventListener('keydown', handleKeydown);
			window.removeEventListener('click', handleOutside);
			window.removeEventListener('pointerdown', handleOutside);
		};
	});
</script>

<div bind:this={containerRef} class="relative inline-flex items-center">
	<button
		bind:this={triggerRef}
		type="button"
		onclick={toggleMenu}
		aria-label="Help and support"
		aria-haspopup="menu"
		aria-expanded={open}
		aria-controls={open ? menuId : undefined}
		title="Help and support"
		class="inline-flex size-7 items-center justify-center rounded-md border border-border bg-background/70 text-muted-foreground transition-colors outline-none hover:bg-accent hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring {open
			? 'bg-accent text-foreground'
			: ''}"
	>
		<CircleHelp class="size-3.5 shrink-0" aria-hidden="true" />
	</button>

	{#if open}
		<div
			id={menuId}
			role="menu"
			aria-label="Help and Support"
			class="absolute top-full right-0 z-50 mt-1.5 w-60 rounded-lg border border-border bg-popover p-1 text-popover-foreground shadow-lg"
		>
			<div class="border-b border-border px-2.5 py-2 text-xs font-semibold text-foreground">
				Help and Support
			</div>
			<div class="py-1">
				{#each HELP_LINKS as item (item.href)}
					<a
						href={item.href}
						target="_blank"
						rel="noopener noreferrer"
						role="menuitem"
						onclick={() => closeMenu(false)}
						class="flex items-center justify-between gap-2 rounded-md px-2.5 py-1.5 text-xs font-medium text-foreground transition-colors outline-none hover:bg-accent hover:text-accent-foreground focus-visible:bg-accent focus-visible:text-accent-foreground"
					>
						<span>{item.label}</span>
						<ExternalLink class="size-3 shrink-0 text-muted-foreground" aria-hidden="true" />
					</a>
				{/each}
			</div>
		</div>
	{/if}
</div>
