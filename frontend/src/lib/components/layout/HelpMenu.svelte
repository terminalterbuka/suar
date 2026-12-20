<script lang="ts">
	import { BookOpen, CircleHelp, ExternalLink, Link2 } from '@lucide/svelte';

	interface HelpLink {
		label: string;
		href: string;
	}

	type HelpTab = 'links' | 'reference';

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

	const OPERATOR_GUIDE_URL = HELP_LINKS[0].href.replace(
		'/tree/main/docs',
		'/blob/main/docs/OPERATOR_GUIDE.md'
	);

	const MENU_LINKS: HelpLink[] = [
		HELP_LINKS[0],
		{
			label: 'Operator Guide',
			href: OPERATOR_GUIDE_URL
		},
		...HELP_LINKS.slice(1)
	];

	const uid = $props.id();
	const menuId = $derived(`${uid}-help-menu`);
	const linksPanelId = $derived(`${uid}-help-panel-links`);
	const referencePanelId = $derived(`${uid}-help-panel-reference`);

	let open = $state(false);
	let activeTab = $state<HelpTab>('links');
	let containerRef = $state<HTMLDivElement | null>(null);
	let triggerRef = $state<HTMLButtonElement | null>(null);

	function toggleMenu(): void {
		if (open) {
			closeMenu(false);
			return;
		}
		open = true;
	}

	function closeMenu(restoreFocus = false): void {
		if (!open) return;
		open = false;
		activeTab = 'links';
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
			class="absolute top-full right-0 z-50 mt-1.5 rounded-lg border border-border bg-popover p-1 text-popover-foreground shadow-lg {activeTab ===
			'reference'
				? 'w-[22rem] max-w-[calc(100vw-1.5rem)] sm:w-[25rem]'
				: 'w-64'}"
		>
			<div class="border-b border-border px-2.5 pt-2 pb-1.5">
				<div class="text-xs font-semibold text-foreground">Help and Support</div>
				<div
					role="tablist"
					aria-label="Help sections"
					class="mt-2 grid grid-cols-2 gap-1 rounded-md bg-muted/60 p-0.5"
				>
					<button
						type="button"
						role="tab"
						aria-selected={activeTab === 'links'}
						aria-controls={linksPanelId}
						onclick={() => (activeTab = 'links')}
						class="inline-flex items-center justify-center gap-1.5 rounded px-2 py-1 text-[11px] font-medium transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring {activeTab ===
						'links'
							? 'bg-background text-foreground shadow-xs'
							: 'text-muted-foreground hover:text-foreground'}"
					>
						<Link2 class="size-3 shrink-0" aria-hidden="true" />
						<span>Links</span>
					</button>
					<button
						type="button"
						role="tab"
						aria-selected={activeTab === 'reference'}
						aria-controls={referencePanelId}
						onclick={() => (activeTab = 'reference')}
						class="inline-flex items-center justify-center gap-1.5 rounded px-2 py-1 text-[11px] font-medium transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring {activeTab ===
						'reference'
							? 'bg-background text-foreground shadow-xs'
							: 'text-muted-foreground hover:text-foreground'}"
					>
						<BookOpen class="size-3 shrink-0" aria-hidden="true" />
						<span>Operator Reference</span>
					</button>
				</div>
			</div>

			{#if activeTab === 'links'}
				<div id={linksPanelId} role="tabpanel" class="py-1">
					{#each MENU_LINKS as item (item.href)}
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
			{:else}
				<div
					id={referencePanelId}
					role="tabpanel"
					data-testid="operator-reference-panel"
					class="max-h-[70vh] space-y-2.5 overflow-y-auto px-2.5 py-2 text-[11px] leading-relaxed text-muted-foreground"
				>
					<section class="space-y-1">
						<h3 class="text-[11px] font-semibold text-foreground">Fleet Statuses</h3>
						<ul class="space-y-0.5">
							<li>
								<span class="font-medium text-foreground">Online:</span> SSH reachable and all core collectors succeeded.
							</li>
							<li>
								<span class="font-medium text-foreground">Degraded:</span> SSH reachable, but a core collector failed or timed out.
							</li>
							<li>
								<span class="font-medium text-foreground">Offline:</span> SSH dial, auth, or host-key verification failed.
							</li>
							<li>
								<span class="font-medium text-foreground">Unknown:</span> Server has not been polled yet.
							</li>
							<li>
								<span class="font-medium text-foreground">Stale:</span> Snapshot age exceeds stale threshold; last known health is retained.
							</li>
						</ul>
					</section>

					<section class="space-y-1 border-t border-border/70 pt-2">
						<h3 class="text-[11px] font-semibold text-foreground">OS Update Badges</h3>
						<p>
							<span class="font-medium text-amber-700 dark:text-amber-300">Amber</span> badge indicates pending
							<span class="font-medium text-foreground">security updates</span> (hover for breakdown);
							<span class="font-medium text-foreground">gray</span> indicates regular updates only.
							<span class="font-medium text-amber-700 dark:text-amber-300">Reboot</span> marks a pending host restart.
						</p>
					</section>

					<section class="space-y-1 border-t border-border/70 pt-2">
						<h3 class="text-[11px] font-semibold text-foreground">
							Diagnostics &amp; Triage (Restricted)
						</h3>
						<p>
							Suar runs read-only without <code class="font-mono text-foreground">root</code> or stored
							<code class="font-mono text-foreground">sudo</code> passwords.
							<span class="font-medium text-foreground">Restricted</span> means the SSH user lacks kernel/auth log read access — add the user to
							<code class="font-mono text-foreground">systemd-journal</code> or
							<code class="font-mono text-foreground">adm</code> on the target host.
						</p>
					</section>

					<section class="space-y-1 border-t border-border/70 pt-2">
						<h3 class="text-[11px] font-semibold text-foreground">Power &amp; Energy Usage</h3>
						<p>
							Probes <code class="font-mono text-foreground">IPMI → UPS → hwmon → RAPL</code>. Linux restricts
							<code class="font-mono text-foreground">RAPL</code> (<code class="font-mono">0400 root:root</code>) for non-root users; configure Idle / Max TDP Watts in
							<span class="font-medium text-foreground">Power settings</span>
							(<code class="font-mono text-foreground">manual_estimate</code> / TDP fallback) to estimate Watt &amp; kWh.
						</p>
					</section>

					<section class="space-y-1 border-t border-border/70 pt-2">
						<h3 class="text-[11px] font-semibold text-foreground">Network Errors</h3>
						<p>
							Counts the delta of physical NIC errors (<code class="font-mono text-foreground">rx_errs + tx_errs</code>) over the selected range, safe across reboots/counter resets, and excludes
							<code class="font-mono text-foreground">dropped</code> packets.
						</p>
					</section>

					<section class="space-y-1 border-t border-border/70 pt-2">
						<h3 class="text-[11px] font-semibold text-foreground">
							Chained Jump Hosts &amp; Groups/Tags
						</h3>
						<p>
							Add Server stays a single dropdown for 0–1 hop; <span class="font-medium text-foreground">+</span> adds up to 5 hops in order
							(<code class="font-mono text-foreground">Suar → Hop 1 → Hop 2 → Target</code>, flat and explicit, no recursive expansion). No duplicates or self-reference. Failures name the hop and phase (e.g.
							<code class="font-mono text-foreground">hop 2/2 (jump-internal)</code>) in Test Connection. With
							<code class="font-mono text-foreground">servers.organize</code>, Groups &amp; Tags are saved atomically with the new server.
						</p>
					</section>

					<section class="space-y-1 border-t border-border/70 pt-2">
						<h3 class="text-[11px] font-semibold text-foreground">
							Runbook Scheduling
						</h3>
						<p>
							Under <span class="font-medium text-foreground">Runbooks → Schedules</span>, configure One-time or Recurring (strict 5-field cron + IANA timezone, DST-safe) jobs with explicit scope priority (<code class="font-mono text-foreground">inherit</code> follows the runbook default; <code class="font-mono text-foreground">override</code> replaces it without merging). Workers coordinate via PostgreSQL <code class="font-mono text-foreground">FOR UPDATE SKIP LOCKED</code> leases. Default <code class="font-mono text-foreground">skip</code> policies prevent overlapping SSH runs and post-downtime bursts; every mutation, run, and skip is audited, reusing the standard multi-hop runbook executor and least-privilege scope checks.
						</p>
					</section>

					<section class="space-y-1 border-t border-border/70 pt-2">
						<h3 class="text-[11px] font-semibold text-foreground">
							Troubleshooting (wss:// Terminal)
						</h3>
						<p>
							If WebSSH fails with <code class="font-mono text-foreground">0.0 kB</code> in a normal browser tab while Incognito works: flush socket pools at
							<code class="font-mono text-foreground">chrome://net-internals/#sockets</code>, disable ad-blocker/privacy extensions for Suar, or clear site data for Suar's origin.
						</p>
					</section>
				</div>

				<div class="flex items-center justify-between gap-2 border-t border-border px-2.5 py-2">
					<span class="text-[10px] text-muted-foreground">Offline-ready reference</span>
					<a
						href={OPERATOR_GUIDE_URL}
						target="_blank"
						rel="noopener noreferrer"
						onclick={() => closeMenu(false)}
						class="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] font-medium text-primary transition-colors outline-none hover:bg-accent focus-visible:ring-2 focus-visible:ring-ring"
					>
						<span>Full Operator Guide</span>
						<ExternalLink class="size-3 shrink-0" aria-hidden="true" />
					</a>
				</div>
			{/if}
		</div>
	{/if}
</div>
