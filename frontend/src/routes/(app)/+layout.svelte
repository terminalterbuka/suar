<script lang="ts">
	import { goto, invalidateAll } from '$app/navigation';
	import { page } from '$app/state';
	import { onMount, untrack } from 'svelte';
	import {
		Activity,
		AlertCircle,
		Bell,
		BookOpen,
		ExternalLink,
		KeyRound,
		LayoutDashboard,
		Loader2,
		LogOut,
		Menu,
		PanelLeft,
		Radar,
		RadioTower,
		ScrollText,
		Server,
		Settings,
		ShieldCheck,
		Terminal,
		TerminalSquare,
		Users,
		X
	} from '@lucide/svelte';
	import {
		getVersion,
		invalidateCurrentUserCache,
		logout,
		registerActivityHandler,
		registerUnauthorizedHandler
	} from '$lib/api/client';
	import { hasPermission } from '$lib/auth/permissions';
	import { hardRedirect } from '$lib/auth/navigation';
	import {
		beginManualSignOut,
		clearAuthenticatedSession,
		isManualSignOutInProgress,
		resetManualSignOut
	} from '$lib/auth/session-marker';
	import SessionIdleWarningModal from '$lib/components/auth/SessionIdleWarningModal.svelte';
	import HelpMenu from '$lib/components/layout/HelpMenu.svelte';
	import NotificationBell from '$lib/components/notifications/NotificationBell.svelte';
	import NotificationToastStack from '$lib/components/notifications/NotificationToastStack.svelte';
	import WhatsNewModal from '$lib/components/updates/WhatsNewModal.svelte';
	import ThemeSwitcher from '$lib/components/ThemeSwitcher.svelte';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import { DEFAULT_RELEASES_URL } from '$lib/api/updates';
	import { DOCS_URLS } from '$lib/docs/links';
	import { notificationsStore } from '$lib/stores/notifications.svelte';
	import { updatesStore } from '$lib/stores/updates.svelte';
	import type { PageData } from './$types';

	const SIDEBAR_STORAGE_KEY = 'suar-sidebar-collapsed';

	let { data, children }: { data: PageData; children: import('svelte').Snippet } = $props();

	type NavItem = { href: string; label: string; icon: typeof LayoutDashboard };
	type NavGroup = { heading: string; items: NavItem[] };

	const primaryNavGroups = $derived<NavGroup[]>(
		data.user
			? [
					{
						heading: 'Operations',
						items: [
							{ href: '/', label: 'Fleet', icon: LayoutDashboard },
							...(hasPermission(data.user, 'servers.read')
								? [
										{ href: '/radar', label: 'Radar', icon: Radar },
										{ href: '/servers', label: 'Servers', icon: Server },
										{ href: '/security', label: 'Security', icon: ShieldCheck }
									]
								: []),
							...(hasPermission(data.user, 'servers.connect')
								? [{ href: '/terminal', label: 'Terminal', icon: Terminal }]
								: []),
							...(hasPermission(data.user, 'alerts.read')
								? [{ href: '/alerts', label: 'Alerts', icon: Bell }]
								: []),
							...(hasPermission(data.user, 'alerts.read')
								? [{ href: '/probes', label: 'Probes', icon: Activity }]
								: []),
							...(hasPermission(data.user, 'runbooks.read')
								? [{ href: '/runbooks', label: 'Runbooks', icon: TerminalSquare }]
								: [])
						]
					},
					{
						heading: 'Access',
						items: [
							...(hasPermission(data.user, 'users.manage')
								? [{ href: '/users', label: 'Users', icon: Users }]
								: []),
							...(hasPermission(data.user, 'ssh_keys.read')
								? [{ href: '/ssh-keys', label: 'SSH Keys', icon: KeyRound }]
								: [])
						]
					}
				].filter((group) => group.items.length > 0)
			: []
	);

	const bottomNavItems = $derived<NavItem[]>(
		data.user
			? [
					...(hasPermission(data.user, 'audit.read')
						? [{ href: '/audit', label: 'Audit Events', icon: ScrollText }]
						: []),
					{ href: '/settings', label: 'Settings', icon: Settings }
				]
			: []
	);

	const bootstrapMessage = $derived(
		data.bootstrapIssue === 'network'
			? 'Connection unavailable. Check your connection and try again.'
			: data.bootstrapIssue === 'service'
				? 'The service is temporarily unavailable. Please try again shortly.'
				: 'Unable to verify your session. Please try again.'
	);

	let version = $state<string | null>(null);
	const effectiveVersion = $derived(version || updatesStore.currentVersion || null);
	let signingOut = $state(false);
	let retrying = $state(false);
	let sidebarCollapsed = $state(false);
	let mobileMenuOpen = $state(false);
	let apiActivityVersion = $state(0);
	let expiringRedirecting = false;

	// A path is active only on an exact match or a child segment, so
	// /server-tools cannot light up the /servers link.
	function isActive(href: string, pathname: string): boolean {
		if (href === '/') return pathname === '/';
		return pathname === href || pathname.startsWith(href + '/');
	}

	const active = (href: string) => isActive(href, page.url.pathname);

	function handleSessionExpired() {
		if (expiringRedirecting || signingOut || isManualSignOutInProgress()) return;
		expiringRedirecting = true;
		invalidateCurrentUserCache();
		clearAuthenticatedSession();
		if (typeof window !== 'undefined') {
			window.dispatchEvent(new CustomEvent('suar:session-expired'));
		}
		hardRedirect('/login?reason=expired');
	}

	onMount(() => {
		try {
			sidebarCollapsed = window.localStorage?.getItem(SIDEBAR_STORAGE_KEY) === '1';
		} catch {
			sidebarCollapsed = false;
		}
		if (!data.user || data.bootstrapIssue) return;
		resetManualSignOut();
		getVersion()
			.then((v) => (version = v.version))
			.catch(() => (version = null));

		const unregisterUnauth = registerUnauthorizedHandler(handleSessionExpired);
		const unregisterActivity = registerActivityHandler(() => {
			apiActivityVersion += 1;
		});

		return () => {
			unregisterUnauth();
			unregisterActivity();
		};
	});

	$effect(() => {
		const user = data.user;
		const hasIssue = Boolean(data.bootstrapIssue);
		return untrack(() => {
			if (!user || hasIssue) {
				notificationsStore.stop();
				updatesStore.stop();
				return;
			}
			notificationsStore.start();
			updatesStore.start({ userId: user.id, role: user.role });
			return () => {
				notificationsStore.stop();
				updatesStore.stop();
			};
		});
	});

	function toggleSidebar() {
		sidebarCollapsed = !sidebarCollapsed;
		try {
			window.localStorage?.setItem(SIDEBAR_STORAGE_KEY, sidebarCollapsed ? '1' : '0');
		} catch {
			// Storage unavailable; keep in-memory state.
		}
	}

	async function retryBootstrap() {
		if (retrying) return;
		retrying = true;
		try {
			await invalidateAll();
		} finally {
			retrying = false;
		}
	}

	async function signOut() {
		if (signingOut) return;
		signingOut = true;
		beginManualSignOut();
		notificationsStore.stop();
		updatesStore.stop();
		try {
			await logout();
		} catch {
			// Server-side invalidation failed (e.g. offline); the login page is
			// still the right destination and retrying from there covers it.
		} finally {
			clearAuthenticatedSession();
			await goto('/login', { replaceState: true });
		}
	}
</script>

{#snippet navLink(item: NavItem, collapsed: boolean, onNavigate?: () => void)}
	<a
		href={item.href}
		title={item.label}
		aria-label={collapsed ? item.label : undefined}
		aria-current={active(item.href) ? 'page' : undefined}
		onclick={onNavigate}
		class="flex items-center rounded-md text-sm transition-colors outline-none focus-visible:ring-2 focus-visible:ring-sidebar-ring {collapsed
			? 'justify-center px-2 py-2'
			: 'gap-2.5 px-2.5 py-1.5'} {active(item.href)
			? 'bg-sidebar-accent font-medium text-sidebar-accent-foreground'
			: 'text-muted-foreground hover:bg-sidebar-accent/70 hover:text-sidebar-foreground'}"
	>
		<item.icon class="size-4 shrink-0" aria-hidden="true" />
		<span class={collapsed ? 'sr-only' : 'truncate'}>{item.label}</span>
	</a>
{/snippet}

{#snippet primarySections(collapsed: boolean, onNavigate?: () => void)}
	{#each primaryNavGroups as group (group.heading)}
		<div class="space-y-1">
			{#if !collapsed}
				<div class="px-2.5 pt-2 pb-1 text-[10px] font-semibold tracking-wider uppercase text-muted-foreground/80">
					{group.heading}
				</div>
			{:else}
				<div class="mx-2 my-1.5 border-t border-sidebar-border/80" aria-hidden="true"></div>
			{/if}
			{#each group.items as item (item.href)}
				{@render navLink(item, collapsed, onNavigate)}
			{/each}
		</div>
	{/each}
{/snippet}

{#snippet bottomSection(collapsed: boolean, onNavigate?: () => void)}
	{#if !collapsed}
		<div class="px-2.5 pt-1 pb-1 text-[10px] font-semibold tracking-wider uppercase text-muted-foreground/80">
			System
		</div>
	{/if}
	{#each bottomNavItems as item (item.href)}
		{@render navLink(item, collapsed, onNavigate)}
	{/each}
	<a
		href={DOCS_URLS.overview}
		target="_blank"
		rel="noopener noreferrer"
		title="Documentation"
		aria-label={collapsed ? 'Documentation' : undefined}
		data-testid="sidebar-docs-link"
		onclick={onNavigate}
		class="flex items-center rounded-md text-sm text-muted-foreground transition-colors outline-none hover:bg-sidebar-accent/70 hover:text-sidebar-foreground focus-visible:ring-2 focus-visible:ring-sidebar-ring {collapsed
			? 'justify-center px-2 py-2'
			: 'gap-2.5 px-2.5 py-1.5'}"
	>
		<BookOpen class="size-4 shrink-0" aria-hidden="true" />
		<span class={collapsed ? 'sr-only' : 'flex-1 truncate'}>Documentation</span>
		{#if !collapsed}
			<ExternalLink class="size-3 shrink-0 opacity-70" aria-hidden="true" />
		{/if}
	</a>
{/snippet}

{#if !data.user || data.bootstrapIssue}
	<main class="flex min-h-svh items-center justify-center bg-background px-4">
		<Card.Root class="w-full max-w-md" role="alert" data-testid="app-bootstrap-error">
			<Card.Header>
				<div class="flex items-center gap-2">
					<AlertCircle class="size-5 text-destructive" aria-hidden="true" />
					<Card.Title>Unable to load Suar</Card.Title>
				</div>
				<Card.Description>{bootstrapMessage}</Card.Description>
			</Card.Header>
			<Card.Footer class="flex flex-wrap items-center gap-2">
				<Button onclick={retryBootstrap} disabled={retrying}>
					{#if retrying}
						<Loader2 class="animate-spin" aria-hidden="true" />
					{/if}
					Retry
				</Button>
				<Button variant="outline" href="/login">Sign in</Button>
			</Card.Footer>
		</Card.Root>
	</main>
{:else}
	<div class="flex min-h-svh flex-col bg-background text-foreground">
		<!-- Slim Sticky Top Bar -->
		<header class="sticky top-0 z-30 flex h-14 shrink-0 items-center justify-between gap-3 border-b border-border bg-sidebar/95 px-3.5 backdrop-blur-xs lg:px-5">
			<div class="flex items-center gap-2.5">
				<Button
					variant="ghost"
					size="icon-sm"
					class="md:hidden"
					onclick={() => (mobileMenuOpen = !mobileMenuOpen)}
					aria-label={mobileMenuOpen ? 'Close navigation menu' : 'Open navigation menu'}
					aria-expanded={mobileMenuOpen}
				>
					{#if mobileMenuOpen}
						<X class="size-4" aria-hidden="true" />
					{:else}
						<Menu class="size-4" aria-hidden="true" />
					{/if}
				</Button>

				<a href="/" class="flex items-center gap-2.5 rounded-md px-1 py-0.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">
					<RadioTower class="size-5 text-primary" aria-hidden="true" />
					<span class="text-base font-semibold tracking-tight">Suar</span>
				</a>

				<Button
					variant="ghost"
					size="icon-sm"
					class="hidden md:inline-flex text-muted-foreground hover:text-foreground"
					onclick={toggleSidebar}
					aria-label={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
					aria-expanded={!sidebarCollapsed}
					title={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
				>
					<PanelLeft class="size-4" aria-hidden="true" />
				</Button>
			</div>

			<div class="flex items-center gap-2.5 sm:gap-3">
				<NotificationBell />
				<ThemeSwitcher compact />
				<HelpMenu />

				<div class="flex items-center gap-2 border-l border-border pl-2.5 sm:pl-3" data-testid="user-info">
					<span class="max-w-[9rem] truncate text-xs font-medium text-foreground" data-testid="user-username">
						{data.user.username}
					</span>
					<Badge variant="secondary" class="hidden text-[11px] sm:inline-flex" data-testid="user-role">
						{data.user.role}
					</Badge>
					{#if data.user.is_owner === true}
						<Badge
							variant="secondary"
							class="hidden border border-primary/25 bg-primary/10 text-[11px] font-medium text-primary sm:inline-flex"
							data-testid="user-owner-badge"
							title="Primary owner account — cannot be deleted, disabled, or demoted"
						>
							Owner
						</Badge>
					{/if}
				</div>

				<Button
					variant="outline"
					size="sm"
					class="h-7 px-2.5 text-xs"
					onclick={signOut}
					disabled={signingOut}
					aria-label="Sign out"
				>
					{#if signingOut}
						<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
					{:else}
						<LogOut class="size-3.5" aria-hidden="true" />
					{/if}
					<span class="hidden sm:inline">Sign out</span>
				</Button>
			</div>
		</header>

		{#if mobileMenuOpen}
			<nav
				class="space-y-3 border-b border-border bg-sidebar px-3 py-2 md:hidden"
				aria-label="Mobile"
			>
				{@render primarySections(false, () => (mobileMenuOpen = false))}
				<div class="space-y-1 border-t border-sidebar-border/80 pt-2">
					{@render bottomSection(false, () => (mobileMenuOpen = false))}
				</div>
			</nav>
		{/if}

		<div class="flex min-h-0 flex-1">
			<!-- Fixed Sticky Collapsible Categorized Sidebar -->
			<aside
				data-collapsed={sidebarCollapsed ? 'true' : 'false'}
				class="sticky top-14 hidden h-[calc(100vh-3.5rem)] shrink-0 flex-col border-r border-sidebar-border bg-sidebar transition-[width] duration-150 md:flex {sidebarCollapsed
					? 'w-14'
					: 'w-56'}"
			>
				<nav class="flex min-h-0 flex-1 flex-col" aria-label="Main">
					<div class="flex-1 space-y-3 overflow-y-auto p-2">
						{@render primarySections(sidebarCollapsed)}
					</div>
					<div
						class="mt-auto shrink-0 space-y-1 border-t border-sidebar-border/80 p-2"
						data-testid="sidebar-bottom-nav"
					>
						{@render bottomSection(sidebarCollapsed)}
					</div>
				</nav>

				<div
					class="shrink-0 space-y-1.5 border-t border-sidebar-border px-3 py-2.5 text-[11px] font-mono tabular-nums text-muted-foreground {sidebarCollapsed
						? 'px-1 text-center'
						: ''}"
					data-testid="app-version"
				>
					<button
						type="button"
						data-testid="sidebar-version-button"
						onclick={() => updatesStore.openModal()}
						class="inline-flex w-full items-center gap-1.5 rounded px-1 py-0.5 text-left transition-colors hover:bg-sidebar-accent/70 hover:text-sidebar-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sidebar-ring {sidebarCollapsed
							? 'justify-center'
							: 'justify-between'}"
					>
						<span class="truncate">
							{#if effectiveVersion}
								{sidebarCollapsed ? `v${effectiveVersion}` : `Suar v${effectiveVersion}`}
							{:else}
								{sidebarCollapsed ? '—' : 'version unknown'}
							{/if}
						</span>
						{#if updatesStore.hasUnseen && !notificationsStore.radarFullscreen}
							<span
								data-testid="sidebar-whats-new-indicator"
								class="inline-flex shrink-0 items-center gap-1 rounded-full bg-primary/15 px-1.5 py-0.5 font-sans text-[10px] font-medium text-primary"
							>
								<span class="size-1.5 rounded-full bg-primary" aria-hidden="true"></span>
								{#if !sidebarCollapsed}
									<span>What's new</span>
								{/if}
							</span>
						{/if}
					</button>

					{#if data.user.role === 'admin' && updatesStore.hasAvailableUpdate && !notificationsStore.radarFullscreen && !sidebarCollapsed}
						<a
							href={updatesStore.safeReleaseUrl ?? DEFAULT_RELEASES_URL}
							target="_blank"
							rel="noopener noreferrer"
							data-testid="sidebar-update-available"
							class="inline-flex w-full items-center justify-between rounded border border-amber-500/35 bg-amber-500/10 px-2 py-1 font-mono text-[10px] font-medium tabular-nums text-amber-800 transition-colors hover:bg-amber-500/20 dark:text-amber-300 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sidebar-ring"
						>
							<span>v{updatesStore.updateStatus?.latestVersion} available</span>
						</a>
					{/if}
				</div>
			</aside>

			<!-- Full-Width Fluid Workspace -->
			<main class="min-w-0 flex-1 w-full px-4 py-4 sm:px-5 sm:py-5 lg:px-6">
				{@render children()}
			</main>
		</div>
	</div>
	{#if (data.user.idle_timeout_seconds ?? 0) > 0}
		<SessionIdleWarningModal
			idleTimeoutSeconds={data.user.idle_timeout_seconds ?? 0}
			initialLastActivityAt={data.user.last_activity_at}
			sessionExpiresAt={data.user.session_expires_at}
			activityVersion={apiActivityVersion}
			onSignOut={signOut}
			onExpired={handleSessionExpired}
		/>
	{/if}
	<NotificationToastStack compact={notificationsStore.radarFullscreen} />
	<WhatsNewModal
		open={updatesStore.modalOpen && !notificationsStore.radarFullscreen}
		releaseNotes={updatesStore.releaseNotes}
		loading={updatesStore.loadingNotes}
		onClose={() => updatesStore.closeModal()}
	/>
{/if}
