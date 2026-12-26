<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { onMount } from 'svelte';
	import {
		Activity,
		AlertCircle,
		Bot,
		Check,
		Folder,
		Globe,
		HardDriveDownload,
		Key,
		KeyRound,
		Loader2,
		Lock,
		RefreshCw,
		Shield,
		Tag
	} from '@lucide/svelte';
	import ActiveSessionsCard from '$lib/components/settings/ActiveSessionsCard.svelte';
	import TwoFactorCard from '$lib/components/settings/TwoFactorCard.svelte';
	import McpAccessCard from '$lib/components/settings/McpAccessCard.svelte';
	import OIDCSettingsPanel from '$lib/components/settings/OIDCSettingsPanel.svelte';
	import BackupRestorePanel from '$lib/components/settings/BackupRestorePanel.svelte';
	import SystemUpdatesCard from '$lib/components/settings/SystemUpdatesCard.svelte';
	import { hasPermission } from '$lib/auth/permissions';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import {
		ApiError,
		getHealth,
		getVersion,
		type CurrentUserWithPermissions,
		type HealthReport,
		type VersionInfo
	} from '$lib/api/client';
	import { changeOwnPassword } from '$lib/users/client';

	type SettingsSectionId = 'account' | 'two-factor' | 'mcp' | 'oidc' | 'backup' | 'system';

	interface SettingsSection {
		id: SettingsSectionId;
		label: string;
		title: string;
		description: string;
		icon: typeof Shield;
		adminOnly?: boolean;
		unrestrictedAdminOnly?: boolean;
	}

	interface PermissionGroup {
		label: string;
		permissions: string[];
	}

	const SETTINGS_SECTIONS: ReadonlyArray<SettingsSection> = [
		{
			id: 'account',
			label: 'Account & Security',
			title: 'Account & Security',
			description: 'Signed-in identity, effective permissions, password management, and security posture.',
			icon: Shield
		},
		{
			id: 'two-factor',
			label: 'Two-Factor Auth',
			title: 'Two-Factor Authentication',
			description: 'Authenticator app (TOTP) enrollment and one-time recovery codes.',
			icon: KeyRound
		},
		{
			id: 'mcp',
			label: 'MCP Access',
			title: 'MCP Access',
			description: 'Read-only Model Context Protocol tokens for AI coding assistants.',
			icon: Bot
		},
		{
			id: 'oidc',
			label: 'SSO / OIDC',
			title: 'Single Sign-On (OIDC)',
			description: 'Configure OpenID Connect identity providers, PKCE login, and fail-closed group mappings.',
			icon: Globe,
			unrestrictedAdminOnly: true
		},
		{
			id: 'backup',
			label: 'Backup & Restore',
			title: 'Backup & Restore',
			description: 'Encrypted portable configuration export and atomic cross-host restore (.suarbak).',
			icon: HardDriveDownload,
			unrestrictedAdminOnly: true
		},
		{
			id: 'system',
			label: 'Service & Health',
			title: 'Service & Health',
			description: 'Live database health checks and application build diagnostics.',
			icon: Activity,
			adminOnly: true
		}
	];

	const PERMISSION_LABELS: Readonly<Record<string, string>> = {
		'servers.read': 'View servers',
		'servers.create': 'Create servers',
		'servers.update': 'Edit servers',
		'servers.delete': 'Delete servers',
		'servers.connect': 'SSH terminal',
		'servers.organize': 'Manage groups & tags',
		'monitoring.refresh': 'Refresh monitoring',
		'logs.read': 'View logs',
		'files.read': 'Browse files',
		'files.write': 'Edit & upload files',
		'runtime.manage': 'Manage runtime',
		'runbooks.read': 'View runbooks',
		'runbooks.execute': 'Run runbooks',
		'runbooks.manage': 'Manage runbooks',
		'alerts.read': 'View alerts',
		'alerts.manage': 'Manage alerts',
		'ssh_keys.read': 'View SSH keys',
		'ssh_keys.manage': 'Manage SSH keys',
		'audit.read': 'View audit log',
		'users.manage': 'Manage users',
		'settings.manage': 'Manage settings'
	};

	function formatPermissionLabel(perm: string): string {
		if (Object.prototype.hasOwnProperty.call(PERMISSION_LABELS, perm)) {
			return PERMISSION_LABELS[perm];
		}
		return perm
			.split(/[._]+/)
			.filter(Boolean)
			.map((word) => word.charAt(0).toUpperCase() + word.slice(1).toLowerCase())
			.join(' ');
	}

	const PERMISSION_BUCKETS: ReadonlyArray<{ label: string; prefixes: readonly string[] }> = [
		{
			label: 'Servers & Fleet',
			prefixes: ['servers.', 'logs.', 'files.', 'terminal.', 'monitoring.']
		},
		{
			label: 'Runtime & Runbooks',
			prefixes: ['runtime.', 'runbooks.']
		},
		{
			label: 'Alerts & SSH Keys',
			prefixes: ['alerts.', 'ssh_keys.']
		},
		{
			label: 'System & Administration',
			prefixes: ['users.', 'audit.', 'settings.']
		}
	];

	function groupPermissions(permissions: string[]): PermissionGroup[] {
		const buckets = PERMISSION_BUCKETS.map((bucket) => ({
			label: bucket.label,
			permissions: [] as string[]
		}));
		const fallbackIndex = buckets.length - 1;

		for (const perm of permissions) {
			const matchIndex = PERMISSION_BUCKETS.findIndex((bucket) =>
				bucket.prefixes.some((prefix) => perm.startsWith(prefix))
			);
			const target = buckets[matchIndex >= 0 ? matchIndex : fallbackIndex];
			target.permissions.push(perm);
		}

		return buckets.filter((bucket) => bucket.permissions.length > 0);
	}

	const currentUser = $derived(
		(page.data?.user as CurrentUserWithPermissions | null | undefined) ?? null
	);
	const canManageSettings = $derived(
		currentUser === null || hasPermission(currentUser, 'settings.manage')
	);
	const isUnrestrictedAdmin = $derived(
		currentUser !== null &&
			currentUser.role === 'admin' &&
			(currentUser.accessScope === undefined || currentUser.accessScope === 'all')
	);
	const visibleSections = $derived(
		SETTINGS_SECTIONS.filter((section) => {
			if (section.unrestrictedAdminOnly) return isUnrestrictedAdmin;
			return !section.adminOnly || canManageSettings;
		})
	);
	const requestedSection = $derived(
		(page.url?.searchParams?.get('section') ?? page.url?.searchParams?.get('tab') ?? '').trim()
	);

	let selectedSectionOverride = $state<SettingsSectionId | null>(null);

	const activeSectionId = $derived.by<SettingsSectionId>(() => {
		const candidate = selectedSectionOverride ?? requestedSection;
		const match = visibleSections.find((s) => s.id === candidate);
		return match ? match.id : (visibleSections[0]?.id ?? 'account');
	});

	const activeSection = $derived(
		visibleSections.find((s) => s.id === activeSectionId) ?? visibleSections[0]
	);

	const permissionGroups = $derived(
		currentUser ? groupPermissions(currentUser.permissions) : []
	);

	let permissionsExpanded = $state(false);

	let health = $state<HealthReport | null>(null);
	let version = $state<VersionInfo | null>(null);
	let error = $state<string | null>(null);
	let loading = $state(false);
	let twoFactorReloadSignal = $state(0);
	let sessionsReloadSignal = $state(0);

	let currentPassword = $state('');
	let newPassword = $state('');
	let confirmPassword = $state('');
	let passwordBusy = $state(false);
	let passwordError = $state<string | null>(null);
	let passwordSuccess = $state<string | null>(null);

	function selectSection(id: SettingsSectionId): void {
		selectedSectionOverride = id;
		if (page.url) {
			const nextUrl = new URL(page.url.href);
			nextUrl.searchParams.delete('tab');
			if (id === 'account') {
				nextUrl.searchParams.delete('section');
			} else {
				nextUrl.searchParams.set('section', id);
			}
			void goto(`${nextUrl.pathname}${nextUrl.search}`, {
				replaceState: true,
				noScroll: true,
				keepFocus: true
			});
		}
	}

	async function submitPasswordChange(event: SubmitEvent) {
		event.preventDefault();
		if (passwordBusy) return;
		passwordError = null;
		passwordSuccess = null;

		if (!currentPassword) {
			passwordError = 'Current password is required.';
			return;
		}
		if (newPassword.length < 8) {
			passwordError = 'New password must be at least 8 characters.';
			return;
		}
		if (newPassword !== confirmPassword) {
			passwordError = 'New password and confirmation do not match.';
			return;
		}

		passwordBusy = true;
		try {
			await changeOwnPassword(currentPassword, newPassword);
			currentPassword = '';
			newPassword = '';
			confirmPassword = '';
			passwordSuccess = 'Password updated. Other sessions have been signed out.';
			sessionsReloadSignal += 1;
		} catch (e) {
			passwordError = e instanceof ApiError ? e.message : 'Unable to update password.';
		} finally {
			passwordBusy = false;
		}
	}

	async function load() {
		loading = true;
		error = null;
		try {
			[health, version] = await Promise.all([getHealth(), getVersion()]);
		} catch (e) {
			health = null;
			version = null;
			if (e instanceof ApiError && e.status === 401) {
				await goto('/login?reason=expired');
				return;
			}
			error = e instanceof ApiError ? e.message : 'Unexpected error';
		} finally {
			loading = false;
		}
	}

	async function handleReload() {
		twoFactorReloadSignal += 1;
		await load();
	}

	onMount(load);
</script>

<svelte:head>
	<title>Settings · Suar</title>
</svelte:head>

<div class="w-full space-y-5">
	<div class="flex flex-col gap-3 border-b border-border pb-4 sm:flex-row sm:items-center sm:justify-between">
		<div>
			<h1 class="text-2xl font-semibold tracking-tight text-foreground">Settings</h1>
			<p class="mt-1 text-sm text-muted-foreground">
				Account security, two-factor authentication, MCP access, and service diagnostics.
			</p>
		</div>
		<Button variant="outline" size="sm" onclick={handleReload} disabled={loading}>
			{#if loading}
				<Loader2 class="size-4 animate-spin" aria-hidden="true" />
			{:else}
				<RefreshCw class="size-4" aria-hidden="true" />
			{/if}
			<span>Reload</span>
		</Button>
	</div>

	{#if error}
		<div
			role="alert"
			class="flex items-center gap-2 rounded-lg border border-destructive/30 bg-destructive/10 px-4 py-3 text-sm text-destructive"
		>
			<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
			<span>{error}</span>
		</div>
	{/if}

	<div
		class="flex flex-col gap-6 lg:flex-row lg:items-start"
		data-testid="settings-layout"
	>
		<nav
			aria-label="Settings sections"
			data-testid="settings-subnav"
			class="w-full shrink-0 lg:w-60"
		>
			<div class="flex gap-1 overflow-x-auto border-b border-border pb-2 lg:flex-col lg:gap-1 lg:border-b-0 lg:pb-0">
				{#each visibleSections as section (section.id)}
					{@const Icon = section.icon}
					{@const isActive = activeSectionId === section.id}
					<button
						type="button"
						data-testid={`settings-nav-${section.id}`}
						aria-current={isActive ? 'page' : undefined}
						onclick={() => selectSection(section.id)}
						class="flex shrink-0 items-center gap-2.5 rounded-md px-3 py-2 text-left text-sm font-medium whitespace-nowrap transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring {isActive
							? 'bg-muted text-foreground shadow-xs'
							: 'text-muted-foreground hover:bg-muted/50 hover:text-foreground'}"
					>
						<Icon class="size-4 shrink-0" aria-hidden="true" />
						<span>{section.label}</span>
					</button>
				{/each}
			</div>
		</nav>

		<div class="min-w-0 flex-1 space-y-5" data-testid="settings-content-pane">
			{#if activeSection}
				<div class="border-b border-border pb-3">
					<h2 class="text-base font-semibold text-foreground" data-testid="settings-section-title">
						{activeSection.title}
					</h2>
					<p class="mt-0.5 text-xs text-muted-foreground">
						{activeSection.description}
					</p>
				</div>
			{/if}

			{#if activeSectionId === 'account'}
				<section aria-labelledby="account-security-heading" class="rounded-lg border border-border bg-card">
					<div class="flex items-center justify-between gap-3 border-b border-border px-4 py-3">
						<div class="flex items-center gap-2">
							<Shield class="size-4 text-muted-foreground" aria-hidden="true" />
							<h3 id="account-security-heading" class="text-sm font-semibold text-foreground">
								Account &amp; Security
							</h3>
						</div>
						{#if currentUser}
							<Badge variant="secondary" class="text-[11px] capitalize">{currentUser.role}</Badge>
						{/if}
					</div>
					<div class="space-y-4 px-4 py-4">
						{#if currentUser}
							<div class="space-y-2.5">
								<div class="flex flex-wrap items-center justify-between gap-2 text-sm">
									<span class="text-muted-foreground">Signed in as</span>
									<span class="font-mono font-medium text-foreground">{currentUser.username}</span>
								</div>
								<div class="space-y-2">
									<div class="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
										<span>Effective permissions</span>
										<div class="flex items-center gap-2">
											<span class="tabular-nums">{currentUser.permissions.length} granted</span>
											{#if currentUser.permissions.length > 0}
												<Button
													type="button"
													variant="ghost"
													size="xs"
													data-testid="toggle-permissions-btn"
													aria-expanded={permissionsExpanded}
													onclick={() => {
														permissionsExpanded = !permissionsExpanded;
													}}
												>
													{permissionsExpanded ? 'Hide permissions' : 'Show permissions'}
												</Button>
											{/if}
										</div>
									</div>
									{#if currentUser.permissions.length > 0}
										{#if permissionsExpanded}
											<div
												class="space-y-2.5 rounded-md border border-border bg-muted/20 p-3"
												data-testid="settings-permissions-list"
											>
												{#each permissionGroups as group (group.label)}
													<div class="space-y-1">
														<div class="flex items-center justify-between text-[11px] font-medium text-muted-foreground">
															<span>{group.label}</span>
															<span class="tabular-nums">{group.permissions.length}</span>
														</div>
														<div class="flex flex-wrap gap-1.5">
															{#each group.permissions as perm (perm)}
																<Badge variant="outline" class="text-[11px] font-normal" title={perm}>
																	{formatPermissionLabel(perm)}
																</Badge>
															{/each}
														</div>
													</div>
												{/each}
											</div>
										{:else}
											<div class="flex flex-wrap gap-1.5" data-testid="settings-permissions-summary">
												{#each permissionGroups as group (group.label)}
													<Badge variant="secondary" class="gap-1.5 text-[11px] font-normal">
														<span>{group.label}</span>
														<span class="font-mono font-medium tabular-nums">{group.permissions.length}</span>
													</Badge>
												{/each}
											</div>
										{/if}
									{:else}
										<p class="text-xs text-muted-foreground">No permissions granted.</p>
									{/if}
								</div>
								{#if currentUser.accessScope === 'restricted'}
									{@const scopeGroups = currentUser.allowedGroups ?? []}
									{@const scopeTags = currentUser.allowedTags ?? []}
									<div class="space-y-1.5" data-testid="settings-access-scope">
										<div class="flex items-center justify-between text-xs text-muted-foreground">
											<span>Server access scope</span>
											<span class="tabular-nums">
												{scopeGroups.length + scopeTags.length > 0 ? 'Restricted' : 'No access'}
											</span>
										</div>
										{#if scopeGroups.length > 0 || scopeTags.length > 0}
											<div class="flex flex-wrap gap-1.5">
												{#each scopeGroups as group (`group-${group.id}`)}
													<Badge
														variant="secondary"
														class="bg-sky-500/15 text-[11px] text-sky-700 dark:text-sky-300"
													>
														<Folder class="size-3" aria-hidden="true" />
														<span>{group.name}</span>
													</Badge>
												{/each}
												{#each scopeTags as tag (`tag-${tag.id}`)}
													<Badge variant="outline" class="text-[11px]">
														<Tag class="size-3" aria-hidden="true" />
														<span>{tag.name}</span>
													</Badge>
												{/each}
											</div>
										{:else}
											<p class="text-xs text-amber-700 dark:text-amber-300">No servers assigned</p>
										{/if}
									</div>
								{/if}
							</div>
						{:else}
							<p class="text-xs text-muted-foreground">
								Session identity and permissions are active when signed in through the workspace shell.
							</p>
						{/if}

						<div class="border-t border-border pt-4">
							<h4 class="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
								Change password
							</h4>
							<form autocomplete="on" class="mt-3 space-y-3" onsubmit={submitPasswordChange} novalidate>
								{#if passwordError}
									<div
										role="alert"
										data-testid="settings-password-error"
										class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
									>
										<AlertCircle class="size-3.5 shrink-0" aria-hidden="true" />
										<span>{passwordError}</span>
									</div>
								{/if}
								{#if passwordSuccess}
									<div
										role="status"
										data-testid="settings-password-success"
										class="flex items-center gap-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-700 dark:text-emerald-300"
									>
										<Check class="size-3.5 shrink-0" aria-hidden="true" />
										<span>{passwordSuccess}</span>
									</div>
								{/if}
								<div class="space-y-1.5">
									<label for="settings-current-password" class="block text-xs font-medium text-foreground">
										Current password
									</label>
									<input
										id="settings-current-password"
										type="password"
										autocomplete="current-password"
										bind:value={currentPassword}
										disabled={passwordBusy}
										class="h-8 w-full rounded-md border border-input bg-background px-2.5 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
									/>
								</div>
								<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
									<div class="space-y-1.5">
										<label for="settings-new-password" class="block text-xs font-medium text-foreground">
											New password
										</label>
										<input
											id="settings-new-password"
											type="password"
											autocomplete="new-password"
											bind:value={newPassword}
											disabled={passwordBusy}
											class="h-8 w-full rounded-md border border-input bg-background px-2.5 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
										/>
									</div>
									<div class="space-y-1.5">
										<label for="settings-confirm-password" class="block text-xs font-medium text-foreground">
											Confirm new password
										</label>
										<input
											id="settings-confirm-password"
											type="password"
											autocomplete="new-password"
											bind:value={confirmPassword}
											disabled={passwordBusy}
											class="h-8 w-full rounded-md border border-input bg-background px-2.5 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
										/>
									</div>
								</div>
								<div class="flex items-center justify-end">
									<Button type="submit" size="sm" disabled={passwordBusy}>
										{#if passwordBusy}
											<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
										{/if}
										<span>Update password</span>
									</Button>
								</div>
							</form>
						</div>

						<div class="divide-y divide-border border-t border-border pt-2 text-xs">
							<div class="flex items-start gap-2.5 py-2">
								<Shield class="mt-0.5 size-3.5 shrink-0 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
								<div>
									<p class="font-medium text-foreground">Strict Host-Key Trust</p>
									<p class="text-muted-foreground">
										SSH host keys are verified against approved fingerprints before terminal, log, or SFTP sessions.
									</p>
								</div>
							</div>
							<div class="flex items-start gap-2.5 py-2">
								<Key class="mt-0.5 size-3.5 shrink-0 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
								<div>
									<p class="font-medium text-foreground">AES-256-GCM Credential Vault</p>
									<p class="text-muted-foreground">
										Stored SSH passwords and private keys remain encrypted at rest on the server.
									</p>
								</div>
							</div>
							<div class="flex items-start gap-2.5 py-2 pb-0">
								<Lock class="mt-0.5 size-3.5 shrink-0 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
								<div>
									<p class="font-medium text-foreground">HttpOnly Session Cookies</p>
									<p class="text-muted-foreground">
										Authentication relies on server-managed HttpOnly cookies rather than browser token storage.
									</p>
								</div>
							</div>
						</div>
					</div>
				</section>

				{#if currentUser}
					<ActiveSessionsCard reloadSignal={sessionsReloadSignal} />
					<SystemUpdatesCard
						isAdmin={currentUser.role === 'admin'}
						fallbackVersion={version?.version ?? null}
					/>
				{/if}
			{:else if activeSectionId === 'two-factor'}
				<TwoFactorCard
					reloadSignal={twoFactorReloadSignal}
					onUnauthorized={() => goto('/login?reason=expired')}
				/>
			{:else if activeSectionId === 'mcp'}
				<McpAccessCard
					reloadSignal={twoFactorReloadSignal}
					onUnauthorized={() => goto('/login?reason=expired')}
				/>
			{:else if activeSectionId === 'oidc' && isUnrestrictedAdmin}
				<OIDCSettingsPanel />
			{:else if activeSectionId === 'backup' && isUnrestrictedAdmin}
				<BackupRestorePanel />
			{:else if activeSectionId === 'system'}
				<div class="space-y-5">
					<section aria-labelledby="service-health-heading" class="rounded-lg border border-border bg-card">
						<div class="flex items-center justify-between gap-3 border-b border-border px-4 py-3">
							<div class="flex items-center gap-2">
								<Check class="size-4 text-muted-foreground" aria-hidden="true" />
								<h3 id="service-health-heading" class="text-sm font-semibold text-foreground">
									Service health
								</h3>
							</div>
							{#if health}
								<Badge variant={health.status === 'ok' ? 'secondary' : 'destructive'}>{health.status}</Badge>
							{:else}
								<Badge variant="outline">{loading ? 'checking' : 'unknown'}</Badge>
							{/if}
						</div>
						<div class="px-4 py-3">
							{#if loading && !health}
								<div class="space-y-2 py-2" aria-label="Loading service health">
									<div class="h-8 animate-pulse rounded bg-muted"></div>
									<div class="h-8 animate-pulse rounded bg-muted"></div>
								</div>
							{:else if health && Object.keys(health.checks).length}
								<dl class="divide-y divide-border text-sm">
									{#each Object.entries(health.checks) as [name, check] (name)}
										<div class="flex items-center justify-between gap-3 py-2.5">
											<dt class="capitalize text-foreground">{name}</dt>
											<dd>
												<Badge variant={check.status === 'ok' ? 'secondary' : 'destructive'}>
													{check.status}
												</Badge>
											</dd>
										</div>
									{/each}
								</dl>
							{:else}
								<p class="py-4 text-sm text-muted-foreground">No check results.</p>
							{/if}
						</div>
					</section>

					<section aria-labelledby="application-heading" class="rounded-lg border border-border bg-card">
						<h3 id="application-heading" class="border-b border-border px-4 py-3 text-sm font-semibold text-foreground">
							Application
						</h3>
						<div class="px-4 py-3">
							{#if loading && !version}
								<div class="space-y-2 py-2" aria-label="Loading application information">
									<div class="h-5 animate-pulse rounded bg-muted"></div>
									<div class="h-5 animate-pulse rounded bg-muted"></div>
									<div class="h-5 animate-pulse rounded bg-muted"></div>
								</div>
							{:else if version}
								<dl class="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2.5 text-sm">
									<dt class="text-muted-foreground">Application</dt>
									<dd class="font-medium text-foreground">{version.name}</dd>
									<dt class="text-muted-foreground">Version</dt>
									<dd class="font-mono tabular-nums text-foreground">v{version.version}</dd>
									<dt class="text-muted-foreground">Status</dt>
									<dd class="font-medium text-foreground">
										{health?.status === 'ok' ? 'Operational' : 'Degraded'}
									</dd>
								</dl>
							{:else}
								<p class="py-4 text-sm text-muted-foreground">Version information unavailable.</p>
							{/if}
						</div>
					</section>
				</div>
			{/if}
		</div>
	</div>
</div>
