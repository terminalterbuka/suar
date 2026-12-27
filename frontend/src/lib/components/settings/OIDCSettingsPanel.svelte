<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import {
		AlertCircle,
		Check,
		CheckCircle2,
		Copy,
		ExternalLink,
		Globe,
		Loader2,
		Plus,
		RefreshCw,
		ShieldAlert,
		Trash2
	} from '@lucide/svelte';
	import { listGroups, listTags, type Group, type Tag } from '$lib/api/client';
	import { DOCS_URLS } from '$lib/docs/links';
	import {
		formatOIDCApiError,
		getOIDCSettings,
		testOIDCDiscovery,
		updateOIDCSettings,
		type OIDCDiscoveryTestResponse,
		type OIDCGroupMappingInput,
		type OIDCRole,
		type OIDCScopeMode
	} from '$lib/api/oidc';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import { Select, type SelectOption } from '$lib/components/ui/select';

	interface EditableMapping {
		rowKey: number;
		group_name: string;
		priority: string | number;
		role: OIDCRole;
		scope_mode: OIDCScopeMode;
		target_group_ids: number[];
		target_tag_ids: number[];
	}

	const ROLE_OPTIONS: SelectOption[] = [
		{ value: 'admin', label: 'Admin' },
		{ value: 'operator', label: 'Operator' },
		{ value: 'viewer', label: 'Viewer' }
	];

	const SCOPE_MODE_OPTIONS: SelectOption[] = [
		{ value: 'unrestricted', label: 'Unrestricted (All servers)' },
		{ value: 'scoped', label: 'Scoped (Groups / Tags)' }
	];

	let loading = $state(true);
	let saving = $state(false);
	let testing = $state(false);
	let errorMsg = $state<string | null>(null);
	let saveNotice = $state<string | null>(null);
	let discoveryResult = $state<OIDCDiscoveryTestResponse | null>(null);

	let callbackUrl = $state('');
	let copied = $state(false);
	let copyTimer: ReturnType<typeof setTimeout> | null = null;

	let enabled = $state(false);
	let providerName = $state('SSO');
	let issuerUrl = $state('');
	let clientId = $state('');
	let hasClientSecret = $state(false);
	let clientSecret = $state('');
	let clearClientSecret = $state(false);
	let scopes = $state('openid profile email groups');
	let groupsClaim = $state('groups');
	let usernameClaim = $state('preferred_username');
	let redirectUri = $state('');
	let disableLocalLogin = $state(false);

	let mappings = $state<EditableMapping[]>([]);
	let groups = $state<Group[]>([]);
	let tags = $state<Tag[]>([]);

	let nextRowKey = 1;
	let abortController: AbortController | null = null;

	function makeRow(m?: Partial<OIDCGroupMappingInput>): EditableMapping {
		const role: OIDCRole = m?.role ?? 'viewer';
		const scopeMode: OIDCScopeMode =
			role === 'admin' ? 'unrestricted' : (m?.scope_mode ?? 'scoped');
		return {
			rowKey: nextRowKey++,
			group_name: m?.group_name ?? '',
			priority: m?.priority != null ? String(m.priority) : '100',
			role,
			scope_mode: scopeMode,
			target_group_ids: [...(m?.target_group_ids ?? [])],
			target_tag_ids: [...(m?.target_tag_ids ?? [])]
		};
	}

	async function loadAll(): Promise<void> {
		abortController?.abort();
		const controller = new AbortController();
		abortController = controller;
		loading = true;
		errorMsg = null;

		try {
			const [settingsRes, groupsRes, tagsRes] = await Promise.all([
				getOIDCSettings({ signal: controller.signal }),
				listGroups().catch(() => [] as Group[]),
				listTags().catch(() => [] as Tag[])
			]);
			if (controller.signal.aborted) return;

			callbackUrl = settingsRes.callback_url ?? '';
			const cfg = settingsRes.config;
			enabled = cfg.enabled;
			providerName = cfg.provider_name || 'SSO';
			issuerUrl = cfg.issuer_url || '';
			clientId = cfg.client_id || '';
			hasClientSecret = cfg.has_client_secret;
			clientSecret = '';
			clearClientSecret = false;
			scopes = cfg.scopes || 'openid profile email groups';
			groupsClaim = cfg.groups_claim || 'groups';
			usernameClaim = cfg.username_claim || 'preferred_username';
			redirectUri = cfg.redirect_uri || '';
			disableLocalLogin = cfg.disable_local_login;

			mappings = (settingsRes.mappings ?? []).map((m) => makeRow(m));
			groups = groupsRes;
			tags = tagsRes;
		} catch (err) {
			if (controller.signal.aborted) return;
			errorMsg = formatOIDCApiError(err, 'Failed to load OIDC settings.');
		} finally {
			if (!controller.signal.aborted) {
				loading = false;
			}
		}
	}

	function copyCallbackUrl(): void {
		if (!callbackUrl) return;
		const markCopied = () => {
			copied = true;
			if (copyTimer) clearTimeout(copyTimer);
			copyTimer = setTimeout(() => {
				copied = false;
				copyTimer = null;
			}, 2000);
		};
		if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
			void Promise.resolve(navigator.clipboard.writeText(callbackUrl))
				.then(markCopied)
				.catch(() => {});
		}
	}

	function addMapping(): void {
		mappings = [...mappings, makeRow()];
	}

	function removeMapping(rowKey: number): void {
		mappings = mappings.filter((m) => m.rowKey !== rowKey);
	}

	function updateRowRole(rowKey: number, nextRole: string): void {
		const role = nextRole as OIDCRole;
		mappings = mappings.map((m) => {
			if (m.rowKey !== rowKey) return m;
			return {
				...m,
				role,
				scope_mode: role === 'admin' ? 'unrestricted' : m.scope_mode
			};
		});
	}

	function updateRowScopeMode(rowKey: number, nextScope: string): void {
		const scope_mode = nextScope as OIDCScopeMode;
		mappings = mappings.map((m) => (m.rowKey === rowKey ? { ...m, scope_mode } : m));
	}

	function toggleRowGroup(rowKey: number, groupId: number): void {
		mappings = mappings.map((m) => {
			if (m.rowKey !== rowKey) return m;
			const has = m.target_group_ids.includes(groupId);
			return {
				...m,
				target_group_ids: has
					? m.target_group_ids.filter((id) => id !== groupId)
					: [...m.target_group_ids, groupId]
			};
		});
	}

	function toggleRowTag(rowKey: number, tagId: number): void {
		mappings = mappings.map((m) => {
			if (m.rowKey !== rowKey) return m;
			const has = m.target_tag_ids.includes(tagId);
			return {
				...m,
				target_tag_ids: has
					? m.target_tag_ids.filter((id) => id !== tagId)
					: [...m.target_tag_ids, tagId]
			};
		});
	}

	async function handleTestDiscovery(): Promise<void> {
		if (testing) return;
		errorMsg = null;
		discoveryResult = null;
		const targetIssuer = issuerUrl.trim();
		if (!targetIssuer) {
			errorMsg = 'Enter an Issuer URL before testing discovery.';
			return;
		}
		testing = true;
		try {
			discoveryResult = await testOIDCDiscovery(targetIssuer);
		} catch (err) {
			errorMsg = formatOIDCApiError(err, 'Failed to test OIDC discovery.');
		} finally {
			testing = false;
		}
	}

	async function handleSubmit(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		if (saving) return;
		errorMsg = null;
		saveNotice = null;

		const cleanIssuer = issuerUrl.trim();
		const cleanClientId = clientId.trim();
		const cleanScopes = scopes.trim() || 'openid profile email groups';

		if (enabled) {
			if (!cleanIssuer) {
				errorMsg = 'Issuer URL is required when OIDC SSO is enabled.';
				return;
			}
			if (!cleanClientId) {
				errorMsg = 'Client ID is required when OIDC SSO is enabled.';
				return;
			}
		}

		if (!cleanScopes.split(/\s+/).includes('openid')) {
			errorMsg = 'Scopes must include "openid".';
			return;
		}

		const seenGroups = new Set<string>();
		const payloadMappings: OIDCGroupMappingInput[] = [];
		let hasAdminMapping = false;

		for (const row of mappings) {
			const gn = row.group_name.trim();
			if (!gn) {
				errorMsg = 'Every group mapping must specify an OIDC group name.';
				return;
			}
			if (seenGroups.has(gn)) {
				errorMsg = `Duplicate OIDC group mapping "${gn}".`;
				return;
			}
			seenGroups.add(gn);

			const prio = Number(row.priority);
			if (!Number.isInteger(prio) || prio < 0 || prio > 10000) {
				errorMsg = 'Mapping priority must be a whole number between 0 and 10000.';
				return;
			}
			const scopeMode: OIDCScopeMode = row.role === 'admin' ? 'unrestricted' : row.scope_mode;
			if (row.role === 'admin') {
				hasAdminMapping = true;
			}
			payloadMappings.push({
				group_name: gn,
				priority: prio,
				role: row.role,
				scope_mode: scopeMode,
				target_group_ids: scopeMode === 'scoped' ? row.target_group_ids : [],
				target_tag_ids: scopeMode === 'scoped' ? row.target_tag_ids : []
			});
		}

		if (disableLocalLogin) {
			if (!enabled) {
				errorMsg = 'Disabling local password login requires OIDC SSO to be enabled.';
				return;
			}
			if (!hasAdminMapping) {
				errorMsg =
					'Disabling local password login requires at least one Admin group mapping.';
				return;
			}
		}

		saving = true;
		try {
			const updated = await updateOIDCSettings({
				enabled,
				provider_name: providerName.trim() || 'SSO',
				issuer_url: cleanIssuer,
				client_id: cleanClientId,
				client_secret: clearClientSecret ? '' : clientSecret,
				clear_client_secret: clearClientSecret,
				scopes: cleanScopes,
				groups_claim: groupsClaim.trim() || 'groups',
				username_claim: usernameClaim.trim() || 'preferred_username',
				redirect_uri: redirectUri.trim(),
				disable_local_login: disableLocalLogin,
				mappings: payloadMappings
			});
			hasClientSecret = updated.config.has_client_secret;
			clientSecret = '';
			clearClientSecret = false;
			mappings = (updated.mappings ?? []).map((m) => makeRow(m));
			saveNotice = 'OIDC configuration saved.';
		} catch (err) {
			errorMsg = formatOIDCApiError(err, 'Failed to save OIDC settings.');
		} finally {
			saving = false;
		}
	}

	onMount(() => {
		void loadAll();
	});

	onDestroy(() => {
		abortController?.abort();
		if (copyTimer) clearTimeout(copyTimer);
	});

	const inputClass =
		'h-8 w-full rounded-md border border-input bg-background px-2.5 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring';
</script>

<div class="space-y-5" data-testid="oidc-settings-panel">
	{#if loading}
		<div class="flex items-center gap-2 rounded-lg border border-border bg-card px-4 py-6 text-xs text-muted-foreground">
			<Loader2 class="size-4 animate-spin" aria-hidden="true" />
			<span>Loading OIDC settings…</span>
		</div>
	{:else}
		<!-- Callback / Redirect URI Card -->
		<section class="rounded-lg border border-border bg-card">
			<div class="flex items-center justify-between gap-2 border-b border-border px-4 py-3">
				<div class="flex items-center gap-2">
					<Globe class="size-4 text-muted-foreground" aria-hidden="true" />
					<h3 class="text-sm font-semibold text-foreground">Callback / Redirect URI</h3>
					<a
						href={DOCS_URLS.oidc}
						target="_blank"
						rel="noopener noreferrer"
						data-testid="oidc-docs-link"
						class="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded"
					>
						<span>View docs</span>
						<ExternalLink class="size-3 shrink-0" aria-hidden="true" />
					</a>
				</div>
				<Button
					type="button"
					variant="outline"
					size="sm"
					class="h-8"
					onclick={() => void loadAll()}
				>
					<RefreshCw class="mr-1.5 size-3.5" aria-hidden="true" />
					Refresh
				</Button>
			</div>
			<div class="space-y-2 px-4 py-3.5">
				<p class="text-xs text-muted-foreground">
					Register this Redirect URI in your OpenID Connect provider (Authentik, Keycloak, Pocket ID, Okta, or Entra ID).
				</p>
				<div class="flex items-center gap-2">
					<input
						type="text"
						readonly
						value={callbackUrl}
						aria-label="OIDC callback URL"
						data-testid="oidc-callback-url"
						class="h-8 w-full rounded-md border border-input bg-muted/40 px-2.5 font-mono text-xs text-foreground"
					/>
					<Button
						type="button"
						variant="outline"
						size="sm"
						class="h-8 shrink-0"
						data-testid="oidc-copy-callback"
						onclick={copyCallbackUrl}
					>
						{#if copied}
							<Check class="mr-1.5 size-3.5 text-emerald-600" aria-hidden="true" />
							<span>Copied</span>
						{:else}
							<Copy class="mr-1.5 size-3.5" aria-hidden="true" />
							<span>Copy</span>
						{/if}
					</Button>
				</div>
			</div>
		</section>

		{#if errorMsg}
			<div
				role="alert"
				data-testid="oidc-error"
				class="flex items-start gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3.5 py-2.5 text-xs text-destructive"
			>
				<AlertCircle class="mt-0.5 size-4 shrink-0" aria-hidden="true" />
				<span>{errorMsg}</span>
			</div>
		{/if}

		{#if saveNotice}
			<div
				role="status"
				data-testid="oidc-save-notice"
				class="flex items-center gap-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3.5 py-2.5 text-xs text-emerald-800 dark:text-emerald-200"
			>
				<CheckCircle2 class="size-4 shrink-0" aria-hidden="true" />
				<span>{saveNotice}</span>
			</div>
		{/if}

		<form autocomplete="off" novalidate onsubmit={handleSubmit} class="space-y-5">
			<!-- Provider Configuration -->
			<section class="rounded-lg border border-border bg-card">
				<div class="border-b border-border px-4 py-3">
					<h3 class="text-sm font-semibold text-foreground">Provider Configuration</h3>
					<p class="text-xs text-muted-foreground">
						PKCE S256 and nonce verification are always enforced. Outbound discovery and token requests use Suar's anti-SSRF network guard.
					</p>
				</div>

				<div class="space-y-4 px-4 py-4">
					<label class="flex items-center gap-2 text-xs font-medium text-foreground">
						<input
							type="checkbox"
							bind:checked={enabled}
							disabled={saving}
							data-testid="oidc-enabled"
							class="size-3.5 rounded border border-input"
						/>
						<span>Enable OIDC Single Sign-On</span>
					</label>

					<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
						<div class="space-y-1.5">
							<label for="oidc-provider-name" class="block text-xs font-medium text-foreground">
								Provider Display Name
							</label>
							<input
								id="oidc-provider-name"
								type="text"
								maxlength="64"
								placeholder="Authentik"
								bind:value={providerName}
								disabled={saving}
								class={inputClass}
							/>
						</div>
						<div class="space-y-1.5">
							<label for="oidc-client-id" class="block text-xs font-medium text-foreground">
								Client ID
							</label>
							<input
								id="oidc-client-id"
								type="text"
								maxlength="256"
								placeholder="suar-client"
								bind:value={clientId}
								disabled={saving}
								class="{inputClass} font-mono"
							/>
						</div>
					</div>

					<div class="space-y-1.5">
						<label for="oidc-issuer-url" class="block text-xs font-medium text-foreground">
							Issuer URL
						</label>
						<div class="flex flex-wrap items-center gap-2 sm:flex-nowrap">
							<input
								id="oidc-issuer-url"
								type="url"
								maxlength="512"
								placeholder="https://idp.example.com/application/o/suar"
								bind:value={issuerUrl}
								disabled={saving}
								class="{inputClass} font-mono"
							/>
							<Button
								type="button"
								variant="outline"
								size="sm"
								class="h-8 shrink-0"
								disabled={testing || saving}
								data-testid="oidc-test-discovery"
								onclick={() => void handleTestDiscovery()}
							>
								{#if testing}
									<Loader2 class="mr-1.5 size-3.5 animate-spin" aria-hidden="true" />
								{/if}
								<span>Test Discovery</span>
							</Button>
						</div>
					</div>

					{#if discoveryResult}
						{#if discoveryResult.ok}
							<div
								data-testid="oidc-discovery-success"
								class="space-y-1.5 rounded-md border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-900 dark:text-emerald-200"
							>
								<p class="font-semibold">Discovery verified successfully</p>
								<dl class="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 font-mono text-[11px]">
									<dt class="text-muted-foreground">Issuer:</dt>
									<dd class="break-all">{discoveryResult.issuer}</dd>
									<dt class="text-muted-foreground">Authorization:</dt>
									<dd class="break-all">{discoveryResult.authorization_endpoint}</dd>
									<dt class="text-muted-foreground">Token:</dt>
									<dd class="break-all">{discoveryResult.token_endpoint}</dd>
									<dt class="text-muted-foreground">JWKS URI:</dt>
									<dd class="break-all">{discoveryResult.jwks_uri}</dd>
								</dl>
							</div>
						{:else}
							<div
								role="alert"
								data-testid="oidc-discovery-error"
								class="flex items-start gap-2 rounded-md border border-destructive/30 bg-destructive/10 p-3 text-xs text-destructive"
							>
								<AlertCircle class="mt-0.5 size-4 shrink-0" aria-hidden="true" />
								<span>{discoveryResult.error || 'Discovery failed.'}</span>
							</div>
						{/if}
					{/if}

					<div class="space-y-1.5">
						<div class="flex items-center justify-between gap-2">
							<label for="oidc-client-secret" class="block text-xs font-medium text-foreground">
								Client Secret (optional for public PKCE clients)
							</label>
							{#if hasClientSecret}
								<Badge variant="secondary" data-testid="oidc-secret-configured" class="text-[10px]">
									Secret configured
								</Badge>
							{/if}
						</div>
						<input
							id="oidc-client-secret"
							type="password"
							autocomplete="new-password"
							placeholder={hasClientSecret
								? 'Leave blank to keep existing secret'
								: 'Optional confidential client secret'}
							bind:value={clientSecret}
							disabled={saving || clearClientSecret}
							class={inputClass}
						/>
						{#if hasClientSecret}
							<label class="flex items-center gap-2 text-xs text-muted-foreground">
								<input
									type="checkbox"
									bind:checked={clearClientSecret}
									disabled={saving}
									data-testid="oidc-clear-secret"
									class="size-3.5 rounded border border-input"
								/>
								<span>Clear saved secret</span>
							</label>
						{/if}
					</div>

					<div class="grid grid-cols-1 gap-3 sm:grid-cols-3">
						<div class="space-y-1.5">
							<label for="oidc-scopes" class="block text-xs font-medium text-foreground">
								Scopes
							</label>
							<input
								id="oidc-scopes"
								type="text"
								bind:value={scopes}
								disabled={saving}
								class="{inputClass} font-mono"
							/>
						</div>
						<div class="space-y-1.5">
							<label for="oidc-groups-claim" class="block text-xs font-medium text-foreground">
								Groups Claim
							</label>
							<input
								id="oidc-groups-claim"
								type="text"
								bind:value={groupsClaim}
								disabled={saving}
								class="{inputClass} font-mono"
							/>
						</div>
						<div class="space-y-1.5">
							<label for="oidc-username-claim" class="block text-xs font-medium text-foreground">
								Username Claim
							</label>
							<input
								id="oidc-username-claim"
								type="text"
								bind:value={usernameClaim}
								disabled={saving}
								class="{inputClass} font-mono"
							/>
						</div>
					</div>

					<div class="space-y-1.5">
						<label for="oidc-redirect-uri" class="block text-xs font-medium text-foreground">
							Redirect URI Override (optional)
						</label>
						<input
							id="oidc-redirect-uri"
							type="url"
							placeholder="Leave blank to derive automatically from request host"
							bind:value={redirectUri}
							disabled={saving}
							class="{inputClass} font-mono"
						/>
					</div>

					<div class="space-y-1.5 rounded-md border border-amber-500/30 bg-amber-500/10 p-3">
						<label class="flex items-center gap-2 text-xs font-medium text-foreground">
							<input
								type="checkbox"
								bind:checked={disableLocalLogin}
								disabled={saving}
								data-testid="oidc-disable-local"
								class="size-3.5 rounded border border-input"
							/>
							<span>Disable Local Password Login</span>
						</label>
						<p class="text-xs text-muted-foreground">
							Requires at least one Admin group mapping. The primary bootstrap admin always retains break-glass local sign-in.
						</p>
					</div>
				</div>
			</section>

			<!-- Fail-Closed Group Mappings -->
			<section class="rounded-lg border border-border bg-card">
				<div class="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-3">
					<div>
						<h3 class="text-sm font-semibold text-foreground">Group → Role & Scope Mappings</h3>
						<p class="text-xs text-muted-foreground">
							Map exact OIDC group names to Suar roles and server access scopes.
						</p>
					</div>
					<Button
						type="button"
						variant="outline"
						size="sm"
						class="h-8"
						disabled={saving}
						data-testid="oidc-add-mapping"
						onclick={addMapping}
					>
						<Plus class="mr-1.5 size-3.5" aria-hidden="true" />
						<span>Add Mapping</span>
					</Button>
				</div>

				<div class="space-y-3 px-4 py-4">
					<div
						data-testid="oidc-fail-closed-callout"
						class="flex items-start gap-2 rounded-md border border-border bg-muted/30 px-3 py-2 text-xs text-muted-foreground"
					>
						<ShieldAlert class="mt-0.5 size-4 shrink-0 text-foreground" aria-hidden="true" />
						<span>
							Fail-closed access control: users whose OIDC groups do not match any rule below are denied access.
						</span>
					</div>

					{#if mappings.length === 0}
						<p class="rounded-md border border-dashed border-border px-4 py-5 text-center text-xs text-muted-foreground">
							No group mappings configured yet. Add at least one mapping so SSO users can sign in.
						</p>
					{:else}
						<div class="space-y-3">
							{#each mappings as row, idx (row.rowKey)}
								<div
									data-testid={`oidc-mapping-row-${idx}`}
									class="space-y-3 rounded-md border border-border bg-muted/10 p-3"
								>
									<div class="grid grid-cols-1 gap-2.5 sm:grid-cols-12">
										<div class="space-y-1 sm:col-span-4">
											<label
												for={`oidc-map-group-${row.rowKey}`}
												class="block text-[11px] font-medium text-muted-foreground"
											>
												OIDC Group Name
											</label>
											<input
												id={`oidc-map-group-${row.rowKey}`}
												type="text"
												placeholder="suar-admins"
												bind:value={row.group_name}
												disabled={saving}
												class="{inputClass} font-mono"
											/>
										</div>
										<div class="space-y-1 sm:col-span-2">
											<label
												for={`oidc-map-prio-${row.rowKey}`}
												class="block text-[11px] font-medium text-muted-foreground"
											>
												Priority
											</label>
											<input
												id={`oidc-map-prio-${row.rowKey}`}
												type="number"
												min="0"
												max="10000"
												bind:value={row.priority}
												disabled={saving}
												class="{inputClass} font-mono tabular-nums"
											/>
										</div>
										<div class="space-y-1 sm:col-span-2">
											<label
												for={`oidc-map-role-${row.rowKey}`}
												class="block text-[11px] font-medium text-muted-foreground"
											>
												Role
											</label>
											<Select
												id={`oidc-map-role-${row.rowKey}`}
												aria-label={`Mapping ${idx + 1} Role`}
												class="w-full"
												options={ROLE_OPTIONS}
												value={row.role}
												disabled={saving}
												onchange={(val) => updateRowRole(row.rowKey, val)}
											/>
										</div>
										<div class="space-y-1 sm:col-span-3">
											<label
												for={`oidc-map-scope-${row.rowKey}`}
												class="block text-[11px] font-medium text-muted-foreground"
											>
												Scope Mode
											</label>
											<Select
												id={`oidc-map-scope-${row.rowKey}`}
												aria-label={`Mapping ${idx + 1} Scope Mode`}
												class="w-full"
												options={SCOPE_MODE_OPTIONS}
												value={row.role === 'admin' ? 'unrestricted' : row.scope_mode}
												disabled={saving || row.role === 'admin'}
												onchange={(val) => updateRowScopeMode(row.rowKey, val)}
											/>
										</div>
										<div class="flex items-end justify-end sm:col-span-1">
											<Button
												type="button"
												variant="ghost"
												size="icon-sm"
												aria-label={`Remove mapping ${idx + 1}`}
												data-testid={`oidc-remove-mapping-${idx}`}
												class="text-destructive hover:text-destructive"
												disabled={saving}
												onclick={() => removeMapping(row.rowKey)}
											>
												<Trash2 class="size-3.5" aria-hidden="true" />
											</Button>
										</div>
									</div>

									{#if row.role !== 'admin' && row.scope_mode === 'scoped'}
										<div class="grid grid-cols-1 gap-3 border-t border-border/60 pt-2.5 sm:grid-cols-2">
											<div class="space-y-1.5">
												<span class="block text-[11px] font-medium text-muted-foreground">
													Allowed Server Groups
												</span>
												{#if groups.length === 0}
													<p class="text-[11px] text-muted-foreground">No server groups created.</p>
												{:else}
													<div class="flex flex-wrap gap-1.5">
														{#each groups as g (g.id)}
															<label class="inline-flex items-center gap-1.5 rounded border border-border bg-background px-2 py-0.5 text-[11px] text-foreground">
																<input
																	type="checkbox"
																	checked={row.target_group_ids.includes(g.id)}
																	disabled={saving}
																	data-testid={`oidc-map-${idx}-group-${g.id}`}
																	onchange={() => toggleRowGroup(row.rowKey, g.id)}
																	class="size-3 rounded border border-input"
																/>
																<span>{g.name}</span>
															</label>
														{/each}
													</div>
												{/if}
											</div>
											<div class="space-y-1.5">
												<span class="block text-[11px] font-medium text-muted-foreground">
													Allowed Server Tags
												</span>
												{#if tags.length === 0}
													<p class="text-[11px] text-muted-foreground">No server tags created.</p>
												{:else}
													<div class="flex flex-wrap gap-1.5">
														{#each tags as t (t.id)}
															<label class="inline-flex items-center gap-1.5 rounded border border-border bg-background px-2 py-0.5 text-[11px] text-foreground">
																<input
																	type="checkbox"
																	checked={row.target_tag_ids.includes(t.id)}
																	disabled={saving}
																	data-testid={`oidc-map-${idx}-tag-${t.id}`}
																	onchange={() => toggleRowTag(row.rowKey, t.id)}
																	class="size-3 rounded border border-input"
																/>
																<span>{t.name}</span>
															</label>
														{/each}
													</div>
												{/if}
											</div>
										</div>
									{/if}
								</div>
							{/each}
						</div>
					{/if}
				</div>
			</section>

			<div class="flex justify-end">
				<Button type="submit" size="sm" class="h-8" disabled={saving} data-testid="oidc-save-button">
					{#if saving}
						<Loader2 class="mr-1.5 size-3.5 animate-spin" aria-hidden="true" />
					{/if}
					<span>Save Configuration</span>
				</Button>
			</div>
		</form>
	{/if}
</div>
