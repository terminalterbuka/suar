<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { onDestroy } from 'svelte';
	import { AlertCircle, ArrowLeft, CheckCircle2, Key, Loader2, Lock, ShieldCheck } from '@lucide/svelte';
	import * as Card from '$lib/components/ui/card';
	import { Button } from '$lib/components/ui/button';
	import { Select } from '$lib/components/ui/select';
	import JumpHostChainEditor from '$lib/components/servers/JumpHostChainEditor.svelte';
	import ServerGroupsTagsField from '$lib/components/servers/ServerGroupsTagsField.svelte';
	import {
		ApiError,
		getServer,
		getServerOverview,
		listGroups,
		listServers,
		listTags,
		replaceServerGroups,
		replaceServerTags,
		updateServer,
		type AuthMethod,
		type Group,
		type PowerMode,
		type ServerResponse,
		type Tag,
		type UpdateServerInput
	} from '$lib/api/client';
	import { isSoloAdminLockoutError } from '$lib/api/approvals';
	import {
		POWER_MODE_OPTIONS,
		parseOptionalWatts,
		validatePowerForm
	} from '$lib/servers/power-form';
	import { hasPermission } from '$lib/auth/permissions';
	import {
		formatSSHKeyApiError,
		formatSSHKeyType,
		listSSHKeys,
		shortSSHKeyFingerprint
	} from '$lib/ssh-keys/client';
	import type { SSHKey } from '$lib/ssh-keys/types';

	const serverId = $derived(Number(page.params.id));
	const currentUser = $derived(page.data?.user ?? null);
	const canUpdate = $derived(hasPermission(currentUser, 'servers.update'));
	const canOrganize = $derived(hasPermission(currentUser, 'servers.organize'));
	const isAdmin = $derived(currentUser?.role === 'admin');

	let server = $state<ServerResponse | null>(null);
	let loading = $state(true);
	let submitting = $state(false);
	let formError = $state<string | null>(null);
	let fieldErrors = $state<Record<string, string>>({});

	let name = $state('');
	let hostname = $state('');
	let port = $state(22);
	let username = $state('');
	let authMethod = $state<AuthMethod>('ssh_key');

	let originalAuthMethod = $state<AuthMethod>('ssh_key');

	// Optional credential update
	let password = $state('');
	let privateKeyPEM = $state('');
	let passphrase = $state('');
	let selectedSSHKeyId = $state('');
	let originalSSHKeyId = $state<number | null>(null);
	let jumpHostIds = $state<string[]>(['']);
	let originalJumpHostIds = $state<number[]>([]);
	let powerMode = $state<PowerMode>('auto');
	let hiddenFromFleet = $state(false);
	let originalHiddenFromFleet = $state(false);
	let jitApprovalRequired = $state(false);
	let originalJitApprovalRequired = $state(false);
	let jitMaxDurationMinutes = $state(60);
	let originalJitMaxDurationMinutes = $state(60);
	let jitEnforceForAdmins = $state(false);
	let originalJitEnforceForAdmins = $state(false);
	let originalPowerMode = $state<PowerMode>('auto');
	let idleWattsInput = $state('');
	let originalIdleWatts = $state<number | null>(null);
	let maxWattsInput = $state('');
	let originalMaxWatts = $state<number | null>(null);
	let availableServers = $state<ServerResponse[]>([]);
	let availableGroups = $state<Group[]>([]);
	let availableTags = $state<Tag[]>([]);
	let selectedGroupIds = $state<number[]>([]);
	let originalGroupIds = $state<number[]>([]);
	let selectedTagIds = $state<number[]>([]);
	let originalTagIds = $state<number[]>([]);
	let orgError = $state<string | null>(null);

	const canReadSSHKeys = $derived(hasPermission(page.data?.user, 'ssh_keys.read'));
	let vaultKeys = $state<SSHKey[]>([]);
	let vaultKeysLoaded = $state(false);
	let loadingVaultKeys = $state(false);
	let vaultKeysError = $state<string | null>(null);
	let vaultController: AbortController | null = null;
	let vaultSeq = 0;

	const vaultKeyOptions = $derived(
		vaultKeys.map((k) => ({
			value: String(k.id),
			label: `${k.name} (${formatSSHKeyType(k.keyType)} · ${shortSSHKeyFingerprint(k.fingerprintSha256)})`
		}))
	);

	async function loadVaultKeys() {
		if (!canReadSSHKeys) return;
		const seq = ++vaultSeq;
		vaultController?.abort();
		const controller = new AbortController();
		vaultController = controller;
		loadingVaultKeys = true;
		vaultKeysError = null;
		try {
			const res = await listSSHKeys(undefined, { signal: controller.signal });
			if (seq !== vaultSeq) return;
			vaultKeys = res;
			vaultKeysLoaded = true;
		} catch (e) {
			if (seq !== vaultSeq) return;
			if (e instanceof ApiError && e.code === 'aborted') return;
			vaultKeysError = formatSSHKeyApiError(e, 'Failed to load SSH key vault.');
		} finally {
			if (seq === vaultSeq) loadingVaultKeys = false;
		}
	}

	$effect(() => {
		if (authMethod === 'vault_key' && canReadSSHKeys && !vaultKeysLoaded && !loadingVaultKeys) {
			void loadVaultKeys();
		}
	});

	let loadSeq = 0;
	let loadController: AbortController | null = null;
	let destroyed = false;

	onDestroy(() => {
		destroyed = true;
		loadSeq++;
		loadController?.abort();
		vaultSeq++;
		vaultController?.abort();
	});

	const authMethodChanged = $derived(authMethod !== originalAuthMethod);

	function resetFormForServerSwitch(): void {
		server = null;
		formError = null;
		fieldErrors = {};
		orgError = null;
		name = '';
		hostname = '';
		port = 22;
		username = '';
		authMethod = 'ssh_key';
		originalAuthMethod = 'ssh_key';
		password = '';
		privateKeyPEM = '';
		passphrase = '';
		selectedSSHKeyId = '';
		originalSSHKeyId = null;
		jumpHostIds = [''];
		originalJumpHostIds = [];
		powerMode = 'auto';
		originalPowerMode = 'auto';
		hiddenFromFleet = false;
		originalHiddenFromFleet = false;
		jitApprovalRequired = false;
		originalJitApprovalRequired = false;
		jitMaxDurationMinutes = 60;
		originalJitMaxDurationMinutes = 60;
		jitEnforceForAdmins = false;
		originalJitEnforceForAdmins = false;
		idleWattsInput = '';
		originalIdleWatts = null;
		maxWattsInput = '';
		originalMaxWatts = null;
		selectedGroupIds = [];
		originalGroupIds = [];
		selectedTagIds = [];
		originalTagIds = [];
	}

	async function loadForServer(targetServerId: number, signal: AbortSignal) {
		const seq = ++loadSeq;
		loading = true;
		formError = null;
		try {
			const [s, allServers, overview] = await Promise.all([
				getServer(targetServerId, fetch, { signal }),
				listServers(fetch, { signal }).catch(() => [] as ServerResponse[]),
				getServerOverview(targetServerId, fetch, { signal }).catch(() => null)
			]);
			if (signal.aborted || destroyed || seq !== loadSeq || targetServerId !== serverId) return;
			server = s;
			availableServers = allServers;
			if (overview) {
				const gIds = overview.groups.map((g) => g.id);
				const tIds = overview.tags.map((t) => t.id);
				selectedGroupIds = [...gIds];
				originalGroupIds = [...gIds];
				selectedTagIds = [...tIds];
				originalTagIds = [...tIds];
				if (!canOrganize) {
					availableGroups = overview.groups.map((g) => ({
						...g,
						description: null,
						serverCount: 0,
						createdAt: '',
						updatedAt: ''
					}));
					availableTags = overview.tags.map((t) => ({
						...t,
						serverCount: 0,
						createdAt: ''
					}));
				}
			}
			if (canOrganize) {
				try {
					const [g, t] = await Promise.all([
						listGroups(fetch, { signal }),
						listTags(fetch, { signal })
					]);
					if (signal.aborted || destroyed || seq !== loadSeq || targetServerId !== serverId) return;
					availableGroups = g;
					availableTags = t;
				} catch (e) {
					if (signal.aborted || (e instanceof ApiError && e.code === 'aborted')) return;
					orgError = e instanceof ApiError ? e.message : 'Failed to load groups and tags.';
				}
			}
			name = s.name;
			hostname = s.hostname;
			port = s.port;
			username = s.username;
			authMethod = s.authMethod;
			originalAuthMethod = s.authMethod;
			selectedSSHKeyId = s.sshKeyId ? String(s.sshKeyId) : '';
			originalSSHKeyId = s.sshKeyId ?? null;
			const initialChain =
				s.jumpHostIds && s.jumpHostIds.length > 0
					? s.jumpHostIds
					: s.jumpHostId
						? [s.jumpHostId]
						: [];
			jumpHostIds = initialChain.length > 0 ? initialChain.map(String) : [''];
			originalJumpHostIds = [...initialChain];
			powerMode = s.powerMode ?? 'auto';
			originalPowerMode = s.powerMode ?? 'auto';
			hiddenFromFleet = s.hiddenFromFleet ?? false;
			originalHiddenFromFleet = s.hiddenFromFleet ?? false;
			jitApprovalRequired = s.jit_approval_required ?? false;
			originalJitApprovalRequired = s.jit_approval_required ?? false;
			jitMaxDurationMinutes = s.jit_max_duration_minutes ?? 60;
			originalJitMaxDurationMinutes = s.jit_max_duration_minutes ?? 60;
			jitEnforceForAdmins = s.jit_enforce_for_admins ?? false;
			originalJitEnforceForAdmins = s.jit_enforce_for_admins ?? false;
			idleWattsInput = s.idleWatts != null ? String(s.idleWatts) : '';
			originalIdleWatts = s.idleWatts ?? null;
			maxWattsInput = s.maxWatts != null ? String(s.maxWatts) : '';
			originalMaxWatts = s.maxWatts ?? null;
		} catch (e) {
			if (signal.aborted || destroyed || seq !== loadSeq || targetServerId !== serverId) return;
			if (e instanceof ApiError && e.code === 'aborted') return;
			if (e instanceof ApiError && e.status === 401) {
				await goto('/login?reason=expired');
				return;
			}
			formError = e instanceof ApiError ? e.message : 'Failed to load server.';
		} finally {
			if (!signal.aborted && !destroyed && seq === loadSeq && targetServerId === serverId) {
				loading = false;
			}
		}
	}

	$effect(() => {
		const targetServerId = serverId;
		const allowUpdate = !currentUser || canUpdate;
		resetFormForServerSwitch();
		loadController?.abort();

		if (!allowUpdate) {
			loading = false;
			return;
		}
		if (!Number.isFinite(targetServerId) || targetServerId <= 0) {
			loading = false;
			formError = 'Invalid server ID.';
			return;
		}

		const controller = new AbortController();
		loadController = controller;
		void loadForServer(targetServerId, controller.signal);
		return () => {
			controller.abort();
		};
	});

	function validate(): boolean {
		const errors: Record<string, string> = {};

		if (!name.trim()) {
			errors.name = 'Server name is required.';
		} else if (name.trim().length > 128) {
			errors.name = 'Server name cannot exceed 128 characters.';
		}

		if (!hostname.trim()) {
			errors.hostname = 'Hostname or IP is required.';
		} else if (hostname.trim().length > 253) {
			errors.hostname = 'Hostname cannot exceed 253 characters.';
		}

		if (!port || port < 1 || port > 65535) {
			errors.port = 'Port must be between 1 and 65535.';
		}

		if (!username.trim()) {
			errors.username = 'Username is required.';
		} else if (username.trim().length > 64) {
			errors.username = 'Username cannot exceed 64 characters.';
		}

		// Enforce: changing auth_method requires new credentials!
		if (authMethodChanged) {
			if (authMethod === 'password' && !password) {
				errors.password = 'Changing authentication method to password requires entering a password.';
			} else if (authMethod === 'ssh_key' && !privateKeyPEM.trim()) {
				errors.privateKeyPEM = 'Changing authentication method to SSH key requires entering a private key.';
			} else if (authMethod === 'vault_key' && !selectedSSHKeyId) {
				errors.sshKeyId = 'Changing authentication method to SSH Key Vault requires selecting a vault key.';
			}
		}

		if (authMethod === 'ssh_key' && privateKeyPEM.trim()) {
			if (privateKeyPEM.trim().length < 100) {
				errors.privateKeyPEM = 'Private key is too short to be a valid PEM key.';
			}
		}

		if (
			isAdmin &&
			(jitApprovalRequired || jitEnforceForAdmins || Number(jitMaxDurationMinutes) !== originalJitMaxDurationMinutes)
		) {
			const dur = Number(jitMaxDurationMinutes);
			if (!Number.isInteger(dur) || dur < 5 || dur > 480) {
				errors.jitMaxDurationMinutes = 'Max JIT duration must be between 5 and 480 minutes.';
			}
		}

		fieldErrors = { ...errors, ...validatePowerForm(idleWattsInput, maxWattsInput) };
		return Object.keys(fieldErrors).length === 0;
	}

	async function handleSubmit(event: SubmitEvent) {
		event.preventDefault();
		formError = null;
		const submitServerId = serverId;
		if (!server || server.id !== submitServerId) return;

		if (!validate()) {
			return;
		}

		submitting = true;

		const nextChain = jumpHostIds.filter((v) => v !== '').map(Number);
		const chainChanged =
			nextChain.length !== originalJumpHostIds.length ||
			nextChain.some((id, i) => id !== originalJumpHostIds[i]);
		const nextIdleWatts = parseOptionalWatts(idleWattsInput).value;
		const nextMaxWatts = parseOptionalWatts(maxWattsInput).value;
		const patch: UpdateServerInput = {
			name: name.trim() !== server?.name ? name.trim() : undefined,
			hostname: hostname.trim() !== server?.hostname ? hostname.trim() : undefined,
			port: port !== server?.port ? port : undefined,
			username: username.trim() !== server?.username ? username.trim() : undefined,
			authMethod: authMethod !== server?.authMethod ? authMethod : undefined,
			jumpHostIds: chainChanged ? nextChain : undefined,
			powerMode: powerMode !== originalPowerMode ? powerMode : undefined,
			hiddenFromFleet: hiddenFromFleet !== originalHiddenFromFleet ? hiddenFromFleet : undefined,
			...(isAdmin
				? {
						jit_approval_required:
							jitApprovalRequired !== originalJitApprovalRequired ? jitApprovalRequired : undefined,
						jit_max_duration_minutes:
							Number(jitMaxDurationMinutes) !== originalJitMaxDurationMinutes
								? Number(jitMaxDurationMinutes)
								: undefined,
						jit_enforce_for_admins:
							jitEnforceForAdmins !== originalJitEnforceForAdmins ? jitEnforceForAdmins : undefined
					}
				: {}),
			idleWatts: nextIdleWatts !== originalIdleWatts ? nextIdleWatts : undefined,
			maxWatts: nextMaxWatts !== originalMaxWatts ? nextMaxWatts : undefined
		};

		if (authMethod === 'password' && password) {
			patch.credential = { password };
		} else if (authMethod === 'ssh_key' && privateKeyPEM.trim()) {
			patch.credential = {
				privateKeyPEM: privateKeyPEM.trim(),
				passphrase: passphrase || undefined
			};
		} else if (
			authMethod === 'vault_key' &&
			selectedSSHKeyId &&
			(authMethodChanged || Number(selectedSSHKeyId) !== originalSSHKeyId)
		) {
			patch.credential = { sshKeyId: Number(selectedSSHKeyId) };
		}

		const sameSet = (a: number[], b: number[]) =>
			a.length === b.length && a.every((id) => b.includes(id));

		try {
			await updateServer(submitServerId, patch);
			if (submitServerId !== serverId || destroyed) return;
			if (canOrganize) {
				const tasks: Promise<unknown>[] = [];
				if (!sameSet(selectedGroupIds, originalGroupIds)) {
					tasks.push(replaceServerGroups(submitServerId, selectedGroupIds));
				}
				if (!sameSet(selectedTagIds, originalTagIds)) {
					tasks.push(replaceServerTags(submitServerId, selectedTagIds));
				}
				if (tasks.length > 0) {
					await Promise.all(tasks);
				}
			}
			if (submitServerId !== serverId || destroyed) return;
			await goto(`/servers/${submitServerId}`);
		} catch (e) {
			if (submitServerId !== serverId || destroyed) return;
			if (isSoloAdminLockoutError(e)) {
				formError =
					'Cannot enable "Enforce for Admins": at least 2 active administrators are required to prevent lockout.';
			} else if (e instanceof ApiError) {
				formError = e.message;
			} else {
				formError = 'Failed to update server.';
			}
		} finally {
			if (submitServerId === serverId && !destroyed) {
				submitting = false;
			}
		}
	}
</script>

<svelte:head>
	<title>Edit {server?.name ?? 'Server'} · Suar</title>
</svelte:head>

<div class="w-full space-y-5">
	<div class="flex items-center gap-3">
		<Button variant="ghost" size="sm" onclick={() => goto(`/servers/${serverId}`)}>
			<ArrowLeft class="size-4" aria-hidden="true" />
			Back to server
		</Button>
	</div>

	<div>
		<h1 class="text-2xl font-semibold tracking-tight">Edit Server</h1>
		<p class="mt-0.5 text-sm text-muted-foreground">
			Modify network endpoints and credentials for {server?.name ?? 'server'}.
		</p>
	</div>

	{#if formError}
		<div
			role="alert"
			class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-4 py-3 text-sm text-destructive"
		>
			<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
			<span>{formError}</span>
		</div>
	{/if}

	{#if currentUser && !canUpdate}
		<div
			role="alert"
			data-testid="server-edit-access-denied"
			class="flex flex-col items-start gap-3 rounded-lg border border-border bg-card p-6 text-sm"
		>
			<div class="flex items-center gap-2 font-medium text-foreground">
				<AlertCircle class="size-4 text-destructive" aria-hidden="true" />
				<span>You do not have permission to edit servers.</span>
			</div>
			<Button variant="outline" size="sm" onclick={() => goto('/servers')}>
				Back to servers
			</Button>
		</div>
	{:else if loading && !server}
		<Card.Root>
			<Card.Content class="flex items-center justify-center py-16">
				<div class="flex items-center gap-2 text-sm text-muted-foreground">
					<Loader2 class="size-5 animate-spin" aria-hidden="true" />
					<span>Loading server details...</span>
				</div>
			</Card.Content>
		</Card.Root>
	{:else if server}
		<div class="grid grid-cols-1 items-start gap-5 xl:grid-cols-12">
			<form onsubmit={handleSubmit} autocomplete="off" novalidate aria-busy={submitting} class="space-y-5 xl:col-span-8">
			<Card.Root>
				<Card.Header>
					<Card.Title>Server Details</Card.Title>
					<Card.Description>Update connection coordinates and identity</Card.Description>
				</Card.Header>
				<Card.Content class="space-y-4">
					<div class="space-y-2">
						<label for="edit-name" class="text-sm font-medium leading-none">
							Server Name <span class="text-destructive">*</span>
						</label>
						<input
							id="edit-name"
							name="suar_server_name"
							type="text"
							autocomplete="off"
							bind:value={name}
							disabled={submitting}
							class="flex h-9 w-full rounded-md border border-input bg-transparent px-3 py-1 text-sm shadow-xs transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:opacity-50"
							aria-invalid={fieldErrors.name ? 'true' : undefined}
						/>
						{#if fieldErrors.name}
							<p class="text-xs text-destructive">{fieldErrors.name}</p>
						{/if}
					</div>

					<div class="grid grid-cols-1 gap-4 sm:grid-cols-3">
						<div class="space-y-2 sm:col-span-2">
							<label for="edit-hostname" class="text-sm font-medium leading-none">
								Hostname or IP <span class="text-destructive">*</span>
							</label>
							<input
								id="edit-hostname"
								name="suar_server_host"
								type="text"
								autocomplete="off"
								autocapitalize="none"
								spellcheck={false}
								bind:value={hostname}
								disabled={submitting}
								class="flex h-9 w-full rounded-md border border-input bg-transparent px-3 py-1 text-sm shadow-xs transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:opacity-50"
								aria-invalid={fieldErrors.hostname ? 'true' : undefined}
							/>
							{#if fieldErrors.hostname}
								<p class="text-xs text-destructive">{fieldErrors.hostname}</p>
							{/if}
						</div>

						<div class="space-y-2">
							<label for="edit-port" class="text-sm font-medium leading-none">
								Port <span class="text-destructive">*</span>
							</label>
							<input
								id="edit-port"
								name="suar_server_port"
								type="number"
								autocomplete="off"
								min="1"
								max="65535"
								bind:value={port}
								disabled={submitting}
								class="flex h-9 w-full rounded-md border border-input bg-transparent px-3 py-1 text-sm shadow-xs transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:opacity-50"
								aria-invalid={fieldErrors.port ? 'true' : undefined}
							/>
							{#if fieldErrors.port}
								<p class="text-xs text-destructive">{fieldErrors.port}</p>
							{/if}
						</div>
					</div>

					<div class="space-y-2">
						<label for="edit-username" class="text-sm font-medium leading-none">
							SSH Username <span class="text-destructive">*</span>
						</label>
						<input
							id="edit-username"
							name="suar_ssh_user"
							type="text"
							autocomplete="off"
							autocapitalize="none"
							spellcheck={false}
							bind:value={username}
							disabled={submitting}
							class="flex h-9 w-full rounded-md border border-input bg-transparent px-3 py-1 text-sm shadow-xs transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:opacity-50"
							aria-invalid={fieldErrors.username ? 'true' : undefined}
						/>
						{#if fieldErrors.username}
							<p class="text-xs text-destructive">{fieldErrors.username}</p>
						{/if}
					</div>

					<JumpHostChainEditor
						bind:value={jumpHostIds}
						servers={availableServers}
						excludeServerId={serverId}
						idPrefix="edit-jump-host"
						disabled={submitting}
					/>
					<label class="flex items-start gap-2.5 rounded-md border border-border px-3 py-2.5 text-sm">
						<input
							id="edit-hidden-from-fleet"
							type="checkbox"
							bind:checked={hiddenFromFleet}
							disabled={submitting}
							data-testid="edit-hidden-from-fleet-checkbox"
							class="mt-0.5 size-4 rounded border-input"
						/>
						<span class="space-y-0.5 leading-snug">
							<span class="block font-medium text-foreground">Hide from fleet</span>
							<span class="block text-xs text-muted-foreground">
								Hidden servers remain monitored and usable as jump hosts.
							</span>
						</span>
					</label>
					<ServerGroupsTagsField
						{availableGroups}
						{availableTags}
						bind:selectedGroupIds
						bind:selectedTagIds
						disabled={submitting}
						readonly={!canOrganize}
						error={orgError}
					/>
				</Card.Content>
			</Card.Root>

			<Card.Root>
				<Card.Header>
					<Card.Title>Power Monitoring</Card.Title>
					<Card.Description>
						Optional read-only wattage measurement and TDP estimation bounds
					</Card.Description>
				</Card.Header>
				<Card.Content class="space-y-4">
					<div class="space-y-2">
						<label for="edit-power-mode" class="text-sm font-medium leading-none">
							Power Source Mode
						</label>
						<Select
							id="edit-power-mode"
							size="md"
							wrapperClass="w-full"
							options={POWER_MODE_OPTIONS}
							bind:value={powerMode}
							disabled={submitting}
						/>
					</div>

					<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
						<div class="space-y-2">
							<label for="edit-idle-watts" class="text-sm font-medium leading-none">
								Idle Watts <span class="text-xs font-normal text-muted-foreground">(optional)</span>
							</label>
							<input
								id="edit-idle-watts"
								type="number"
								min="0"
								step="any"
								bind:value={idleWattsInput}
								placeholder="e.g. 35"
								disabled={submitting}
								class="flex h-9 w-full rounded-md border border-input bg-transparent px-3 py-1 text-sm shadow-xs transition-colors placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:opacity-50"
								aria-invalid={fieldErrors.idleWatts ? 'true' : undefined}
							/>
							{#if fieldErrors.idleWatts}
								<p class="text-xs text-destructive">{fieldErrors.idleWatts}</p>
							{/if}
						</div>

						<div class="space-y-2">
							<label for="edit-max-watts" class="text-sm font-medium leading-none">
								Max / Rated TDP Watts <span class="text-xs font-normal text-muted-foreground">(optional)</span>
							</label>
							<input
								id="edit-max-watts"
								type="number"
								min="0"
								step="any"
								bind:value={maxWattsInput}
								placeholder="e.g. 180"
								disabled={submitting}
								class="flex h-9 w-full rounded-md border border-input bg-transparent px-3 py-1 text-sm shadow-xs transition-colors placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:opacity-50"
								aria-invalid={fieldErrors.maxWatts ? 'true' : undefined}
							/>
							{#if fieldErrors.maxWatts}
								<p class="text-xs text-destructive">{fieldErrors.maxWatts}</p>
							{/if}
						</div>
					</div>
					<p class="text-xs text-muted-foreground">
						Idle and Max TDP values are used as a CPU-utilization fallback when no hardware power sensor (IPMI, UPS, hwmon, or RAPL) is available.
					</p>
				</Card.Content>
			</Card.Root>

			<Card.Root>
				<Card.Header>
					<Card.Title>Authentication & Credentials</Card.Title>
					<Card.Description>
						Change the authentication method or update credentials.
					</Card.Description>
				</Card.Header>
				<Card.Content class="space-y-4">
					<div class="space-y-2">
						<label for="edit-auth-method" class="text-sm font-medium leading-none">
							Authentication Method <span class="text-destructive">*</span>
						</label>
						<Select
							id="edit-auth-method"
							size="md"
							wrapperClass="w-full"
							options={[
								{ value: 'vault_key', label: 'SSH Key Vault' },
								{ value: 'ssh_key', label: 'SSH Private Key' },
								{ value: 'password', label: 'Password' }
							]}
							bind:value={authMethod}
							disabled={submitting}
						/>
						{#if authMethodChanged}
							<p class="text-xs text-amber-600 dark:text-amber-400 font-medium">
								Notice: Changing the authentication method requires supplying a new matching credential.
							</p>
						{/if}
					</div>

					{#if authMethod === 'password'}
						<div class="space-y-2 rounded-md border bg-muted/20 p-4">
							<label for="edit-password" class="text-sm font-medium leading-none">
								{authMethodChanged ? 'New Password (Required)' : 'New Password (leave empty to keep current)'}
							</label>
							<input
								id="edit-password"
								name="suar_ssh_secret"
								type="password"
								autocomplete="new-password"
								bind:value={password}
								placeholder="Enter password"
								disabled={submitting}
								class="flex h-9 w-full rounded-md border border-input bg-background px-3 py-1 text-sm shadow-xs transition-colors placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:opacity-50"
								aria-invalid={fieldErrors.password ? 'true' : undefined}
							/>
							{#if fieldErrors.password}
								<p class="text-xs text-destructive">{fieldErrors.password}</p>
							{/if}
						</div>
					{:else if authMethod === 'vault_key'}
						<div class="space-y-3 rounded-md border bg-muted/20 p-4">
							<div class="flex items-center justify-between gap-2">
								<label for="edit-vault-key" class="text-sm font-medium leading-none">
									{authMethodChanged ? 'Vault SSH Key (Required)' : 'Vault SSH Key'}
								</label>
								{#if canReadSSHKeys}
									<a href="/ssh-keys" class="text-xs font-medium text-primary hover:underline">
										Manage Vault
									</a>
								{/if}
							</div>

							{#if !canReadSSHKeys}
								<p class="text-xs text-muted-foreground">
									You do not have permission to browse the SSH Key Vault.
								</p>
							{:else if loadingVaultKeys}
								<div class="flex items-center gap-2 text-xs text-muted-foreground">
									<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
									<span>Loading vault keys…</span>
								</div>
							{:else if vaultKeysError}
								<div
									role="alert"
									class="flex items-center justify-between gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
								>
									<span>{vaultKeysError}</span>
									<Button type="button" size="xs" variant="outline" onclick={loadVaultKeys}>
										Retry
									</Button>
								</div>
							{:else if vaultKeys.length === 0}
								<p class="text-xs text-muted-foreground">
									No keys in the SSH Key Vault yet.
									<a href="/ssh-keys" class="font-medium text-primary hover:underline">
										Generate or import one in SSH Keys
									</a>.
								</p>
							{:else}
								<Select
									id="edit-vault-key"
									size="md"
									wrapperClass="w-full"
									placeholder="Select an SSH key from vault…"
									options={vaultKeyOptions}
									bind:value={selectedSSHKeyId}
									disabled={submitting}
								/>
							{/if}

							{#if fieldErrors.sshKeyId}
								<p class="text-xs text-destructive">{fieldErrors.sshKeyId}</p>
							{/if}
						</div>
					{:else}
						<div class="space-y-4 rounded-md border bg-muted/20 p-4">
							<div class="space-y-2">
								<label for="edit-key" class="text-sm font-medium leading-none">
									{authMethodChanged ? 'New Private Key PEM (Required)' : 'New Private Key PEM (leave empty to keep current)'}
								</label>
								<textarea
									id="edit-key"
									name="suar_ssh_private_key"
									autocomplete="off"
									spellcheck={false}
									bind:value={privateKeyPEM}
									rows={4}
									placeholder="-----BEGIN OPENSSH PRIVATE KEY-----&#10;...&#10;-----END OPENSSH PRIVATE KEY-----"
									disabled={submitting}
									class="flex min-h-[100px] w-full rounded-md border border-input bg-background px-3 py-2 font-mono text-xs shadow-xs transition-colors placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:opacity-50"
									aria-invalid={fieldErrors.privateKeyPEM ? 'true' : undefined}
								></textarea>
								{#if fieldErrors.privateKeyPEM}
									<p class="text-xs text-destructive">{fieldErrors.privateKeyPEM}</p>
								{/if}
							</div>

							<div class="space-y-2">
								<label for="edit-phrase" class="text-sm font-medium leading-none">
									Passphrase (if key is encrypted)
								</label>
								<input
									id="edit-phrase"
									name="suar_ssh_key_passphrase"
									type="password"
									autocomplete="new-password"
									bind:value={passphrase}
									placeholder="Passphrase"
									disabled={submitting}
									class="flex h-9 w-full rounded-md border border-input bg-background px-3 py-1 text-sm shadow-xs transition-colors placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:opacity-50"
								/>
							</div>
						</div>
					{/if}

					{#if isAdmin}
						<div class="space-y-3 rounded-md border border-border bg-muted/20 p-4" data-testid="server-jit-policy-section">
							<div class="space-y-0.5">
								<p class="text-sm font-medium text-foreground">Just-in-Time Access Policy</p>
								<p class="text-xs text-muted-foreground">
									Require time-bounded administrator approval before WebSSH, SFTP write, or runbook execution on this server.
								</p>
							</div>

							<label class="flex items-center gap-2 text-sm text-foreground">
								<input
									type="checkbox"
									bind:checked={jitApprovalRequired}
									disabled={submitting}
									data-testid="server-jit-required-toggle"
									class="size-4 rounded border border-input accent-primary"
								/>
								<span>Require JIT Approval</span>
							</label>

							<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
								<div class="space-y-1.5">
									<label for="edit-jit-max-duration" class="text-xs font-medium text-foreground">
										Max JIT Duration (minutes)
									</label>
									<input
										id="edit-jit-max-duration"
										type="number"
										min={5}
										max={480}
										bind:value={jitMaxDurationMinutes}
										disabled={submitting}
										data-testid="server-jit-max-duration"
										class="flex h-8 w-full rounded-md border border-input bg-background px-2.5 font-mono text-xs tabular-nums text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:opacity-50"
									/>
									{#if fieldErrors.jitMaxDurationMinutes}
										<p class="text-xs text-destructive">{fieldErrors.jitMaxDurationMinutes}</p>
									{/if}
								</div>

								<div class="space-y-1.5 pt-1">
									<label class="flex items-center gap-2 text-xs font-medium text-foreground">
										<input
											type="checkbox"
											bind:checked={jitEnforceForAdmins}
											disabled={submitting}
											data-testid="server-jit-enforce-admins-toggle"
											class="size-3.5 rounded border border-input accent-primary"
										/>
										<span>Enforce for Admins</span>
									</label>
									<p class="text-[11px] text-muted-foreground">
										Requires at least 2 active administrators to avoid locking out the instance.
									</p>
								</div>
							</div>
						</div>
					{/if}
				</Card.Content>
				<Card.Footer class="flex items-center justify-between border-t border-border px-6 py-4">
					<Button type="button" variant="outline" size="sm" onclick={() => goto(`/servers/${serverId}`)} disabled={submitting}>
						Cancel
					</Button>
					<Button type="submit" size="sm" disabled={submitting}>
						{#if submitting}
							<Loader2 class="size-4 animate-spin" aria-hidden="true" />
							<span>Saving...</span>
						{:else}
							<span>Save Changes</span>
						{/if}
					</Button>
				</Card.Footer>
			</Card.Root>
			</form>

			<aside class="space-y-4 xl:col-span-4">
				<Card.Root>
					<Card.Header>
						<div class="flex items-center gap-2">
							<ShieldCheck class="size-5 text-muted-foreground" aria-hidden="true" />
							<Card.Title>SSH Security Posture</Card.Title>
						</div>
						<Card.Description>Guidance when updating endpoints or credentials</Card.Description>
					</Card.Header>
					<Card.Content class="space-y-4 text-xs text-muted-foreground">
						<div class="flex items-start gap-2.5">
							<Lock class="mt-0.5 size-4 shrink-0 text-foreground/80" aria-hidden="true" />
							<div>
								<p class="font-medium text-foreground">AES-256-GCM Vault Encryption</p>
								<p class="mt-0.5">
									Leave credential inputs blank to retain the existing encrypted secret, or provide a new secret to rotate it in-place.
								</p>
							</div>
						</div>
						<div class="flex items-start gap-2.5">
							<ShieldCheck class="mt-0.5 size-4 shrink-0 text-foreground/80" aria-hidden="true" />
							<div>
								<p class="font-medium text-foreground">Strict Host-Key Verification</p>
								<p class="mt-0.5">
									If you change the hostname or port, verify the new target's host key fingerprint before reconnecting.
								</p>
							</div>
						</div>
						<div class="flex items-start gap-2.5">
							<Key class="mt-0.5 size-4 shrink-0 text-foreground/80" aria-hidden="true" />
							<div>
								<p class="font-medium text-foreground">Least-Privilege SSH User</p>
								<p class="mt-0.5">
									Switching authentication methods requires providing a matching password, PEM private key, or vault key immediately.
								</p>
							</div>
						</div>
						<div class="rounded-md border border-border bg-muted/20 p-3">
							<p class="font-medium text-foreground">Next steps after saving</p>
							<ul class="mt-1.5 space-y-1">
								<li class="flex items-center gap-1.5">
									<CheckCircle2 class="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
									<span>Re-test connectivity from the server detail page</span>
								</li>
								<li class="flex items-center gap-1.5">
									<CheckCircle2 class="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
									<span>Confirm host key trust status if the host moved</span>
								</li>
							</ul>
						</div>
					</Card.Content>
				</Card.Root>
			</aside>
		</div>
	{/if}
</div>
