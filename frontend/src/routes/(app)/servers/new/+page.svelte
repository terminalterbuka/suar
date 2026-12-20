<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { onDestroy, onMount } from 'svelte';
	import {
		AlertCircle,
		ArrowDown,
		ArrowLeft,
		ArrowUp,
		CheckCircle2,
		Key,
		Loader2,
		Lock,
		Plus,
		ShieldCheck,
		X
	} from '@lucide/svelte';
	import * as Card from '$lib/components/ui/card';
	import { Button } from '$lib/components/ui/button';
	import { Select } from '$lib/components/ui/select';
	import {
		ApiError,
		createServer,
		listGroups,
		listServers,
		listTags,
		type AuthMethod,
		type CreateServerInput,
		type Group,
		type PowerMode,
		type ServerResponse,
		type Tag
	} from '$lib/api/client';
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

	let name = $state('');
	let hostname = $state('');
	let port = $state(22);
	let username = $state('');
	let authMethod = $state<AuthMethod>('ssh_key');

	let password = $state('');
	let privateKeyPEM = $state('');
	let passphrase = $state('');
	let selectedSSHKeyId = $state('');
	// Ordered jump-host chain (v1.7.0). Default is a single row so the
	// single-hop case stays as light as before; "+" adds up to 5 hops.
	const MAX_JUMP_HOPS = 5;
	let jumpHostIds = $state<string[]>(['']);
	let powerMode = $state<PowerMode>('auto');
	let selectedGroupIds = $state<number[]>([]);
	let selectedTagIds = $state<number[]>([]);
	let availableGroups = $state<Group[]>([]);
	let availableTags = $state<Tag[]>([]);
	let orgError = $state<string | null>(null);

	const canOrganize = $derived(hasPermission(page.data?.user, 'servers.organize'));
	let idleWattsInput = $state('');
	let maxWattsInput = $state('');

	let availableServers = $state<ServerResponse[]>([]);

	function hopOptions(rowIndex: number) {
		// A hop already chosen in another row cannot be picked twice.
		const taken = new Set(jumpHostIds.filter((v, i) => i !== rowIndex && v));
		return [
			{ value: '', label: 'Direct connection (no jump host)' },
			...availableServers
				.filter((s) => !s.jumpHostId && !taken.has(String(s.id)))
				.map((s) => ({
					value: String(s.id),
					label: `${s.name} (${s.hostname}:${s.port})`
				}))
		];
	}

	const canAddHop = $derived(
		jumpHostIds.length < MAX_JUMP_HOPS && jumpHostIds.every((v) => v !== '')
	);
	const selectedChain = $derived(jumpHostIds.filter((v) => v !== ''));
	const jumpPreview = $derived(
		['Suar', ...selectedChain.map((id) => availableServers.find((s) => String(s.id) === id)?.name ?? `#${id}`), 'Target'].join(
			' → '
		)
	);

	function addHop() {
		if (!canAddHop) return;
		jumpHostIds = [...jumpHostIds, ''];
	}
	function removeHop(index: number) {
		const next = jumpHostIds.filter((_, i) => i !== index);
		jumpHostIds = next.length > 0 ? next : [''];
	}
	function moveHop(index: number, delta: -1 | 1) {
		const target = index + delta;
		if (target < 0 || target >= jumpHostIds.length) return;
		const next = [...jumpHostIds];
		[next[index], next[target]] = [next[target], next[index]];
		jumpHostIds = next;
	}
	function toggleId(list: number[], id: number): number[] {
		return list.includes(id) ? list.filter((item) => item !== id) : [...list, id];
	}

	onMount(async () => {
		try {
			availableServers = await listServers();
		} catch {
			// Optional list: jump host remains direct-only if inventory cannot load.
		}
		if (canOrganize) {
			try {
				const [g, t] = await Promise.all([listGroups(), listTags()]);
				availableGroups = g;
				availableTags = t;
			} catch (e) {
				orgError = e instanceof ApiError ? e.message : 'Failed to load groups and tags.';
			}
		}
	});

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

	onDestroy(() => {
		vaultSeq++;
		vaultController?.abort();
	});

	let submitting = $state(false);
	let formError = $state<string | null>(null);
	let fieldErrors = $state<Record<string, string>>({});

	function validate(): boolean {
		const errors: Record<string, string> = {};

		if (!name.trim()) {
			errors.name = 'Server name is required.';
		} else if (name.trim().length > 128) {
			errors.name = 'Server name cannot exceed 128 characters.';
		}

		if (!hostname.trim()) {
			errors.hostname = 'Hostname or IP address is required.';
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

		// Credential validation if supplied
		if (authMethod === 'password') {
			if (password && password.length > 1024) {
				errors.password = 'Password cannot exceed 1024 characters.';
			}
		} else if (authMethod === 'ssh_key') {
			if (privateKeyPEM.trim()) {
				if (privateKeyPEM.trim().length < 100) {
					errors.privateKeyPEM = 'Private key is too short to be a valid PEM key.';
				} else if (privateKeyPEM.length > 32768) {
					errors.privateKeyPEM = 'Private key exceeds maximum allowed size (32 KiB).';
				}
				if (passphrase && passphrase.length > 1024) {
					errors.passphrase = 'Passphrase cannot exceed 1024 characters.';
				}
			}
		}

		fieldErrors = { ...errors, ...validatePowerForm(idleWattsInput, maxWattsInput) };
		return Object.keys(fieldErrors).length === 0;
	}

	async function handleSubmit(event: SubmitEvent) {
		event.preventDefault();
		formError = null;

		if (!validate()) {
			return;
		}

		submitting = true;

		const parsedIdle = parseOptionalWatts(idleWattsInput);
		const parsedMax = parseOptionalWatts(maxWattsInput);
		const payload: CreateServerInput = {
			name: name.trim(),
			hostname: hostname.trim(),
			port,
			username: username.trim(),
			authMethod,
			jumpHostId: selectedChain.length > 0 ? Number(selectedChain[0]) : null,
			jumpHostIds: selectedChain.map(Number),
			groupIds: selectedGroupIds,
			tagIds: selectedTagIds,
			powerMode,
			idleWatts: parsedIdle.value,
			maxWatts: parsedMax.value
		};

		if (authMethod === 'password' && password) {
			payload.credential = { password };
		} else if (authMethod === 'ssh_key' && privateKeyPEM.trim()) {
			payload.credential = {
				privateKeyPEM: privateKeyPEM.trim(),
				passphrase: passphrase || undefined
			};
		} else if (authMethod === 'vault_key' && selectedSSHKeyId) {
			payload.credential = { sshKeyId: Number(selectedSSHKeyId) };
		}

		try {
			const created = await createServer(payload);
			await goto(`/servers/${created.id}`);
		} catch (e) {
			if (e instanceof ApiError) {
				if (e.status === 401) {
					await goto('/login?reason=expired');
					return;
				}
				formError = e.message;
			} else {
				formError = 'Failed to register server. Please verify your connection.';
			}
		} finally {
			submitting = false;
		}
	}
</script>

<svelte:head>
	<title>Register Server · Suar</title>
</svelte:head>

<div class="w-full space-y-5">
	<div class="flex items-center gap-3">
		<Button variant="ghost" size="sm" onclick={() => goto('/servers')}>
			<ArrowLeft class="size-4" aria-hidden="true" />
			Back to servers
		</Button>
	</div>

	<div>
		<h1 class="text-2xl font-semibold tracking-tight">Register Server</h1>
		<p class="mt-0.5 text-sm text-muted-foreground">
			Add a remote Linux server to the management inventory.
		</p>
	</div>

	{#if formError}
		<div
			role="alert"
			class="rounded-md border border-destructive/30 bg-destructive/10 px-4 py-3 text-sm text-destructive"
		>
			{formError}
		</div>
	{/if}

	<div class="grid grid-cols-1 items-start gap-5 xl:grid-cols-12">
		<form onsubmit={handleSubmit} autocomplete="off" novalidate aria-busy={submitting} class="space-y-5 xl:col-span-8">
		<Card.Root>
			<Card.Header>
				<Card.Title>Server Information</Card.Title>
				<Card.Description>Core network identity and connection details</Card.Description>
			</Card.Header>
			<Card.Content class="space-y-4">
				<div class="space-y-2">
					<label for="server-name" class="text-sm font-medium leading-none">
						Server Name <span class="text-destructive">*</span>
					</label>
					<input
						id="server-name"
						name="suar_server_name"
						type="text"
						autocomplete="off"
						bind:value={name}
						placeholder="e.g. web-production-01"
						disabled={submitting}
						class="flex h-9 w-full rounded-md border border-input bg-transparent px-3 py-1 text-sm shadow-xs transition-colors placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:opacity-50"
						aria-invalid={fieldErrors.name ? 'true' : undefined}
					/>
					{#if fieldErrors.name}
						<p class="text-xs text-destructive">{fieldErrors.name}</p>
					{/if}
				</div>

				<div class="grid grid-cols-1 gap-4 sm:grid-cols-3">
					<div class="space-y-2 sm:col-span-2">
						<label for="server-hostname" class="text-sm font-medium leading-none">
							Hostname or IP <span class="text-destructive">*</span>
						</label>
						<input
							id="server-hostname"
							name="suar_server_host"
							type="text"
							autocomplete="off"
							autocapitalize="none"
							spellcheck={false}
							bind:value={hostname}
							placeholder="192.168.1.50 or srv.internal"
							disabled={submitting}
							class="flex h-9 w-full rounded-md border border-input bg-transparent px-3 py-1 text-sm shadow-xs transition-colors placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:opacity-50"
							aria-invalid={fieldErrors.hostname ? 'true' : undefined}
						/>
						{#if fieldErrors.hostname}
							<p class="text-xs text-destructive">{fieldErrors.hostname}</p>
						{/if}
					</div>

					<div class="space-y-2">
						<label for="server-port" class="text-sm font-medium leading-none">
							Port <span class="text-destructive">*</span>
						</label>
						<input
							id="server-port"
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
					<label for="server-username" class="text-sm font-medium leading-none">
						SSH Username <span class="text-destructive">*</span>
					</label>
					<input
						id="server-username"
						name="suar_ssh_user"
						type="text"
						autocomplete="off"
						autocapitalize="none"
						spellcheck={false}
						bind:value={username}
						placeholder="root, ubuntu, deploy"
						disabled={submitting}
						class="flex h-9 w-full rounded-md border border-input bg-transparent px-3 py-1 text-sm shadow-xs transition-colors placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:opacity-50"
						aria-invalid={fieldErrors.username ? 'true' : undefined}
					/>
					{#if fieldErrors.username}
						<p class="text-xs text-destructive">{fieldErrors.username}</p>
					{/if}
				</div>

				<div class="space-y-2">
					<div class="flex items-center justify-between gap-2">
						<label for="server-jump-host-0" class="text-sm font-medium leading-none">
							Jump Host (Bastion)
							<span class="text-xs font-normal text-muted-foreground">
								(optional{jumpHostIds.length > 1 ? `, ${jumpHostIds.length} hops` : ', 1-hop'})
							</span>
						</label>
						<Button
							type="button"
							variant="outline"
							size="sm"
							onclick={addHop}
							disabled={!canAddHop || submitting}
							aria-label="Add jump hop"
							title={canAddHop
								? 'Add another jump hop'
								: `Pick the last hop first (max ${MAX_JUMP_HOPS})`}
							data-testid="add-jump-hop"
						>
							<Plus class="size-3.5" aria-hidden="true" />
							Add hop
						</Button>
					</div>
					{#each jumpHostIds as _, index (index)}
						<div class="space-y-1">
							{#if jumpHostIds.length > 1}
								<div class="flex items-center justify-between gap-2">
									<span class="text-xs font-medium text-muted-foreground">Hop {index + 1}</span>
									<div class="flex items-center gap-1">
										<Button
											type="button"
											variant="ghost"
											size="sm"
											onclick={() => moveHop(index, -1)}
											disabled={index === 0 || submitting}
											aria-label="Move hop up"
										>
											<ArrowUp class="size-3.5" aria-hidden="true" />
										</Button>
										<Button
											type="button"
											variant="ghost"
											size="sm"
											onclick={() => moveHop(index, 1)}
											disabled={index === jumpHostIds.length - 1 || submitting}
											aria-label="Move hop down"
										>
											<ArrowDown class="size-3.5" aria-hidden="true" />
										</Button>
										<Button
											type="button"
											variant="ghost"
											size="sm"
											onclick={() => removeHop(index)}
											disabled={submitting}
											aria-label="Remove hop"
										>
											<X class="size-3.5" aria-hidden="true" />
										</Button>
									</div>
								</div>
							{/if}
							<Select
								id={`server-jump-host-${index}`}
								size="md"
								wrapperClass="w-full"
								options={hopOptions(index)}
								value={jumpHostIds[index]}
								onchange={(v: string) => {
									const next = [...jumpHostIds];
									next[index] = v;
									jumpHostIds = next;
								}}
								disabled={submitting}
							/>
						</div>
					{/each}
					{#if selectedChain.length > 1}
						<p class="text-xs text-muted-foreground" data-testid="jump-chain-preview">
							{jumpPreview}
						</p>
					{/if}
					<p class="text-xs text-muted-foreground">
						Route SSH, SFTP, and monitoring through up to {MAX_JUMP_HOPS} existing trusted servers,
						in order.
					</p>
				</div>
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
					<label for="power-mode" class="text-sm font-medium leading-none">
						Power Source Mode
					</label>
					<Select
						id="power-mode"
						size="md"
						wrapperClass="w-full"
						options={POWER_MODE_OPTIONS}
						bind:value={powerMode}
						disabled={submitting}
					/>
				</div>

				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
					<div class="space-y-2">
						<label for="idle-watts" class="text-sm font-medium leading-none">
							Idle Watts <span class="text-xs font-normal text-muted-foreground">(optional)</span>
						</label>
						<input
							id="idle-watts"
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
						<label for="max-watts" class="text-sm font-medium leading-none">
							Max / Rated TDP Watts <span class="text-xs font-normal text-muted-foreground">(optional)</span>
						</label>
						<input
							id="max-watts"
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
					Select the authentication method. Credentials can be provided now or configured later.
				</Card.Description>
			</Card.Header>
			<Card.Content class="space-y-4">
				<div class="space-y-2">
					<label for="auth-method" class="text-sm font-medium leading-none">
						Authentication Method <span class="text-destructive">*</span>
					</label>
					<Select
						id="auth-method"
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
				</div>

				{#if authMethod === 'password'}
					<div class="space-y-2 rounded-md border bg-muted/20 p-4">
						<label for="password-input" class="text-sm font-medium leading-none">
							Password <span class="text-xs font-normal text-muted-foreground">(optional for registration)</span>
						</label>
						<input
							id="password-input"
							name="suar_ssh_secret"
							type="password"
							autocomplete="new-password"
							bind:value={password}
							placeholder="Enter server password"
							disabled={submitting}
							class="flex h-9 w-full rounded-md border border-input bg-background px-3 py-1 text-sm shadow-xs transition-colors placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:opacity-50"
							aria-invalid={fieldErrors.password ? 'true' : undefined}
						/>
						{#if fieldErrors.password}
							<p class="text-xs text-destructive">{fieldErrors.password}</p>
						{/if}
						<p class="text-xs text-muted-foreground">
							Credentials are encrypted with AES-256-GCM before storage and never returned in plaintext.
						</p>
					</div>
				{:else if authMethod === 'vault_key'}
					<div class="space-y-3 rounded-md border bg-muted/20 p-4">
						<div class="flex items-center justify-between gap-2">
							<label for="vault-key-select" class="text-sm font-medium leading-none">
								Vault SSH Key <span class="text-xs font-normal text-muted-foreground">(optional for registration)</span>
							</label>
							{#if canReadSSHKeys}
								<a href="/ssh-keys" class="text-xs font-medium text-primary hover:underline">
									Manage Vault
								</a>
							{/if}
						</div>

						{#if !canReadSSHKeys}
							<p class="text-xs text-muted-foreground">
								You do not have permission to browse the SSH Key Vault. Ask an administrator to attach a vault key.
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
								<div class="flex items-center gap-2">
									<AlertCircle class="size-3.5 shrink-0" aria-hidden="true" />
									<span>{vaultKeysError}</span>
								</div>
								<Button type="button" size="xs" variant="outline" onclick={loadVaultKeys}>
									Retry
								</Button>
							</div>
						{:else if vaultKeys.length === 0}
							<p class="text-xs text-muted-foreground">
								No keys in the SSH Key Vault yet.
								<a href="/ssh-keys" class="font-medium text-primary hover:underline">
									Generate or import one in SSH Keys
								</a>
								and return here to attach it.
							</p>
						{:else}
							<Select
								id="vault-key-select"
								size="md"
								wrapperClass="w-full"
								placeholder="Select an SSH key from vault…"
								options={vaultKeyOptions}
								bind:value={selectedSSHKeyId}
								disabled={submitting}
							/>
							<p class="text-xs text-muted-foreground">
								Central vault keys can be shared and rotated across multiple servers from one place.
							</p>
						{/if}
					</div>
				{:else}
					<div class="space-y-4 rounded-md border bg-muted/20 p-4">
						<div class="space-y-2">
							<label for="key-input" class="text-sm font-medium leading-none">
								Private Key PEM <span class="text-xs font-normal text-muted-foreground">(optional for registration)</span>
							</label>
							<textarea
								id="key-input"
								name="suar_ssh_private_key"
								autocomplete="off"
								spellcheck={false}
								bind:value={privateKeyPEM}
								rows={5}
								placeholder="-----BEGIN OPENSSH PRIVATE KEY-----&#10;...&#10;-----END OPENSSH PRIVATE KEY-----"
								disabled={submitting}
								class="flex min-h-[120px] w-full rounded-md border border-input bg-background px-3 py-2 font-mono text-xs shadow-xs transition-colors placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:opacity-50"
								aria-invalid={fieldErrors.privateKeyPEM ? 'true' : undefined}
							></textarea>
							{#if fieldErrors.privateKeyPEM}
								<p class="text-xs text-destructive">{fieldErrors.privateKeyPEM}</p>
							{/if}
						</div>

						<div class="space-y-2">
							<label for="passphrase-input" class="text-sm font-medium leading-none">
								Key Passphrase <span class="text-xs font-normal text-muted-foreground">(if key is encrypted)</span>
							</label>
							<input
								id="passphrase-input"
								name="suar_ssh_key_passphrase"
								type="password"
								autocomplete="new-password"
								bind:value={passphrase}
								placeholder="Optional passphrase"
								disabled={submitting}
								class="flex h-9 w-full rounded-md border border-input bg-background px-3 py-1 text-sm shadow-xs transition-colors placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:opacity-50"
								aria-invalid={fieldErrors.passphrase ? 'true' : undefined}
							/>
							{#if fieldErrors.passphrase}
								<p class="text-xs text-destructive">{fieldErrors.passphrase}</p>
							{/if}
						</div>
					</div>
				{/if}
				{#if orgError}
					<div
						role="alert"
						class="rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
					>
						{orgError}
					</div>
				{/if}
				{#if canOrganize && (availableGroups.length > 0 || availableTags.length > 0)}
					<div
						class="space-y-2 border-t border-border pt-4"
						data-testid="server-create-groups-tags"
					>
						<div class="text-xs font-semibold text-foreground">Groups &amp; Tags</div>
						<div class="grid grid-cols-1 gap-4 rounded-md border border-border bg-muted/15 p-3 sm:grid-cols-2">
							<fieldset class="space-y-2">
								<legend class="text-xs font-medium text-muted-foreground">Groups</legend>
								{#if availableGroups.length === 0}
									<p class="text-xs text-muted-foreground">No groups defined.</p>
								{:else}
									<div class="max-h-48 space-y-1.5 overflow-y-auto pr-1">
										{#each availableGroups as group (group.id)}
											<label class="flex items-center gap-2 text-xs text-foreground">
												<input
													type="checkbox"
													autocomplete="off"
													checked={selectedGroupIds.includes(group.id)}
													onchange={() => (selectedGroupIds = toggleId(selectedGroupIds, group.id))}
													disabled={submitting}
													class="size-3.5 rounded border-input"
												/>
												<span>{group.name}</span>
											</label>
										{/each}
									</div>
								{/if}
							</fieldset>
							<fieldset class="space-y-2">
								<legend class="text-xs font-medium text-muted-foreground">Tags</legend>
								{#if availableTags.length === 0}
									<p class="text-xs text-muted-foreground">No tags defined.</p>
								{:else}
									<div class="max-h-48 space-y-1.5 overflow-y-auto pr-1">
										{#each availableTags as tag (tag.id)}
											<label class="flex items-center gap-2 text-xs text-foreground">
												<input
													type="checkbox"
													autocomplete="off"
													checked={selectedTagIds.includes(tag.id)}
													onchange={() => (selectedTagIds = toggleId(selectedTagIds, tag.id))}
													disabled={submitting}
													class="size-3.5 rounded border-input"
												/>
												<span>{tag.name}</span>
											</label>
										{/each}
									</div>
								{/if}
							</fieldset>
						</div>
					</div>
				{/if}
			</Card.Content>
			<Card.Footer class="flex items-center justify-between border-t border-border px-6 py-4">
				<Button type="button" variant="outline" size="sm" onclick={() => goto('/servers')} disabled={submitting}>
					Cancel
				</Button>
				<Button type="submit" size="sm" disabled={submitting}>
					{#if submitting}
						<Loader2 class="size-4 animate-spin" aria-hidden="true" />
						<span>Registering...</span>
					{:else}
						<span>Register Server</span>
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
					<Card.Description>How Suar protects server access and credentials</Card.Description>
				</Card.Header>
				<Card.Content class="space-y-4 text-xs text-muted-foreground">
					<div class="flex items-start gap-2.5">
						<Lock class="mt-0.5 size-4 shrink-0 text-foreground/80" aria-hidden="true" />
						<div>
							<p class="font-medium text-foreground">AES-256-GCM &amp; Central Key Vault</p>
							<p class="mt-0.5">
								Passwords, private keys, and central SSH key vault credentials are encrypted at rest and never returned in API responses.
							</p>
						</div>
					</div>
					<div class="flex items-start gap-2.5">
						<ShieldCheck class="mt-0.5 size-4 shrink-0 text-foreground/80" aria-hidden="true" />
						<div>
							<p class="font-medium text-foreground">Strict Host-Key Verification</p>
							<p class="mt-0.5">
								Suar blocks authenticated SSH sessions until you scan and approve the server's SHA-256 host key fingerprint.
							</p>
						</div>
					</div>
					<div class="flex items-start gap-2.5">
						<Key class="mt-0.5 size-4 shrink-0 text-foreground/80" aria-hidden="true" />
						<div>
							<p class="font-medium text-foreground">Least-Privilege SSH User</p>
							<p class="mt-0.5">
								Prefer a dedicated non-root user with key-based authentication and scoped sudo permissions where required.
							</p>
						</div>
					</div>
					<div class="rounded-md border border-border bg-muted/20 p-3">
						<p class="font-medium text-foreground">Next steps after saving</p>
						<ul class="mt-1.5 space-y-1">
							<li class="flex items-center gap-1.5">
								<CheckCircle2 class="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
								<span>Scan and trust the server SSH host key</span>
							</li>
							<li class="flex items-center gap-1.5">
								<CheckCircle2 class="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
								<span>Run a connection test to detect OS &amp; tools</span>
							</li>
							<li class="flex items-center gap-1.5">
								<CheckCircle2 class="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
								<span>Assign groups and tags for fleet filtering</span>
							</li>
						</ul>
					</div>
				</Card.Content>
			</Card.Root>
		</aside>
	</div>
</div>
