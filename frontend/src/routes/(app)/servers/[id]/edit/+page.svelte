<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { onMount } from 'svelte';
	import { AlertCircle, ArrowLeft, Loader2 } from '@lucide/svelte';
	import * as Card from '$lib/components/ui/card';
	import { Button } from '$lib/components/ui/button';
	import {
		ApiError,
		getServer,
		updateServer,
		type AuthMethod,
		type ServerResponse,
		type UpdateServerInput
	} from '$lib/api/client';
	import { hasPermission } from '$lib/auth/permissions';

	const serverId = $derived(Number(page.params.id));
	const canUpdate = $derived(hasPermission(page.data.user, 'servers.update'));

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

	const authMethodChanged = $derived(authMethod !== originalAuthMethod);

	async function load() {
		loading = true;
		formError = null;
		try {
			const s = await getServer(serverId);
			server = s;
			name = s.name;
			hostname = s.hostname;
			port = s.port;
			username = s.username;
			authMethod = s.authMethod;
			originalAuthMethod = s.authMethod;
		} catch (e) {
			if (e instanceof ApiError && e.status === 401) {
				await goto('/login?reason=expired');
				return;
			}
			formError = e instanceof ApiError ? e.message : 'Failed to load server.';
		} finally {
			loading = false;
		}
	}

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
			}
		}

		if (authMethod === 'ssh_key' && privateKeyPEM.trim()) {
			if (privateKeyPEM.trim().length < 100) {
				errors.privateKeyPEM = 'Private key is too short to be a valid PEM key.';
			}
		}

		fieldErrors = errors;
		return Object.keys(errors).length === 0;
	}

	async function handleSubmit(event: SubmitEvent) {
		event.preventDefault();
		formError = null;

		if (!validate()) {
			return;
		}

		submitting = true;

		const patch: UpdateServerInput = {
			name: name.trim() !== server?.name ? name.trim() : undefined,
			hostname: hostname.trim() !== server?.hostname ? hostname.trim() : undefined,
			port: port !== server?.port ? port : undefined,
			username: username.trim() !== server?.username ? username.trim() : undefined,
			authMethod: authMethod !== server?.authMethod ? authMethod : undefined
		};

		if (authMethod === 'password' && password) {
			patch.credential = { password };
		} else if (authMethod === 'ssh_key' && privateKeyPEM.trim()) {
			patch.credential = {
				privateKeyPEM: privateKeyPEM.trim(),
				passphrase: passphrase || undefined
			};
		}

		try {
			await updateServer(serverId, patch);
			await goto(`/servers/${serverId}`);
		} catch (e) {
			if (e instanceof ApiError) {
				formError = e.message;
			} else {
				formError = 'Failed to update server.';
			}
		} finally {
			submitting = false;
		}
	}

	onMount(load);
</script>

<svelte:head>
	<title>Edit {server?.name ?? 'Server'} · Suar</title>
</svelte:head>

<div class="mx-auto max-w-2xl space-y-6">
	<div class="flex items-center gap-3">
		<Button variant="ghost" size="sm" onclick={() => goto(`/servers/${serverId}`)}>
			<ArrowLeft class="size-4" aria-hidden="true" />
			Back to server
		</Button>
	</div>

	<div>
		<h1 class="text-2xl font-semibold tracking-tight">Edit Server</h1>
		<p class="text-sm text-muted-foreground">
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

	{#if loading && !server}
		<Card.Root>
			<Card.Content class="flex items-center justify-center py-16">
				<div class="flex items-center gap-2 text-sm text-muted-foreground">
					<Loader2 class="size-5 animate-spin" aria-hidden="true" />
					<span>Loading server details...</span>
				</div>
			</Card.Content>
		</Card.Root>
	{:else if server}
		<form onsubmit={handleSubmit} novalidate aria-busy={submitting} class="space-y-6">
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
							type="text"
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
								type="text"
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
								type="number"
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
							type="text"
							bind:value={username}
							disabled={submitting}
							class="flex h-9 w-full rounded-md border border-input bg-transparent px-3 py-1 text-sm shadow-xs transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:opacity-50"
							aria-invalid={fieldErrors.username ? 'true' : undefined}
						/>
						{#if fieldErrors.username}
							<p class="text-xs text-destructive">{fieldErrors.username}</p>
						{/if}
					</div>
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
						<select
							id="edit-auth-method"
							bind:value={authMethod}
							disabled={submitting}
							class="flex h-9 w-full rounded-md border border-input bg-background px-3 py-1 text-sm shadow-xs transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:opacity-50"
						>
							<option value="ssh_key">SSH Private Key</option>
							<option value="password">Password</option>
						</select>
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
								type="password"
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
					{:else}
						<div class="space-y-4 rounded-md border bg-muted/20 p-4">
							<div class="space-y-2">
								<label for="edit-key" class="text-sm font-medium leading-none">
									{authMethodChanged ? 'New Private Key PEM (Required)' : 'New Private Key PEM (leave empty to keep current)'}
								</label>
								<textarea
									id="edit-key"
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
									type="password"
									bind:value={passphrase}
									placeholder="Passphrase"
									disabled={submitting}
									class="flex h-9 w-full rounded-md border border-input bg-background px-3 py-1 text-sm shadow-xs transition-colors placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:opacity-50"
								/>
							</div>
						</div>
					{/if}
				</Card.Content>
				<Card.Footer class="flex items-center justify-between border-t px-6 py-4">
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
	{/if}
</div>
