<script lang="ts" module>
	import type { SSHKey } from '$lib/ssh-keys/types';

	export type SSHKeyModalState =
		| { kind: 'create' }
		| { kind: 'edit'; key: SSHKey };
</script>

<script lang="ts">
	import { onDestroy } from 'svelte';
	import { AlertCircle, Check, CheckCircle2, Copy, KeyRound, Loader2, X } from '@lucide/svelte';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import {
		createSSHKey,
		formatSSHKeyApiError,
		formatSSHKeyType,
		generateSSHKey,
		updateSSHKey
	} from '$lib/ssh-keys/client';

	let {
		modal,
		onClose,
		onSaved
	}: {
		modal: SSHKeyModalState | null;
		onClose: () => void;
		onSaved: (key: SSHKey, action: 'created' | 'generated' | 'updated') => Promise<void> | void;
	} = $props();

	type CreateMode = 'generate' | 'import';

	let mode = $state<CreateMode>('generate');
	let name = $state('');
	let description = $state('');
	let privateKey = $state('');
	let passphrase = $state('');

	let busy = $state(false);
	let errorMsg = $state<string | null>(null);
	let createdKey = $state<SSHKey | null>(null);
	let copied = $state(false);
	let copyTimer: ReturnType<typeof setTimeout> | null = null;

	function resetCopyTimer() {
		if (copyTimer !== null) {
			clearTimeout(copyTimer);
			copyTimer = null;
		}
	}

	$effect(() => {
		const active = modal;
		if (!active) return;
		errorMsg = null;
		busy = false;
		createdKey = null;
		copied = false;
		resetCopyTimer();
		mode = 'generate';
		if (active.kind === 'edit') {
			name = active.key.name;
			description = active.key.description ?? '';
		} else {
			name = '';
			description = '';
		}
		privateKey = '';
		passphrase = '';
	});

	onDestroy(resetCopyTimer);

	const title = $derived.by(() => {
		if (!modal) return '';
		if (createdKey) return 'SSH Key Ready';
		return modal.kind === 'edit' ? 'Edit SSH Key' : 'Add SSH Key';
	});

	async function copyPublicKey() {
		if (!createdKey || typeof navigator === 'undefined' || !navigator.clipboard?.writeText) return;
		try {
			await navigator.clipboard.writeText(createdKey.publicKey);
			copied = true;
			resetCopyTimer();
			copyTimer = setTimeout(() => {
				copied = false;
				copyTimer = null;
			}, 2000);
		} catch {
			// Ignore clipboard permission denials in restricted contexts.
		}
	}

	async function handleSubmit(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		if (!modal || busy) return;
		errorMsg = null;

		const cleanName = name.trim();
		if (!cleanName) {
			errorMsg = 'Key name is required.';
			return;
		}
		if (cleanName.length > 120) {
			errorMsg = 'Key name cannot exceed 120 characters.';
			return;
		}

		if (modal.kind === 'create' && mode === 'import' && !privateKey.trim()) {
			errorMsg = 'Private key PEM is required when importing an existing key.';
			return;
		}

		busy = true;
		try {
			if (modal.kind === 'edit') {
				const updated = await updateSSHKey(modal.key.id, {
					name: cleanName,
					description: description.trim()
				});
				await onSaved(updated, 'updated');
				onClose();
			} else if (mode === 'generate') {
				const result = await generateSSHKey({
					name: cleanName,
					description: description.trim() || undefined,
					passphrase: passphrase || undefined
				});
				createdKey = result;
				await onSaved(result, 'generated');
			} else {
				const result = await createSSHKey({
					name: cleanName,
					description: description.trim() || undefined,
					privateKey: privateKey.trim(),
					passphrase: passphrase || undefined
				});
				createdKey = result;
				await onSaved(result, 'created');
			}
		} catch (err) {
			errorMsg = formatSSHKeyApiError(err, 'Unable to save SSH key.');
		} finally {
			busy = false;
		}
	}

	const inputClass =
		'h-8 w-full rounded-md border border-input bg-background px-2.5 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-50';
</script>

<svelte:window
	onkeydown={(event) => {
		if (modal && event.key === 'Escape' && !busy) {
			onClose();
		}
	}}
/>

{#if modal}
	<div
		role="dialog"
		aria-modal="true"
		aria-labelledby="ssh-key-modal-title"
		class="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-xs dark:bg-black/70"
	>
		<Card.Root class="w-full max-w-lg gap-0 py-0 shadow-lg">
			<Card.Header class="flex flex-row items-start justify-between gap-4 border-b border-border px-5 py-4">
				<div class="min-w-0">
					<Card.Title id="ssh-key-modal-title" class="flex items-center gap-2 text-base">
						<KeyRound class="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
						<span>{title}</span>
					</Card.Title>
					<Card.Description class="mt-0.5 text-xs">
						{#if createdKey}
							Add this public key to <code class="font-mono">~/.ssh/authorized_keys</code> on target servers.
						{:else if modal.kind === 'edit'}
							Update the display name and description for this vault key.
						{:else}
							Generate a new Ed25519 key pair or import an existing private key into the central vault.
						{/if}
					</Card.Description>
				</div>
				<Button
					type="button"
					variant="ghost"
					size="icon-sm"
					onclick={onClose}
					disabled={busy}
					aria-label="Close"
				>
					<X class="size-4" aria-hidden="true" />
				</Button>
			</Card.Header>

			{#if createdKey}
				<Card.Content class="space-y-4 px-5 py-4">
					<div
						role="status"
						class="flex items-start gap-2.5 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-2.5 text-xs text-emerald-700 dark:text-emerald-300"
					>
						<CheckCircle2 class="mt-0.5 size-4 shrink-0" aria-hidden="true" />
						<div class="min-w-0 space-y-0.5">
							<p class="font-medium">
								{mode === 'generate' ? 'Ed25519 key pair generated' : 'SSH key imported'} for
								<span class="font-semibold">{createdKey.name}</span>
							</p>
							<p class="text-[11px] opacity-90">
								The private key is encrypted in the vault and will not be displayed again.
							</p>
						</div>
					</div>

					<div class="space-y-1.5">
						<div class="flex items-center justify-between gap-2">
							<span class="text-xs font-medium text-foreground">SHA-256 Fingerprint</span>
							<Badge variant="secondary" class="text-[10px]">
								{formatSSHKeyType(createdKey.keyType)}
							</Badge>
						</div>
						<div
							data-testid="ssh-key-created-fingerprint"
							class="rounded-md border border-border bg-surface-code px-3 py-2 font-mono text-xs break-all text-foreground select-all"
						>
							{createdKey.fingerprintSha256}
						</div>
					</div>

					<div class="space-y-1.5">
						<div class="flex items-center justify-between gap-2">
							<span class="text-xs font-medium text-foreground">OpenSSH Public Key</span>
							<Button
								type="button"
								variant="outline"
								size="xs"
								class="h-7 px-2.5 text-xs"
								onclick={copyPublicKey}
							>
								{#if copied}
									<Check class="size-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
									<span>Copied!</span>
								{:else}
									<Copy class="size-3.5" aria-hidden="true" />
									<span>Copy Public Key</span>
								{/if}
							</Button>
						</div>
						<pre
							data-testid="ssh-key-created-pubkey"
							class="max-h-36 overflow-auto rounded-md border border-border bg-surface-code p-3 font-mono text-xs break-all whitespace-pre-wrap text-foreground select-all"
						>{createdKey.publicKey}</pre>
					</div>
				</Card.Content>

				<Card.Footer class="flex items-center justify-end gap-2 border-t border-border px-5 py-3">
					<Button type="button" size="sm" onclick={onClose}>Done</Button>
				</Card.Footer>
			{:else}
				<form onsubmit={handleSubmit} novalidate>
					<Card.Content class="space-y-3.5 px-5 py-4">
						{#if errorMsg}
							<div
								role="alert"
								data-testid="ssh-key-modal-error"
								class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
							>
								<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
								<span>{errorMsg}</span>
							</div>
						{/if}

						{#if modal.kind === 'create'}
							<div class="space-y-1.5">
								<span class="block text-xs font-medium text-foreground">Key Source</span>
								<div
									role="group"
									aria-label="Key creation mode"
									class="grid grid-cols-2 gap-1 rounded-md border border-border bg-muted/40 p-1"
								>
									<button
										type="button"
										disabled={busy}
										aria-pressed={mode === 'generate'}
										onclick={() => {
											mode = 'generate';
											errorMsg = null;
										}}
										class="rounded px-2.5 py-1.5 text-xs font-medium transition-colors {mode === 'generate'
											? 'bg-card text-foreground shadow-xs'
											: 'text-muted-foreground hover:text-foreground'}"
									>
										Generate Ed25519
									</button>
									<button
										type="button"
										disabled={busy}
										aria-pressed={mode === 'import'}
										onclick={() => {
											mode = 'import';
											errorMsg = null;
										}}
										class="rounded px-2.5 py-1.5 text-xs font-medium transition-colors {mode === 'import'
											? 'bg-card text-foreground shadow-xs'
											: 'text-muted-foreground hover:text-foreground'}"
									>
										Import Existing Key
									</button>
								</div>
							</div>
						{/if}

						<div class="space-y-1.5">
							<label for="ssh-key-name" class="block text-xs font-medium text-foreground">
								Name <span class="text-destructive">*</span>
							</label>
							<input
								id="ssh-key-name"
								type="text"
								autocomplete="off"
								placeholder="e.g. prod-deploy-ed25519"
								bind:value={name}
								disabled={busy}
								class={inputClass}
							/>
						</div>

						<div class="space-y-1.5">
							<label for="ssh-key-description" class="block text-xs font-medium text-foreground">
								Description
							</label>
							<input
								id="ssh-key-description"
								type="text"
								autocomplete="off"
								placeholder="Optional purpose or environment note"
								bind:value={description}
								disabled={busy}
								class={inputClass}
							/>
						</div>

						{#if modal.kind === 'create' && mode === 'import'}
							<div class="space-y-1.5">
								<label for="ssh-key-private-key" class="block text-xs font-medium text-foreground">
									Private Key (PEM / OpenSSH) <span class="text-destructive">*</span>
								</label>
								<textarea
									id="ssh-key-private-key"
									rows={5}
									bind:value={privateKey}
									disabled={busy}
									placeholder="-----BEGIN OPENSSH PRIVATE KEY-----&#10;...&#10;-----END OPENSSH PRIVATE KEY-----"
									class="w-full rounded-md border border-input bg-surface-code p-2.5 font-mono text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-50"
								></textarea>
							</div>
						{/if}

						{#if modal.kind === 'create'}
							<div class="space-y-1.5">
								<label for="ssh-key-passphrase" class="block text-xs font-medium text-foreground">
									Passphrase <span class="font-normal text-muted-foreground">(optional)</span>
								</label>
								<input
									id="ssh-key-passphrase"
									type="password"
									autocomplete="new-password"
									placeholder={mode === 'generate'
										? 'Optional encryption passphrase'
										: 'Required if the imported key is encrypted'}
									bind:value={passphrase}
									disabled={busy}
									class={inputClass}
								/>
							</div>
						{/if}
					</Card.Content>

					<Card.Footer class="flex items-center justify-end gap-2 border-t border-border px-5 py-3">
						<Button type="button" variant="outline" size="sm" onclick={onClose} disabled={busy}>
							Cancel
						</Button>
						<Button type="submit" size="sm" disabled={busy}>
							{#if busy}
								<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
								<span>Saving…</span>
							{:else if modal.kind === 'edit'}
								<span>Save Changes</span>
							{:else if mode === 'generate'}
								<span>Generate Key</span>
							{:else}
								<span>Import Key</span>
							{/if}
						</Button>
					</Card.Footer>
				</form>
			{/if}
		</Card.Root>
	</div>
{/if}
