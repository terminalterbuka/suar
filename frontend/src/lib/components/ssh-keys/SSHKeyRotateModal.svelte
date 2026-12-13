<script lang="ts">
	import { onDestroy } from 'svelte';
	import {
		AlertCircle,
		AlertTriangle,
		Check,
		CheckCircle2,
		Copy,
		Loader2,
		RefreshCw,
		X
	} from '@lucide/svelte';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import {
		formatSSHKeyApiError,
		formatSSHKeyType,
		getSSHKey,
		rotateSSHKey
	} from '$lib/ssh-keys/client';
	import type { SSHKey, SSHKeyDetail } from '$lib/ssh-keys/types';

	let {
		sshKey,
		onClose,
		onRotated
	}: {
		sshKey: SSHKey | null;
		onClose: () => void;
		onRotated: (updated: SSHKey) => Promise<void> | void;
	} = $props();

	let mode = $state<'generate' | 'import'>('generate');
	let privateKey = $state('');
	let passphrase = $state('');

	let detail = $state<SSHKeyDetail | null>(null);
	let loadingDetail = $state(false);
	let busy = $state(false);
	let errorMsg = $state<string | null>(null);
	let rotatedKey = $state<SSHKey | null>(null);
	let copied = $state(false);
	let copyTimer: ReturnType<typeof setTimeout> | null = null;
	let detailController: AbortController | null = null;
	let detailSeq = 0;

	function resetCopyTimer() {
		if (copyTimer !== null) {
			clearTimeout(copyTimer);
			copyTimer = null;
		}
	}

	$effect(() => {
		const target = sshKey;
		detailController?.abort();
		resetCopyTimer();
		if (!target) {
			detail = null;
			rotatedKey = null;
			return;
		}

		mode = 'generate';
		privateKey = '';
		passphrase = '';
		errorMsg = null;
		busy = false;
		rotatedKey = null;
		copied = false;
		detail = null;

		const seq = ++detailSeq;
		const controller = new AbortController();
		detailController = controller;
		loadingDetail = true;

		void getSSHKey(target.id, undefined, { signal: controller.signal })
			.then((res) => {
				if (seq === detailSeq) detail = res;
			})
			.catch(() => {
				// Fall back to summary attachedServerCount from list item if detail fetch fails.
			})
			.finally(() => {
				if (seq === detailSeq) loadingDetail = false;
			});
	});

	onDestroy(() => {
		detailSeq++;
		detailController?.abort();
		resetCopyTimer();
	});

	const attachedServers = $derived(detail?.attachedServers ?? []);
	const attachedCount = $derived(
		detail ? detail.attachedServerCount : (sshKey?.attachedServerCount ?? 0)
	);

	async function copyPublicKey() {
		if (!rotatedKey || typeof navigator === 'undefined' || !navigator.clipboard?.writeText) return;
		try {
			await navigator.clipboard.writeText(rotatedKey.publicKey);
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
		if (!sshKey || busy) return;
		errorMsg = null;

		if (mode === 'import' && !privateKey.trim()) {
			errorMsg = 'Replacement private key PEM is required.';
			return;
		}

		busy = true;
		try {
			const updated = await rotateSSHKey(sshKey.id, {
				mode,
				privateKey: mode === 'import' ? privateKey.trim() : undefined,
				passphrase: passphrase || undefined
			});
			rotatedKey = updated;
			await onRotated(updated);
		} catch (err) {
			errorMsg = formatSSHKeyApiError(err, 'Unable to rotate SSH key.');
		} finally {
			busy = false;
		}
	}

	const inputClass =
		'h-8 w-full rounded-md border border-input bg-background px-2.5 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-50';
</script>

<svelte:window
	onkeydown={(event) => {
		if (sshKey && event.key === 'Escape' && !busy) {
			onClose();
		}
	}}
/>

{#if sshKey}
	<div
		role="dialog"
		aria-modal="true"
		aria-labelledby="ssh-key-rotate-title"
		class="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-xs dark:bg-black/70"
	>
		<Card.Root class="w-full max-w-lg gap-0 py-0 shadow-lg">
			<Card.Header class="flex flex-row items-start justify-between gap-4 border-b border-border px-5 py-4">
				<div class="min-w-0">
					<Card.Title id="ssh-key-rotate-title" class="flex items-center gap-2 text-base">
						<RefreshCw class="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
						<span>{rotatedKey ? 'SSH Key Rotated' : 'Rotate SSH Key'}</span>
					</Card.Title>
					<Card.Description class="mt-0.5 truncate text-xs">
						{sshKey.name}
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

			{#if rotatedKey}
				<Card.Content class="space-y-4 px-5 py-4">
					<div
						role="status"
						class="flex items-start gap-2.5 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-2.5 text-xs text-emerald-700 dark:text-emerald-300"
					>
						<CheckCircle2 class="mt-0.5 size-4 shrink-0" aria-hidden="true" />
						<div class="min-w-0 space-y-0.5">
							<p class="font-medium">
								Vault key <span class="font-semibold">{rotatedKey.name}</span> has been rotated.
							</p>
							<p class="text-[11px] opacity-90">
								{#if attachedCount > 0}
									Install this new public key on the <span class="tabular-nums font-semibold">{attachedCount}</span> attached server{attachedCount === 1 ? '' : 's'} before removing the old key.
								{:else}
									Add this new public key to <code class="font-mono">~/.ssh/authorized_keys</code> on target servers.
								{/if}
							</p>
						</div>
					</div>

					<div class="space-y-1.5">
						<div class="flex items-center justify-between gap-2">
							<span class="text-xs font-medium text-foreground">New SHA-256 Fingerprint</span>
							<Badge variant="secondary" class="text-[10px]">
								{formatSSHKeyType(rotatedKey.keyType)}
							</Badge>
						</div>
						<div
							data-testid="ssh-key-rotated-fingerprint"
							class="rounded-md border border-border bg-surface-code px-3 py-2 font-mono text-xs break-all text-foreground select-all"
						>
							{rotatedKey.fingerprintSha256}
						</div>
					</div>

					<div class="space-y-1.5">
						<div class="flex items-center justify-between gap-2">
							<span class="text-xs font-medium text-foreground">New OpenSSH Public Key</span>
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
							data-testid="ssh-key-rotated-pubkey"
							class="max-h-36 overflow-auto rounded-md border border-border bg-surface-code p-3 font-mono text-xs break-all whitespace-pre-wrap text-foreground select-all"
						>{rotatedKey.publicKey}</pre>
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
								data-testid="ssh-key-rotate-error"
								class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
							>
								<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
								<span>{errorMsg}</span>
							</div>
						{/if}

						<div
							class="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2.5 text-xs text-amber-800 dark:text-amber-300"
						>
							<div class="flex items-start gap-2">
								<AlertTriangle class="mt-0.5 size-4 shrink-0" aria-hidden="true" />
								<div class="min-w-0 space-y-1">
									{#if loadingDetail}
										<p class="font-medium">Checking attached servers…</p>
									{:else if attachedCount > 0}
										<p class="font-medium">
											This key is attached to <span class="tabular-nums font-semibold">{attachedCount}</span> server{attachedCount === 1 ? '' : 's'}.
										</p>
										<p class="text-[11px] opacity-90">
											Rotating replaces the stored private key immediately. Make sure to install the new public key on those hosts so SSH access is not interrupted.
										</p>
										{#if attachedServers.length > 0}
											<ul class="mt-1 flex flex-wrap gap-1.5">
												{#each attachedServers as srv (srv.id)}
													<li class="rounded border border-amber-500/30 bg-background/60 px-1.5 py-0.5 font-mono text-[11px]">
														{srv.name}
													</li>
												{/each}
											</ul>
										{/if}
									{:else}
										<p class="font-medium">No servers are currently attached to this key.</p>
										<p class="text-[11px] opacity-90">
											After rotation, deploy the new public key to target servers before attaching them.
										</p>
									{/if}
								</div>
							</div>
						</div>

						<div class="space-y-1.5">
							<span class="block text-xs font-medium text-foreground">Replacement Key Source</span>
							<div
								role="group"
								aria-label="Rotation mode"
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
									Generate New Ed25519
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
									Import Replacement Key
								</button>
							</div>
						</div>

						{#if mode === 'import'}
							<div class="space-y-1.5">
								<label for="ssh-key-rotate-private" class="block text-xs font-medium text-foreground">
									Replacement Private Key (PEM / OpenSSH) <span class="text-destructive">*</span>
								</label>
								<textarea
									id="ssh-key-rotate-private"
									rows={5}
									bind:value={privateKey}
									disabled={busy}
									placeholder="-----BEGIN OPENSSH PRIVATE KEY-----&#10;...&#10;-----END OPENSSH PRIVATE KEY-----"
									class="w-full rounded-md border border-input bg-surface-code p-2.5 font-mono text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-50"
								></textarea>
							</div>
						{/if}

						<div class="space-y-1.5">
							<label for="ssh-key-rotate-passphrase" class="block text-xs font-medium text-foreground">
								Passphrase <span class="font-normal text-muted-foreground">(optional)</span>
							</label>
							<input
								id="ssh-key-rotate-passphrase"
								type="password"
								autocomplete="new-password"
								placeholder={mode === 'generate'
									? 'Optional encryption passphrase'
									: 'Required if the replacement key is encrypted'}
								bind:value={passphrase}
								disabled={busy}
								class={inputClass}
							/>
						</div>
					</Card.Content>

					<Card.Footer class="flex items-center justify-end gap-2 border-t border-border px-5 py-3">
						<Button type="button" variant="outline" size="sm" onclick={onClose} disabled={busy}>
							Cancel
						</Button>
						<Button type="submit" size="sm" disabled={busy}>
							{#if busy}
								<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
								<span>Rotating…</span>
							{:else}
								<span>Rotate Key</span>
							{/if}
						</Button>
					</Card.Footer>
				</form>
			{/if}
		</Card.Root>
	</div>
{/if}
