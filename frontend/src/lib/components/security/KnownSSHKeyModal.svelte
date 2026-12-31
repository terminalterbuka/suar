<script lang="ts">
	import { onDestroy } from 'svelte';
	import { AlertCircle, AlertTriangle, Check, Copy, Loader2, ShieldCheck, ShieldX, Trash2 } from '@lucide/svelte';
	import {
		deleteKnownSSHKey,
		formatSecurityApiError,
		upsertKnownSSHKey,
		type FleetAuthorizedKey,
		type KnownSSHKeyStatus
	} from '$lib/api/security';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import ModalShell from '$lib/components/ui/ModalShell.svelte';

	let {
		sshKey,
		onClose,
		onSaved
	}: {
		sshKey: FleetAuthorizedKey | null;
		onClose: () => void;
		onSaved: (notice: string) => Promise<void> | void;
	} = $props();

	let status = $state<KnownSSHKeyStatus>('trusted');
	let label = $state('');
	let owner = $state('');
	let notes = $state('');
	let error = $state<string | null>(null);
	let saving = $state(false);
	let deleting = $state(false);
	let copied = $state(false);
	let copyTimer: ReturnType<typeof setTimeout> | null = null;

	const isClassified = $derived(sshKey?.status === 'trusted' || sshKey?.status === 'revoked');
	const busy = $derived(saving || deleting);

	function clearCopyTimer(): void {
		if (copyTimer) {
			clearTimeout(copyTimer);
			copyTimer = null;
		}
	}

	onDestroy(() => {
		clearCopyTimer();
	});

	$effect(() => {
		const current = sshKey;
		clearCopyTimer();
		copied = false;
		error = null;
		saving = false;
		deleting = false;
		if (!current) return;

		status = current.status === 'revoked' ? 'revoked' : 'trusted';
		label = current.label ?? '';
		owner = current.owner ?? '';
		notes = current.notes ?? '';
	});

	async function handleCopyFingerprint(): Promise<void> {
		if (!sshKey) return;
		try {
			if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
				await navigator.clipboard.writeText(sshKey.fingerprint_sha256);
				copied = true;
				clearCopyTimer();
				copyTimer = setTimeout(() => {
					copied = false;
					copyTimer = null;
				}, 2000);
			}
		} catch {
			// Ignore clipboard permission errors in restricted contexts.
		}
	}

	async function handleSubmit(e: SubmitEvent): Promise<void> {
		e.preventDefault();
		if (!sshKey || busy) return;

		const trimmedLabel = label.trim();
		const trimmedOwner = owner.trim();
		const trimmedNotes = notes.trim();

		if (trimmedLabel.length < 1 || trimmedLabel.length > 120) {
			error = 'Label must be between 1 and 120 characters.';
			return;
		}
		if (trimmedOwner.length > 120) {
			error = 'Owner must be at most 120 characters.';
			return;
		}
		if (trimmedNotes.length > 500) {
			error = 'Notes must be at most 500 characters.';
			return;
		}

		saving = true;
		error = null;
		try {
			const res = await upsertKnownSSHKey({
				fingerprint_sha256: sshKey.fingerprint_sha256,
				label: trimmedLabel,
				owner: trimmedOwner,
				status,
				notes: trimmedNotes
			});
			const affected = res.affected_server_ids?.length ?? 0;
			const statusWord = status === 'revoked' ? 'revoked' : 'trusted';
			const notice =
				affected > 0
					? `SSH key "${trimmedLabel}" marked ${statusWord} (${affected} affected server${affected === 1 ? '' : 's'} recomputed).`
					: `SSH key "${trimmedLabel}" marked ${statusWord}.`;
			await onSaved(notice);
			onClose();
		} catch (err) {
			error = formatSecurityApiError(err, 'Unable to save SSH key classification.');
		} finally {
			saving = false;
		}
	}

	async function handleUnclassify(): Promise<void> {
		if (!sshKey || !isClassified || busy) return;

		deleting = true;
		error = null;
		try {
			await deleteKnownSSHKey(sshKey.fingerprint_sha256);
			await onSaved(`Removed classification for ${sshKey.fingerprint_sha256}.`);
			onClose();
		} catch (err) {
			error = formatSecurityApiError(err, 'Unable to remove SSH key classification.');
		} finally {
			deleting = false;
		}
	}
</script>

<ModalShell
	open={Boolean(sshKey)}
	title={isClassified ? 'Edit SSH Key Classification' : 'Classify SSH Public Key'}
	titleId="known-ssh-key-modal-title"
	descriptionText="Assign a fleet-wide trusted or revoked classification to this SSH public key fingerprint."
	size="lg"
	testId="known-ssh-key-modal"
	onClose={() => {
		if (!busy) onClose();
	}}
>
	{#if sshKey}
		<form autocomplete="off" onsubmit={handleSubmit}>
			<Card.Content class="space-y-4 pt-2">
				{#if error}
					<div
						role="alert"
						data-testid="known-key-form-error"
						class="flex items-start gap-2 rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive"
					>
						<AlertCircle class="mt-0.5 size-4 shrink-0" aria-hidden="true" />
						<span>{error}</span>
					</div>
				{/if}

				<!-- Key Fingerprint & Metadata -->
				<div class="space-y-2 rounded-md border border-border bg-muted/30 p-3">
					<div class="flex items-center justify-between gap-2">
						<span class="text-[11px] font-medium uppercase tracking-wide text-muted-foreground">
							SHA-256 Fingerprint
						</span>
						<Button
							type="button"
							variant="ghost"
							size="sm"
							class="h-6 px-2 text-xs"
							onclick={() => void handleCopyFingerprint()}
							aria-label={`Copy fingerprint ${sshKey.fingerprint_sha256}`}
						>
							{#if copied}
								<Check class="mr-1 size-3 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
								Copied
							{:else}
								<Copy class="mr-1 size-3" aria-hidden="true" />
								Copy
							{/if}
						</Button>
					</div>
					<p class="break-all font-mono text-xs text-foreground" data-testid="known-key-fingerprint">
						{sshKey.fingerprint_sha256}
					</p>
					<div class="flex flex-wrap items-center gap-1.5 pt-1 font-mono text-[11px] tabular-nums">
						<Badge variant="outline" class="border-border bg-background text-[11px]">
							{sshKey.key_type}{sshKey.key_bits > 0 ? ` · ${sshKey.key_bits}-bit` : ''}
						</Badge>
						<Badge variant="outline" class="border-border bg-background text-[11px]">
							{sshKey.server_count} server{sshKey.server_count === 1 ? '' : 's'}
						</Badge>
						{#if sshKey.has_root_access}
							<Badge variant="outline" class="border-amber-500/30 bg-amber-500/10 text-[11px] text-amber-800 dark:text-amber-300">
								Root access
							</Badge>
						{/if}
						{#if sshKey.is_weak}
							<Badge variant="outline" class="border-destructive/30 bg-destructive/10 text-[11px] text-destructive">
								Weak key
							</Badge>
						{/if}
					</div>
				</div>

				<!-- Status Selection -->
				<fieldset class="space-y-2">
					<legend class="text-xs font-medium text-foreground">Classification Status</legend>
					<div class="grid grid-cols-1 gap-2 sm:grid-cols-2">
						<label
							class={`flex cursor-pointer items-start gap-2.5 rounded-md border p-2.5 text-xs transition-colors ${
								status === 'trusted'
									? 'border-emerald-500/50 bg-emerald-500/10 text-foreground'
									: 'border-border bg-background text-muted-foreground hover:bg-muted/40'
							}`}
						>
							<input
								type="radio"
								name="ssh-key-status"
								value="trusted"
								bind:group={status}
								disabled={busy}
								class="mt-0.5"
								data-testid="known-key-status-trusted"
							/>
							<div class="space-y-0.5">
								<div class="flex items-center gap-1.5 font-medium text-foreground">
									<ShieldCheck class="size-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
									<span>Trusted</span>
								</div>
								<p class="text-[11px] text-muted-foreground">
									Approved operational or personal key across your fleet.
								</p>
							</div>
						</label>

						<label
							class={`flex cursor-pointer items-start gap-2.5 rounded-md border p-2.5 text-xs transition-colors ${
								status === 'revoked'
									? 'border-destructive/50 bg-destructive/10 text-foreground'
									: 'border-border bg-background text-muted-foreground hover:bg-muted/40'
							}`}
						>
							<input
								type="radio"
								name="ssh-key-status"
								value="revoked"
								bind:group={status}
								disabled={busy}
								class="mt-0.5"
								data-testid="known-key-status-revoked"
							/>
							<div class="space-y-0.5">
								<div class="flex items-center gap-1.5 font-medium text-foreground">
									<ShieldX class="size-3.5 text-destructive" aria-hidden="true" />
									<span>Revoked</span>
								</div>
								<p class="text-[11px] text-muted-foreground">
									Retired or compromised key that must be removed from servers.
								</p>
							</div>
						</label>
					</div>
				</fieldset>

				{#if status === 'revoked'}
					<div
						role="status"
						data-testid="known-key-revoked-warning"
						class="flex items-start gap-2 rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive"
					>
						<AlertTriangle class="mt-0.5 size-4 shrink-0" aria-hidden="true" />
						<span>
							Marking this key as <strong>Revoked</strong> immediately adds a critical
							<code class="font-mono">ssh.revoked_key_present</code> finding and recomputes security posture scores on every affected server.
						</span>
					</div>
				{/if}

				<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
					<div class="space-y-1">
						<label for="known-key-label" class="block text-xs font-medium text-foreground">
							Label <span class="text-destructive">*</span>
						</label>
						<input
							id="known-key-label"
							type="text"
							maxlength="120"
							bind:value={label}
							disabled={busy}
							placeholder="e.g. Deploy Bot CI, Ops Laptop"
							class="h-8 w-full rounded-md border border-input bg-background px-2.5 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
						/>
					</div>

					<div class="space-y-1">
						<label for="known-key-owner" class="block text-xs font-medium text-foreground">
							Owner (optional)
						</label>
						<input
							id="known-key-owner"
							type="text"
							maxlength="120"
							bind:value={owner}
							disabled={busy}
							placeholder="e.g. Platform Team / alice@example.com"
							class="h-8 w-full rounded-md border border-input bg-background px-2.5 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
						/>
					</div>
				</div>

				<div class="space-y-1">
					<label for="known-key-notes" class="block text-xs font-medium text-foreground">
						Notes (optional, max 500 characters)
					</label>
					<textarea
						id="known-key-notes"
						rows="3"
						maxlength="500"
						bind:value={notes}
						disabled={busy}
						placeholder="Context, ticket reference, or rotation reason…"
						class="w-full rounded-md border border-input bg-background px-2.5 py-2 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
					></textarea>
				</div>
			</Card.Content>

			<Card.Footer class="flex flex-wrap items-center justify-end gap-2 border-t border-border px-5 py-3.5 [.border-t]:pt-3.5">
				<Button type="button" variant="outline" size="sm" disabled={busy} onclick={onClose}>
					Cancel
				</Button>
				{#if isClassified}
					<Button
						type="button"
						variant="outline"
						size="sm"
						disabled={busy}
						onclick={() => void handleUnclassify()}
						data-testid="known-key-unclassify-btn"
						class="border-destructive/40 text-destructive hover:bg-destructive/10 hover:text-destructive"
					>
						{#if deleting}
							<Loader2 class="mr-1.5 size-3.5 animate-spin" aria-hidden="true" />
							Removing…
						{:else}
							<Trash2 class="mr-1.5 size-3.5" aria-hidden="true" />
							Unclassify
						{/if}
					</Button>
				{/if}
				<Button type="submit" size="sm" disabled={busy} data-testid="known-key-save-btn">
					{#if saving}
						<Loader2 class="mr-1.5 size-3.5 animate-spin" aria-hidden="true" />
						Saving…
					{:else}
						Save Classification
					{/if}
				</Button>
			</Card.Footer>
		</form>
	{/if}
</ModalShell>
