<script lang="ts">
	import { onDestroy } from 'svelte';
	import {
		AlertCircle,
		Check,
		Copy,
		ExternalLink,
		KeyRound,
		Loader2,
		Lock,
		Server,
		X
	} from '@lucide/svelte';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import { formatAbsoluteTime, formatUtcTime } from '$lib/fleet/format';
	import { formatSSHKeyApiError, formatSSHKeyType, getSSHKey } from '$lib/ssh-keys/client';
	import type { SSHKey, SSHKeyDetail } from '$lib/ssh-keys/types';

	let {
		sshKey,
		onClose
	}: {
		sshKey: SSHKey | null;
		onClose: () => void;
	} = $props();

	let detail = $state<SSHKeyDetail | null>(null);
	let loading = $state(false);
	let errorMsg = $state<string | null>(null);
	let copied = $state(false);
	let copyTimer: ReturnType<typeof setTimeout> | null = null;
	let controller: AbortController | null = null;
	let seq = 0;

	function resetCopyTimer() {
		if (copyTimer !== null) {
			clearTimeout(copyTimer);
			copyTimer = null;
		}
	}

	$effect(() => {
		const target = sshKey;
		controller?.abort();
		resetCopyTimer();
		copied = false;
		errorMsg = null;

		if (!target) {
			detail = null;
			loading = false;
			return;
		}

		detail = null;
		loading = true;
		const reqSeq = ++seq;
		const nextController = new AbortController();
		controller = nextController;

		void getSSHKey(target.id, undefined, { signal: nextController.signal })
			.then((res) => {
				if (reqSeq === seq) detail = res;
			})
			.catch((err) => {
				if (reqSeq === seq) {
					errorMsg = formatSSHKeyApiError(err, 'Unable to load attached servers.');
				}
			})
			.finally(() => {
				if (reqSeq === seq) loading = false;
			});
	});

	onDestroy(() => {
		seq++;
		controller?.abort();
		resetCopyTimer();
	});

	const displayedKey = $derived(detail ?? sshKey);

	async function copyPublicKey() {
		if (!displayedKey || typeof navigator === 'undefined' || !navigator.clipboard?.writeText) return;
		try {
			await navigator.clipboard.writeText(displayedKey.publicKey);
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
</script>

<svelte:window
	onkeydown={(event) => {
		if (sshKey && event.key === 'Escape') {
			onClose();
		}
	}}
/>

{#if sshKey && displayedKey}
	<div
		role="dialog"
		aria-modal="true"
		aria-labelledby="ssh-key-detail-title"
		class="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-xs dark:bg-black/70"
	>
		<Card.Root class="w-full max-w-xl gap-0 py-0 shadow-lg">
			<Card.Header class="flex flex-row items-start justify-between gap-4 border-b border-border px-5 py-4">
				<div class="min-w-0 space-y-1">
					<div class="flex flex-wrap items-center gap-2">
						<KeyRound class="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
						<Card.Title id="ssh-key-detail-title" class="truncate text-base">
							{displayedKey.name}
						</Card.Title>
						<Badge variant="secondary" class="text-[10px]">
							{formatSSHKeyType(displayedKey.keyType)}
						</Badge>
						{#if displayedKey.hasPassphrase}
							<Badge variant="outline" class="gap-1 text-[10px]">
								<Lock class="size-2.5" aria-hidden="true" />
								Passphrase
							</Badge>
						{/if}
					</div>
					{#if displayedKey.description}
						<Card.Description class="text-xs">{displayedKey.description}</Card.Description>
					{/if}
				</div>
				<Button type="button" variant="ghost" size="icon-sm" onclick={onClose} aria-label="Close">
					<X class="size-4" aria-hidden="true" />
				</Button>
			</Card.Header>

			<Card.Content class="space-y-4 px-5 py-4">
				<div class="space-y-1.5">
					<span class="text-xs font-medium text-foreground">SHA-256 Fingerprint</span>
					<div
						class="rounded-md border border-border bg-surface-code px-3 py-2 font-mono text-xs break-all text-foreground select-all"
					>
						{displayedKey.fingerprintSha256}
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
						class="max-h-36 overflow-auto rounded-md border border-border bg-surface-code p-3 font-mono text-xs break-all whitespace-pre-wrap text-foreground select-all"
					>{displayedKey.publicKey}</pre>
				</div>

				<div class="space-y-2 border-t border-border pt-3">
					<div class="flex items-center justify-between">
						<h3 class="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
							Attached Servers (<span class="tabular-nums">{displayedKey.attachedServerCount}</span>)
						</h3>
						{#if loading}
							<span class="inline-flex items-center gap-1.5 text-xs text-muted-foreground">
								<Loader2 class="size-3 animate-spin" aria-hidden="true" />
								Loading…
							</span>
						{/if}
					</div>

					{#if errorMsg}
						<div
							role="alert"
							class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
						>
							<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
							<span>{errorMsg}</span>
						</div>
					{:else if detail && detail.attachedServers.length > 0}
						<ul class="divide-y divide-border rounded-md border border-border bg-muted/20">
							{#each detail.attachedServers as srv (srv.id)}
								<li class="flex items-center justify-between gap-3 px-3 py-2 text-xs">
									<div class="flex min-w-0 items-center gap-2">
										<Server class="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
										<span class="truncate font-medium text-foreground">{srv.name}</span>
										<span class="truncate font-mono text-[11px] text-muted-foreground">
											{srv.host}
										</span>
									</div>
									<a
										href="/servers/{srv.id}"
										onclick={onClose}
										class="inline-flex shrink-0 items-center gap-1 text-xs font-medium text-primary hover:underline"
									>
										<span>Open</span>
										<ExternalLink class="size-3" aria-hidden="true" />
									</a>
								</li>
							{/each}
						</ul>
					{:else if !loading}
						<p class="rounded-md border border-border bg-muted/20 px-3 py-2.5 text-xs text-muted-foreground">
							Not attached to any servers yet.
						</p>
					{/if}
				</div>

				<dl class="grid grid-cols-2 gap-3 border-t border-border pt-3 text-xs">
					<div>
						<dt class="text-muted-foreground">Created</dt>
						<dd class="mt-0.5 tabular-nums text-foreground" title={formatUtcTime(displayedKey.createdAt) ?? undefined}>
							{formatAbsoluteTime(displayedKey.createdAt) ?? displayedKey.createdAt}
						</dd>
					</div>
					<div>
						<dt class="text-muted-foreground">Updated</dt>
						<dd class="mt-0.5 tabular-nums text-foreground" title={formatUtcTime(displayedKey.updatedAt) ?? undefined}>
							{formatAbsoluteTime(displayedKey.updatedAt) ?? displayedKey.updatedAt}
						</dd>
					</div>
				</dl>
			</Card.Content>

			<Card.Footer class="flex items-center justify-end border-t border-border px-5 py-3">
				<Button type="button" variant="outline" size="sm" onclick={onClose}>Close</Button>
			</Card.Footer>
		</Card.Root>
	</div>
{/if}
