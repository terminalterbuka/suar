<script lang="ts">
	import { AlertCircle, RefreshCw, ShieldAlert, ShieldCheck, X } from '@lucide/svelte';
	import {
		formatCertificateStatus,
		formatDaysRemaining
	} from '$lib/certificates/client';
	import type { Certificate } from '$lib/certificates/types';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import { formatAbsoluteTime, formatUtcTime } from '$lib/fleet/format';

	let {
		certificate,
		canManage = false,
		checking = false,
		onClose,
		onCheck
	}: {
		certificate: Certificate | null;
		canManage?: boolean;
		checking?: boolean;
		onClose: () => void;
		onCheck?: (certificate: Certificate) => void | Promise<void>;
	} = $props();

	function handleWindowKeydown(event: KeyboardEvent) {
		if (event.key === 'Escape' && certificate) {
			onClose();
		}
	}

	function statusBadgeClass(status: string): string {
		switch (status) {
			case 'valid':
				return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:border-emerald-400/30 dark:bg-emerald-500/15 dark:text-emerald-300';
			case 'expiring':
				return 'border-amber-500/30 bg-amber-500/10 text-amber-800 dark:border-amber-400/30 dark:bg-amber-500/15 dark:text-amber-300';
			case 'expired':
			case 'error':
				return 'border-destructive/30 bg-destructive/10 text-destructive';
			default:
				return 'border-border bg-muted/40 text-muted-foreground';
		}
	}
</script>

<svelte:window onkeydown={handleWindowKeydown} />

{#if certificate}
	<div
		class="fixed inset-0 z-50 flex items-center justify-center bg-background/80 p-4 backdrop-blur-xs"
		role="dialog"
		aria-modal="true"
		aria-labelledby="cert-detail-title"
		data-testid="certificate-detail-modal"
	>
		<div class="max-h-[90vh] w-full max-w-xl overflow-y-auto rounded-lg border border-border bg-card shadow-lg">
			<div class="flex items-center justify-between gap-3 border-b border-border px-4 py-3">
				<div class="min-w-0">
					<h2 id="cert-detail-title" class="truncate text-sm font-semibold text-foreground">
						{certificate.name}
					</h2>
					<p class="truncate font-mono text-xs text-muted-foreground">
						{certificate.host}:{certificate.port}
						{#if certificate.sni}
							· SNI: {certificate.sni}
						{/if}
					</p>
				</div>
				<div class="flex items-center gap-2">
					<Badge variant="outline" class={statusBadgeClass(certificate.status)}>
						{formatCertificateStatus(certificate.status)}
					</Badge>
					<Button type="button" variant="ghost" size="icon-xs" onclick={onClose} aria-label="Close details">
						<X class="size-4" aria-hidden="true" />
					</Button>
				</div>
			</div>

			<div class="space-y-4 px-4 py-4 text-xs">
				{#if certificate.lastError}
					<div
						role="alert"
						data-testid="certificate-detail-error"
						class="flex items-start gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-destructive"
					>
						<AlertCircle class="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
						<span class="break-words">{certificate.lastError}</span>
					</div>
				{/if}

				<dl class="grid grid-cols-1 gap-3 sm:grid-cols-2">
					<div class="space-y-0.5">
						<dt class="text-muted-foreground">Subject</dt>
						<dd class="font-medium break-words text-foreground">{certificate.subject ?? '—'}</dd>
					</div>
					<div class="space-y-0.5">
						<dt class="text-muted-foreground">Issuer</dt>
						<dd class="font-medium break-words text-foreground">{certificate.issuer ?? '—'}</dd>
					</div>
					<div class="space-y-0.5">
						<dt class="text-muted-foreground">Not before</dt>
						<dd class="font-mono tabular-nums text-foreground" title={formatUtcTime(certificate.notBefore) ?? undefined}>
							{formatAbsoluteTime(certificate.notBefore) ?? '—'}
						</dd>
					</div>
					<div class="space-y-0.5">
						<dt class="text-muted-foreground">Not after</dt>
						<dd class="font-mono tabular-nums text-foreground" title={formatUtcTime(certificate.notAfter) ?? undefined}>
							{formatAbsoluteTime(certificate.notAfter) ?? '—'}
						</dd>
					</div>
					<div class="space-y-0.5">
						<dt class="text-muted-foreground">Days remaining</dt>
						<dd class="font-mono font-semibold tabular-nums text-foreground">
							{formatDaysRemaining(certificate.daysRemaining)}
						</dd>
					</div>
					<div class="space-y-0.5">
						<dt class="text-muted-foreground">Chain verification</dt>
						<dd>
							{#if certificate.chainValid === true}
								<span class="inline-flex items-center gap-1 font-medium text-emerald-700 dark:text-emerald-300">
									<ShieldCheck class="size-3.5" aria-hidden="true" />
									Chain valid
								</span>
							{:else if certificate.chainValid === false}
								<span class="inline-flex items-center gap-1 font-medium text-destructive">
									<ShieldAlert class="size-3.5" aria-hidden="true" />
									Chain invalid
								</span>
							{:else}
								<span class="text-muted-foreground">Not checked</span>
							{/if}
						</dd>
					</div>
					<div class="space-y-0.5">
						<dt class="text-muted-foreground">Linked server</dt>
						<dd>
							{#if certificate.serverId && certificate.serverName}
								<a href="/servers/{certificate.serverId}" class="font-medium text-primary hover:underline">
									{certificate.serverName}
								</a>
							{:else}
								<span class="text-muted-foreground">Standalone</span>
							{/if}
						</dd>
					</div>
					<div class="space-y-0.5">
						<dt class="text-muted-foreground">Last checked</dt>
						<dd class="font-mono tabular-nums text-foreground" title={formatUtcTime(certificate.lastCheckedAt) ?? undefined}>
							{formatAbsoluteTime(certificate.lastCheckedAt) ?? 'Never'}
						</dd>
					</div>
				</dl>

				<div class="space-y-1">
					<p class="text-muted-foreground">SHA-256 fingerprint</p>
					<code
						data-testid="certificate-detail-fingerprint"
						class="block break-all rounded border border-border bg-muted/30 px-2.5 py-2 font-mono text-[11px] text-foreground select-all"
					>
						{certificate.fingerprintSha256 ?? '—'}
					</code>
				</div>

				<div class="space-y-1.5">
					<p class="text-muted-foreground">Subject Alternative Names (SANs)</p>
					{#if certificate.sans.length > 0}
						<div class="flex flex-wrap gap-1.5" data-testid="certificate-detail-sans">
							{#each certificate.sans as san (san)}
								<Badge variant="outline" class="font-mono text-[11px]">{san}</Badge>
							{/each}
						</div>
					{:else}
						<p class="text-muted-foreground">None recorded</p>
					{/if}
				</div>

				<div class="flex items-center justify-end gap-2 border-t border-border pt-3">
					{#if canManage && onCheck}
						<Button
							type="button"
							variant="outline"
							size="sm"
							disabled={checking}
							onclick={() => onCheck(certificate)}
						>
							<RefreshCw class="size-3.5 {checking ? 'animate-spin' : ''}" aria-hidden="true" />
							<span>{checking ? 'Checking…' : 'Check now'}</span>
						</Button>
					{/if}
					<Button type="button" size="sm" onclick={onClose}>Close</Button>
				</div>
			</div>
		</div>
	</div>
{/if}
