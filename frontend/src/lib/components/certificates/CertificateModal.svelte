<script lang="ts" module>
	import type { Certificate } from '$lib/certificates/types';

	export type CertificateModalState =
		| { kind: 'create' }
		| { kind: 'edit'; certificate: Certificate };
</script>

<script lang="ts">
	import { AlertCircle, Loader2, ShieldCheck, X } from '@lucide/svelte';
	import type { ServerResponse } from '$lib/api/client';
	import {
		createCertificate,
		formatCertificateApiError,
		updateCertificate
	} from '$lib/certificates/client';
	import { Button } from '$lib/components/ui/button';
	import { Select, type SelectOption } from '$lib/components/ui/select';

	let {
		modalState,
		servers = [],
		onClose,
		onSaved
	}: {
		modalState: CertificateModalState | null;
		servers?: ServerResponse[];
		onClose: () => void;
		onSaved: (certificate: Certificate, mode: 'create' | 'edit') => void | Promise<void>;
	} = $props();

	let name = $state('');
	let host = $state('');
	let portText = $state('443');
	let sni = $state('');
	let serverIdText = $state('');
	let warningDaysText = $state('30');
	let criticalDaysText = $state('7');
	let enabled = $state(true);
	let busy = $state(false);
	let error = $state<string | null>(null);

	const serverOptions = $derived<SelectOption[]>([
		{ value: '', label: 'None (standalone target)' },
		...servers.map((srv) => ({
			value: String(srv.id),
			label: `${srv.name} (${srv.hostname})`
		}))
	]);

	$effect(() => {
		if (!modalState) return;
		error = null;
		busy = false;
		if (modalState.kind === 'edit') {
			const c = modalState.certificate;
			name = c.name;
			host = c.host;
			portText = String(c.port);
			sni = c.sni ?? '';
			serverIdText = c.serverId !== null ? String(c.serverId) : '';
			warningDaysText = String(c.warningDays);
			criticalDaysText = String(c.criticalDays);
			enabled = c.enabled;
		} else {
			name = '';
			host = '';
			portText = '443';
			sni = '';
			serverIdText = '';
			warningDaysText = '30';
			criticalDaysText = '7';
			enabled = true;
		}
	});

	async function handleSubmit(event: SubmitEvent) {
		event.preventDefault();
		if (!modalState || busy) return;
		error = null;

		const cleanHost = host.trim();
		if (!cleanHost) {
			error = 'Host is required.';
			return;
		}
		const parsedPort = Number(portText.trim() || '443');
		if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
			error = 'Port must be an integer between 1 and 65535.';
			return;
		}
		const parsedWarning = Number(warningDaysText.trim() || '30');
		const parsedCritical = Number(criticalDaysText.trim() || '7');
		if (!Number.isInteger(parsedCritical) || parsedCritical < 0) {
			error = 'Critical days must be 0 or greater.';
			return;
		}
		if (!Number.isInteger(parsedWarning) || parsedWarning <= parsedCritical) {
			error = 'Warning days must be greater than critical days.';
			return;
		}

		const cleanName = name.trim() || (parsedPort !== 443 ? `${cleanHost}:${parsedPort}` : cleanHost);
		const cleanSni = sni.trim();
		const parsedServerId = serverIdText ? Number(serverIdText) : null;

		busy = true;
		try {
			if (modalState.kind === 'create') {
				const created = await createCertificate({
					name: cleanName,
					host: cleanHost,
					port: parsedPort,
					sni: cleanSni || null,
					serverId: parsedServerId,
					enabled,
					warningDays: parsedWarning,
					criticalDays: parsedCritical
				});
				await onSaved(created, 'create');
			} else {
				const updated = await updateCertificate(modalState.certificate.id, {
					name: cleanName,
					host: cleanHost,
					port: parsedPort,
					sni: cleanSni || null,
					serverId: parsedServerId,
					enabled,
					warningDays: parsedWarning,
					criticalDays: parsedCritical
				});
				await onSaved(updated, 'edit');
			}
			onClose();
		} catch (e) {
			error = formatCertificateApiError(e, 'Unable to save certificate.');
		} finally {
			busy = false;
		}
	}

	function handleWindowKeydown(event: KeyboardEvent) {
		if (event.key === 'Escape' && modalState && !busy) {
			onClose();
		}
	}

	const inputClass =
		'h-8 w-full rounded-md border border-input bg-background px-2.5 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-50';
</script>

<svelte:window onkeydown={handleWindowKeydown} />

{#if modalState}
	<div
		class="fixed inset-0 z-50 flex items-center justify-center bg-background/80 p-4 backdrop-blur-xs"
		role="dialog"
		aria-modal="true"
		aria-labelledby="cert-modal-title"
		data-testid="certificate-modal"
	>
		<div class="w-full max-w-lg rounded-lg border border-border bg-card shadow-lg">
			<div class="flex items-center justify-between border-b border-border px-4 py-3">
				<div class="flex items-center gap-2">
					<ShieldCheck class="size-4 text-muted-foreground" aria-hidden="true" />
					<h2 id="cert-modal-title" class="text-sm font-semibold text-foreground">
						{modalState.kind === 'create' ? 'Add SSL/TLS certificate' : 'Edit SSL/TLS certificate'}
					</h2>
				</div>
				<Button type="button" variant="ghost" size="icon-xs" onclick={onClose} disabled={busy} aria-label="Close">
					<X class="size-4" aria-hidden="true" />
				</Button>
			</div>

			<form class="space-y-4 px-4 py-4" onsubmit={handleSubmit} novalidate>
				{#if error}
					<div
						role="alert"
						data-testid="certificate-modal-error"
						class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
					>
						<AlertCircle class="size-3.5 shrink-0" aria-hidden="true" />
						<span>{error}</span>
					</div>
				{/if}

				<div class="space-y-1.5">
					<label for="cert-name" class="block text-xs font-medium text-foreground">Name</label>
					<input
						id="cert-name"
						type="text"
						bind:value={name}
						placeholder="e.g. api.example.com"
						disabled={busy}
						class={inputClass}
					/>
				</div>

				<div class="grid grid-cols-1 gap-3 sm:grid-cols-3">
					<div class="space-y-1.5 sm:col-span-2">
						<label for="cert-host" class="block text-xs font-medium text-foreground">Host</label>
						<input
							id="cert-host"
							type="text"
							bind:value={host}
							placeholder="api.example.com or 10.0.0.5"
							disabled={busy}
							class="{inputClass} font-mono"
						/>
					</div>
					<div class="space-y-1.5">
						<label for="cert-port" class="block text-xs font-medium text-foreground">Port</label>
						<input
							id="cert-port"
							type="number"
							min="1"
							max="65535"
							bind:value={portText}
							disabled={busy}
							class="{inputClass} font-mono tabular-nums"
						/>
					</div>
				</div>

				<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
					<div class="space-y-1.5">
						<label for="cert-sni" class="block text-xs font-medium text-foreground">SNI (optional)</label>
						<input
							id="cert-sni"
							type="text"
							bind:value={sni}
							placeholder="Defaults to host"
							disabled={busy}
							class="{inputClass} font-mono"
						/>
					</div>
					<div class="space-y-1.5">
						<label for="cert-server" class="block text-xs font-medium text-foreground">Linked server</label>
						<Select
							id="cert-server"
							aria-label="Linked server"
							size="sm"
							wrapperClass="w-full"
							options={serverOptions}
							bind:value={serverIdText}
							disabled={busy}
						/>
					</div>
				</div>

				<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
					<div class="space-y-1.5">
						<label for="cert-warning-days" class="block text-xs font-medium text-foreground">
							Warning threshold (days)
						</label>
						<input
							id="cert-warning-days"
							type="number"
							min="1"
							max="3650"
							bind:value={warningDaysText}
							disabled={busy}
							class="{inputClass} font-mono tabular-nums"
						/>
					</div>
					<div class="space-y-1.5">
						<label for="cert-critical-days" class="block text-xs font-medium text-foreground">
							Critical threshold (days)
						</label>
						<input
							id="cert-critical-days"
							type="number"
							min="0"
							max="3649"
							bind:value={criticalDaysText}
							disabled={busy}
							class="{inputClass} font-mono tabular-nums"
						/>
					</div>
				</div>

				<label class="flex items-center gap-2 text-xs text-foreground">
					<input
						type="checkbox"
						bind:checked={enabled}
						disabled={busy}
						class="size-3.5 rounded border border-input accent-primary"
					/>
					<span>Enable periodic SSL/TLS checks and expiry alerts</span>
				</label>

				<div class="flex items-center justify-end gap-2 border-t border-border pt-3">
					<Button type="button" variant="outline" size="sm" onclick={onClose} disabled={busy}>
						Cancel
					</Button>
					<Button type="submit" size="sm" disabled={busy}>
						{#if busy}
							<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
							<span>Saving…</span>
						{:else}
							<span>{modalState.kind === 'create' ? 'Save certificate' : 'Save changes'}</span>
						{/if}
					</Button>
				</div>
			</form>
		</div>
	</div>
{/if}
