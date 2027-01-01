<script lang="ts">
	import { AlertCircle, CheckCircle2, Loader2, Network, Plus, Trash2 } from '@lucide/svelte';
	import {
		createTrustedCIDR,
		deleteTrustedCIDR,
		formatSecurityApiError,
		listTrustedCIDRs,
		type TrustedCIDR
	} from '$lib/api/security';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import ModalShell from '$lib/components/ui/ModalShell.svelte';
	import { formatAbsoluteTime } from '$lib/fleet/format';

	let {
		open,
		canManage = false,
		isScopedOperator = false,
		onClose,
		onChanged
	}: {
		open: boolean;
		canManage?: boolean;
		isScopedOperator?: boolean;
		onClose: () => void;
		onChanged?: (notice: string) => Promise<void> | void;
	} = $props();

	let loading = $state(false);
	let error = $state<string | null>(null);
	let notice = $state<string | null>(null);
	let cidrs = $state<TrustedCIDR[]>([]);

	let cidrInput = $state('');
	let labelInput = $state('');
	let adding = $state(false);
	let deletingId = $state<number | null>(null);

	let loadSeq = 0;

	async function loadCIDRs(signal?: AbortSignal): Promise<void> {
		const seq = ++loadSeq;
		loading = true;
		error = null;
		try {
			const res = await listTrustedCIDRs(fetch, signal ? { signal } : undefined);
			if (signal?.aborted || seq !== loadSeq) return;
			cidrs = res.cidrs ?? [];
		} catch (err) {
			if (signal?.aborted || seq !== loadSeq) return;
			if (err instanceof DOMException && err.name === 'AbortError') return;
			error = formatSecurityApiError(err, 'Unable to load trusted CIDRs.');
		} finally {
			if (!signal?.aborted && seq === loadSeq) {
				loading = false;
			}
		}
	}

	$effect(() => {
		if (!open) return;
		error = null;
		notice = null;
		cidrInput = '';
		labelInput = '';
		adding = false;
		deletingId = null;

		const controller = new AbortController();
		void loadCIDRs(controller.signal);
		return () => {
			loadSeq++;
			controller.abort();
		};
	});

	async function handleAdd(e: SubmitEvent): Promise<void> {
		e.preventDefault();
		if (!canManage || adding) return;

		const cleanCIDR = cidrInput.trim();
		const cleanLabel = labelInput.trim();
		if (!cleanCIDR || !cleanCIDR.includes('/')) {
			error = 'Enter a valid CIDR prefix (e.g. 100.64.0.0/10 or 203.0.113.5/32).';
			return;
		}
		if (cleanLabel.length < 1 || cleanLabel.length > 120) {
			error = 'Label must be between 1 and 120 characters.';
			return;
		}

		adding = true;
		error = null;
		notice = null;
		try {
			const res = await createTrustedCIDR({ cidr: cleanCIDR, label: cleanLabel });
			cidrInput = '';
			labelInput = '';
			const affected = res.affected_server_ids?.length ?? 0;
			const msg =
				affected > 0
					? `Added ${res.cidr.cidr} (${res.cidr.label}). Re-evaluated ${affected} affected server${affected === 1 ? '' : 's'}.`
					: `Added ${res.cidr.cidr} (${res.cidr.label}) to Trusted CIDRs.`;
			notice = msg;
			await loadCIDRs();
			await onChanged?.(msg);
		} catch (err) {
			error = formatSecurityApiError(err, 'Unable to add trusted CIDR.');
		} finally {
			adding = false;
		}
	}

	async function handleDelete(item: TrustedCIDR): Promise<void> {
		if (!canManage || deletingId !== null) return;
		deletingId = item.id;
		error = null;
		notice = null;
		try {
			await deleteTrustedCIDR(item.id);
			const msg = `Removed ${item.cidr} from Trusted CIDRs.`;
			notice = msg;
			await loadCIDRs();
			await onChanged?.(msg);
		} catch (err) {
			error = formatSecurityApiError(err, 'Unable to remove trusted CIDR.');
		} finally {
			deletingId = null;
		}
	}
</script>

<ModalShell
	{open}
	title="Trusted CIDRs"
	titleId="trusted-cidrs-modal-title"
	descriptionText="Fleet-wide trusted IP/CIDR ranges (such as VPN, NetBird, or office NAT blocks) exempted from new-login-IP anomalies."
	size="xl"
	testId="trusted-cidrs-modal"
	onClose={() => {
		if (!adding && deletingId === null) onClose();
	}}
>
	<Card.Content class="max-h-[75vh] space-y-4 overflow-y-auto pt-2">
		{#if error}
			<div
				role="alert"
				data-testid="trusted-cidrs-error"
				class="flex items-start gap-2 rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive"
			>
				<AlertCircle class="mt-0.5 size-4 shrink-0" aria-hidden="true" />
				<span>{error}</span>
			</div>
		{/if}

		{#if notice}
			<div
				role="status"
				data-testid="trusted-cidrs-notice"
				class="flex items-start gap-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-700 dark:text-emerald-300"
			>
				<CheckCircle2 class="mt-0.5 size-4 shrink-0" aria-hidden="true" />
				<span>{notice}</span>
			</div>
		{/if}

		{#if isScopedOperator}
			<div
				role="status"
				data-testid="trusted-cidrs-scoped-note"
				class="flex items-center gap-2 rounded-md border border-border bg-muted/40 px-3 py-2 text-xs text-muted-foreground"
			>
				<Network class="size-3.5 shrink-0" aria-hidden="true" />
				<span>
					Global Trusted CIDRs management requires unrestricted server scope. Showing current ranges read-only.
				</span>
			</div>
		{/if}

		{#if canManage}
			<form
				autocomplete="off"
				onsubmit={handleAdd}
				class="space-y-3 rounded-md border border-border bg-muted/20 p-3"
				data-testid="trusted-cidrs-add-form"
			>
				<div class="grid grid-cols-1 gap-3 sm:grid-cols-12">
					<div class="space-y-1 sm:col-span-5">
						<label for="trusted-cidr-input" class="block text-xs font-medium text-foreground">
							CIDR Prefix <span class="text-destructive">*</span>
						</label>
						<input
							id="trusted-cidr-input"
							type="text"
							maxlength="64"
							bind:value={cidrInput}
							disabled={adding}
							placeholder="100.64.0.0/10 or 203.0.113.5/32"
							class="h-8 w-full rounded-md border border-input bg-background px-2.5 font-mono text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
						/>
					</div>
					<div class="space-y-1 sm:col-span-5">
						<label for="trusted-cidr-label" class="block text-xs font-medium text-foreground">
							Label <span class="text-destructive">*</span>
						</label>
						<input
							id="trusted-cidr-label"
							type="text"
							maxlength="120"
							bind:value={labelInput}
							disabled={adding}
							placeholder="e.g. NetBird Mesh VPN, Office NAT"
							class="h-8 w-full rounded-md border border-input bg-background px-2.5 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
						/>
					</div>
					<div class="flex items-end sm:col-span-2">
						<Button
							type="submit"
							size="sm"
							class="h-8 w-full"
							disabled={adding}
							data-testid="trusted-cidr-add-btn"
						>
							{#if adding}
								<Loader2 class="mr-1.5 size-3.5 animate-spin" aria-hidden="true" />
								Adding…
							{:else}
								<Plus class="mr-1 size-3.5" aria-hidden="true" />
								Add
							{/if}
						</Button>
					</div>
				</div>
			</form>
		{/if}

		<div class="rounded-md border border-border" data-testid="trusted-cidrs-list">
			{#if loading && cidrs.length === 0}
				<div class="flex items-center justify-center gap-2 py-8 text-xs text-muted-foreground">
					<Loader2 class="size-4 animate-spin" aria-hidden="true" />
					<span>Loading trusted CIDRs…</span>
				</div>
			{:else if cidrs.length === 0}
				<div class="py-8 text-center text-xs text-muted-foreground">
					No trusted CIDRs configured yet.
				</div>
			{:else}
				<div class="overflow-x-auto">
					<table class="w-full text-left text-xs">
						<thead class="border-b border-border bg-muted/30 text-[11px] uppercase tracking-wide text-muted-foreground">
							<tr>
								<th class="px-3 py-2 font-medium">CIDR</th>
								<th class="px-3 py-2 font-medium">Label</th>
								<th class="px-3 py-2 font-medium">Added</th>
								{#if canManage}
									<th class="px-3 py-2 text-right font-medium">Action</th>
								{/if}
							</tr>
						</thead>
						<tbody class="divide-y divide-border">
							{#each cidrs as item (item.id)}
								<tr data-testid={`trusted-cidr-row-${item.id}`}>
									<td class="px-3 py-2 font-mono font-medium text-foreground">{item.cidr}</td>
									<td class="px-3 py-2 text-foreground">{item.label}</td>
									<td class="px-3 py-2 font-mono text-[11px] tabular-nums text-muted-foreground">
										{formatAbsoluteTime(item.created_at)}
									</td>
									{#if canManage}
										<td class="px-3 py-2 text-right">
											<Button
												type="button"
												variant="outline"
												size="sm"
												class="h-7 border-destructive/40 px-2 text-xs text-destructive hover:bg-destructive/10 hover:text-destructive"
												disabled={deletingId !== null}
												onclick={() => void handleDelete(item)}
												data-testid={`remove-trusted-cidr-${item.id}`}
											>
												{#if deletingId === item.id}
													<Loader2 class="mr-1 size-3 animate-spin" aria-hidden="true" />
													Removing…
												{:else}
													<Trash2 class="mr-1 size-3" aria-hidden="true" />
													Remove
												{/if}
											</Button>
										</td>
									{/if}
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{/if}
		</div>
	</Card.Content>

	<Card.Footer class="flex justify-end gap-2 border-t border-border px-5 py-3.5 [.border-t]:pt-3.5">
		<Button
			type="button"
			variant="outline"
			size="sm"
			disabled={adding || deletingId !== null}
			onclick={onClose}
		>
			Close
		</Button>
	</Card.Footer>
</ModalShell>
