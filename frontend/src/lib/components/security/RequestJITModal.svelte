<script lang="ts">
	import { AlertCircle, CheckCircle2, KeyRound, Loader2 } from '@lucide/svelte';
	import {
		formatApprovalApiError,
		formatCapabilityLabel,
		requestJITAccess,
		type ApprovalRequest,
		type JITCapability
	} from '$lib/api/approvals';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import ModalShell from '$lib/components/ui/ModalShell.svelte';

	const ALL_CAPABILITIES: readonly JITCapability[] = ['webssh', 'sftp_write', 'runbook'];

	let {
		open,
		serverId,
		serverName,
		defaultCapability = 'webssh',
		maxDurationMinutes = 60,
		onClose,
		onCreated
	}: {
		open: boolean;
		serverId: number;
		serverName: string;
		defaultCapability?: JITCapability;
		maxDurationMinutes?: number;
		onClose: () => void;
		onCreated?: (created: ApprovalRequest) => Promise<void> | void;
	} = $props();

	let selectedCapabilities = $state<JITCapability[]>(['webssh']);
	let durationMinutes = $state<number>(60);
	let reason = $state('');
	let submitting = $state(false);
	let errorMsg = $state<string | null>(null);
	let createdRequest = $state<ApprovalRequest | null>(null);

	const effectiveMaxDuration = $derived(
		Number.isFinite(maxDurationMinutes) && maxDurationMinutes >= 5 && maxDurationMinutes <= 480
			? Math.floor(maxDurationMinutes)
			: 60
	);
	const trimmedReasonLength = $derived(reason.trim().length);

	$effect(() => {
		if (!open) return;
		selectedCapabilities = [defaultCapability];
		durationMinutes = Math.min(effectiveMaxDuration, 60);
		reason = '';
		submitting = false;
		errorMsg = null;
		createdRequest = null;
	});

	function toggleCapability(cap: JITCapability): void {
		if (selectedCapabilities.includes(cap)) {
			selectedCapabilities = selectedCapabilities.filter((c) => c !== cap);
		} else {
			selectedCapabilities = [...selectedCapabilities, cap];
		}
	}

	async function handleSubmit(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		if (submitting) return;
		errorMsg = null;

		if (selectedCapabilities.length === 0) {
			errorMsg = 'Select at least one capability.';
			return;
		}
		const dur = Number(durationMinutes);
		if (!Number.isInteger(dur) || dur < 5 || dur > effectiveMaxDuration) {
			errorMsg = `Duration must be between 5 and ${effectiveMaxDuration} minutes.`;
			return;
		}
		const cleanReason = reason.trim();
		if (cleanReason.length < 10 || cleanReason.length > 500) {
			errorMsg = 'Reason must be between 10 and 500 characters.';
			return;
		}

		submitting = true;
		try {
			const res = await requestJITAccess({
				server_id: serverId,
				capabilities: [...selectedCapabilities],
				duration_minutes: dur,
				reason: cleanReason
			});
			createdRequest = res.request;
			await onCreated?.(res.request);
		} catch (err) {
			errorMsg = formatApprovalApiError(err, 'Unable to submit JIT access request.');
		} finally {
			submitting = false;
		}
	}
</script>

<ModalShell
	{open}
	title="Request Just-in-Time Access"
	titleId="request-jit-modal-title"
	descriptionText={`Submit a time-bounded access request for ${serverName || `Server #${serverId}`}.`}
	size="lg"
	busy={submitting}
	testId="request-jit-modal"
	onClose={() => {
		if (!submitting) onClose();
	}}
>
	{#snippet headerIcon()}
		<KeyRound class="size-4 text-amber-600 dark:text-amber-400" aria-hidden="true" />
	{/snippet}

	<form autocomplete="off" onsubmit={handleSubmit} novalidate>
		<Card.Content class="space-y-4 px-5 py-4 text-xs">
			{#if errorMsg}
				<div
					role="alert"
					data-testid="request-jit-error"
					class="flex items-start gap-2 rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-destructive"
				>
					<AlertCircle class="mt-0.5 size-4 shrink-0" aria-hidden="true" />
					<span>{errorMsg}</span>
				</div>
			{/if}

			{#if createdRequest}
				<div
					role="status"
					data-testid="request-jit-success"
					class="space-y-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3.5 py-3 text-emerald-800 dark:text-emerald-200"
				>
					<div class="flex items-center gap-2 font-medium">
						<CheckCircle2 class="size-4 shrink-0" aria-hidden="true" />
						<span>JIT access request #{createdRequest.id} submitted for administrator review.</span>
					</div>
					<p class="text-[11px]">
						An administrator must approve your request before temporary access becomes active.
					</p>
					<a
						href={`/security?tab=approvals&request=${createdRequest.id}`}
						data-testid="request-jit-review-link"
						class="inline-block font-medium underline hover:opacity-80"
					>
						View approval request #{createdRequest.id}
					</a>
				</div>
			{:else}
				<div class="space-y-2">
					<span class="block text-xs font-medium text-foreground">
						Capabilities <span class="text-destructive">*</span>
					</span>
					<div class="grid grid-cols-1 gap-2 sm:grid-cols-3">
						{#each ALL_CAPABILITIES as cap (cap)}
							<label
								class="flex cursor-pointer items-center gap-2 rounded-md border border-border bg-background px-3 py-2 text-xs hover:bg-muted/30"
							>
								<input
									type="checkbox"
									checked={selectedCapabilities.includes(cap)}
									onchange={() => toggleCapability(cap)}
									disabled={submitting}
									data-testid={`jit-cap-${cap}`}
									class="size-3.5 rounded border border-input accent-primary"
								/>
								<span class="font-medium text-foreground">{formatCapabilityLabel(cap)}</span>
							</label>
						{/each}
					</div>
				</div>

				<div class="space-y-1.5">
					<label for="jit-duration-minutes" class="block text-xs font-medium text-foreground">
						Duration (minutes) <span class="text-destructive">*</span>
					</label>
					<div class="flex items-center gap-2">
						<input
							id="jit-duration-minutes"
							type="number"
							min={5}
							max={effectiveMaxDuration}
							bind:value={durationMinutes}
							disabled={submitting}
							data-testid="jit-duration-input"
							class="h-8 w-28 rounded-md border border-input bg-background px-2.5 font-mono text-xs tabular-nums text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
						/>
						<span class="font-mono text-[11px] tabular-nums text-muted-foreground">
							5–{effectiveMaxDuration} min max for this server
						</span>
					</div>
				</div>

				<div class="space-y-1.5">
					<div class="flex items-center justify-between">
						<label for="jit-reason-input" class="block text-xs font-medium text-foreground">
							Reason <span class="text-destructive">*</span>
						</label>
						<span
							data-testid="jit-reason-counter"
							class={`font-mono text-[11px] tabular-nums ${
								trimmedReasonLength > 0 && trimmedReasonLength < 10
									? 'text-destructive'
									: 'text-muted-foreground'
							}`}
						>
							{trimmedReasonLength}/500 (min 10)
						</span>
					</div>
					<textarea
						id="jit-reason-input"
						rows="3"
						maxlength="500"
						bind:value={reason}
						disabled={submitting}
						data-testid="jit-reason-input"
						placeholder="Explain why temporary access is needed (e.g. ticket ID, incident context)…"
						class="w-full rounded-md border border-input bg-background px-3 py-2 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
					></textarea>
				</div>
			{/if}
		</Card.Content>

		<Card.Footer class="flex justify-end gap-2 border-t border-border px-5 py-3.5 [.border-t]:pt-3.5">
			<Button
				type="button"
				variant="outline"
				size="sm"
				disabled={submitting}
				onclick={onClose}
			>
				{createdRequest ? 'Close' : 'Cancel'}
			</Button>
			{#if !createdRequest}
				<Button
					type="submit"
					size="sm"
					disabled={submitting}
					data-testid="request-jit-submit-btn"
				>
					{#if submitting}
						<Loader2 class="mr-1.5 size-3.5 animate-spin" aria-hidden="true" />
						Submitting…
					{:else}
						Submit Request
					{/if}
				</Button>
			{/if}
		</Card.Footer>
	</form>
</ModalShell>
