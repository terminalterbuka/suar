<script lang="ts">
	import {
		AlertCircle,
		AlertTriangle,
		CheckCircle2,
		Clock,
		Loader2,
		ShieldAlert,
		ShieldCheck,
		XCircle
	} from '@lucide/svelte';
	import type { CurrentUserWithPermissions } from '$lib/api/client';
	import {
		approveRequest,
		cancelRequest,
		formatApprovalApiError,
		formatApprovalKind,
		formatCapabilityLabel,
		formatRemainingTime,
		isActiveJITGrant,
		rejectRequest,
		revokeGrant,
		type ApprovalRequest,
		type ApprovalStatus
	} from '$lib/api/approvals';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import ModalShell from '$lib/components/ui/ModalShell.svelte';
	import { formatAbsoluteTime } from '$lib/fleet/format';

	let {
		request,
		currentUser = null,
		onClose,
		onUpdated
	}: {
		request: ApprovalRequest | null;
		currentUser?: CurrentUserWithPermissions | null;
		onClose: () => void;
		onUpdated?: (updated: ApprovalRequest, notice: string) => Promise<void> | void;
	} = $props();

	let decisionNote = $state('');
	let busyAction = $state<'approve' | 'reject' | 'cancel' | 'revoke' | null>(null);
	let errorMsg = $state<string | null>(null);
	let statusNotice = $state<string | null>(null);

	const isAdmin = $derived(currentUser?.role === 'admin');
	const isRequester = $derived(
		Boolean(
			request &&
				currentUser &&
				request.requester_user_id !== null &&
				request.requester_user_id !== undefined &&
				request.requester_user_id === currentUser.id
		)
	);
	const canDecide = $derived(Boolean(request && request.status === 'pending' && isAdmin && !isRequester));
	const isSelfPendingAdmin = $derived(
		Boolean(request && request.status === 'pending' && isAdmin && isRequester)
	);
	const canCancel = $derived(Boolean(request && request.status === 'pending' && isRequester));
	const canRevoke = $derived(Boolean(request && isAdmin && isActiveJITGrant(request)));

	const summaryEntries = $derived.by(() => {
		if (!request?.payload_summary) return [];
		const entries: Array<{ key: string; value: string }> = [];
		for (const [key, raw] of Object.entries(request.payload_summary)) {
			if (key === 'raw_arguments_json') continue;
			if (raw === null || raw === undefined || raw === '') continue;
			let formatted: string;
			if (Array.isArray(raw)) {
				formatted = raw.map((item) => (typeof item === 'string' ? item : JSON.stringify(item))).join(', ');
			} else if (typeof raw === 'object') {
				formatted = JSON.stringify(raw);
			} else {
				formatted = String(raw);
			}
			entries.push({ key, value: formatted });
		}
		return entries;
	});

	$effect(() => {
		void request?.id;
		decisionNote = '';
		busyAction = null;
		errorMsg = null;
		statusNotice = null;
	});

	function statusBadgeClass(status: ApprovalStatus): string {
		switch (status) {
			case 'approved':
				return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300';
			case 'pending':
				return 'border-amber-500/40 bg-amber-500/10 text-amber-800 dark:text-amber-300';
			case 'rejected':
			case 'revoked':
				return 'border-destructive/30 bg-destructive/10 text-destructive';
			default:
				return 'border-border bg-muted/40 text-muted-foreground';
		}
	}

	async function handleApprove(): Promise<void> {
		if (!request || !canDecide || busyAction !== null) return;
		if (decisionNote.trim().length > 500) {
			errorMsg = 'Decision note must be 500 characters or fewer.';
			return;
		}
		busyAction = 'approve';
		errorMsg = null;
		statusNotice = null;
		try {
			const res = await approveRequest(request.id, decisionNote);
			const msg = `Approved request #${res.request.id}.`;
			statusNotice = msg;
			await onUpdated?.(res.request, msg);
		} catch (err) {
			errorMsg = formatApprovalApiError(err, 'Unable to approve request.');
		} finally {
			busyAction = null;
		}
	}

	async function handleReject(): Promise<void> {
		if (!request || !canDecide || busyAction !== null) return;
		if (decisionNote.trim().length > 500) {
			errorMsg = 'Decision note must be 500 characters or fewer.';
			return;
		}
		busyAction = 'reject';
		errorMsg = null;
		statusNotice = null;
		try {
			const res = await rejectRequest(request.id, decisionNote);
			const msg = `Rejected request #${res.request.id}.`;
			statusNotice = msg;
			await onUpdated?.(res.request, msg);
		} catch (err) {
			errorMsg = formatApprovalApiError(err, 'Unable to reject request.');
		} finally {
			busyAction = null;
		}
	}

	async function handleCancel(): Promise<void> {
		if (!request || !canCancel || busyAction !== null) return;
		busyAction = 'cancel';
		errorMsg = null;
		statusNotice = null;
		try {
			const res = await cancelRequest(request.id);
			const msg = `Cancelled request #${res.request.id}.`;
			statusNotice = msg;
			await onUpdated?.(res.request, msg);
		} catch (err) {
			errorMsg = formatApprovalApiError(err, 'Unable to cancel request.');
		} finally {
			busyAction = null;
		}
	}

	async function handleRevoke(): Promise<void> {
		if (!request || !canRevoke || busyAction !== null) return;
		if (decisionNote.trim().length > 500) {
			errorMsg = 'Decision note must be 500 characters or fewer.';
			return;
		}
		busyAction = 'revoke';
		errorMsg = null;
		statusNotice = null;
		try {
			const res = await revokeGrant(request.id, decisionNote);
			const disconnected = res.disconnected_sessions ?? 0;
			const msg =
				disconnected > 0
					? `Revoked grant #${res.request.id} and disconnected ${disconnected} active WebSSH session${disconnected === 1 ? '' : 's'}.`
					: `Revoked grant #${res.request.id}.`;
			statusNotice = msg;
			await onUpdated?.(res.request, msg);
		} catch (err) {
			errorMsg = formatApprovalApiError(err, 'Unable to revoke grant.');
		} finally {
			busyAction = null;
		}
	}
</script>

<ModalShell
	open={Boolean(request)}
	title={request ? `Approval Request #${request.id}` : 'Approval Request'}
	titleId="approval-decision-modal-title"
	descriptionText={request ? `${formatApprovalKind(request.kind)} · Review details before deciding.` : ''}
	size="xl"
	busy={busyAction !== null}
	testId="approval-decision-modal"
	onClose={() => {
		if (busyAction === null) onClose();
	}}
>
	{#if request}
		<form
			autocomplete="off"
			onsubmit={(e) => {
				e.preventDefault();
				if (canDecide) void handleApprove();
			}}
			novalidate
		>
			<Card.Content class="max-h-[75vh] space-y-4 overflow-y-auto px-5 py-4 text-xs">
				{#if errorMsg}
					<div
						role="alert"
						data-testid="approval-decision-error"
						class="flex items-start gap-2 rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-destructive"
					>
						<AlertCircle class="mt-0.5 size-4 shrink-0" aria-hidden="true" />
						<span>{errorMsg}</span>
					</div>
				{/if}

				{#if statusNotice}
					<div
						role="status"
						data-testid="approval-decision-notice"
						class="flex items-start gap-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-emerald-700 dark:text-emerald-300"
					>
						<CheckCircle2 class="mt-0.5 size-4 shrink-0" aria-hidden="true" />
						<span>{statusNotice}</span>
					</div>
				{/if}

				<!-- Header badges -->
				<div class="flex flex-wrap items-center gap-2">
					<Badge variant="secondary" class="text-[11px]">
						{formatApprovalKind(request.kind)}
					</Badge>
					<Badge
						variant="outline"
						data-testid="approval-detail-status"
						class={`text-[11px] capitalize ${statusBadgeClass(request.status)}`}
					>
						{request.status}
					</Badge>
					{#if request.requested_duration_minutes > 0}
						<Badge variant="outline" class="font-mono text-[11px] tabular-nums">
							{request.requested_duration_minutes}m duration
						</Badge>
					{/if}
					{#if request.requester_mcp_token_id}
						<Badge variant="outline" class="font-mono text-[11px] tabular-nums">
							MCP Token #{request.requester_mcp_token_id}
						</Badge>
					{/if}
				</div>

				<!-- Reason -->
				<div class="space-y-1 rounded-md border border-border bg-muted/20 p-3">
					<span class="block text-[11px] font-medium uppercase tracking-wide text-muted-foreground">
						Reason
					</span>
					<p class="whitespace-pre-wrap break-words text-sm text-foreground" data-testid="approval-detail-reason">
						{request.reason}
					</p>
				</div>

				<!-- Metadata grid -->
				<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
					<div class="space-y-1 rounded-md border border-border p-3">
						<span class="block text-[11px] font-medium uppercase tracking-wide text-muted-foreground">
							Target Servers
						</span>
						<div class="font-mono text-xs tabular-nums text-foreground">
							{#if request.target_server_ids.length > 0}
								{request.target_server_ids.map((id) => `#${id}`).join(', ')}
							{:else}
								Global / None
							{/if}
						</div>
					</div>

					<div class="space-y-1 rounded-md border border-border p-3">
						<span class="block text-[11px] font-medium uppercase tracking-wide text-muted-foreground">
							Capabilities
						</span>
						<div class="flex flex-wrap gap-1.5">
							{#if request.capabilities.length > 0}
								{#each request.capabilities as cap (cap)}
									<Badge variant="outline" class="text-[11px]">{formatCapabilityLabel(cap)}</Badge>
								{/each}
							{:else}
								<span class="text-muted-foreground">—</span>
							{/if}
						</div>
					</div>

					<div class="space-y-1 rounded-md border border-border p-3">
						<span class="block text-[11px] font-medium uppercase tracking-wide text-muted-foreground">
							Submitted &amp; Expiry
						</span>
						<div class="space-y-0.5 font-mono text-[11px] tabular-nums text-foreground">
							<div>Created: {formatAbsoluteTime(request.created_at) ?? request.created_at}</div>
							{#if request.status === 'pending'}
								<div class="flex items-center gap-1 text-amber-800 dark:text-amber-300">
									<Clock class="size-3 shrink-0" aria-hidden="true" />
									<span>Expires: {formatRemainingTime(request.pending_expires_at)}</span>
								</div>
							{:else if request.grant_expires_at}
								<div class="flex items-center gap-1 text-emerald-700 dark:text-emerald-300">
									<Clock class="size-3 shrink-0" aria-hidden="true" />
									<span>Grant expires: {formatAbsoluteTime(request.grant_expires_at) ?? request.grant_expires_at} ({formatRemainingTime(request.grant_expires_at)})</span>
								</div>
							{/if}
						</div>
					</div>

					<div class="space-y-1 rounded-md border border-border p-3">
						<span class="block text-[11px] font-medium uppercase tracking-wide text-muted-foreground">
							Integrity &amp; Execution
						</span>
						<div class="space-y-0.5 font-mono text-[11px] text-foreground">
							{#if request.payload_digest}
								<div title={request.payload_digest}>
									Digest: {request.payload_digest.slice(0, 16)}…
								</div>
							{:else}
								<div class="text-muted-foreground">Digest: —</div>
							{/if}
							{#if request.execution_ref_id}
								<div data-testid="approval-detail-exec-ref">
									Execution Ref: {request.execution_ref_id}
								</div>
							{/if}
						</div>
					</div>
				</div>

				<!-- Payload summary -->
				{#if summaryEntries.length > 0}
					<div class="space-y-1.5 rounded-md border border-border p-3" data-testid="approval-payload-summary">
						<span class="block text-[11px] font-medium uppercase tracking-wide text-muted-foreground">
							Action Summary
						</span>
						<dl class="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
							{#each summaryEntries as entry (entry.key)}
								<div class="rounded bg-muted/30 px-2.5 py-1.5">
									<dt class="font-mono text-[10px] text-muted-foreground">{entry.key}</dt>
									<dd class="mt-0.5 break-all font-mono text-[11px] text-foreground">
										{entry.value}
									</dd>
								</div>
							{/each}
						</dl>
					</div>
				{/if}

				{#if request.decision_note}
					<div class="space-y-1 rounded-md border border-border bg-muted/20 p-3" data-testid="approval-existing-note">
						<span class="block text-[11px] font-medium uppercase tracking-wide text-muted-foreground">
							Decision Note
						</span>
						<p class="whitespace-pre-wrap break-words text-foreground">{request.decision_note}</p>
					</div>
				{/if}

				{#if isSelfPendingAdmin}
					<div
						role="status"
						data-testid="approval-four-eyes-notice"
						class="flex items-start gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2.5 text-amber-900 dark:text-amber-200"
					>
						<ShieldAlert class="mt-0.5 size-4 shrink-0" aria-hidden="true" />
						<span>Four-Eyes Principle: another admin must review your request.</span>
					</div>
				{/if}

				{#if canDecide || canRevoke}
					<div class="space-y-1.5">
						<div class="flex items-center justify-between">
							<label for="approval-decision-note" class="text-xs font-medium text-foreground">
								Decision Note (optional)
							</label>
							<span class="font-mono text-[11px] tabular-nums text-muted-foreground">
								{decisionNote.trim().length}/500
							</span>
						</div>
						<textarea
							id="approval-decision-note"
							rows="2"
							maxlength="500"
							disabled={busyAction !== null}
							bind:value={decisionNote}
							placeholder={canRevoke ? 'Reason for revoking grant (optional)…' : 'Add a review note for the audit trail (optional)…'}
							class="w-full rounded-md border border-input bg-background px-3 py-2 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
						></textarea>
					</div>
				{/if}
			</Card.Content>

			<Card.Footer class="flex flex-wrap items-center justify-end gap-2 border-t border-border px-5 py-3.5 [.border-t]:pt-3.5">
				<Button
					type="button"
					variant="outline"
					size="sm"
					disabled={busyAction !== null}
					onclick={onClose}
				>
					Close
				</Button>

				{#if canCancel}
					<Button
						type="button"
						variant="outline"
						size="sm"
						class="border-destructive/40 text-destructive hover:bg-destructive/10 hover:text-destructive"
						disabled={busyAction !== null}
						onclick={() => void handleCancel()}
						data-testid="approval-cancel-btn"
					>
						{#if busyAction === 'cancel'}
							<Loader2 class="mr-1.5 size-3.5 animate-spin" aria-hidden="true" />
							Cancelling…
						{:else}
							<XCircle class="mr-1.5 size-3.5" aria-hidden="true" />
							Cancel Request
						{/if}
					</Button>
				{/if}

				{#if canDecide}
					<Button
						type="button"
						variant="outline"
						size="sm"
						class="border-destructive/40 text-destructive hover:bg-destructive/10 hover:text-destructive"
						disabled={busyAction !== null}
						onclick={() => void handleReject()}
						data-testid="approval-reject-btn"
					>
						{#if busyAction === 'reject'}
							<Loader2 class="mr-1.5 size-3.5 animate-spin" aria-hidden="true" />
							Rejecting…
						{:else}
							<XCircle class="mr-1.5 size-3.5" aria-hidden="true" />
							Reject
						{/if}
					</Button>
					<Button
						type="submit"
						size="sm"
						disabled={busyAction !== null}
						data-testid="approval-approve-btn"
					>
						{#if busyAction === 'approve'}
							<Loader2 class="mr-1.5 size-3.5 animate-spin" aria-hidden="true" />
							Approving…
						{:else}
							<ShieldCheck class="mr-1.5 size-3.5" aria-hidden="true" />
							Approve
						{/if}
					</Button>
				{/if}

				{#if canRevoke}
					<Button
						type="button"
						variant="destructive"
						size="sm"
						disabled={busyAction !== null}
						onclick={() => void handleRevoke()}
						data-testid="approval-revoke-btn"
					>
						{#if busyAction === 'revoke'}
							<Loader2 class="mr-1.5 size-3.5 animate-spin" aria-hidden="true" />
							Revoking…
						{:else}
							<AlertTriangle class="mr-1.5 size-3.5" aria-hidden="true" />
							Revoke Grant
						{/if}
					</Button>
				{/if}
			</Card.Footer>
		</form>
	{/if}
</ModalShell>
