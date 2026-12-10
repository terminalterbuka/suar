<script lang="ts" module>
	import type { AlertChannel } from '$lib/alerts/types';

	export type AlertChannelModalState =
		| { kind: 'create' }
		| { kind: 'edit'; channel: AlertChannel };
</script>

<script lang="ts">
	import { AlertCircle, Loader2, X } from '@lucide/svelte';
	import {
		createAlertChannel,
		formatAlertApiError,
		formatChannelKind,
		updateAlertChannel
	} from '$lib/alerts/client';
	import type { AlertChannelInput, AlertChannelKind } from '$lib/alerts/types';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import { Select } from '$lib/components/ui/select';

	let {
		modal,
		onClose,
		onSuccess
	}: {
		modal: AlertChannelModalState | null;
		onClose: () => void;
		onSuccess: (notice: string) => Promise<void> | void;
	} = $props();

	const KIND_OPTIONS = [
		{ value: 'telegram', label: 'Telegram Bot' },
		{ value: 'webhook', label: 'Webhook' }
	];

	let busy = $state(false);
	let errorMsg = $state<string | null>(null);

	let name = $state('');
	let kind = $state<AlertChannelKind>('telegram');
	let enabled = $state(true);

	// Telegram fields
	let botToken = $state('');
	let chatId = $state('');

	// Webhook fields
	let webhookUrl = $state('');
	let webhookSecret = $state('');
	let customHeaderName = $state('');
	let customHeaderValue = $state('');

	$effect(() => {
		if (!modal) return;
		errorMsg = null;
		busy = false;
		if (modal.kind === 'create') {
			name = '';
			kind = 'telegram';
			enabled = true;
			botToken = '';
			chatId = '';
			webhookUrl = '';
			webhookSecret = '';
			customHeaderName = '';
			customHeaderValue = '';
		} else {
			name = modal.channel.name;
			kind = modal.channel.kind;
			enabled = modal.channel.enabled;
			botToken = '';
			chatId = '';
			webhookUrl = '';
			webhookSecret = '';
			customHeaderName = modal.channel.customHeaderName ?? '';
			customHeaderValue = '';
		}
	});

	const isEdit = $derived(modal?.kind === 'edit');
	const title = $derived(isEdit ? 'Edit notification channel' : 'Create notification channel');

	function validateUrl(raw: string): boolean {
		try {
			const parsed = new URL(raw);
			return parsed.protocol === 'http:' || parsed.protocol === 'https:';
		} catch {
			return false;
		}
	}

	async function handleSubmit(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		if (!modal || busy) return;
		errorMsg = null;

		const cleanName = name.trim();
		if (!cleanName) {
			errorMsg = 'Channel name is required.';
			return;
		}

		if (kind === 'telegram') {
			if (!isEdit) {
				if (!botToken.trim()) {
					errorMsg = 'Telegram bot token is required.';
					return;
				}
				if (!chatId.trim()) {
					errorMsg = 'Telegram chat ID is required.';
					return;
				}
			}
		} else {
			const cleanUrl = webhookUrl.trim();
			if (!isEdit && !cleanUrl) {
				errorMsg = 'Webhook URL is required.';
				return;
			}
			if (cleanUrl && !validateUrl(cleanUrl)) {
				errorMsg = 'Webhook URL must be a valid http:// or https:// URL.';
				return;
			}
		}

		const payload: AlertChannelInput = {
			name: cleanName,
			kind,
			enabled,
			...(kind === 'telegram'
				? {
						telegram: {
							botToken: botToken.trim(),
							chatId: chatId.trim()
						}
					}
				: {
						webhook: {
							url: webhookUrl.trim(),
							secret: webhookSecret,
							customHeaderName: customHeaderName.trim(),
							customHeaderValue
						}
					})
		};

		busy = true;
		try {
			if (modal.kind === 'create') {
				const created = await createAlertChannel(payload);
				await onSuccess(`Created channel "${created.name}".`);
			} else {
				const updated = await updateAlertChannel(modal.channel.id, payload);
				await onSuccess(`Updated channel "${updated.name}".`);
			}
		} catch (err) {
			errorMsg = formatAlertApiError(err, 'Unable to save notification channel.');
		} finally {
			busy = false;
		}
	}

	const inputClass =
		'h-8 w-full rounded-md border border-input bg-background px-2.5 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring';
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
		aria-labelledby="alert-channel-modal-title"
		class="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-xs dark:bg-black/70"
	>
		<Card.Root class="w-full max-w-lg gap-0 py-0 shadow-lg">
			<Card.Header class="flex flex-row items-start justify-between gap-4 border-b border-border px-5 py-4">
				<div>
					<Card.Title id="alert-channel-modal-title" class="text-base">{title}</Card.Title>
					<Card.Description class="mt-0.5 text-xs">
						{#if modal.kind === 'edit'}
							Updating <span class="font-medium text-foreground">{modal.channel.name}</span>
							{#if modal.channel.targetHint}
								<span class="font-mono text-muted-foreground">({modal.channel.targetHint})</span>
							{/if}
						{:else}
							Configure a Telegram bot or HTTP webhook destination for alert notifications.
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

			<form onsubmit={handleSubmit} novalidate>
				<Card.Content class="max-h-[75vh] space-y-3.5 overflow-y-auto px-5 py-4">
					{#if errorMsg}
						<div
							role="alert"
							data-testid="alert-channel-modal-error"
							class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
						>
							<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
							<span>{errorMsg}</span>
						</div>
					{/if}

					<div class="space-y-1.5">
						<label for="channel-name" class="block text-xs font-medium text-foreground">
							Channel name
						</label>
						<input
							id="channel-name"
							type="text"
							autocomplete="off"
							placeholder="Ops Telegram"
							bind:value={name}
							disabled={busy}
							class={inputClass}
						/>
					</div>

					<div class="space-y-1.5">
						<label for="channel-kind" class="block text-xs font-medium text-foreground">
							Channel type
						</label>
						{#if isEdit}
							<div class="flex items-center justify-between rounded-md border border-border bg-muted/40 px-3 py-1.5">
								<span class="text-xs font-medium text-foreground">{formatChannelKind(kind)}</span>
								<Badge variant="outline" class="text-[11px]">Fixed</Badge>
							</div>
						{:else}
							<Select
								id="channel-kind"
								aria-label="Channel type"
								class="w-full"
								options={KIND_OPTIONS}
								value={kind}
								disabled={busy}
								onchange={(val) => (kind = val as AlertChannelKind)}
							/>
						{/if}
					</div>

					{#if isEdit}
						<p class="rounded-md border border-border bg-muted/40 px-3 py-2 text-xs text-muted-foreground">
							Leave credential or secret fields blank to preserve the existing encrypted values.
						</p>
					{/if}

					{#if kind === 'telegram'}
						<div class="space-y-1.5">
							<label for="channel-telegram-token" class="block text-xs font-medium text-foreground">
								Bot token
							</label>
							<input
								id="channel-telegram-token"
								type="password"
								autocomplete="off"
								placeholder={isEdit ? 'Leave blank to keep existing bot token' : '123456789:ABCdef...'}
								bind:value={botToken}
								disabled={busy}
								class={inputClass}
							/>
						</div>

						<div class="space-y-1.5">
							<label for="channel-telegram-chat-id" class="block text-xs font-medium text-foreground">
								Chat ID
							</label>
							<input
								id="channel-telegram-chat-id"
								type="text"
								autocomplete="off"
								placeholder={isEdit ? 'Leave blank to keep existing chat ID' : '-1001234567890'}
								bind:value={chatId}
								disabled={busy}
								class={inputClass}
							/>
						</div>
					{:else}
						<div class="space-y-1.5">
							<label for="channel-webhook-url" class="block text-xs font-medium text-foreground">
								Webhook URL
							</label>
							<input
								id="channel-webhook-url"
								type="url"
								autocomplete="off"
								placeholder={isEdit ? 'Leave blank to keep existing URL' : 'https://hooks.example.com/suar'}
								bind:value={webhookUrl}
								disabled={busy}
								class={inputClass}
							/>
						</div>

						<div class="space-y-1.5">
							<label for="channel-webhook-secret" class="block text-xs font-medium text-foreground">
								Signing secret
							</label>
							<input
								id="channel-webhook-secret"
								type="password"
								autocomplete="off"
								placeholder={isEdit ? 'Leave blank to keep existing signing secret' : 'Optional HMAC secret'}
								bind:value={webhookSecret}
								disabled={busy}
								class={inputClass}
							/>
						</div>

						<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
							<div class="space-y-1.5">
								<label for="channel-custom-header-name" class="block text-xs font-medium text-foreground">
									Custom header name
								</label>
								<input
									id="channel-custom-header-name"
									type="text"
									autocomplete="off"
									placeholder="X-Webhook-Token"
									bind:value={customHeaderName}
									disabled={busy}
									class={inputClass}
								/>
							</div>

							<div class="space-y-1.5">
								<label for="channel-custom-header-value" class="block text-xs font-medium text-foreground">
									Custom header value
								</label>
								<input
									id="channel-custom-header-value"
									type="password"
									autocomplete="off"
									placeholder={isEdit ? 'Leave blank to keep existing value' : 'Optional header value'}
									bind:value={customHeaderValue}
									disabled={busy}
									class={inputClass}
								/>
							</div>
						</div>
					{/if}

					<label class="flex items-center gap-2 pt-1 text-xs text-foreground">
						<input
							type="checkbox"
							bind:checked={enabled}
							disabled={busy}
							class="size-3.5 rounded border border-input accent-primary"
						/>
						<span>Enable this notification channel</span>
					</label>
				</Card.Content>

				<Card.Footer class="flex justify-end gap-2 border-t border-border px-5 py-3.5 [.border-t]:pt-3.5">
					<Button type="button" variant="outline" size="sm" onclick={onClose} disabled={busy}>
						Cancel
					</Button>
					<Button type="submit" size="sm" disabled={busy}>
						{#if busy}
							<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
						{/if}
						<span>{isEdit ? 'Save channel' : 'Create channel'}</span>
					</Button>
				</Card.Footer>
			</form>
		</Card.Root>
	</div>
{/if}
