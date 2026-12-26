<script lang="ts" module>
	import type { AlertChannel } from '$lib/alerts/types';

	export type AlertChannelModalState =
		| { kind: 'create' }
		| { kind: 'edit'; channel: AlertChannel };
</script>

<script lang="ts">
	import { AlertCircle, Loader2 } from '@lucide/svelte';
	import {
		createAlertChannel,
		formatAlertApiError,
		formatChannelKind,
		updateAlertChannel
	} from '$lib/alerts/client';
	import type {
		AlertChannelInput,
		AlertChannelKind,
		NtfyAuthMode,
		SMTPTLSMode
	} from '$lib/alerts/types';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import ModalShell from '$lib/components/ui/ModalShell.svelte';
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
		{ value: 'webhook', label: 'Webhook' },
		{ value: 'ntfy', label: 'ntfy' },
		{ value: 'smtp', label: 'SMTP' }
	];

	const NTFY_AUTH_OPTIONS = [
		{ value: 'none', label: 'None' },
		{ value: 'bearer', label: 'Bearer Token' },
		{ value: 'basic', label: 'Basic Auth' }
	];

	const SMTP_TLS_OPTIONS = [
		{ value: 'starttls', label: 'STARTTLS (Recommended)' },
		{ value: 'smtps', label: 'SMTPS (Implicit TLS)' },
		{ value: 'none', label: 'None (Unencrypted)' }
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

	// ntfy fields
	let ntfyServerUrl = $state('https://ntfy.sh');
	let ntfyTopic = $state('');
	let ntfyAuthMode = $state<NtfyAuthMode>('none');
	let ntfyUsername = $state('');
	let ntfySecret = $state('');
	let ntfyClearSecret = $state(false);

	// SMTP fields
	let smtpHost = $state('');
	let smtpPort = $state<string | number>('587');
	let smtpTlsMode = $state<SMTPTLSMode>('starttls');
	let smtpUsername = $state('');
	let smtpPassword = $state('');
	let smtpClearPassword = $state(false);
	let smtpFromAddress = $state('');
	let smtpToAddressesText = $state('');
	let smtpSubjectPrefix = $state('[Suar]');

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
			ntfyServerUrl = 'https://ntfy.sh';
			ntfyTopic = '';
			ntfyAuthMode = 'none';
			ntfyUsername = '';
			ntfySecret = '';
			ntfyClearSecret = false;
			smtpHost = '';
			smtpPort = '587';
			smtpTlsMode = 'starttls';
			smtpUsername = '';
			smtpPassword = '';
			smtpClearPassword = false;
			smtpFromAddress = '';
			smtpToAddressesText = '';
			smtpSubjectPrefix = '[Suar]';
		} else {
			const ch = modal.channel;
			name = ch.name;
			kind = ch.kind;
			enabled = ch.enabled;
			botToken = '';
			chatId = '';
			webhookUrl = '';
			webhookSecret = '';
			customHeaderName = ch.customHeaderName ?? '';
			customHeaderValue = '';
			ntfyServerUrl = ch.ntfy?.server_url ?? 'https://ntfy.sh';
			ntfyTopic = ch.ntfy?.topic ?? '';
			ntfyAuthMode = ch.ntfy?.auth_mode ?? 'none';
			ntfyUsername = ch.ntfy?.username ?? '';
			ntfySecret = '';
			ntfyClearSecret = false;
			smtpHost = ch.smtp?.host ?? '';
			smtpPort = ch.smtp?.port != null ? String(ch.smtp.port) : '587';
			smtpTlsMode = ch.smtp?.tls_mode ?? 'starttls';
			smtpUsername = ch.smtp?.username ?? '';
			smtpPassword = '';
			smtpClearPassword = false;
			smtpFromAddress = ch.smtp?.from_address ?? '';
			smtpToAddressesText = (ch.smtp?.to_addresses ?? []).join(', ');
			smtpSubjectPrefix = ch.smtp?.subject_prefix ?? '[Suar]';
		}
	});

	const isEdit = $derived(modal?.kind === 'edit');
	const title = $derived(isEdit ? 'Edit notification channel' : 'Create notification channel');
	const hasSavedNtfySecret = $derived(
		modal?.kind === 'edit' && Boolean(modal.channel.ntfy?.has_secret || modal.channel.hasSecret)
	);
	const hasSavedSMTPPassword = $derived(
		modal?.kind === 'edit' && Boolean(modal.channel.smtp?.has_password || modal.channel.hasSecret)
	);

	function validateUrl(raw: string): boolean {
		try {
			const parsed = new URL(raw);
			return parsed.protocol === 'http:' || parsed.protocol === 'https:';
		} catch {
			return false;
		}
	}

	function parseRecipients(raw: string): string[] {
		return raw
			.split(/[,\n]+/)
			.map((s) => s.trim())
			.filter((s) => s.length > 0);
	}

	function handleSmtpTlsModeChange(next: string): void {
		const mode = next as SMTPTLSMode;
		smtpTlsMode = mode;
		if (!isEdit) {
			if (mode === 'starttls' && (smtpPort === '465' || smtpPort === '25' || smtpPort === '')) {
				smtpPort = '587';
			} else if (mode === 'smtps' && (smtpPort === '587' || smtpPort === '25' || smtpPort === '')) {
				smtpPort = '465';
			} else if (mode === 'none' && (smtpPort === '587' || smtpPort === '465' || smtpPort === '')) {
				smtpPort = '25';
			}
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

		let payload: AlertChannelInput;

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
			payload = {
				name: cleanName,
				kind,
				enabled,
				telegram: {
					botToken: botToken.trim(),
					chatId: chatId.trim()
				}
			};
		} else if (kind === 'webhook') {
			const cleanUrl = webhookUrl.trim();
			if (!isEdit && !cleanUrl) {
				errorMsg = 'Webhook URL is required.';
				return;
			}
			if (cleanUrl && !validateUrl(cleanUrl)) {
				errorMsg = 'Webhook URL must be a valid http:// or https:// URL.';
				return;
			}
			payload = {
				name: cleanName,
				kind,
				enabled,
				webhook: {
					url: cleanUrl,
					secret: webhookSecret,
					customHeaderName: customHeaderName.trim(),
					customHeaderValue
				}
			};
		} else if (kind === 'ntfy') {
			const cleanServer = ntfyServerUrl.trim() || 'https://ntfy.sh';
			if (!validateUrl(cleanServer)) {
				errorMsg = 'ntfy Server URL must be a valid http:// or https:// URL.';
				return;
			}
			const cleanTopic = ntfyTopic.trim();
			if (!cleanTopic) {
				errorMsg = 'ntfy topic is required.';
				return;
			}
			if (ntfyAuthMode === 'basic' && !ntfyUsername.trim()) {
				errorMsg = 'Username is required for ntfy Basic Auth.';
				return;
			}
			if (ntfyAuthMode !== 'none' && !ntfySecret && (!isEdit || !hasSavedNtfySecret || ntfyClearSecret)) {
				errorMsg =
					ntfyAuthMode === 'bearer'
						? 'Bearer token is required for ntfy Bearer auth.'
						: 'Password is required for ntfy Basic Auth.';
				return;
			}
			payload = {
				name: cleanName,
				kind,
				enabled,
				ntfy: {
					server_url: cleanServer,
					topic: cleanTopic,
					auth_mode: ntfyAuthMode,
					username: ntfyAuthMode === 'basic' ? ntfyUsername.trim() : '',
					secret: ntfyClearSecret ? '' : ntfySecret,
					clear_secret: ntfyClearSecret
				}
			};
		} else {
			const cleanHost = smtpHost.trim();
			if (!cleanHost) {
				errorMsg = 'SMTP host is required.';
				return;
			}
			const parsedPort = Number(smtpPort);
			if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
				errorMsg = 'SMTP port must be a whole number between 1 and 65535.';
				return;
			}
			const cleanFrom = smtpFromAddress.trim();
			if (!cleanFrom || !cleanFrom.includes('@')) {
				errorMsg = 'A valid From email address is required.';
				return;
			}
			const recipients = parseRecipients(smtpToAddressesText);
			if (recipients.length === 0 || recipients.some((r) => !r.includes('@'))) {
				errorMsg = 'Enter at least one valid recipient email address.';
				return;
			}
			payload = {
				name: cleanName,
				kind,
				enabled,
				smtp: {
					host: cleanHost,
					port: parsedPort,
					tls_mode: smtpTlsMode,
					username: smtpUsername.trim(),
					password: smtpClearPassword ? '' : smtpPassword,
					clear_password: smtpClearPassword,
					from_address: cleanFrom,
					to_addresses: recipients,
					subject_prefix: smtpSubjectPrefix.trim() || '[Suar]'
				}
			};
		}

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

<ModalShell
	open={Boolean(modal)}
	{title}
	titleId="alert-channel-modal-title"
	size="md"
	{busy}
	testId="alert-channel-modal"
	{onClose}
>
	{#snippet description()}
		{#if modal?.kind === 'edit'}
			Updating <span class="font-medium text-foreground">{modal.channel.name}</span>
			{#if modal.channel.targetHint}
				<span class="font-mono text-muted-foreground">({modal.channel.targetHint})</span>
			{/if}
		{:else}
			Configure a Telegram, Webhook, ntfy, or SMTP destination for alert notifications.
		{/if}
	{/snippet}

	<form autocomplete="off" onsubmit={handleSubmit} novalidate>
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
					placeholder="Ops Alerts"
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
						autocomplete="new-password"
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
			{:else if kind === 'webhook'}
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
						autocomplete="new-password"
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
							autocomplete="new-password"
							placeholder={isEdit ? 'Leave blank to keep existing value' : 'Optional header value'}
							bind:value={customHeaderValue}
							disabled={busy}
							class={inputClass}
						/>
					</div>
				</div>
			{:else if kind === 'ntfy'}
				<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
					<div class="space-y-1.5">
						<label for="channel-ntfy-url" class="block text-xs font-medium text-foreground">
							Server URL
						</label>
						<input
							id="channel-ntfy-url"
							type="url"
							autocomplete="off"
							placeholder="https://ntfy.sh"
							bind:value={ntfyServerUrl}
							disabled={busy}
							class={inputClass}
						/>
					</div>
					<div class="space-y-1.5">
						<label for="channel-ntfy-topic" class="block text-xs font-medium text-foreground">
							Topic
						</label>
						<input
							id="channel-ntfy-topic"
							type="text"
							autocomplete="off"
							placeholder="suar-prod-alerts"
							bind:value={ntfyTopic}
							disabled={busy}
							class={inputClass}
						/>
					</div>
				</div>

				<div class="space-y-1.5">
					<label for="channel-ntfy-auth" class="block text-xs font-medium text-foreground">
						Authentication
					</label>
					<Select
						id="channel-ntfy-auth"
						aria-label="ntfy authentication mode"
						class="w-full"
						options={NTFY_AUTH_OPTIONS}
						value={ntfyAuthMode}
						disabled={busy}
						onchange={(val) => (ntfyAuthMode = val as NtfyAuthMode)}
					/>
				</div>

				{#if ntfyAuthMode === 'basic'}
					<div class="space-y-1.5">
						<label for="channel-ntfy-username" class="block text-xs font-medium text-foreground">
							Username
						</label>
						<input
							id="channel-ntfy-username"
							type="text"
							autocomplete="off"
							placeholder="ntfy-user"
							bind:value={ntfyUsername}
							disabled={busy}
							class={inputClass}
						/>
					</div>
				{/if}

				{#if ntfyAuthMode !== 'none'}
					<div class="space-y-1.5">
						<div class="flex items-center justify-between gap-2">
							<label for="channel-ntfy-secret" class="block text-xs font-medium text-foreground">
								{ntfyAuthMode === 'bearer' ? 'Bearer token' : 'Password'}
							</label>
							{#if hasSavedNtfySecret}
								<Badge variant="secondary" data-testid="ntfy-secret-configured" class="text-[10px]">
									Secret saved
								</Badge>
							{/if}
						</div>
						<input
							id="channel-ntfy-secret"
							type="password"
							autocomplete="new-password"
							placeholder={hasSavedNtfySecret ? 'Leave blank to keep existing secret' : 'tk_...'}
							bind:value={ntfySecret}
							disabled={busy || ntfyClearSecret}
							class={inputClass}
						/>
						{#if hasSavedNtfySecret}
							<label class="flex items-center gap-2 text-xs text-muted-foreground">
								<input
									type="checkbox"
									bind:checked={ntfyClearSecret}
									disabled={busy}
									data-testid="ntfy-clear-secret"
									class="size-3.5 rounded border border-input"
								/>
								<span>Clear saved secret</span>
							</label>
						{/if}
					</div>
				{/if}
			{:else}
				<div class="grid grid-cols-1 gap-3 sm:grid-cols-3">
					<div class="space-y-1.5 sm:col-span-2">
						<label for="channel-smtp-host" class="block text-xs font-medium text-foreground">
							SMTP Host
						</label>
						<input
							id="channel-smtp-host"
							type="text"
							autocomplete="off"
							placeholder="smtp.example.com"
							bind:value={smtpHost}
							disabled={busy}
							class={inputClass}
						/>
					</div>
					<div class="space-y-1.5">
						<label for="channel-smtp-port" class="block text-xs font-medium text-foreground">
							Port
						</label>
						<input
							id="channel-smtp-port"
							type="number"
							min="1"
							max="65535"
							bind:value={smtpPort}
							disabled={busy}
							class="{inputClass} font-mono tabular-nums"
						/>
					</div>
				</div>

				<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
					<div class="space-y-1.5">
						<label for="channel-smtp-tls" class="block text-xs font-medium text-foreground">
							TLS Mode
						</label>
						<Select
							id="channel-smtp-tls"
							aria-label="SMTP TLS mode"
							class="w-full"
							options={SMTP_TLS_OPTIONS}
							value={smtpTlsMode}
							disabled={busy}
							onchange={handleSmtpTlsModeChange}
						/>
					</div>
					<div class="space-y-1.5">
						<label for="channel-smtp-prefix" class="block text-xs font-medium text-foreground">
							Subject Prefix
						</label>
						<input
							id="channel-smtp-prefix"
							type="text"
							autocomplete="off"
							placeholder="[Suar]"
							bind:value={smtpSubjectPrefix}
							disabled={busy}
							class={inputClass}
						/>
					</div>
				</div>

				<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
					<div class="space-y-1.5">
						<label for="channel-smtp-username" class="block text-xs font-medium text-foreground">
							Username (optional)
						</label>
						<input
							id="channel-smtp-username"
							type="text"
							autocomplete="off"
							placeholder="alerts@example.com"
							bind:value={smtpUsername}
							disabled={busy}
							class={inputClass}
						/>
					</div>
					<div class="space-y-1.5">
						<div class="flex items-center justify-between gap-2">
							<label for="channel-smtp-password" class="block text-xs font-medium text-foreground">
								Password (optional)
							</label>
							{#if hasSavedSMTPPassword}
								<Badge variant="secondary" data-testid="smtp-password-configured" class="text-[10px]">
									Password saved
								</Badge>
							{/if}
						</div>
						<input
							id="channel-smtp-password"
							type="password"
							autocomplete="new-password"
							placeholder={hasSavedSMTPPassword ? 'Leave blank to keep existing password' : 'SMTP password'}
							bind:value={smtpPassword}
							disabled={busy || smtpClearPassword}
							class={inputClass}
						/>
						{#if hasSavedSMTPPassword}
							<label class="flex items-center gap-2 text-xs text-muted-foreground">
								<input
									type="checkbox"
									bind:checked={smtpClearPassword}
									disabled={busy}
									data-testid="smtp-clear-password"
									class="size-3.5 rounded border border-input"
								/>
								<span>Clear saved password</span>
							</label>
						{/if}
					</div>
				</div>

				<div class="space-y-1.5">
					<label for="channel-smtp-from" class="block text-xs font-medium text-foreground">
						From Address
					</label>
					<input
						id="channel-smtp-from"
						type="email"
						autocomplete="off"
						placeholder="alerts@example.com"
						bind:value={smtpFromAddress}
						disabled={busy}
						class={inputClass}
					/>
				</div>

				<div class="space-y-1.5">
					<label for="channel-smtp-to" class="block text-xs font-medium text-foreground">
						To Addresses (comma or newline separated)
					</label>
					<textarea
						id="channel-smtp-to"
						rows="2"
						bind:value={smtpToAddressesText}
						disabled={busy}
						placeholder="oncall@example.com, ops@example.com"
						class="w-full rounded-md border border-input bg-background px-2.5 py-1.5 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
					></textarea>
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
			<Button type="submit" size="sm" disabled={busy} data-testid="alert-channel-submit">
				{#if busy}
					<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
				{/if}
				<span>{isEdit ? 'Save channel' : 'Create channel'}</span>
			</Button>
		</Card.Footer>
	</form>
</ModalShell>
