<script lang="ts">
	import {
		AlertCircle,
		Check,
		Copy,
		KeyRound,
		Loader2,
		ShieldCheck,
		ShieldOff
	} from '@lucide/svelte';
	import { ApiError } from '$lib/api/client';
	import {
		confirmTwoFactor,
		disableTwoFactor,
		getTwoFactorStatus,
		regenerateRecoveryCodes,
		setupTwoFactor,
		type TwoFactorSetupResponse,
		type TwoFactorStatus
	} from '$lib/auth/twofa';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import { formatAbsoluteTime, formatUtcTime } from '$lib/fleet/format';

	let {
		reloadSignal = 0,
		onUnauthorized
	}: {
		reloadSignal?: number;
		onUnauthorized?: () => void;
	} = $props();

	let status = $state<TwoFactorStatus | null>(null);
	let loading = $state(true);
	let loadError = $state<string | null>(null);

	let setupPassword = $state('');
	let setupData = $state<TwoFactorSetupResponse | null>(null);
	let confirmCode = $state('');
	let recoveryCodes = $state<string[] | null>(null);

	let activePanel = $state<'regenerate' | 'disable' | null>(null);
	let regenPassword = $state('');
	let regenCode = $state('');
	let disablePassword = $state('');
	let disableCode = $state('');

	let busy = $state(false);
	let actionError = $state<string | null>(null);
	let statusNotice = $state<string | null>(null);
	let secretCopied = $state(false);
	let codesCopied = $state(false);

	function errorMessage(err: unknown, fallback: string): string {
		if (err instanceof ApiError) {
			return err.message && !/^HTTP \d+$/.test(err.message) ? err.message : fallback;
		}
		return fallback;
	}

	async function loadStatus(signal?: AbortSignal): Promise<void> {
		loading = true;
		loadError = null;
		try {
			status = await getTwoFactorStatus(undefined, signal ? { signal } : undefined);
		} catch (err) {
			if (err instanceof ApiError && err.code === 'aborted') return;
			if (err instanceof ApiError && err.status === 401) {
				onUnauthorized?.();
				return;
			}
			loadError = errorMessage(err, 'Failed to load two-factor authentication status.');
		} finally {
			if (!signal?.aborted) {
				loading = false;
			}
		}
	}

	$effect(() => {
		void reloadSignal;
		const controller = new AbortController();
		void loadStatus(controller.signal);
		return () => controller.abort();
	});

	async function copyText(text: string, target: 'secret' | 'codes'): Promise<void> {
		if (typeof navigator === 'undefined' || !navigator.clipboard?.writeText) return;
		try {
			await navigator.clipboard.writeText(text);
			if (target === 'secret') {
				secretCopied = true;
			} else {
				codesCopied = true;
			}
		} catch {
			// Ignore clipboard permission denials in restricted contexts.
		}
	}

	async function handleSetup(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		if (busy) return;
		actionError = null;
		statusNotice = null;

		if (!setupPassword) {
			actionError = 'Current password is required.';
			return;
		}

		busy = true;
		try {
			setupData = await setupTwoFactor(setupPassword);
			setupPassword = '';
			confirmCode = '';
			secretCopied = false;
		} catch (err) {
			actionError = errorMessage(err, 'Unable to start two-factor setup.');
		} finally {
			busy = false;
		}
	}

	async function handleConfirm(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		if (busy) return;
		actionError = null;
		statusNotice = null;

		const cleanCode = confirmCode.trim();
		if (!cleanCode) {
			actionError = 'Enter the 6-digit verification code from your authenticator app.';
			return;
		}

		busy = true;
		try {
			const res = await confirmTwoFactor(cleanCode);
			status = {
				enabled: true,
				enrolledAt: res.enrolledAt,
				recoveryCodesRemaining: res.recoveryCodes.length
			};
			setupData = null;
			confirmCode = '';
			recoveryCodes = res.recoveryCodes;
			codesCopied = false;
			statusNotice = 'Two-factor authentication is now enabled.';
		} catch (err) {
			actionError = errorMessage(err, 'Invalid verification code.');
		} finally {
			busy = false;
		}
	}

	function cancelSetup(): void {
		setupData = null;
		confirmCode = '';
		actionError = null;
		secretCopied = false;
	}

	function togglePanel(panel: 'regenerate' | 'disable'): void {
		actionError = null;
		statusNotice = null;
		if (activePanel === panel) {
			activePanel = null;
			return;
		}
		activePanel = panel;
		regenPassword = '';
		regenCode = '';
		disablePassword = '';
		disableCode = '';
	}

	async function handleRegenerate(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		if (busy) return;
		actionError = null;
		statusNotice = null;

		if (!regenPassword) {
			actionError = 'Current password is required.';
			return;
		}
		if (!regenCode.trim()) {
			actionError = 'Enter your 6-digit authenticator code.';
			return;
		}

		busy = true;
		try {
			const res = await regenerateRecoveryCodes(regenPassword, regenCode.trim());
			recoveryCodes = res.recoveryCodes;
			codesCopied = false;
			if (status) {
				status = { ...status, recoveryCodesRemaining: res.recoveryCodes.length };
			}
			activePanel = null;
			regenPassword = '';
			regenCode = '';
			statusNotice = 'Recovery codes regenerated. Save your new codes now.';
		} catch (err) {
			actionError = errorMessage(err, 'Unable to regenerate recovery codes.');
		} finally {
			busy = false;
		}
	}

	async function handleDisable(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		if (busy) return;
		actionError = null;
		statusNotice = null;

		if (!disablePassword) {
			actionError = 'Current password is required.';
			return;
		}
		if (!disableCode.trim()) {
			actionError = 'Enter an authenticator or recovery code.';
			return;
		}

		busy = true;
		try {
			await disableTwoFactor(disablePassword, disableCode.trim());
			status = {
				enabled: false,
				enrolledAt: null,
				recoveryCodesRemaining: 0
			};
			recoveryCodes = null;
			activePanel = null;
			disablePassword = '';
			disableCode = '';
			statusNotice = 'Two-factor authentication has been disabled.';
		} catch (err) {
			actionError = errorMessage(err, 'Unable to disable two-factor authentication.');
		} finally {
			busy = false;
		}
	}

	const inputClass =
		'h-8 w-full rounded-md border border-input bg-background px-2.5 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-50';
</script>

<section
	aria-labelledby="two-factor-heading"
	data-testid="two-factor-card"
	class="rounded-lg border border-border bg-card"
>
	<div class="flex items-center justify-between gap-3 border-b border-border px-4 py-3">
		<div class="flex items-center gap-2">
			<KeyRound class="size-4 text-muted-foreground" aria-hidden="true" />
			<h2 id="two-factor-heading" class="text-sm font-semibold text-foreground">
				Two-factor authentication
			</h2>
		</div>
		{#if status}
			{#if status.enabled}
				<Badge
					variant="secondary"
					data-testid="twofa-status-badge"
					class="bg-emerald-500/15 text-[11px] text-emerald-700 dark:text-emerald-300"
				>
					Enabled
				</Badge>
			{:else}
				<Badge variant="outline" data-testid="twofa-status-badge" class="text-[11px] text-muted-foreground">
					Not enabled
				</Badge>
			{/if}
		{:else}
			<Badge variant="outline" class="text-[11px] text-muted-foreground">
				{loading ? 'Checking' : 'Unknown'}
			</Badge>
		{/if}
	</div>

	<div class="space-y-4 px-4 py-4">
		{#if loadError}
			<div
				role="alert"
				data-testid="twofa-load-error"
				class="flex items-center justify-between gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
			>
				<div class="flex items-center gap-2">
					<AlertCircle class="size-3.5 shrink-0" aria-hidden="true" />
					<span>{loadError}</span>
				</div>
				<Button type="button" size="xs" variant="outline" onclick={() => loadStatus()}>
					Retry
				</Button>
			</div>
		{:else if loading && !status}
			<div class="space-y-2 py-1" aria-label="Loading two-factor status">
				<div class="h-5 animate-pulse rounded bg-muted"></div>
				<div class="h-5 animate-pulse rounded bg-muted"></div>
			</div>
		{:else if status}
			{#if actionError}
				<div
					role="alert"
					data-testid="twofa-error"
					class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
				>
					<AlertCircle class="size-3.5 shrink-0" aria-hidden="true" />
					<span>{actionError}</span>
				</div>
			{/if}

			{#if statusNotice}
				<div
					role="status"
					data-testid="twofa-success"
					class="flex items-center gap-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-700 dark:text-emerald-300"
				>
					<Check class="size-3.5 shrink-0" aria-hidden="true" />
					<span>{statusNotice}</span>
				</div>
			{/if}

			<dl class="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2 text-xs">
				<dt class="text-muted-foreground">Enrolled</dt>
				<dd class="font-medium text-foreground">
					{#if status.enrolledAt}
						<time datetime={status.enrolledAt} title={formatUtcTime(status.enrolledAt) ?? undefined}>
							{formatAbsoluteTime(status.enrolledAt) ?? status.enrolledAt}
						</time>
					{:else}
						<span class="text-muted-foreground">Not enrolled</span>
					{/if}
				</dd>
				<dt class="text-muted-foreground">Recovery codes remaining</dt>
				<dd class="font-mono font-medium tabular-nums text-foreground" data-testid="twofa-recovery-remaining">
					{status.recoveryCodesRemaining}
				</dd>
			</dl>

			{#if recoveryCodes}
				<div
					data-testid="twofa-recovery-panel"
					class="space-y-3 rounded-md border border-amber-500/40 bg-amber-500/10 p-3"
				>
					<div class="space-y-1">
						<p class="text-xs font-semibold text-foreground">
							Save your one-time recovery codes
						</p>
						<p class="text-xs text-muted-foreground">
							Store these codes in a secure password manager. Each code works once, and they will not be displayed again.
						</p>
					</div>
					<div
						class="grid grid-cols-2 gap-2 font-mono text-xs tabular-nums"
						data-testid="twofa-recovery-codes"
					>
						{#each recoveryCodes as code (code)}
							<div class="rounded border border-border bg-background px-2.5 py-1.5 text-center text-foreground select-all">
								{code}
							</div>
						{/each}
					</div>
					<div class="flex flex-wrap items-center justify-end gap-2">
						<Button
							type="button"
							variant="outline"
							size="xs"
							onclick={() => copyText(recoveryCodes?.join('\n') ?? '', 'codes')}
						>
							<Copy class="size-3" aria-hidden="true" />
							<span>{codesCopied ? 'Copied' : 'Copy all codes'}</span>
						</Button>
						<Button
							type="button"
							variant="secondary"
							size="xs"
							onclick={() => (recoveryCodes = null)}
						>
							Done
						</Button>
					</div>
				</div>
			{/if}

			{#if !status.enabled}
				{#if setupData}
					<div class="space-y-4 border-t border-border pt-4" data-testid="twofa-setup-step">
						<div class="space-y-1">
							<p class="text-xs font-medium text-foreground">
								Scan this QR code with your authenticator app
							</p>
							<p class="text-xs text-muted-foreground">
								Or enter the setup key manually, then confirm with a 6-digit code.
							</p>
						</div>

						<div class="flex flex-col items-start gap-4 sm:flex-row sm:items-center">
							<div
								class="inline-flex h-52 w-52 shrink-0 items-center justify-center rounded-lg border border-border bg-white p-3"
								data-testid="twofa-qr"
							>
								<img
									src={`data:image/svg+xml;utf8,${encodeURIComponent(setupData.qrSvg)}`}
									alt="Two-factor authentication QR code"
									class="block h-44 w-44"
								/>
							</div>
							<div class="min-w-0 flex-1 space-y-2">
								<p class="text-xs font-medium text-foreground">Manual setup key</p>
								<div class="flex items-center gap-2">
									<code
										data-testid="twofa-secret"
										class="block min-w-0 flex-1 break-all rounded border border-border bg-muted/40 px-2.5 py-1.5 font-mono text-xs text-foreground select-all"
									>
										{setupData.secret}
									</code>
									<Button
										type="button"
										variant="outline"
										size="xs"
										onclick={() => copyText(setupData?.secret ?? '', 'secret')}
									>
										<Copy class="size-3" aria-hidden="true" />
										<span>{secretCopied ? 'Copied' : 'Copy secret'}</span>
									</Button>
								</div>
							</div>
						</div>

						<form autocomplete="off" class="space-y-3" onsubmit={handleConfirm} novalidate>
							<div class="space-y-1.5">
								<label for="twofa-confirm-code" class="block text-xs font-medium text-foreground">
									Verification code
								</label>
								<input
									id="twofa-confirm-code"
									type="text"
									inputmode="numeric"
									maxlength={6}
									autocomplete="one-time-code"
									placeholder="000000"
									bind:value={confirmCode}
									disabled={busy}
									class="{inputClass} font-mono tabular-nums"
								/>
							</div>
							<div class="flex items-center justify-end gap-2">
								<Button type="button" variant="outline" size="sm" onclick={cancelSetup} disabled={busy}>
									Cancel
								</Button>
								<Button type="submit" size="sm" disabled={busy}>
									{#if busy}
										<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
									{/if}
									<span>Verify &amp; Enable</span>
								</Button>
							</div>
						</form>
					</div>
				{:else}
					<form autocomplete="off" class="space-y-3 border-t border-border pt-4" onsubmit={handleSetup} novalidate>
						<p class="text-xs text-muted-foreground">
							Protect your account with a time-based one-time password (TOTP) authenticator app.
						</p>
						<div class="space-y-1.5">
							<label for="twofa-setup-password" class="block text-xs font-medium text-foreground">
								Current password
							</label>
							<input
								id="twofa-setup-password"
								type="password"
								autocomplete="current-password"
								bind:value={setupPassword}
								disabled={busy}
								class={inputClass}
							/>
						</div>
						<div class="flex items-center justify-end">
							<Button type="submit" size="sm" disabled={busy}>
								{#if busy}
									<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
								{:else}
									<ShieldCheck class="size-3.5" aria-hidden="true" />
								{/if}
								<span>Enable two-factor authentication</span>
							</Button>
						</div>
					</form>
				{/if}
			{:else}
				<div class="space-y-3 border-t border-border pt-4">
					<div class="flex flex-wrap items-center gap-2">
						<Button
							type="button"
							variant="outline"
							size="sm"
							onclick={() => togglePanel('regenerate')}
							disabled={busy}
						>
							<span>Regenerate recovery codes</span>
						</Button>
						<Button
							type="button"
							variant="destructive"
							size="sm"
							onclick={() => togglePanel('disable')}
							disabled={busy}
						>
							<ShieldOff class="size-3.5" aria-hidden="true" />
							<span>Disable 2FA</span>
						</Button>
					</div>

					{#if activePanel === 'regenerate'}
						<form
							autocomplete="off"
							class="space-y-3 rounded-md border border-border bg-muted/30 p-3"
							onsubmit={handleRegenerate}
							novalidate
							data-testid="twofa-regenerate-form"
						>
							<p class="text-xs text-muted-foreground">
								Generating new recovery codes immediately invalidates any unused codes.
							</p>
							<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
								<div class="space-y-1.5">
									<label for="twofa-regen-password" class="block text-xs font-medium text-foreground">
										Current password
									</label>
									<input
										id="twofa-regen-password"
										type="password"
										autocomplete="current-password"
										bind:value={regenPassword}
										disabled={busy}
										class={inputClass}
									/>
								</div>
								<div class="space-y-1.5">
									<label for="twofa-regen-code" class="block text-xs font-medium text-foreground">
										Authenticator code
									</label>
									<input
										id="twofa-regen-code"
										type="text"
										inputmode="numeric"
										maxlength={6}
										autocomplete="one-time-code"
										placeholder="000000"
										bind:value={regenCode}
										disabled={busy}
										class="{inputClass} font-mono tabular-nums"
									/>
								</div>
							</div>
							<div class="flex items-center justify-end gap-2">
								<Button
									type="button"
									variant="outline"
									size="sm"
									onclick={() => (activePanel = null)}
									disabled={busy}
								>
									Cancel
								</Button>
								<Button type="submit" size="sm" disabled={busy}>
									{#if busy}
										<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
									{/if}
									<span>Confirm regeneration</span>
								</Button>
							</div>
						</form>
					{:else if activePanel === 'disable'}
						<form
							autocomplete="off"
							class="space-y-3 rounded-md border border-destructive/30 bg-destructive/5 p-3"
							onsubmit={handleDisable}
							novalidate
							data-testid="twofa-disable-form"
						>
							<p class="text-xs text-muted-foreground">
								Enter your current password and either a 6-digit authenticator code or a recovery code to disable 2FA.
							</p>
							<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
								<div class="space-y-1.5">
									<label for="twofa-disable-password" class="block text-xs font-medium text-foreground">
										Current password
									</label>
									<input
										id="twofa-disable-password"
										type="password"
										autocomplete="current-password"
										bind:value={disablePassword}
										disabled={busy}
										class={inputClass}
									/>
								</div>
								<div class="space-y-1.5">
									<label for="twofa-disable-code" class="block text-xs font-medium text-foreground">
										Authenticator or recovery code
									</label>
									<input
										id="twofa-disable-code"
										type="text"
										autocomplete="one-time-code"
										placeholder="000000 or XXXX-XXXX-XXXX-XXXX"
										bind:value={disableCode}
										disabled={busy}
										class="{inputClass} font-mono"
									/>
								</div>
							</div>
							<div class="flex items-center justify-end gap-2">
								<Button
									type="button"
									variant="outline"
									size="sm"
									onclick={() => (activePanel = null)}
									disabled={busy}
								>
									Cancel
								</Button>
								<Button type="submit" variant="destructive" size="sm" disabled={busy}>
									{#if busy}
										<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
									{/if}
									<span>Confirm disable</span>
								</Button>
							</div>
						</form>
					{/if}
				</div>
			{/if}
		{/if}
	</div>
</section>
