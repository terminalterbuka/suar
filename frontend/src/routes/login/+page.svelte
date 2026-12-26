<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { KeyRound, Loader2, LogIn, RadioTower, RefreshCw, ShieldCheck } from '@lucide/svelte';
	import * as Card from '$lib/components/ui/card';
	import { Button } from '$lib/components/ui/button';
	import { ApiError, login } from '$lib/api/client';
	import {
		buildOIDCLoginUrl,
		formatOIDCErrorCode,
		getOIDCStatus,
		type OIDCStatusResponse
	} from '$lib/api/oidc';
	import { loginTwoFactor } from '$lib/auth/twofa';
	import { reloadPage } from '$lib/auth/navigation';
	import { markAuthenticatedSession } from '$lib/auth/session-marker';
	import LoginBeaconBackdrop from '$lib/components/auth/LoginBeaconBackdrop.svelte';
	import ThemeSwitcher from '$lib/components/ThemeSwitcher.svelte';
	import type { LoginPageData } from './+page';

	let { data }: { data?: LoginPageData } = $props();

	let username = $state('');
	let password = $state('');
	let submitting = $state(false);
	let usernameError = $state<string | null>(null);
	let passwordError = $state<string | null>(null);
	let formError = $state<string | null>(null);
	let formErrorIsNetwork = $state(false);
	let challengeToken = $state<string | null>(null);
	let twoFactorCode = $state('');
	let twoFactorCodeError = $state<string | null>(null);
	let useRecoveryCode = $state(false);
	let twoFactorInput = $state<HTMLInputElement | null>(null);
	// Override is null once the user retries; undefined means use load data.
	let bootstrapOverride = $state<import('./+page').LoginBootstrapIssue | null | undefined>(undefined);
	const bootstrapIssue = $derived(
		bootstrapOverride === undefined ? (data?.bootstrapIssue ?? null) : bootstrapOverride
	);

	const bootstrapMessage = $derived(
		bootstrapIssue === 'network'
			? 'Connection unavailable. Check your connection and try again.'
			: bootstrapIssue === 'service'
				? 'The service is temporarily unavailable. Please try again shortly.'
				: bootstrapIssue === 'unexpected'
					? 'Unable to check your session. Please try again.'
					: null
	);

	// Set when the (app) layout bounce arrives with ?reason=expired.
	const sessionExpired = $derived(page.url.searchParams.get('reason') === 'expired');

	// OIDC / SSO state loaded non-blockingly so local login always stays available on network error.
	let oidcStatus = $state<OIDCStatusResponse>({
		enabled: false,
		provider_name: 'SSO',
		disable_local_login: false
	});
	let breakGlassExpanded = $state(false);

	const oidcErrorMessage = $derived(
		formatOIDCErrorCode(page.url.searchParams.get('oidc_error'))
	);
	const oidcLoginHref = $derived(
		buildOIDCLoginUrl(
			page.url.searchParams.get('return_to') ?? page.url.searchParams.get('next')
		)
	);
	const showLocalForm = $derived(
		!oidcStatus.enabled || !oidcStatus.disable_local_login || breakGlassExpanded
	);

	onMount(() => {
		const controller = new AbortController();
		void Promise.resolve(getOIDCStatus({ signal: controller.signal }))
			.then((res) => {
				if (!controller.signal.aborted && res) {
					oidcStatus = res;
				}
			})
			.catch(() => {
				// Fail open to local login form if OIDC status endpoint is unreachable.
			});
		return () => controller.abort();
	});

	function validate(): boolean {
		usernameError = username.trim() ? null : 'Enter your username.';
		passwordError = password ? null : 'Enter your password.';
		return !usernameError && !passwordError;
	}

	async function focusTwoFactorInput() {
		await tick();
		twoFactorInput?.focus();
	}

	async function submit(event: SubmitEvent) {
		event.preventDefault();
		formError = null;
		formErrorIsNetwork = false;
		bootstrapOverride = null;
		if (!validate()) {
			return;
		}
		submitting = true;
		try {
			const res = await login(username.trim(), password);
			if ('mfaRequired' in res && res.mfaRequired) {
				challengeToken = res.challengeToken;
				twoFactorCode = '';
				twoFactorCodeError = null;
				useRecoveryCode = false;
				submitting = false;
				await focusTwoFactorInput();
				return;
			}
			markAuthenticatedSession();
			await goto('/', { replaceState: true });
		} catch (e) {
			if (e instanceof ApiError) {
				// Backend messages are already generic; keep them that way.
				formErrorIsNetwork = e.code === 'network_error';
				if (e.code === 'local_login_disabled') {
					formError =
						'Local password login is disabled for standard accounts. Please sign in with SSO.';
				} else {
					formError = e.status === 429 ? 'Too many attempts. Try again in a moment.' : e.message;
				}
			} else {
				formErrorIsNetwork = false;
				formError = 'Sign-in failed. Try again.';
			}
		} finally {
			submitting = false;
		}
	}

	async function submitTwoFactor(event: SubmitEvent) {
		event.preventDefault();
		if (!challengeToken || submitting) return;
		formError = null;
		const cleanCode = twoFactorCode.trim();
		if (!cleanCode) {
			twoFactorCodeError = useRecoveryCode
				? 'Enter a recovery code.'
				: 'Enter your 6-digit verification code.';
			return;
		}
		twoFactorCodeError = null;
		submitting = true;
		try {
			await loginTwoFactor(challengeToken, cleanCode);
			markAuthenticatedSession();
			await goto('/', { replaceState: true });
		} catch (e) {
			if (e instanceof ApiError) {
				if (e.status === 429 || e.code === 'rate_limited') {
					formError = 'Too many attempts. Try again in a moment.';
				} else if (e.code === 'challenge_expired') {
					formError = e.message || 'Verification challenge expired. Return to sign in and try again.';
				} else if (e.code === 'invalid_code') {
					formError = e.message || 'Invalid verification code.';
				} else {
					formError = e.message;
				}
			} else {
				formError = 'Verification failed. Try again.';
			}
		} finally {
			submitting = false;
		}
	}

	async function toggleRecoveryMode() {
		useRecoveryCode = !useRecoveryCode;
		twoFactorCode = '';
		twoFactorCodeError = null;
		formError = null;
		await focusTwoFactorInput();
	}

	function backToSignIn() {
		challengeToken = null;
		twoFactorCode = '';
		twoFactorCodeError = null;
		useRecoveryCode = false;
		formError = null;
		password = '';
		passwordError = null;
	}
</script>

<svelte:head>
	<title>Sign in · Suar</title>
</svelte:head>

<main class="relative flex min-h-svh items-center justify-center overflow-hidden bg-background px-4 py-12">
	<LoginBeaconBackdrop />

	<div class="absolute top-5 right-5 z-20">
		<ThemeSwitcher compact />
	</div>

	<div class="relative z-10 w-full max-w-md space-y-6">
		<div class="flex flex-col items-center gap-2.5 text-center">
			<div class="flex size-12 items-center justify-center rounded-xl border border-border bg-card/95 shadow-xs backdrop-blur-xs">
				<RadioTower class="size-6 text-primary" aria-hidden="true" />
			</div>
			<div class="space-y-0.5">
				<h1 class="text-2xl font-semibold tracking-tight text-foreground">Suar</h1>
				<p class="text-sm text-muted-foreground">Observe. Access. Operate.</p>
			</div>
		</div>

		<Card.Root class="gap-0 border-border/90 bg-card/95 py-0 shadow-sm backdrop-blur-xs">
			<Card.Header class="px-6 pt-7 pb-5 sm:px-8 sm:pt-8">
				<Card.Title class="flex items-center gap-2 text-base">
					{#if challengeToken}
						<ShieldCheck class="size-4 text-primary" aria-hidden="true" />
						<span>Two-factor verification</span>
					{:else}
						<span>Sign in</span>
					{/if}
				</Card.Title>
				<Card.Description class="pt-0.5">
					{#if challengeToken}
						{useRecoveryCode
							? 'Enter one of your single-use recovery codes to complete sign-in.'
							: 'Enter the 6-digit code from your authenticator app.'}
					{:else}
						Use your Suar account credentials.
					{/if}
				</Card.Description>
			</Card.Header>
			<Card.Content class="px-6 pb-7 sm:px-8 sm:pb-8">
				{#if bootstrapMessage}
					<div role="alert" data-testid="bootstrap-error" class="mb-5 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2.5 text-sm text-destructive">
						{bootstrapMessage}
					</div>
				{/if}
				{#if sessionExpired}
					<p role="status" class="mb-5 rounded-md border border-sky-500/30 bg-sky-500/10 px-3 py-2.5 text-sm text-sky-900 dark:text-sky-200">
						Your session has expired. Please sign in again.
					</p>
				{/if}
				{#if oidcErrorMessage}
					<div
						role="alert"
						data-testid="oidc-login-error"
						class="mb-5 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2.5 text-sm text-destructive"
					>
						{oidcErrorMessage}
					</div>
				{/if}

				{#if challengeToken}
					<form autocomplete="off" onsubmit={submitTwoFactor} novalidate aria-busy={submitting}>
						<div class="space-y-5">
							<div class="space-y-2">
								<label for="twofa-code" class="block text-sm font-medium leading-none">
									{useRecoveryCode ? 'Recovery code' : 'Verification code'}
								</label>
								{#if useRecoveryCode}
									<input
										id="twofa-code"
										name="code"
										type="text"
										autocomplete="one-time-code"
										spellcheck="false"
										placeholder="XXXX-XXXX-XXXX-XXXX"
										required
										bind:this={twoFactorInput}
										aria-invalid={twoFactorCodeError ? 'true' : undefined}
										aria-describedby={twoFactorCodeError ? 'twofa-code-error' : undefined}
										bind:value={twoFactorCode}
										oninput={() => (twoFactorCodeError = null)}
										disabled={submitting}
										class="flex h-11 w-full rounded-md border border-input bg-background/70 px-3.5 py-2 font-mono text-sm tracking-wider shadow-xs transition-colors placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-50 aria-invalid:border-destructive aria-invalid:ring-destructive/20"
									/>
								{:else}
									<input
										id="twofa-code"
										name="code"
										type="text"
										inputmode="numeric"
										maxlength={6}
										autocomplete="one-time-code"
										placeholder="000000"
										required
										bind:this={twoFactorInput}
										aria-invalid={twoFactorCodeError ? 'true' : undefined}
										aria-describedby={twoFactorCodeError ? 'twofa-code-error' : undefined}
										bind:value={twoFactorCode}
										oninput={() => (twoFactorCodeError = null)}
										disabled={submitting}
										class="flex h-12 w-full rounded-md border border-input bg-background/70 px-3.5 py-2 text-center font-mono text-lg tracking-[0.25em] tabular-nums shadow-xs transition-colors placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-50 aria-invalid:border-destructive aria-invalid:ring-destructive/20"
									/>
								{/if}
								{#if twoFactorCodeError}
									<p id="twofa-code-error" class="text-xs text-destructive">{twoFactorCodeError}</p>
								{/if}
							</div>

							{#if formError}
								<div role="alert" data-testid="login-2fa-error"
									class="rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2.5 text-sm text-destructive">
									{formError}
								</div>
							{/if}

							<Button type="submit" class="h-10 w-full" disabled={submitting}>
								{#if submitting}
									<Loader2 class="animate-spin" aria-hidden="true" />
								{/if}
								{submitting ? 'Verifying…' : 'Verify & Sign in'}
							</Button>

							<div class="flex items-center justify-between gap-2 border-t border-border/60 pt-4">
								<button
									type="button"
									onclick={toggleRecoveryMode}
									disabled={submitting}
									class="text-xs font-medium text-muted-foreground underline-offset-4 hover:text-foreground hover:underline disabled:opacity-50"
								>
									{useRecoveryCode ? 'Use authenticator code' : 'Use a recovery code'}
								</button>
								<button
									type="button"
									onclick={backToSignIn}
									disabled={submitting}
									class="text-xs font-medium text-muted-foreground underline-offset-4 hover:text-foreground hover:underline disabled:opacity-50"
								>
									Back to sign in
								</button>
							</div>
						</div>
					</form>
				{:else}
					{#if oidcStatus.enabled}
						<div class="space-y-4">
							<a
								href={oidcLoginHref}
								data-testid="oidc-login-button"
								class="inline-flex h-10 w-full items-center justify-center gap-2 rounded-md bg-primary px-4 text-sm font-medium text-primary-foreground shadow-xs transition-colors hover:bg-primary/90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
							>
								<LogIn class="size-4" aria-hidden="true" />
								<span>Sign in with {oidcStatus.provider_name || 'SSO'}</span>
							</a>

							{#if oidcStatus.disable_local_login}
								<div class="space-y-2 border-t border-border/60 pt-4 text-center">
									<p class="text-xs text-muted-foreground">
										Local password login is disabled for standard accounts. Only the primary bootstrap admin can sign in locally.
									</p>
									<button
										type="button"
										data-testid="break-glass-toggle"
										onclick={() => (breakGlassExpanded = !breakGlassExpanded)}
										class="inline-flex items-center gap-1.5 text-xs font-medium text-muted-foreground underline-offset-4 hover:text-foreground hover:underline"
									>
										<KeyRound class="size-3.5" aria-hidden="true" />
										<span>
											{breakGlassExpanded
												? 'Hide break-glass local admin sign-in'
												: 'Break-glass local admin sign-in'}
										</span>
									</button>
								</div>
							{:else}
								<div class="relative flex items-center py-2">
									<div class="grow border-t border-border"></div>
									<span class="mx-3 shrink text-xs text-muted-foreground">
										or sign in with local account
									</span>
									<div class="grow border-t border-border"></div>
								</div>
							{/if}
						</div>
					{/if}

					{#if showLocalForm}
						<form
							autocomplete="on"
							onsubmit={submit}
							novalidate
							aria-busy={submitting}
							class={oidcStatus.enabled && oidcStatus.disable_local_login ? 'mt-4 border-t border-border/60 pt-4' : ''}
						>
						<div class="space-y-5">
							<div class="space-y-2">
								<label for="username" class="block text-sm font-medium leading-none">Username</label>
								<input
									id="username"
									name="username"
									type="text"
									autocomplete="username"
									spellcheck="false"
									required
									aria-invalid={usernameError ? 'true' : undefined}
									aria-describedby={usernameError ? 'username-error' : undefined}
									bind:value={username}
									oninput={() => (usernameError = null)}
									disabled={submitting}
									class="flex h-10 w-full rounded-md border border-input bg-background/70 px-3.5 py-2 text-sm shadow-xs transition-colors placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-50 aria-invalid:border-destructive aria-invalid:ring-destructive/20"
								/>
								{#if usernameError}
									<p id="username-error" class="text-xs text-destructive">{usernameError}</p>
								{/if}
							</div>

							<div class="space-y-2">
								<label for="password" class="block text-sm font-medium leading-none">Password</label>
								<input
									id="password"
									name="password"
									type="password"
									autocomplete="current-password"
									required
									aria-invalid={passwordError ? 'true' : undefined}
									aria-describedby={passwordError ? 'password-error' : undefined}
									bind:value={password}
									oninput={() => (passwordError = null)}
									disabled={submitting}
									class="flex h-10 w-full rounded-md border border-input bg-background/70 px-3.5 py-2 text-sm shadow-xs transition-colors placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-50 aria-invalid:border-destructive aria-invalid:ring-destructive/20"
								/>
								{#if passwordError}
									<p id="password-error" class="text-xs text-destructive">{passwordError}</p>
								{/if}
							</div>

							{#if formError}
								<div role="alert" data-testid="login-error"
									class="space-y-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2.5 text-sm text-destructive">
									<p>{formError}</p>
									{#if formErrorIsNetwork}
										<p class="text-xs text-destructive/90">
											If you are using HTTPS with a self-signed certificate (e.g. local IP:port) or recently restarted Suar, reload the page to refresh the connection.
										</p>
										<Button
											type="button"
											variant="outline"
											size="sm"
											data-testid="login-reload-btn"
											class="h-7 border-destructive/30 bg-background/80 px-2.5 text-xs text-foreground"
											onclick={() => reloadPage()}
										>
											<RefreshCw class="size-3" aria-hidden="true" />
											<span>Reload page</span>
										</Button>
									{/if}
								</div>
							{/if}

							<Button type="submit" class="h-10 w-full" disabled={submitting}>
								{#if submitting}
									<Loader2 class="animate-spin" aria-hidden="true" />
								{/if}
								{submitting ? 'Signing in' : 'Sign in'}
							</Button>
						</div>
					</form>
					{/if}
				{/if}
			</Card.Content>
		</Card.Root>
	</div>
</main>
