<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { Loader2, RadioTower } from '@lucide/svelte';
	import * as Card from '$lib/components/ui/card';
	import { Button } from '$lib/components/ui/button';
	import { ApiError, login } from '$lib/api/client';
	import { markAuthenticatedSession } from '$lib/auth/session-marker';
	import ThemeSwitcher from '$lib/components/ThemeSwitcher.svelte';
	import type { LoginPageData } from './+page';

	let { data }: { data?: LoginPageData } = $props();

	let username = $state('');
	let password = $state('');
	let submitting = $state(false);
	let usernameError = $state<string | null>(null);
	let passwordError = $state<string | null>(null);
	let formError = $state<string | null>(null);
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

	function validate(): boolean {
		usernameError = username.trim() ? null : 'Enter your username.';
		passwordError = password ? null : 'Enter your password.';
		return !usernameError && !passwordError;
	}

	async function submit(event: SubmitEvent) {
		event.preventDefault();
		formError = null;
		bootstrapOverride = null;
		if (!validate()) {
			return;
		}
		submitting = true;
		try {
			await login(username.trim(), password);
			markAuthenticatedSession();
			await goto('/', { replaceState: true });
		} catch (e) {
			if (e instanceof ApiError) {
				// Backend messages are already generic; keep them that way.
				formError = e.status === 429 ? 'Too many attempts. Try again in a moment.' : e.message;
			} else {
				formError = 'Sign-in failed. Try again.';
			}
		} finally {
			submitting = false;
		}
	}
</script>

<svelte:head>
	<title>Sign in · Suar</title>
</svelte:head>

<main class="relative flex min-h-svh items-center justify-center bg-background px-4 py-12">
	<div class="absolute top-5 right-5">
		<ThemeSwitcher compact />
	</div>

	<div class="w-full max-w-sm space-y-6">
		<div class="flex flex-col items-center gap-2 text-center">
			<div class="flex size-12 items-center justify-center rounded-xl border border-border bg-card shadow-xs">
				<RadioTower class="size-6 text-primary" aria-hidden="true" />
			</div>
			<div class="space-y-0.5">
				<h1 class="text-2xl font-semibold tracking-tight text-foreground">Suar</h1>
				<p class="text-sm text-muted-foreground">Observe. Access. Operate.</p>
			</div>
		</div>

		<Card.Root class="gap-0 border-border/90 py-0 shadow-sm">
			<Card.Header class="px-6 pt-6 pb-4">
				<Card.Title class="text-base">Sign in</Card.Title>
				<Card.Description>Use your Suar account.</Card.Description>
			</Card.Header>
			<Card.Content class="px-6 pb-6">
				{#if bootstrapMessage}
					<div role="alert" data-testid="bootstrap-error" class="mb-4 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm text-destructive">
						{bootstrapMessage}
					</div>
				{/if}
				{#if sessionExpired}
					<p role="status" class="mb-4 rounded-md border px-3 py-2 text-sm text-muted-foreground">
						Your session has ended. Sign in again to continue.
					</p>
				{/if}

				<form onsubmit={submit} novalidate aria-busy={submitting}>
					<div class="space-y-4">
						<div class="space-y-2">
							<label for="username" class="text-sm font-medium leading-none">Username</label>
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
								class="flex h-9 w-full rounded-md border border-input bg-transparent px-3 py-1 text-sm shadow-xs transition-colors placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-50 aria-invalid:border-destructive aria-invalid:ring-destructive/20"
							/>
							{#if usernameError}
								<p id="username-error" class="text-xs text-destructive">{usernameError}</p>
							{/if}
						</div>

						<div class="space-y-2">
							<label for="password" class="text-sm font-medium leading-none">Password</label>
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
								class="flex h-9 w-full rounded-md border border-input bg-transparent px-3 py-1 text-sm shadow-xs transition-colors placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-50 aria-invalid:border-destructive aria-invalid:ring-destructive/20"
							/>
							{#if passwordError}
								<p id="password-error" class="text-xs text-destructive">{passwordError}</p>
							{/if}
						</div>

						{#if formError}
							<div role="alert" data-testid="login-error"
								class="rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm text-destructive">
								{formError}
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
			</Card.Content>
		</Card.Root>
	</div>
</main>
