<script lang="ts">
	import { onDestroy } from 'svelte';
	import { page } from '$app/state';
	import { DOCS_URLS } from '$lib/docs/links';
	import {
		AlertCircle,
		AlertTriangle,
		Check,
		Copy,
		Download,
		ExternalLink,
		Eye,
		EyeOff,
		FileArchive,
		HardDriveDownload,
		Loader2,
		RefreshCw,
		ShieldAlert,
		Upload,
		X
	} from '@lucide/svelte';
	import {
		applyBackupRestore,
		exportBackupBundle,
		formatBackupError,
		MAX_BACKUP_BUNDLE_BYTES,
		MIN_BACKUP_PASSPHRASE_LENGTH,
		previewBackupRestore,
		triggerBlobDownload,
		type ConflictMode,
		type EntityCounts,
		type ExportSelection,
		type PreviewResult,
		type RestoreResult
	} from '$lib/api/backup';
	import { formatFileSize, generateSecurePassphrase } from '$lib/utils/passphrase';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';

	interface Props {
		/** Optional override for whether the current admin requires a 2FA code for step-up. */
		totpEnabled?: boolean;
	}

	const { totpEnabled: totpEnabledProp }: Props = $props();
	const requiresTotp = $derived(totpEnabledProp ?? page.data?.user?.totpEnabled === true);

	const ENTITY_ROWS: ReadonlyArray<{ key: keyof EntityCounts; label: string }> = [
		{ key: 'serverGroups', label: 'Server groups' },
		{ key: 'serverTags', label: 'Server tags' },
		{ key: 'sshKeys', label: 'SSH vault keys' },
		{ key: 'servers', label: 'Servers' },
		{ key: 'watchlistItems', label: 'Watchlist items' },
		{ key: 'alertChannels', label: 'Alert channels' },
		{ key: 'alertRules', label: 'Alert rules' },
		{ key: 'runbooks', label: 'Runbooks' },
		{ key: 'runbookSchedules', label: 'Runbook schedules' },
		{ key: 'probes', label: 'Endpoint probes' }
	];

	// Export state
	let exportServers = $state(true);
	let exportWatchlists = $state(true);
	let exportAlerts = $state(true);
	let exportRunbooks = $state(true);
	let exportProbes = $state(true);
	let exportPassphrase = $state('');
	let exportConfirmPassphrase = $state('');
	let exportCurrentPassword = $state('');
	let exportTotpCode = $state('');
	let showExportPassphrase = $state(false);
	let exportGeneratedNotice = $state(false);
	let exportCopied = $state(false);
	let copiedTimer: ReturnType<typeof setTimeout> | null = null;
	let exportBusy = $state(false);
	let exportError = $state<string | null>(null);
	let exportSuccess = $state<string | null>(null);

	// Restore state
	let restoreFile = $state<File | null>(null);
	let restorePassphrase = $state('');
	let restoreCurrentPassword = $state('');
	let restoreTotpCode = $state('');
	let showRestorePassphrase = $state(false);
	let conflictMode = $state<ConflictMode>('skip');
	let previewBusy = $state(false);
	let restoreBusy = $state(false);
	let restoreError = $state<string | null>(null);
	let preview = $state<PreviewResult | null>(null);
	let restoreResult = $state<RestoreResult | null>(null);
	let fileInputEl = $state<HTMLInputElement | null>(null);

	const hasAnySelection = $derived(
		exportServers || exportWatchlists || exportAlerts || exportRunbooks || exportProbes
	);
	const hasSplitConflict = $derived(
		preview !== null && preview.conflicts.some((c) => c.reason === 'split_conflict')
	);
	const canSubmitExport = $derived(
		!exportBusy &&
			exportCurrentPassword.length > 0 &&
			(!requiresTotp || exportTotpCode.trim().length === 6)
	);
	const canApplyRestore = $derived(
		preview !== null &&
			!hasSplitConflict &&
			!restoreBusy &&
			!previewBusy &&
			restoreFile !== null &&
			restoreCurrentPassword.length > 0 &&
			(!requiresTotp || restoreTotpCode.trim().length === 6)
	);

	function clearCopiedTimer(): void {
		if (copiedTimer !== null) {
			clearTimeout(copiedTimer);
			copiedTimer = null;
		}
	}

	onDestroy(clearCopiedTimer);

	function resetExportPassphraseState(): void {
		exportPassphrase = '';
		exportConfirmPassphrase = '';
		exportCurrentPassword = '';
		exportTotpCode = '';
		showExportPassphrase = false;
		exportGeneratedNotice = false;
		exportCopied = false;
		clearCopiedTimer();
	}

	function handleGeneratePassphrase(): void {
		const generated = generateSecurePassphrase();
		exportPassphrase = generated;
		exportConfirmPassphrase = generated;
		showExportPassphrase = true;
		exportGeneratedNotice = true;
		exportCopied = false;
		exportError = null;
		clearCopiedTimer();
	}

	async function handleCopyPassphrase(): Promise<void> {
		if (!exportPassphrase) return;
		try {
			if (navigator.clipboard?.writeText) {
				await navigator.clipboard.writeText(exportPassphrase);
			} else {
				const area = document.createElement('textarea');
				area.value = exportPassphrase;
				area.setAttribute('readonly', '');
				area.style.position = 'fixed';
				area.style.opacity = '0';
				document.body.appendChild(area);
				area.select();
				document.execCommand('copy');
				document.body.removeChild(area);
			}
			exportCopied = true;
			clearCopiedTimer();
			copiedTimer = setTimeout(() => {
				exportCopied = false;
				copiedTimer = null;
			}, 2000);
		} catch {
			exportError = 'Unable to copy passphrase automatically. Select and copy it manually.';
		}
	}

	function handleServersToggle(event: Event): void {
		const checked = (event.currentTarget as HTMLInputElement).checked;
		exportServers = checked;
		if (!checked) {
			exportWatchlists = false;
		}
	}

	function invalidatePreview(): void {
		preview = null;
		restoreResult = null;
		restoreError = null;
	}

	function handleFileChange(event: Event): void {
		const input = event.currentTarget as HTMLInputElement;
		const nextFile = input.files?.[0] ?? null;
		invalidatePreview();
		if (nextFile && nextFile.size > MAX_BACKUP_BUNDLE_BYTES) {
			restoreFile = null;
			if (fileInputEl) fileInputEl.value = '';
			restoreError = 'Backup bundle exceeds the 10 MiB maximum allowed size.';
			return;
		}
		restoreFile = nextFile;
	}

	function handleClearFile(): void {
		restoreFile = null;
		if (fileInputEl) {
			fileInputEl.value = '';
		}
		invalidatePreview();
	}

	function handleRestorePassphraseInput(event: Event): void {
		restorePassphrase = (event.currentTarget as HTMLInputElement).value;
		invalidatePreview();
	}

	function handleConflictModeChange(nextMode: ConflictMode): void {
		if (conflictMode === nextMode) return;
		conflictMode = nextMode;
		invalidatePreview();
	}

	async function submitExport(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		if (exportBusy) return;
		exportError = null;
		exportSuccess = null;

		if (!hasAnySelection) {
			exportError = 'Select at least one domain to export.';
			return;
		}
		if (
			exportPassphrase.length < MIN_BACKUP_PASSPHRASE_LENGTH ||
			exportPassphrase.trim().length === 0
		) {
			exportError = `Passphrase must be at least ${MIN_BACKUP_PASSPHRASE_LENGTH} characters and not blank.`;
			return;
		}
		if (exportPassphrase !== exportConfirmPassphrase) {
			exportError = 'Passphrase and confirmation do not match.';
			return;
		}
		if (exportCurrentPassword.length === 0) {
			exportError = 'Current account password is required to export a backup.';
			return;
		}
		if (requiresTotp && exportTotpCode.trim().length !== 6) {
			exportError = 'Enter your 6-digit two-factor authentication code.';
			return;
		}

		const selection: ExportSelection = {
			servers: exportServers,
			watchlists: exportServers && exportWatchlists,
			alerts: exportAlerts,
			runbooks: exportRunbooks,
			probes: exportProbes
		};

		exportBusy = true;
		try {
			const { blob, filename } = await exportBackupBundle(selection, exportPassphrase, {
				currentPassword: exportCurrentPassword,
				totpCode: requiresTotp ? exportTotpCode.trim() : undefined
			});
			triggerBlobDownload(blob, filename);
			resetExportPassphraseState();
			exportSuccess = `Encrypted backup downloaded: ${filename}`;
		} catch (err) {
			if (err instanceof Error && 'code' in err && (err as { code?: string }).code === 'invalid_totp') {
				exportTotpCode = '';
			}
			exportError = formatBackupError(err);
		} finally {
			exportBusy = false;
		}
	}

	async function submitPreview(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		if (previewBusy || restoreBusy) return;
		restoreError = null;
		restoreResult = null;
		preview = null;

		if (!restoreFile) {
			restoreError = 'Select a .suarbak backup file to preview.';
			return;
		}
		if (restoreFile.size > MAX_BACKUP_BUNDLE_BYTES) {
			restoreError = 'Backup bundle exceeds the 10 MiB maximum allowed size.';
			return;
		}
		if (restorePassphrase.length === 0) {
			restoreError = 'Enter the backup passphrase to decrypt and preview.';
			return;
		}

		previewBusy = true;
		try {
			preview = await previewBackupRestore(restoreFile, restorePassphrase, conflictMode);
		} catch (err) {
			restoreError = formatBackupError(err);
		} finally {
			previewBusy = false;
		}
	}

	async function handleApplyRestore(): Promise<void> {
		if (!canApplyRestore || !restoreFile) return;
		restoreError = null;
		restoreBusy = true;
		try {
			const result = await applyBackupRestore(restoreFile, restorePassphrase, conflictMode, {
				currentPassword: restoreCurrentPassword,
				totpCode: requiresTotp ? restoreTotpCode.trim() : undefined
			});
			restoreResult = result;
			preview = null;
			restorePassphrase = '';
			restoreCurrentPassword = '';
			restoreTotpCode = '';
			showRestorePassphrase = false;
			if (fileInputEl) {
				fileInputEl.value = '';
			}
			restoreFile = null;
		} catch (err) {
			if (err instanceof Error && 'code' in err && (err as { code?: string }).code === 'invalid_totp') {
				restoreTotpCode = '';
			}
			restoreError = formatBackupError(err);
		} finally {
			restoreBusy = false;
		}
	}

	function sumCounts(counts: EntityCounts): number {
		return ENTITY_ROWS.reduce((acc, row) => acc + (counts[row.key] ?? 0), 0);
	}
</script>

<div class="space-y-5" data-testid="backup-restore-panel">
	<!-- Export Encrypted Backup -->
	<Card.Root>
		<Card.Header class="px-5 py-4">
			<div class="flex flex-wrap items-center justify-between gap-2">
				<div class="flex items-center gap-2">
					<HardDriveDownload class="size-4 text-muted-foreground" aria-hidden="true" />
					<Card.Title class="text-sm font-semibold">Export Encrypted Backup</Card.Title>
				</div>
				<a
					href={DOCS_URLS.backupRestore}
					target="_blank"
					rel="noopener noreferrer"
					data-testid="backup-docs-link"
					class="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded"
				>
					<span>View docs</span>
					<ExternalLink class="size-3 shrink-0" aria-hidden="true" />
				</a>
			</div>
			<Card.Description class="text-xs">
				Download a portable AES-256-GCM encrypted <code class="font-mono">.suarbak</code> bundle containing selected configuration and re-encryptable secrets.
			</Card.Description>
		</Card.Header>
		<form autocomplete="off" onsubmit={submitExport} novalidate>
			<Card.Content class="space-y-4 px-5 pb-5">
				{#if exportError}
					<div
						role="alert"
						data-testid="backup-export-error"
						class="flex items-start gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
					>
						<AlertCircle class="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
						<span>{exportError}</span>
					</div>
				{/if}
				{#if exportSuccess}
					<div
						role="status"
						data-testid="backup-export-success"
						class="flex items-start gap-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-700 dark:text-emerald-300"
					>
						<Check class="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
						<span>{exportSuccess}</span>
					</div>
				{/if}

				<fieldset class="space-y-2">
					<legend class="text-xs font-medium text-foreground">Domains to include</legend>
					<div class="grid grid-cols-1 gap-2 sm:grid-cols-2">
						<label class="flex cursor-pointer items-start gap-2.5 rounded-md border border-border px-3 py-2.5 text-xs transition-colors hover:bg-muted/40">
							<input
								type="checkbox"
								data-testid="export-domain-servers"
								checked={exportServers}
								onchange={handleServersToggle}
								disabled={exportBusy}
								class="mt-0.5 size-3.5 shrink-0 rounded border-input"
							/>
							<span class="min-w-0">
								<span class="block font-medium leading-snug text-foreground">Servers, Groups, Tags &amp; SSH Keys</span>
								<span class="text-muted-foreground">Inventory, jump hosts, memberships, and vault keys.</span>
							</span>
						</label>

						<label class="flex items-start gap-2.5 rounded-md border border-border px-3 py-2.5 text-xs transition-colors {exportServers ? 'cursor-pointer hover:bg-muted/40' : 'cursor-not-allowed opacity-60'}">
							<input
								type="checkbox"
								data-testid="export-domain-watchlists"
								bind:checked={exportWatchlists}
								disabled={exportBusy || !exportServers}
								class="mt-0.5 size-3.5 shrink-0 rounded border-input"
							/>
							<span class="min-w-0">
								<span class="block font-medium leading-snug text-foreground">Service &amp; Container Watchlists</span>
								<span class="text-muted-foreground">Requires Servers to be selected.</span>
							</span>
						</label>

						<label class="flex cursor-pointer items-start gap-2.5 rounded-md border border-border px-3 py-2.5 text-xs transition-colors hover:bg-muted/40">
							<input
								type="checkbox"
								data-testid="export-domain-alerts"
								bind:checked={exportAlerts}
								disabled={exportBusy}
								class="mt-0.5 size-3.5 shrink-0 rounded border-input"
							/>
							<span class="min-w-0">
								<span class="block font-medium leading-snug text-foreground">Alert Channels &amp; Rules</span>
								<span class="text-muted-foreground">Telegram/webhook credentials and alert policies.</span>
							</span>
						</label>

						<label class="flex cursor-pointer items-start gap-2.5 rounded-md border border-border px-3 py-2.5 text-xs transition-colors hover:bg-muted/40">
							<input
								type="checkbox"
								data-testid="export-domain-runbooks"
								bind:checked={exportRunbooks}
								disabled={exportBusy}
								class="mt-0.5 size-3.5 shrink-0 rounded border-input"
							/>
							<span class="min-w-0">
								<span class="block font-medium leading-snug text-foreground">Runbooks &amp; Schedules</span>
								<span class="text-muted-foreground">Scripts, parameters, and recurring/one-time schedules.</span>
							</span>
						</label>

						<label class="flex cursor-pointer items-start gap-2.5 rounded-md border border-border px-3 py-2.5 text-xs transition-colors hover:bg-muted/40 sm:col-span-2">
							<input
								type="checkbox"
								data-testid="export-domain-probes"
								bind:checked={exportProbes}
								disabled={exportBusy}
								class="mt-0.5 size-3.5 shrink-0 rounded border-input"
							/>
							<span class="min-w-0">
								<span class="block font-medium leading-snug text-foreground">Endpoint Probes</span>
								<span class="text-muted-foreground">Independent domain for HTTP, HTTPS, TLS, and TCP checks (config only).</span>
							</span>
						</label>
					</div>
				</fieldset>

				<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
					<div class="space-y-1.5">
						<div class="flex h-5 items-center justify-between gap-2">
							<label for="backup-export-passphrase" class="text-xs font-medium text-foreground">
								Backup passphrase
							</label>
							<div class="flex items-center gap-1">
								<button
									type="button"
									data-testid="backup-generate-passphrase"
									onclick={handleGeneratePassphrase}
									disabled={exportBusy}
									class="inline-flex h-5 items-center gap-1 rounded px-1.5 text-[11px] font-medium text-muted-foreground transition-colors hover:bg-muted hover:text-foreground disabled:pointer-events-none disabled:opacity-50"
								>
									<RefreshCw class="size-3" aria-hidden="true" />
									<span>Generate</span>
								</button>
								<button
									type="button"
									data-testid="backup-copy-passphrase"
									onclick={handleCopyPassphrase}
									disabled={exportBusy || exportPassphrase.length === 0}
									class="inline-flex h-5 items-center gap-1 rounded px-1.5 text-[11px] font-medium text-muted-foreground transition-colors hover:bg-muted hover:text-foreground disabled:pointer-events-none disabled:opacity-50"
								>
									{#if exportCopied}
										<Check class="size-3 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
										<span class="text-emerald-700 dark:text-emerald-300">Copied</span>
									{:else}
										<Copy class="size-3" aria-hidden="true" />
										<span>Copy</span>
									{/if}
								</button>
							</div>
						</div>
						<div class="relative">
							<input
								id="backup-export-passphrase"
								data-testid="backup-export-passphrase"
								type={showExportPassphrase ? 'text' : 'password'}
								autocomplete="new-password"
								bind:value={exportPassphrase}
								disabled={exportBusy}
								placeholder="At least 12 characters"
								class="h-8 w-full rounded-md border border-input bg-background px-2.5 pr-8 font-mono text-xs text-foreground placeholder:font-sans focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
							/>
							<button
								type="button"
								aria-label={showExportPassphrase ? 'Hide export passphrase' : 'Show export passphrase'}
								onclick={() => {
									showExportPassphrase = !showExportPassphrase;
								}}
								class="absolute inset-y-0 right-0 flex items-center px-2 text-muted-foreground hover:text-foreground"
							>
								{#if showExportPassphrase}
									<EyeOff class="size-3.5" aria-hidden="true" />
								{:else}
									<Eye class="size-3.5" aria-hidden="true" />
								{/if}
							</button>
						</div>
						{#if exportGeneratedNotice}
							<p class="text-[11px] text-amber-700 dark:text-amber-300" data-testid="backup-generated-notice">
								Generated strong passphrase (~139 bits). Save it in your password manager before downloading.
							</p>
						{/if}
					</div>

					<div class="space-y-1.5">
						<div class="flex h-5 items-center justify-between gap-2">
							<label for="backup-export-confirm" class="text-xs font-medium text-foreground">
								Confirm passphrase
							</label>
						</div>
						<div class="relative">
							<input
								id="backup-export-confirm"
								data-testid="backup-export-confirm"
								type={showExportPassphrase ? 'text' : 'password'}
								autocomplete="new-password"
								bind:value={exportConfirmPassphrase}
								disabled={exportBusy}
								placeholder="Repeat passphrase"
								class="h-8 w-full rounded-md border border-input bg-background px-2.5 pr-8 font-mono text-xs text-foreground placeholder:font-sans focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
							/>
							<button
								type="button"
								aria-label={showExportPassphrase ? 'Hide confirm passphrase' : 'Show confirm passphrase'}
								onclick={() => {
									showExportPassphrase = !showExportPassphrase;
								}}
								class="absolute inset-y-0 right-0 flex items-center px-2 text-muted-foreground hover:text-foreground"
							>
								{#if showExportPassphrase}
									<EyeOff class="size-3.5" aria-hidden="true" />
								{:else}
									<Eye class="size-3.5" aria-hidden="true" />
								{/if}
							</button>
						</div>
					</div>
				</div>

				<div class="space-y-3 rounded-md border border-border bg-muted/20 p-3">
					<div class="space-y-0.5">
						<p class="text-xs font-medium text-foreground">Confirm your identity</p>
						<p class="text-[11px] text-muted-foreground">
							Enter your Suar account password{requiresTotp ? ' and a fresh 6-digit 2FA code' : ''} (separate from the archive passphrase above).
						</p>
					</div>
					<div class="grid grid-cols-1 gap-3 {requiresTotp ? 'sm:grid-cols-2' : ''}">
						<div class="space-y-1.5">
							<label for="backup-export-current-password" class="text-xs font-medium text-foreground">
								Current account password
							</label>
							<input
								id="backup-export-current-password"
								data-testid="backup-export-current-password"
								type="password"
								autocomplete="current-password"
								required
								bind:value={exportCurrentPassword}
								disabled={exportBusy}
								placeholder="Your Suar login password"
								class="h-8 w-full rounded-md border border-input bg-background px-2.5 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
							/>
						</div>
						{#if requiresTotp}
							<div class="space-y-1.5">
								<label for="backup-export-totp-code" class="text-xs font-medium text-foreground">
									2FA verification code
								</label>
								<input
									id="backup-export-totp-code"
									data-testid="backup-export-totp-code"
									type="text"
									inputmode="numeric"
									autocomplete="one-time-code"
									maxlength="6"
									required
									bind:value={exportTotpCode}
									disabled={exportBusy}
									placeholder="123456"
									class="h-8 w-full rounded-md border border-input bg-background px-2.5 font-mono text-xs text-foreground placeholder:font-sans placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
								/>
							</div>
						{/if}
					</div>
				</div>

				<div class="flex items-start gap-2 rounded-md border border-border bg-muted/30 px-3 py-2 text-[11px] text-muted-foreground">
					<ShieldAlert class="mt-0.5 size-3.5 shrink-0 text-amber-600 dark:text-amber-400" aria-hidden="true" />
					<span>Suar never stores your backup passphrase. Keep it in a password manager — it is required to restore this file on any host.</span>
				</div>
			</Card.Content>
			<Card.Footer class="justify-end border-t border-border px-5 py-3.5">
				<Button type="submit" size="sm" disabled={!canSubmitExport} data-testid="backup-export-submit">
					{#if exportBusy}
						<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
					{:else}
						<Download class="size-3.5" aria-hidden="true" />
					{/if}
					<span>Download Encrypted Backup (.suarbak)</span>
				</Button>
			</Card.Footer>
		</form>
	</Card.Root>

	<!-- Restore from Backup (2-step) -->
	<Card.Root>
		<Card.Header class="px-5 py-4">
			<div class="flex items-center gap-2">
				<Upload class="size-4 text-muted-foreground" aria-hidden="true" />
				<Card.Title class="text-sm font-semibold">Restore from Backup</Card.Title>
			</div>
			<Card.Description class="text-xs">
				Preview changes first (read-only dry run), then apply the restore atomically with automatic re-encryption using this host's vault key.
			</Card.Description>
		</Card.Header>
		<form autocomplete="off" onsubmit={submitPreview} novalidate>
			<Card.Content class="space-y-4 px-5 pb-5">
				{#if restoreError}
					<div
						role="alert"
						data-testid="backup-restore-error"
						class="flex items-start gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
					>
						<AlertCircle class="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
						<span>{restoreError}</span>
					</div>
				{/if}

				{#if restoreResult}
					<div
						role="status"
						data-testid="backup-restore-success"
						class="space-y-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-3 text-xs text-emerald-800 dark:text-emerald-200"
					>
						<div class="flex items-center gap-2 font-medium">
							<Check class="size-4 shrink-0" aria-hidden="true" />
							<span>Restore completed ({restoreResult.mode} mode)</span>
						</div>
						<div class="flex flex-wrap gap-2 text-[11px]">
							<Badge variant="secondary">Created: {sumCounts(restoreResult.created)}</Badge>
							<Badge variant="secondary">Updated: {sumCounts(restoreResult.updated)}</Badge>
							<Badge variant="outline">Skipped: {sumCounts(restoreResult.skipped)}</Badge>
						</div>
						{#if restoreResult.warnings.length > 0}
							<ul class="list-disc space-y-0.5 pl-4 text-[11px]">
								{#each restoreResult.warnings as warning, idx (idx)}
									<li>{warning}</li>
								{/each}
							</ul>
						{/if}
					</div>
				{/if}

				<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
					<div class="space-y-1.5">
						<div class="flex h-5 items-center">
							<label for="backup-restore-file" class="text-xs font-medium text-foreground">
								Backup file (.suarbak)
							</label>
						</div>
						<div
							class="flex h-8 w-full items-center gap-2 rounded-md border border-input bg-background px-1.5 text-xs focus-within:ring-2 focus-within:ring-ring"
							data-testid="backup-file-picker"
						>
							<input
								id="backup-restore-file"
								data-testid="backup-restore-file"
								bind:this={fileInputEl}
								type="file"
								accept=".suarbak,application/octet-stream"
								onchange={handleFileChange}
								disabled={previewBusy || restoreBusy}
								class="sr-only"
							/>
							<label
								for="backup-restore-file"
								class="inline-flex h-5 shrink-0 cursor-pointer items-center gap-1 rounded border border-border bg-muted/60 px-2 text-[11px] font-medium text-foreground transition-colors hover:bg-muted {previewBusy || restoreBusy ? 'pointer-events-none opacity-50' : ''}"
							>
								<FileArchive class="size-3" aria-hidden="true" />
								<span>Choose file</span>
							</label>
							{#if restoreFile}
								<span
									class="min-w-0 flex-1 truncate font-mono text-[11px] text-foreground"
									title={restoreFile.name}
									data-testid="backup-selected-file"
								>
									{restoreFile.name}
								</span>
								<span class="shrink-0 text-[11px] text-muted-foreground tabular-nums">
									{formatFileSize(restoreFile.size)}
								</span>
								<button
									type="button"
									aria-label="Clear selected backup file"
									data-testid="backup-clear-file"
									onclick={handleClearFile}
									disabled={previewBusy || restoreBusy}
									class="inline-flex size-5 shrink-0 items-center justify-center rounded text-muted-foreground transition-colors hover:bg-muted hover:text-foreground disabled:pointer-events-none disabled:opacity-50"
								>
									<X class="size-3" aria-hidden="true" />
								</button>
							{:else}
								<span class="min-w-0 flex-1 truncate text-muted-foreground">No file selected</span>
							{/if}
						</div>
						<p class="text-[11px] text-muted-foreground">Maximum size: 10 MiB.</p>
					</div>

					<div class="space-y-1.5">
						<div class="flex h-5 items-center">
							<label for="backup-restore-passphrase" class="text-xs font-medium text-foreground">
								Backup passphrase
							</label>
						</div>
						<div class="relative">
							<input
								id="backup-restore-passphrase"
								data-testid="backup-restore-passphrase"
								type={showRestorePassphrase ? 'text' : 'password'}
								autocomplete="new-password"
								value={restorePassphrase}
								oninput={handleRestorePassphraseInput}
								disabled={previewBusy || restoreBusy}
								placeholder="Enter bundle passphrase"
								class="h-8 w-full rounded-md border border-input bg-background px-2.5 pr-8 font-mono text-xs text-foreground placeholder:font-sans focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
							/>
							<button
								type="button"
								aria-label={showRestorePassphrase ? 'Hide restore passphrase' : 'Show restore passphrase'}
								onclick={() => {
									showRestorePassphrase = !showRestorePassphrase;
								}}
								class="absolute inset-y-0 right-0 flex items-center px-2 text-muted-foreground hover:text-foreground"
							>
								{#if showRestorePassphrase}
									<EyeOff class="size-3.5" aria-hidden="true" />
								{:else}
									<Eye class="size-3.5" aria-hidden="true" />
								{/if}
							</button>
						</div>
						<p class="text-[11px] text-muted-foreground">Required to decrypt and verify the bundle.</p>
					</div>
				</div>

				<fieldset class="space-y-2 pb-1">
					<legend class="text-xs font-medium text-foreground">Conflict strategy</legend>
					<div class="grid grid-cols-1 gap-2 sm:grid-cols-2">
						<label class="flex cursor-pointer items-start gap-2.5 rounded-md border border-border px-3 py-2.5 text-xs transition-colors hover:bg-muted/40">
							<input
								type="radio"
								name="backup-conflict-mode"
								value="skip"
								data-testid="conflict-mode-skip"
								checked={conflictMode === 'skip'}
								onchange={() => handleConflictModeChange('skip')}
								disabled={previewBusy || restoreBusy}
								class="mt-0.5 size-3.5 shrink-0"
							/>
							<span class="min-w-0">
								<span class="block font-medium leading-snug text-foreground">Skip existing</span>
								<span class="text-muted-foreground">Keep matching records intact (safe for merging).</span>
							</span>
						</label>

						<label class="flex cursor-pointer items-start gap-2.5 rounded-md border border-border px-3 py-2.5 text-xs transition-colors hover:bg-muted/40">
							<input
								type="radio"
								name="backup-conflict-mode"
								value="overwrite"
								data-testid="conflict-mode-overwrite"
								checked={conflictMode === 'overwrite'}
								onchange={() => handleConflictModeChange('overwrite')}
								disabled={previewBusy || restoreBusy}
								class="mt-0.5 size-3.5 shrink-0"
							/>
							<span class="min-w-0">
								<span class="block font-medium leading-snug text-foreground">Overwrite matching</span>
								<span class="text-muted-foreground">Replace matching items and credentials with backup values.</span>
							</span>
						</label>
					</div>
					{#if conflictMode === 'overwrite'}
						<p class="flex items-center gap-1.5 text-[11px] text-amber-700 dark:text-amber-300" data-testid="overwrite-warning">
							<AlertTriangle class="size-3.5 shrink-0" aria-hidden="true" />
							<span>Matching records and stored credentials on this host will be overwritten when applied.</span>
						</p>
					{/if}
				</fieldset>

				{#if preview}
					<div class="space-y-3 rounded-md border border-border bg-muted/20 p-3" data-testid="backup-preview-results">
						<div class="flex flex-wrap items-center justify-between gap-2 text-xs">
							<div class="flex items-center gap-2">
								<span class="font-semibold text-foreground">Dry-Run Preview</span>
								<Badge variant="outline">v{preview.suarVersion || 'unknown'}</Badge>
							</div>
							<span class="text-[11px] text-muted-foreground tabular-nums">
								Exported {preview.exportedAt}
							</span>
						</div>

						<div class="overflow-x-auto">
							<table class="w-full text-left text-xs">
								<thead class="border-b border-border text-[11px] text-muted-foreground">
									<tr>
										<th class="py-1.5 pr-3 font-medium">Entity</th>
										<th class="py-1.5 px-2 text-right font-medium">Create</th>
										<th class="py-1.5 px-2 text-right font-medium">Update</th>
										<th class="py-1.5 pl-2 text-right font-medium">Skip</th>
									</tr>
								</thead>
								<tbody class="divide-y divide-border/60 tabular-nums">
									{#each ENTITY_ROWS as row (row.key)}
										{#if (preview.counts[row.key] ?? 0) > 0}
											<tr>
												<td class="py-1.5 pr-3 text-foreground">{row.label}</td>
												<td class="py-1.5 px-2 text-right font-medium text-emerald-700 dark:text-emerald-300">{preview.create[row.key] ?? 0}</td>
												<td class="py-1.5 px-2 text-right font-medium text-amber-700 dark:text-amber-300">{preview.update[row.key] ?? 0}</td>
												<td class="py-1.5 pl-2 text-right text-muted-foreground">{preview.skip[row.key] ?? 0}</td>
											</tr>
										{/if}
									{/each}
								</tbody>
							</table>
						</div>

						{#if preview.warnings.length > 0}
							<div class="space-y-1 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-200" data-testid="backup-preview-warnings">
								<p class="font-medium">Warnings</p>
								<ul class="list-disc space-y-0.5 pl-4 text-[11px]">
									{#each preview.warnings as warning, idx (idx)}
										<li>{warning}</li>
									{/each}
								</ul>
							</div>
						{/if}

						{#if preview.conflicts.length > 0}
							<div class="space-y-1.5" data-testid="backup-preview-conflicts">
								<p class="text-[11px] font-medium text-foreground">Conflicts ({preview.conflicts.length})</p>
								<ul class="space-y-1 text-[11px]">
									{#each preview.conflicts as conflict (`${conflict.kind}-${conflict.ref}`)}
										<li class="flex flex-wrap items-center justify-between gap-2 rounded border px-2.5 py-1.5 {conflict.reason === 'split_conflict' ? 'border-destructive/40 bg-destructive/10 text-destructive' : 'border-border bg-background text-foreground'}">
											<span>
												<span class="font-medium capitalize">{conflict.kind.replaceAll('_', ' ')}</span>:
												<span>{conflict.name}</span>
											</span>
											<Badge variant={conflict.reason === 'split_conflict' ? 'destructive' : 'outline'}>
												{conflict.reason}
											</Badge>
										</li>
									{/each}
								</ul>
							</div>
						{/if}
						{#if !hasSplitConflict}
							<div class="space-y-3 border-t border-border pt-3">
								<div class="space-y-0.5">
									<p class="text-xs font-medium text-foreground">Confirm your identity to apply restore</p>
									<p class="text-[11px] text-muted-foreground">
										Enter your Suar account password{requiresTotp ? ' and a fresh 6-digit 2FA code' : ''}. Preview results remain visible if verification fails.
									</p>
								</div>
								<div class="grid grid-cols-1 gap-3 {requiresTotp ? 'sm:grid-cols-2' : ''}">
									<div class="space-y-1.5">
										<label for="backup-restore-current-password" class="text-xs font-medium text-foreground">
											Current account password
										</label>
										<input
											id="backup-restore-current-password"
											data-testid="backup-restore-current-password"
											type="password"
											autocomplete="current-password"
											bind:value={restoreCurrentPassword}
											disabled={restoreBusy}
											placeholder="Your Suar login password"
											class="h-8 w-full rounded-md border border-input bg-background px-2.5 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
										/>
									</div>
									{#if requiresTotp}
										<div class="space-y-1.5">
											<label for="backup-restore-totp-code" class="text-xs font-medium text-foreground">
												2FA verification code
											</label>
											<input
												id="backup-restore-totp-code"
												data-testid="backup-restore-totp-code"
												type="text"
												inputmode="numeric"
												autocomplete="one-time-code"
												maxlength="6"
												bind:value={restoreTotpCode}
												disabled={restoreBusy}
												placeholder="123456"
												class="h-8 w-full rounded-md border border-input bg-background px-2.5 font-mono text-xs text-foreground placeholder:font-sans placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
											/>
										</div>
									{/if}
								</div>
							</div>
						{/if}
					</div>
				{/if}
			</Card.Content>
			<Card.Footer class="flex-wrap justify-end gap-2 border-t border-border px-5 py-3.5">
				<Button
					type="submit"
					variant="outline"
					size="sm"
					disabled={previewBusy || restoreBusy}
					data-testid="backup-preview-submit"
				>
					{#if previewBusy}
						<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
					{/if}
					<span>Preview Restore (Dry Run)</span>
				</Button>
				<Button
					type="button"
					size="sm"
					disabled={!canApplyRestore}
					onclick={handleApplyRestore}
					data-testid="backup-apply-submit"
				>
					{#if restoreBusy}
						<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
					{/if}
					<span>Apply Restore</span>
				</Button>
			</Card.Footer>
		</form>
	</Card.Root>
</div>
