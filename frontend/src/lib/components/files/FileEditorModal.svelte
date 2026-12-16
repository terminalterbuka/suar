<script lang="ts">
	import { goto } from '$app/navigation';
	import { onDestroy, tick } from 'svelte';
	import {
		AlertCircle,
		AlertTriangle,
		Check,
		FileCode2,
		Loader2,
		RefreshCw,
		Save,
		X
	} from '@lucide/svelte';
	import { ApiError } from '$lib/api/client';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import { readFileContent, saveFileContent } from '$lib/files/client';
	import { MAX_EDIT_FILE_BYTES, type FileContentSaveResponse } from '$lib/files/types';
	import { formatFileError } from '$lib/files/utils';
	import { formatAbsoluteTime, formatBytes } from '$lib/fleet/format';

	let {
		open,
		serverId,
		filePath,
		canWrite = false,
		onclose,
		onsaved
	}: {
		open: boolean;
		serverId: number;
		filePath: string | null;
		canWrite?: boolean;
		onclose: () => void;
		onsaved?: (result: FileContentSaveResponse) => void;
	} = $props();

	let loading = $state(false);
	let saving = $state(false);
	let loadError = $state<string | null>(null);
	let saveError = $state<string | null>(null);
	let conflictError = $state<string | null>(null);
	let saveNotice = $state<string | null>(null);
	let confirmDiscard = $state(false);

	let originalContent = $state('');
	let draft = $state('');
	let sha256 = $state('');
	let loadedSize = $state<number>(0);
	let loadedMode = $state<string | null>(null);
	let loadedModTime = $state<string | null>(null);

	let textareaEl = $state<HTMLTextAreaElement | null>(null);
	let requestController: AbortController | null = null;
	let requestSeq = 0;

	const isDirty = $derived(!loading && !loadError && draft !== originalContent);
	const draftBytes = $derived(new TextEncoder().encode(draft).length);
	const exceedsLimit = $derived(draftBytes > MAX_EDIT_FILE_BYTES);
	const displaySize = $derived(loadError ? loadedSize : isDirty ? draftBytes : loadedSize);

	function abortInflight(): void {
		requestSeq++;
		requestController?.abort();
		requestController = null;
	}

	function mapLoadError(err: unknown): string {
		if (err instanceof ApiError) {
			if (err.status === 413 || err.code === 'file_too_large') {
				return 'This file is larger than 1 MiB and cannot be opened in the inline editor.';
			}
			if (err.status === 415 || err.code === 'unsupported_media_type' || err.code === 'binary_file') {
				return 'Binary or non-UTF-8 files cannot be opened in the text editor.';
			}
		}
		return formatFileError(err, 'Unable to load file content.');
	}

	async function loadContent(targetPath: string): Promise<void> {
		const seq = ++requestSeq;
		requestController?.abort();
		const controller = new AbortController();
		requestController = controller;

		loading = true;
		saving = false;
		loadError = null;
		saveError = null;
		conflictError = null;
		saveNotice = null;
		confirmDiscard = false;
		originalContent = '';
		draft = '';
		sha256 = '';
		loadedSize = 0;
		loadedMode = null;
		loadedModTime = null;

		try {
			const res = await readFileContent(serverId, targetPath, undefined, {
				signal: controller.signal
			});
			if (seq !== requestSeq) return;
			originalContent = res.content;
			draft = res.content;
			sha256 = res.sha256;
			loadedSize = res.size;
			loadedMode = res.mode ?? null;
			loadedModTime = res.modTime;
		} catch (err) {
			if (seq !== requestSeq) return;
			if (err instanceof ApiError && err.code === 'aborted') return;
			if (err instanceof ApiError && err.status === 401) {
				await goto('/login?reason=expired');
				return;
			}
			loadError = mapLoadError(err);
		} finally {
			if (seq === requestSeq) {
				loading = false;
			}
		}
	}

	async function handleSave(force = false): Promise<void> {
		if (!canWrite || !filePath || loading || loadError !== null || saving || exceedsLimit) return;
		if (!force && !isDirty) return;

		requestController?.abort();
		const controller = new AbortController();
		requestController = controller;

		saving = true;
		saveError = null;
		conflictError = null;
		saveNotice = null;
		confirmDiscard = false;
		const nextContent = draft;

		try {
			const res = await saveFileContent(serverId, filePath, nextContent, undefined, {
				signal: controller.signal,
				expectedSha256: sha256 || undefined,
				force
			});
			if (controller.signal.aborted) return;
			originalContent = nextContent;
			draft = nextContent;
			if (res.sha256) {
				sha256 = res.sha256;
			}
			loadedSize = res.size;
			loadedModTime = res.modTime;
			saveNotice = 'File saved.';
			onsaved?.(res);
		} catch (err) {
			if (err instanceof ApiError && err.code === 'aborted') return;
			if (err instanceof ApiError && err.status === 401) {
				await goto('/login?reason=expired');
				return;
			}
			if (err instanceof ApiError && (err.status === 409 || err.code === 'file_conflict')) {
				conflictError =
					'The remote file changed on the server since you opened it. Reload to fetch the latest version or overwrite it with your changes.';
				return;
			}
			if (err instanceof ApiError && (err.status === 413 || err.code === 'file_too_large')) {
				saveError = 'Content exceeds the 1 MiB inline editor limit.';
				return;
			}
			if (
				err instanceof ApiError &&
				(err.status === 415 || err.code === 'unsupported_media_type' || err.code === 'binary_file')
			) {
				saveError = 'Content contains binary or non-UTF-8 sequences and cannot be saved.';
				return;
			}
			saveError = formatFileError(err, 'Unable to save file.');
		} finally {
			if (requestController === controller) {
				requestController = null;
			}
			saving = false;
		}
	}

	function requestClose(): void {
		if (saving) return;
		if (isDirty) {
			confirmDiscard = true;
			return;
		}
		abortInflight();
		onclose();
	}

	function confirmAndDiscard(): void {
		confirmDiscard = false;
		abortInflight();
		onclose();
	}

	async function handleEditorKeydown(event: KeyboardEvent): Promise<void> {
		if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 's') {
			event.preventDefault();
			if (canWrite && isDirty && !saving && !loading && !loadError && !exceedsLimit) {
				void handleSave(false);
			}
			return;
		}

		if (event.key === 'Tab' && !event.ctrlKey && !event.metaKey && !event.altKey) {
			if (!canWrite || saving || loading || loadError !== null) return;
			const target = event.currentTarget as HTMLTextAreaElement;
			event.preventDefault();
			const start = target.selectionStart ?? draft.length;
			const end = target.selectionEnd ?? draft.length;
			const next = `${draft.slice(0, start)}  ${draft.slice(end)}`;
			draft = next;
			saveNotice = null;
			await tick();
			if (textareaEl) {
				textareaEl.selectionStart = start + 2;
				textareaEl.selectionEnd = start + 2;
			}
		}
	}

	function handleWindowKeydown(event: KeyboardEvent): void {
		if (!open) return;
		if (event.key === 'Escape') {
			event.preventDefault();
			requestClose();
		}
	}

	$effect(() => {
		if (open && filePath) {
			void loadContent(filePath);
		} else {
			abortInflight();
			confirmDiscard = false;
		}
	});

	onDestroy(() => {
		abortInflight();
	});
</script>

<svelte:window onkeydown={handleWindowKeydown} />

{#if open && filePath}
	<div
		role="dialog"
		aria-modal="true"
		aria-labelledby="inline-file-editor-title"
		data-testid="file-editor-modal"
		class="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-3 backdrop-blur-xs sm:p-4 dark:bg-black/70"
	>
		<Card.Root class="flex max-h-[90vh] w-full max-w-4xl flex-col gap-0 overflow-hidden py-0 shadow-xl">
			<Card.Header class="border-b border-border px-4 py-3.5 sm:px-5">
				<div class="flex items-start justify-between gap-3">
					<div class="min-w-0 space-y-1">
						<div class="flex flex-wrap items-center gap-2">
							<FileCode2 class="size-4 shrink-0 text-primary" aria-hidden="true" />
							<Card.Title
								id="inline-file-editor-title"
								data-testid="editor-file-path"
								title={filePath}
								class="max-w-full truncate font-mono text-xs font-semibold sm:text-sm"
							>
								{filePath}
							</Card.Title>
							{#if !canWrite}
								<Badge variant="outline" class="text-[11px]" data-testid="editor-readonly-badge">
									Read-only
								</Badge>
							{/if}
							{#if isDirty}
								<Badge variant="secondary" class="text-[11px]" data-testid="editor-dirty-badge">
									Unsaved changes
								</Badge>
							{/if}
						</div>
						<div class="flex flex-wrap items-center gap-3 text-[11px] text-muted-foreground">
							<span class="tabular-nums" data-testid="editor-file-size" title="{displaySize} bytes">
								{formatBytes(displaySize) ?? `${displaySize} B`}
							</span>
							{#if loadedMode}
								<span class="font-mono">{loadedMode}</span>
							{/if}
							{#if loadedModTime}
								<time class="tabular-nums" datetime={loadedModTime}>
									{formatAbsoluteTime(loadedModTime) ?? loadedModTime}
								</time>
							{/if}
						</div>
					</div>

					<Button
						type="button"
						variant="ghost"
						size="icon-sm"
						onclick={requestClose}
						aria-label="Close editor"
						disabled={saving}
					>
						<X class="size-4" aria-hidden="true" />
					</Button>
				</div>
			</Card.Header>

			<Card.Content class="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto px-4 py-3.5 sm:px-5">
				{#if confirmDiscard}
					<div
						role="alertdialog"
						aria-label="Discard unsaved changes"
						data-testid="editor-discard-confirm"
						class="flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-foreground"
					>
						<div class="flex items-center gap-2">
							<AlertTriangle class="size-4 shrink-0 text-orange-600 dark:text-amber-400" aria-hidden="true" />
							<span>You have unsaved changes. Discard them and close?</span>
						</div>
						<div class="flex items-center gap-2">
							<Button
								type="button"
								variant="outline"
								size="xs"
								onclick={() => (confirmDiscard = false)}
							>
								Keep editing
							</Button>
							<Button
								type="button"
								variant="destructive"
								size="xs"
								onclick={confirmAndDiscard}
							>
								Discard changes
							</Button>
						</div>
					</div>
				{/if}

				{#if conflictError}
					<div
						role="alert"
						data-testid="editor-conflict-banner"
						class="flex flex-wrap items-center justify-between gap-3 rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2.5 text-xs text-destructive"
					>
						<div class="flex min-w-0 items-start gap-2">
							<AlertCircle class="mt-0.5 size-4 shrink-0" aria-hidden="true" />
							<span>{conflictError}</span>
						</div>
						<div class="flex shrink-0 items-center gap-2">
							<Button
								type="button"
								variant="outline"
								size="xs"
								disabled={loading || saving}
								onclick={() => filePath && void loadContent(filePath)}
							>
								<RefreshCw class="size-3" aria-hidden="true" />
								<span>Reload</span>
							</Button>
							{#if canWrite}
								<Button
									type="button"
									variant="destructive"
									size="xs"
									disabled={saving || exceedsLimit}
									onclick={() => void handleSave(true)}
								>
									<span>Overwrite</span>
								</Button>
							{/if}
						</div>
					</div>
				{/if}

				{#if saveError}
					<div
						role="alert"
						data-testid="editor-save-error"
						class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
					>
						<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
						<span>{saveError}</span>
					</div>
				{/if}

				{#if saveNotice && !isDirty}
					<div
						role="status"
						data-testid="editor-save-notice"
						class="flex items-center gap-2 rounded-md border border-border bg-muted/30 px-3 py-2 text-xs text-foreground"
					>
						<Check class="size-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
						<span>{saveNotice}</span>
					</div>
				{/if}

				{#if exceedsLimit}
					<div
						role="alert"
						class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
					>
						<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
						<span>Edited content exceeds the 1 MiB ({formatBytes(MAX_EDIT_FILE_BYTES)}) limit.</span>
					</div>
				{/if}

				{#if loading}
					<div class="flex flex-1 items-center justify-center gap-2 py-16 text-xs text-muted-foreground">
						<Loader2 class="size-4 animate-spin" aria-hidden="true" />
						<span>Loading file content…</span>
					</div>
				{:else if loadError}
					<div
						role="alert"
						data-testid="editor-load-error"
						class="flex flex-col items-center justify-center gap-3 rounded-md border border-destructive/30 bg-destructive/5 px-4 py-12 text-center text-xs text-destructive"
					>
						<AlertCircle class="size-6" aria-hidden="true" />
						<p class="max-w-md font-medium">{loadError}</p>
					</div>
				{:else}
					<textarea
						bind:this={textareaEl}
						aria-label="Inline file editor"
						data-testid="file-editor-textarea"
						bind:value={draft}
						oninput={() => {
							saveNotice = null;
							saveError = null;
						}}
						onkeydown={handleEditorKeydown}
						readonly={!canWrite || saving}
						spellcheck="false"
						wrap="off"
						class="min-h-[24rem] w-full flex-1 resize-y overflow-auto rounded-md border border-input bg-background p-3 font-mono text-xs leading-relaxed text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring sm:text-sm"
					></textarea>
				{/if}
			</Card.Content>

			<Card.Footer class="flex flex-wrap items-center justify-between gap-2 border-t border-border px-4 py-3 sm:px-5 [.border-t]:pt-3">
				<div class="flex items-center gap-3 text-[11px] text-muted-foreground">
					{#if !loading && !loadError}
						<span class="tabular-nums">
							{draftBytes.toLocaleString()} / {MAX_EDIT_FILE_BYTES.toLocaleString()} bytes
						</span>
						{#if canWrite}
							<span class="hidden sm:inline">Tab: 2 spaces · Ctrl/Cmd+S: save</span>
						{/if}
					{/if}
				</div>

				<div class="flex items-center gap-2">
					<Button
						type="button"
						variant="outline"
						size="sm"
						onclick={requestClose}
						disabled={saving}
					>
						Close
					</Button>
					{#if canWrite}
						<Button
							type="button"
							size="sm"
							onclick={() => void handleSave(false)}
							disabled={loading || loadError !== null || saving || !isDirty || exceedsLimit}
						>
							{#if saving}
								<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
								<span>Saving…</span>
							{:else}
								<Save class="size-3.5" aria-hidden="true" />
								<span>Save</span>
							{/if}
						</Button>
					{/if}
				</div>
			</Card.Footer>
		</Card.Root>
	</div>
{/if}
