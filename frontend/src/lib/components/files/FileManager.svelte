<script lang="ts">
	import { goto } from '$app/navigation';
	import { onDestroy } from 'svelte';
	import {
		AlertCircle,
		ArrowUp,
		Check,
		Download,
		Eye,
		File as FileIcon,
		FileCode2,
		FileText,
		Folder,
		FolderPlus,
		Link2,
		Loader2,
		Pencil,
		RefreshCw,
		Search,
		Trash2,
		Upload,
		X
	} from '@lucide/svelte';
	import { ApiError } from '$lib/api/client';
	import {
		isJITApprovalRequiredError,
		type JITApprovalRequiredDetail
	} from '$lib/api/approvals';
	import RequestJITModal from '$lib/components/security/RequestJITModal.svelte';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import ModalShell from '$lib/components/ui/ModalShell.svelte';
	import {
		createDirectory,
		deleteFile,
		downloadFileUrl,
		listFiles,
		previewFile,
		renameFile,
		saveFileContent,
		uploadFile
	} from '$lib/files/client';
	import {
		MAX_EDIT_FILE_BYTES,
		type FileContentSaveResponse,
		type FileEntry,
		type FilePreviewResponse
	} from '$lib/files/types';
	import {
		buildBreadcrumbs,
		formatFileError,
		joinRemotePath,
		validateEntryName
	} from '$lib/files/utils';
	import { formatAbsoluteTime, formatBytes } from '$lib/fleet/format';
	import FileEditorModal from './FileEditorModal.svelte';

	let {
		serverId,
		serverName = '',
		canWrite = false
	}: {
		serverId: number;
		serverName?: string;
		canWrite?: boolean;
	} = $props();

	type ActiveModal =
		| { kind: 'upload-overwrite'; file: File; targetPath: string; error: string | null }
		| { kind: 'mkdir'; folderName: string; error: string | null }
		| {
				kind: 'rename';
				entry: FileEntry;
				targetPath: string;
				confirmOverwrite: boolean;
				error: string | null;
		  }
		| { kind: 'delete'; entry: FileEntry; confirmRecursive: boolean; error: string | null };

	let currentPath = $state('');
	let parentPath = $state<string | null>(null);
	let pathInput = $state('');
	let entries = $state<FileEntry[]>([]);
	let truncated = $state(false);

	let loading = $state(true);
	let sftpUnavailableMessage = $state<string | null>(null);
	let errorMessage = $state<string | null>(null);
	let statusNotice = $state<string | null>(null);

	let filterText = $state('');
	let showHidden = $state(false);
	let dragOver = $state(false);
	let dragDepth = 0;

	let previewTargetPath = $state<string | null>(null);
	let previewTargetName = $state<string>('');
	let previewLoading = $state(false);
	let previewError = $state<string | null>(null);
	let preview = $state<FilePreviewResponse | null>(null);

	let editing = $state(false);
	let editContent = $state('');
	let saving = $state(false);
	let saveError = $state<string | null>(null);
	let saveSuccess = $state(false);

	let activeModal = $state<ActiveModal | null>(null);
	let editorPath = $state<string | null>(null);
	let modalBusy = $state(false);
	let uploading = $state(false);
	let jitRequiredError = $state<JITApprovalRequiredDetail | null>(null);
	let requestJITModalOpen = $state(false);

	function captureJITError(err: unknown): boolean {
		const jit = isJITApprovalRequiredError(err);
		if (!jit) return false;
		jitRequiredError = jit;
		activeModal = null;
		editorPath = null;
		return true;
	}

	let fileInputEl = $state<HTMLInputElement | null>(null);

	let listController: AbortController | null = null;
	let previewController: AbortController | null = null;
	let actionController: AbortController | null = null;
	let listSeq = 0;
	let previewSeq = 0;
	let lastLoadedServerId: number | null = null;

	const breadcrumbs = $derived(buildBreadcrumbs(currentPath));
	const canGoUp = $derived(
		Boolean(parentPath !== null && parentPath !== '' && parentPath !== currentPath)
	);
	const isDirty = $derived(editing && preview !== null && editContent !== preview.content);

	const visibleEntries = $derived.by(() => {
		const q = filterText.trim().toLowerCase();
		return entries.filter((entry) => {
			if (!showHidden && entry.name.startsWith('.')) return false;
			if (q && !entry.name.toLowerCase().includes(q)) return false;
			return true;
		});
	});

	const hiddenCount = $derived(entries.filter((entry) => entry.name.startsWith('.')).length);

	function abortList(): void {
		listSeq++;
		listController?.abort();
		listController = null;
	}

	function abortPreview(): void {
		previewSeq++;
		previewController?.abort();
		previewController = null;
	}

	function abortAction(): void {
		actionController?.abort();
		actionController = null;
	}

	function clearPreviewState(): void {
		abortPreview();
		previewTargetPath = null;
		previewTargetName = '';
		previewLoading = false;
		previewError = null;
		preview = null;
		editing = false;
		editContent = '';
		saving = false;
		saveError = null;
		saveSuccess = false;
	}

	async function handleUnauthorized(err: unknown): Promise<boolean> {
		if (err instanceof ApiError && err.status === 401) {
			await goto('/login?reason=expired');
			return true;
		}
		return false;
	}

	async function loadDirectory(path?: string): Promise<void> {
		const seq = ++listSeq;
		listController?.abort();
		const controller = new AbortController();
		listController = controller;

		loading = true;
		errorMessage = null;
		sftpUnavailableMessage = null;

		try {
			const res = await listFiles(serverId, path, undefined, { signal: controller.signal });
			if (seq !== listSeq) return;
			currentPath = res.currentPath;
			parentPath = res.parentPath;
			pathInput = res.currentPath;
			entries = res.entries ?? [];
			truncated = res.truncated;
		} catch (err) {
			if (seq !== listSeq) return;
			if (err instanceof ApiError && err.code === 'aborted') return;
			if (await handleUnauthorized(err)) return;
			if (err instanceof ApiError && err.code === 'sftp_unavailable') {
				sftpUnavailableMessage =
					err.message && err.message !== `HTTP ${err.status}`
						? err.message
						: 'The SFTP subsystem is not installed or enabled on this server.';
				entries = [];
				return;
			}
			errorMessage = formatFileError(err, 'Unable to load directory listing.');
		} finally {
			if (seq === listSeq) {
				loading = false;
			}
		}
	}

	async function openPreview(entry: FileEntry): Promise<void> {
		const seq = ++previewSeq;
		previewController?.abort();
		const controller = new AbortController();
		previewController = controller;

		previewTargetPath = entry.path;
		previewTargetName = entry.name;
		previewLoading = true;
		previewError = null;
		preview = null;
		editing = false;
		editContent = '';
		saveError = null;
		saveSuccess = false;

		try {
			const res = await previewFile(serverId, entry.path, undefined, { signal: controller.signal });
			if (seq !== previewSeq) return;
			preview = res;
			editContent = res.content;
		} catch (err) {
			if (seq !== previewSeq) return;
			if (err instanceof ApiError && err.code === 'aborted') return;
			if (await handleUnauthorized(err)) return;
			previewError = formatFileError(err, 'Unable to load file preview.');
		} finally {
			if (seq === previewSeq) {
				previewLoading = false;
			}
		}
	}

	function startEditing(): void {
		if (!canWrite || !preview || preview.isBinary || preview.truncated) return;
		editContent = preview.content;
		saveError = null;
		saveSuccess = false;
		editing = true;
	}

	function cancelEditing(): void {
		editing = false;
		editContent = preview?.content ?? '';
		saveError = null;
	}

	async function handleSaveEdit(): Promise<void> {
		if (!canWrite || !preview || saving || !isDirty) return;
		actionController?.abort();
		const controller = new AbortController();
		actionController = controller;

		saving = true;
		saveError = null;
		saveSuccess = false;
		const targetPath = preview.path;
		const nextContent = editContent;

		try {
			const res = await saveFileContent(serverId, targetPath, nextContent, undefined, {
				signal: controller.signal
			});
			if (controller.signal.aborted) return;
			preview = {
				...preview,
				content: nextContent,
				size: res.size,
				modTime: res.modTime
			};
			editing = false;
			saveSuccess = true;
			void loadDirectory(currentPath || undefined);
		} catch (err) {
			if (err instanceof ApiError && err.code === 'aborted') return;
			if (await handleUnauthorized(err)) return;
			if (captureJITError(err)) return;
			saveError = formatFileError(err, 'Failed to save file.');
		} finally {
			if (actionController === controller) {
				actionController = null;
			}
			saving = false;
		}
	}

	function openFileEditor(entry: FileEntry): void {
		if (entry.type !== 'file' || entry.size > MAX_EDIT_FILE_BYTES) return;
		editorPath = entry.path;
	}

	function handleEditorSaved(res: FileContentSaveResponse): void {
		const savedName = res.path.split('/').pop() || res.path;
		statusNotice = `Saved ${savedName}.`;
		void loadDirectory(currentPath || undefined);
		if (previewTargetPath === res.path && preview && !editing) {
			void openPreview({
				name: preview.name,
				path: preview.path,
				type: 'file',
				size: res.size,
				mode: preview.mode,
				modTime: res.modTime,
				linkTarget: null
			});
		}
	}

	function handleGoToPath(event: SubmitEvent): void {
		event.preventDefault();
		const next = pathInput.trim();
		void loadDirectory(next || '/');
	}

	async function performUpload(file: File, overwrite: boolean): Promise<void> {
		if (!canWrite || !currentPath) return;
		actionController?.abort();
		const controller = new AbortController();
		actionController = controller;

		uploading = true;
		modalBusy = overwrite;
		errorMessage = null;
		statusNotice = null;

		try {
			const res = await uploadFile(serverId, currentPath, file, overwrite, undefined, {
				signal: controller.signal
			});
			if (controller.signal.aborted) return;
			activeModal = null;
			statusNotice = res.overwritten
				? `Overwrote ${res.name} (${formatBytes(res.size) ?? `${res.size} B`}).`
				: `Uploaded ${res.name} (${formatBytes(res.size) ?? `${res.size} B`}).`;
			await loadDirectory(currentPath);
		} catch (err) {
			if (err instanceof ApiError && err.code === 'aborted') return;
			if (await handleUnauthorized(err)) return;
			if (captureJITError(err)) return;
			if (!overwrite && err instanceof ApiError && err.code === 'already_exists') {
				activeModal = {
					kind: 'upload-overwrite',
					file,
					targetPath: joinRemotePath(currentPath, file.name),
					error: null
				};
				return;
			}
			const msg = formatFileError(err, 'Failed to upload file.');
			if (activeModal?.kind === 'upload-overwrite') {
				activeModal = { ...activeModal, error: msg };
			} else {
				errorMessage = msg;
			}
		} finally {
			if (actionController === controller) {
				actionController = null;
			}
			uploading = false;
			modalBusy = false;
		}
	}

	function handleFileInputChange(event: Event): void {
		const input = event.currentTarget as HTMLInputElement;
		const file = input.files?.[0];
		input.value = '';
		if (!file) return;
		void performUpload(file, false);
	}

	function handleDragEnter(event: DragEvent): void {
		if (!canWrite || sftpUnavailableMessage || !currentPath) return;
		event.preventDefault();
		dragDepth++;
		dragOver = true;
	}

	function handleDragOver(event: DragEvent): void {
		if (!canWrite || sftpUnavailableMessage || !currentPath) return;
		event.preventDefault();
	}

	function handleDragLeave(event: DragEvent): void {
		if (!canWrite) return;
		event.preventDefault();
		dragDepth = Math.max(0, dragDepth - 1);
		if (dragDepth === 0) {
			dragOver = false;
		}
	}

	function handleDrop(event: DragEvent): void {
		if (!canWrite || sftpUnavailableMessage || !currentPath) return;
		event.preventDefault();
		dragDepth = 0;
		dragOver = false;
		const file = event.dataTransfer?.files?.[0];
		if (!file) return;
		void performUpload(file, false);
	}

	function openMkdirModal(): void {
		if (!canWrite) return;
		activeModal = { kind: 'mkdir', folderName: '', error: null };
	}

	async function submitMkdir(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		if (activeModal?.kind !== 'mkdir' || modalBusy) return;
		const validationError = validateEntryName(activeModal.folderName);
		if (validationError) {
			activeModal = { ...activeModal, error: validationError };
			return;
		}
		const targetPath = joinRemotePath(currentPath, activeModal.folderName.trim());
		actionController?.abort();
		const controller = new AbortController();
		actionController = controller;

		modalBusy = true;
		activeModal = { ...activeModal, error: null };
		statusNotice = null;

		try {
			const res = await createDirectory(serverId, targetPath, undefined, {
				signal: controller.signal
			});
			if (controller.signal.aborted) return;
			activeModal = null;
			statusNotice = `Created folder ${res.name}.`;
			await loadDirectory(currentPath);
		} catch (err) {
			if (err instanceof ApiError && err.code === 'aborted') return;
			if (await handleUnauthorized(err)) return;
			if (captureJITError(err)) return;
			if (activeModal?.kind === 'mkdir') {
				activeModal = {
					...activeModal,
					error: formatFileError(err, 'Failed to create folder.')
				};
			}
		} finally {
			if (actionController === controller) {
				actionController = null;
			}
			modalBusy = false;
		}
	}

	function openRenameModal(entry: FileEntry): void {
		if (!canWrite) return;
		activeModal = {
			kind: 'rename',
			entry,
			targetPath: entry.path,
			confirmOverwrite: false,
			error: null
		};
	}

	async function performRename(overwrite: boolean): Promise<void> {
		if (activeModal?.kind !== 'rename' || modalBusy) return;
		const nextPath = activeModal.targetPath.trim();
		if (!nextPath) {
			activeModal = { ...activeModal, error: 'Destination path is required.' };
			return;
		}
		if (nextPath === activeModal.entry.path) {
			activeModal = { ...activeModal, error: 'Destination path must differ from current path.' };
			return;
		}

		const sourceEntry = activeModal.entry;
		actionController?.abort();
		const controller = new AbortController();
		actionController = controller;

		modalBusy = true;
		activeModal = { ...activeModal, error: null };
		statusNotice = null;

		try {
			const res = await renameFile(serverId, sourceEntry.path, nextPath, overwrite, undefined, {
				signal: controller.signal
			});
			if (controller.signal.aborted) return;
			if (previewTargetPath === sourceEntry.path) {
				clearPreviewState();
			}
			activeModal = null;
			statusNotice = `Moved ${res.from} to ${res.to}.`;
			await loadDirectory(currentPath);
		} catch (err) {
			if (err instanceof ApiError && err.code === 'aborted') return;
			if (await handleUnauthorized(err)) return;
			if (captureJITError(err)) return;
			if (!overwrite && err instanceof ApiError && err.code === 'already_exists') {
				if (activeModal?.kind === 'rename') {
					activeModal = { ...activeModal, confirmOverwrite: true, error: null };
				}
				return;
			}
			if (activeModal?.kind === 'rename') {
				activeModal = {
					...activeModal,
					error: formatFileError(err, 'Failed to rename or move item.')
				};
			}
		} finally {
			if (actionController === controller) {
				actionController = null;
			}
			modalBusy = false;
		}
	}

	function openDeleteModal(entry: FileEntry): void {
		if (!canWrite) return;
		activeModal = {
			kind: 'delete',
			entry,
			confirmRecursive: false,
			error: null
		};
	}

	async function performDelete(recursive: boolean): Promise<void> {
		if (activeModal?.kind !== 'delete' || modalBusy) return;
		const target = activeModal.entry;
		actionController?.abort();
		const controller = new AbortController();
		actionController = controller;

		modalBusy = true;
		activeModal = { ...activeModal, error: null };
		statusNotice = null;

		try {
			const res = await deleteFile(serverId, target.path, recursive, undefined, {
				signal: controller.signal
			});
			if (controller.signal.aborted) return;
			if (
				previewTargetPath &&
				(previewTargetPath === target.path || previewTargetPath.startsWith(`${target.path}/`))
			) {
				clearPreviewState();
			}
			activeModal = null;
			statusNotice =
				res.deletedCount > 1
					? `Deleted ${res.path} (${res.deletedCount} items).`
					: `Deleted ${res.path}.`;
			await loadDirectory(currentPath);
		} catch (err) {
			if (err instanceof ApiError && err.code === 'aborted') return;
			if (await handleUnauthorized(err)) return;
			if (captureJITError(err)) return;
			if (!recursive && err instanceof ApiError && err.code === 'directory_not_empty') {
				if (activeModal?.kind === 'delete') {
					activeModal = { ...activeModal, confirmRecursive: true, error: null };
				}
				return;
			}
			if (activeModal?.kind === 'delete') {
				activeModal = {
					...activeModal,
					error: formatFileError(err, 'Failed to delete item.')
				};
			}
		} finally {
			if (actionController === controller) {
				actionController = null;
			}
			modalBusy = false;
		}
	}

	function closeModal(): void {
		if (modalBusy) return;
		activeModal = null;
	}

	$effect(() => {
		const id = serverId;
		if (!Number.isFinite(id) || id <= 0) return;
		if (lastLoadedServerId === id) return;
		lastLoadedServerId = id;
		abortList();
		abortAction();
		clearPreviewState();
		activeModal = null;
		currentPath = '';
		parentPath = null;
		pathInput = '';
		entries = [];
		truncated = false;
		filterText = '';
		statusNotice = null;
		void loadDirectory();
	});

	onDestroy(() => {
		abortList();
		abortPreview();
		abortAction();
	});

	const inputClass =
		'h-8 rounded-md border border-input bg-background px-2.5 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring';
</script>

<svelte:window
	onkeydown={(event) => {
		if (event.key !== 'Escape') return;
		if (activeModal) {
			closeModal();
			return;
		}
		if (editing && !saving) {
			cancelEditing();
			return;
		}
		if (previewTargetPath !== null && !previewLoading) {
			clearPreviewState();
		}
	}}
/>

<div
	class="space-y-3 rounded-md transition-colors {dragOver ? 'ring-2 ring-primary/50 bg-primary/5' : ''}"
	data-testid="file-manager"
	ondragenter={handleDragEnter}
	ondragover={handleDragOver}
	ondragleave={handleDragLeave}
	ondrop={handleDrop}
	role="region"
	aria-label="Remote file manager"
>
	{#if sftpUnavailableMessage}
		<div
			role="status"
			data-testid="files-sftp-unavailable"
			class="flex flex-col items-start gap-3 rounded-md border bg-muted/20 p-6 text-sm"
		>
			<div class="flex items-center gap-2">
				<span class="font-medium text-foreground">SFTP unavailable</span>
				<Badge variant="outline" class="text-[11px]">Subsystem not enabled</Badge>
			</div>
			<p class="text-xs text-muted-foreground">{sftpUnavailableMessage}</p>
			<p class="text-xs text-muted-foreground">
				Ensure an SFTP server subsystem (such as <code class="font-mono">openssh-sftp-server</code>) is
				installed and enabled in <code class="font-mono">/etc/ssh/sshd_config</code> on the target host.
			</p>
			<Button variant="outline" size="sm" onclick={() => void loadDirectory(currentPath || undefined)}>
				<RefreshCw class="size-3.5" aria-hidden="true" />
				<span>Retry</span>
			</Button>
		</div>
	{:else}
		<!-- Navigation, path bar, and write toolbar -->
		<div class="space-y-2.5 rounded-lg border border-border bg-card p-3">
			<div class="flex flex-wrap items-center justify-between gap-2">
				<nav aria-label="Directory breadcrumbs" class="flex min-w-0 flex-wrap items-center gap-1 text-xs">
					{#each breadcrumbs as crumb, idx (crumb.path)}
						{#if idx > 0}
							<span class="text-muted-foreground" aria-hidden="true">/</span>
						{/if}
						<button
							type="button"
							onclick={() => void loadDirectory(crumb.path)}
							disabled={loading}
							aria-current={idx === breadcrumbs.length - 1 ? 'location' : undefined}
							class="rounded px-1.5 py-0.5 font-mono transition-colors hover:bg-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring {idx ===
							breadcrumbs.length - 1
								? 'font-semibold text-foreground'
								: 'text-muted-foreground'}"
						>
							{crumb.label}
						</button>
					{/each}
				</nav>

				<div class="flex flex-wrap items-center gap-1.5">
					<Button
						variant="outline"
						size="sm"
						onclick={() => parentPath && void loadDirectory(parentPath)}
						disabled={loading || !canGoUp}
						aria-label="Up"
					>
						<ArrowUp class="size-3.5" aria-hidden="true" />
						<span>Up</span>
					</Button>
					<Button
						variant="outline"
						size="sm"
						onclick={() => void loadDirectory(currentPath || undefined)}
						disabled={loading}
						aria-label="Refresh"
					>
						<RefreshCw class="size-3.5 {loading ? 'animate-spin' : ''}" aria-hidden="true" />
						<span>Refresh</span>
					</Button>

					{#if canWrite}
						<input
							bind:this={fileInputEl}
							type="file"
							aria-label="Choose file to upload"
							class="sr-only"
							onchange={handleFileInputChange}
						/>
						<Button
							variant="outline"
							size="sm"
							onclick={() => fileInputEl?.click()}
							disabled={loading || uploading || !currentPath}
						>
							{#if uploading}
								<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
								<span>Uploading…</span>
							{:else}
								<Upload class="size-3.5" aria-hidden="true" />
								<span>Upload</span>
							{/if}
						</Button>
						<Button
							variant="outline"
							size="sm"
							onclick={openMkdirModal}
							disabled={loading || !currentPath}
						>
							<FolderPlus class="size-3.5" aria-hidden="true" />
							<span>New folder</span>
						</Button>
					{/if}
				</div>
			</div>

			<div class="flex flex-wrap items-center justify-between gap-2 border-t pt-2.5">
				<form autocomplete="off" onsubmit={handleGoToPath} class="flex min-w-[14rem] flex-1 items-center gap-1.5">
					<label for="sftp-goto-path" class="sr-only">Go to path</label>
					<input
						id="sftp-goto-path"
						type="text"
						aria-label="Go to path"
						placeholder="/path/to/directory"
						bind:value={pathInput}
						disabled={loading}
						class="{inputClass} w-full font-mono"
					/>
					<Button type="submit" variant="outline" size="sm" disabled={loading}>Go</Button>
				</form>

				<div class="flex flex-wrap items-center gap-2">
					<div class="relative">
						<Search
							class="pointer-events-none absolute top-2 left-2.5 size-3.5 text-muted-foreground"
							aria-hidden="true"
						/>
						<input
							type="search"
							aria-label="Filter files"
							placeholder="Filter by name…"
							bind:value={filterText}
							class="{inputClass} w-44 pl-8"
						/>
					</div>

					<Button
						variant={showHidden ? 'secondary' : 'outline'}
						size="sm"
						aria-pressed={showHidden}
						onclick={() => (showHidden = !showHidden)}
					>
						<span>Hidden files</span>
						{#if !showHidden && hiddenCount > 0}
							<span class="tabular-nums text-[11px] text-muted-foreground">({hiddenCount})</span>
						{/if}
					</Button>

					{#if truncated}
						<Badge variant="outline" class="text-[11px]" title="Directory listing capped by server limit">
							Truncated
						</Badge>
					{/if}
				</div>
			</div>
		</div>

		{#if dragOver}
			<div
				role="status"
				data-testid="files-dropzone-active"
				class="rounded-md border border-dashed border-primary/60 bg-primary/5 px-3 py-2 text-center text-xs font-medium text-foreground"
			>
				Drop file to upload into <span class="font-mono">{currentPath}</span>
			</div>
		{/if}

		{#if statusNotice}
			<div
				role="status"
				data-testid="files-status-notice"
				class="flex items-center justify-between gap-2 rounded-md border bg-muted/30 px-3 py-2 text-xs text-foreground"
			>
				<div class="flex items-center gap-2">
					<Check class="size-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
					<span>{statusNotice}</span>
				</div>
				<button
					type="button"
					class="text-muted-foreground hover:text-foreground"
					onclick={() => (statusNotice = null)}
					aria-label="Dismiss notice"
				>
					<X class="size-3.5" aria-hidden="true" />
				</button>
			</div>
		{/if}

		{#if jitRequiredError}
			<div
				role="alert"
				data-testid="files-jit-required-banner"
				class="flex flex-wrap items-center justify-between gap-3 rounded-md border border-amber-500/40 bg-amber-500/10 px-3.5 py-2.5 text-xs text-amber-900 dark:text-amber-200"
			>
				<div class="flex items-start gap-2">
					<AlertCircle class="mt-0.5 size-4 shrink-0" aria-hidden="true" />
					<span>
						Just-in-Time approval is required for SFTP write operations on this server (up to {jitRequiredError.max_duration_minutes} minutes).
					</span>
				</div>
				<div class="flex items-center gap-2">
					<Button
						type="button"
						size="xs"
						data-testid="files-request-jit-btn"
						onclick={() => (requestJITModalOpen = true)}
					>
						Request JIT Access
					</Button>
					<button
						type="button"
						aria-label="Dismiss JIT warning"
						onclick={() => (jitRequiredError = null)}
						class="rounded p-1 hover:bg-amber-500/20"
					>
						<X class="size-3.5" aria-hidden="true" />
					</button>
				</div>
			</div>
		{/if}

		{#if errorMessage}
			<div
				role="alert"
				class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
			>
				<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
				<span>{errorMessage}</span>
			</div>
		{/if}

		<div class="grid grid-cols-1 items-start gap-4 {previewTargetPath !== null ? 'xl:grid-cols-12' : ''}">
			<!-- Directory listing table -->
			<div class="overflow-x-auto rounded-lg border border-border bg-card {previewTargetPath !== null ? 'xl:col-span-7' : ''}">
				<table class="w-full text-left text-xs">
					<caption class="sr-only">Remote directory entries</caption>
					<thead class="border-b bg-muted/40 text-[11px] uppercase text-muted-foreground">
						<tr>
							<th scope="col" class="px-3 py-2 font-medium">Name</th>
							<th scope="col" class="px-3 py-2 font-medium whitespace-nowrap">Mode</th>
							<th scope="col" class="px-3 py-2 font-medium whitespace-nowrap">Size</th>
							<th scope="col" class="hidden px-3 py-2 font-medium whitespace-nowrap lg:table-cell">Modified</th>
							<th scope="col" class="px-3 py-2 text-right font-medium whitespace-nowrap">Actions</th>
						</tr>
					</thead>
					<tbody class="divide-y">
						{#if loading && entries.length === 0}
							<tr>
								<td colspan={5} class="px-3 py-10 text-center text-muted-foreground">
									<span class="inline-flex items-center gap-2">
										<Loader2 class="size-4 animate-spin" aria-hidden="true" />
										<span>Loading directory…</span>
									</span>
								</td>
							</tr>
						{:else if entries.length === 0}
							<tr>
								<td colspan={5} class="px-3 py-10 text-center text-muted-foreground">
									This directory is empty.
								</td>
							</tr>
						{:else if visibleEntries.length === 0}
							<tr>
								<td colspan={5} class="px-3 py-10 text-center text-muted-foreground">
									No entries match the current filter.
								</td>
							</tr>
						{:else}
							{#each visibleEntries as entry (entry.path)}
								<tr class="hover:bg-muted/20">
									<td class="min-w-[12rem] px-3 py-2 {previewTargetPath !== null ? 'max-w-[16rem] 2xl:max-w-[24rem]' : 'max-w-[22rem] lg:max-w-[32rem]'}">
										<div class="flex min-w-0 items-center gap-1.5">
											{#if entry.type === 'dir'}
												<Folder class="size-4 shrink-0 text-primary" aria-hidden="true" />
												<button
													type="button"
													onclick={() => void loadDirectory(entry.path)}
													title={entry.name}
													class="min-w-0 truncate font-medium text-foreground hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
												>
													{entry.name}
												</button>
												<Badge variant="outline" class="shrink-0 whitespace-nowrap text-[10px]">dir</Badge>
											{:else if entry.type === 'symlink'}
												<Link2 class="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
												<button
													type="button"
													onclick={() => void openPreview(entry)}
													title={entry.name}
													class="min-w-0 truncate font-medium text-foreground hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
												>
													{entry.name}
												</button>
												{#if entry.linkTarget}
													<span
														title={entry.linkTarget}
														class="min-w-0 truncate font-mono text-[11px] text-muted-foreground"
													>
														→ {entry.linkTarget}
													</span>
												{/if}
												<Badge variant="outline" class="shrink-0 whitespace-nowrap text-[10px]">symlink</Badge>
											{:else if entry.type === 'file'}
												<FileText class="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
												<button
													type="button"
													onclick={() => void openPreview(entry)}
													title={entry.name}
													class="min-w-0 truncate font-medium text-foreground hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
												>
													{entry.name}
												</button>
											{:else}
												<FileIcon class="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
												<span title={entry.name} class="min-w-0 truncate font-medium text-foreground">
													{entry.name}
												</span>
												<Badge variant="outline" class="shrink-0 whitespace-nowrap text-[10px]">
													{entry.type}
												</Badge>
											{/if}
										</div>
									</td>
									<td class="px-3 py-2 font-mono whitespace-nowrap text-muted-foreground">{entry.mode}</td>
									<td class="px-3 py-2 tabular-nums whitespace-nowrap text-muted-foreground">
										{#if entry.type === 'dir'}
											—
										{:else}
											<span title="{entry.size} bytes">
												{formatBytes(entry.size) ?? `${entry.size} B`}
											</span>
										{/if}
									</td>
									<td class="hidden px-3 py-2 tabular-nums whitespace-nowrap text-muted-foreground lg:table-cell">
										<time datetime={entry.modTime}>
											{formatAbsoluteTime(entry.modTime) ?? entry.modTime}
										</time>
									</td>
									<td class="px-3 py-2 text-right whitespace-nowrap">
										<div class="inline-flex items-center justify-end gap-1">
											{#if entry.type === 'file' || entry.type === 'symlink'}
												<Button
													variant="ghost"
													size="xs"
													onclick={() => void openPreview(entry)}
													aria-label="Preview {entry.name}"
													title="Preview"
												>
													<Eye class="size-3" aria-hidden="true" />
													<span class="sr-only {previewTargetPath !== null ? '2xl:not-sr-only' : 'lg:not-sr-only'}">Preview</span>
												</Button>
											{/if}
											{#if entry.type === 'file'}
												{@const tooLargeForEditor = entry.size > MAX_EDIT_FILE_BYTES}
												<Button
													variant="ghost"
													size="xs"
													disabled={tooLargeForEditor}
													onclick={() => openFileEditor(entry)}
													aria-label="{canWrite ? 'Edit' : 'View'} {entry.name}"
													data-testid={canWrite ? 'file-row-edit' : 'file-row-view'}
													title={tooLargeForEditor
														? 'Files larger than 1 MiB cannot be opened in the inline editor'
														: canWrite
															? 'Edit text file'
															: 'View text file'}
												>
													<FileCode2 class="size-3" aria-hidden="true" />
													<span class="sr-only {previewTargetPath !== null ? '2xl:not-sr-only' : 'lg:not-sr-only'}">
														{canWrite ? 'Edit' : 'View'}
													</span>
												</Button>
												<Button
													variant="ghost"
													size="xs"
													href={downloadFileUrl(serverId, entry.path)}
													download={entry.name}
													aria-label="Download {entry.name}"
													title="Download"
												>
													<Download class="size-3" aria-hidden="true" />
													<span class="sr-only {previewTargetPath !== null ? '2xl:not-sr-only' : 'lg:not-sr-only'}">Download</span>
												</Button>
											{/if}
											{#if canWrite}
												<Button
													variant="ghost"
													size="xs"
													onclick={() => openRenameModal(entry)}
													aria-label="Rename {entry.name}"
													title="Rename"
												>
													<Pencil class="size-3" aria-hidden="true" />
													<span class="sr-only {previewTargetPath !== null ? '2xl:not-sr-only' : 'lg:not-sr-only'}">Rename</span>
												</Button>
												<Button
													variant="ghost"
													size="xs"
													class="text-destructive hover:text-destructive"
													onclick={() => openDeleteModal(entry)}
													aria-label="Delete {entry.name}"
													title="Delete"
												>
													<Trash2 class="size-3" aria-hidden="true" />
													<span class="sr-only {previewTargetPath !== null ? '2xl:not-sr-only' : 'lg:not-sr-only'}">Delete</span>
												</Button>
											{/if}
										</div>
									</td>
								</tr>
							{/each}
						{/if}
					</tbody>
				</table>
			</div>

			<!-- Preview & inline text editor panel -->
			{#if previewTargetPath !== null}
				<section
					aria-label="File preview"
					data-testid="file-preview-panel"
					class="rounded-lg border border-border bg-card xl:col-span-5 xl:sticky xl:top-16"
				>
					<div class="flex flex-wrap items-start justify-between gap-3 border-b px-4 py-3">
						<div class="min-w-0 space-y-1">
							<div class="flex flex-wrap items-center gap-2">
								<h2 class="text-sm font-semibold text-foreground">
									{preview?.name ?? previewTargetName}
								</h2>
								{#if editing && isDirty}
									<Badge variant="outline" class="text-[11px]" data-testid="editor-unsaved-badge">
										Unsaved changes
									</Badge>
								{/if}
							</div>
							<p class="truncate font-mono text-xs text-muted-foreground">
								{preview?.path ?? previewTargetPath}
							</p>
							{#if preview}
								<div class="flex flex-wrap items-center gap-3 text-[11px] text-muted-foreground">
									<span class="tabular-nums" title="{preview.size} bytes">
										{formatBytes(preview.size) ?? `${preview.size} B`}
									</span>
									<span class="font-mono">{preview.mode}</span>
									<time class="tabular-nums" datetime={preview.modTime}>
										{formatAbsoluteTime(preview.modTime) ?? preview.modTime}
									</time>
								</div>
							{/if}
						</div>

						<div class="flex flex-wrap items-center gap-2">
							<Button
								variant="outline"
								size="sm"
								href={downloadFileUrl(serverId, preview?.path ?? previewTargetPath)}
								download={preview?.name ?? previewTargetName}
							>
								<Download class="size-3.5" aria-hidden="true" />
								<span>Download</span>
							</Button>

							{#if canWrite && preview && !preview.isBinary && !preview.truncated && !editing}
								<Button variant="outline" size="sm" onclick={startEditing}>
									<Pencil class="size-3.5" aria-hidden="true" />
									<span>Edit</span>
								</Button>
							{/if}

							<Button
								variant="ghost"
								size="sm"
								onclick={clearPreviewState}
								aria-label="Close preview"
								disabled={saving}
							>
								<X class="size-4" aria-hidden="true" />
							</Button>
						</div>
					</div>

					<div class="space-y-3 p-4">
						{#if previewLoading}
							<div class="flex items-center justify-center gap-2 py-8 text-xs text-muted-foreground">
								<Loader2 class="size-4 animate-spin" aria-hidden="true" />
								<span>Loading preview…</span>
							</div>
						{:else if previewError}
							<div
								role="alert"
								class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
							>
								<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
								<span>{previewError}</span>
							</div>
						{:else if preview}
							{#if saveSuccess}
								<div
									role="status"
									data-testid="file-save-success"
									class="flex items-center gap-2 rounded-md border bg-muted/30 px-3 py-2 text-xs text-foreground"
								>
									<Check class="size-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
									<span>File saved.</span>
								</div>
							{/if}

							{#if saveError}
								<div
									role="alert"
									class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
								>
									<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
									<span>{saveError}</span>
								</div>
							{/if}

							{#if preview.isBinary}
								<div
									role="status"
									data-testid="preview-binary-notice"
									class="rounded-md border bg-muted/20 p-4 text-xs text-muted-foreground"
								>
									Binary file — inline text preview and editing are disabled. Use Download to inspect this
									file locally.
								</div>
							{:else if editing}
								<div class="space-y-2">
									<textarea
										aria-label="File content editor"
										bind:value={editContent}
										disabled={saving}
										rows={16}
										class="w-full rounded-md border border-input bg-surface-code p-3 font-mono text-xs tabular-nums text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
									></textarea>
									<div class="flex items-center justify-end gap-2">
										<Button variant="outline" size="sm" onclick={cancelEditing} disabled={saving}>
											Cancel
										</Button>
										<Button
											variant="default"
											size="sm"
											onclick={() => void handleSaveEdit()}
											disabled={!isDirty || saving}
										>
											{#if saving}
												<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
												<span>Saving…</span>
											{:else}
												<span>Save</span>
											{/if}
										</Button>
									</div>
								</div>
							{:else}
								{#if preview.truncated}
									<div
										role="status"
										data-testid="preview-truncated-notice"
										class="rounded-md border bg-muted/20 px-3 py-2 text-xs text-muted-foreground"
									>
										Preview truncated — file exceeds the inline preview limit. Editing is disabled; download
										the full file instead.
									</div>
								{/if}
								<pre
									data-testid="preview-content"
									class="max-h-[calc(100svh-18rem)] min-h-[14rem] overflow-auto rounded-md border border-border bg-surface-code p-3 font-mono text-xs tabular-nums whitespace-pre-wrap break-words text-foreground"
								>{preview.content}</pre>
							{/if}
						{/if}
					</div>
				</section>
			{/if}
		</div>
	{/if}
</div>

<!-- Safe write confirmation / input modals -->
{#if activeModal}
	<ModalShell
		open={true}
		title=""
		titleId="sftp-modal-title"
		size="sm"
		busy={modalBusy}
		hideHeader={true}
		onClose={closeModal}
	>
			{#if activeModal.kind === 'upload-overwrite'}
				<Card.Header class="border-b px-5 py-4">
					<Card.Title id="sftp-modal-title" class="text-base">File already exists</Card.Title>
					<Card.Description>
						<span class="font-mono text-xs">{activeModal.targetPath}</span> already exists. Overwrite it?
					</Card.Description>
				</Card.Header>
				<form
					autocomplete="off"
					onsubmit={(e) => {
						e.preventDefault();
						if (activeModal?.kind === 'upload-overwrite') {
							void performUpload(activeModal.file, true);
						}
					}}
				>
					{#if activeModal.error}
						<Card.Content class="px-5 pt-4">
							<div
								role="alert"
								class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
							>
								<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
								<span>{activeModal.error}</span>
							</div>
						</Card.Content>
					{/if}
					<Card.Footer class="flex justify-end gap-2 border-t border-border px-5 py-3.5 [.border-t]:pt-3.5">
						<Button type="button" variant="outline" size="sm" onclick={closeModal} disabled={modalBusy}>
							Cancel
						</Button>
						<Button type="submit" variant="destructive" size="sm" disabled={modalBusy}>
							{modalBusy ? 'Overwriting…' : 'Overwrite'}
						</Button>
					</Card.Footer>
				</form>
			{:else if activeModal.kind === 'mkdir'}
				<Card.Header class="border-b px-5 py-4">
					<Card.Title id="sftp-modal-title" class="text-base">New folder</Card.Title>
					<Card.Description>
						Create a folder inside <span class="font-mono text-xs">{currentPath}</span>.
					</Card.Description>
				</Card.Header>
				<form autocomplete="off" onsubmit={submitMkdir}>
					<Card.Content class="space-y-3 px-5 py-4">
						{#if activeModal.error}
							<div
								role="alert"
								class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
							>
								<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
								<span>{activeModal.error}</span>
							</div>
						{/if}
						<div class="flex flex-col gap-2">
							<label for="sftp-mkdir-name" class="text-xs font-medium text-foreground">
								Folder name
							</label>
							<input
								id="sftp-mkdir-name"
								type="text"
								aria-label="Folder name"
								placeholder="new-folder"
								bind:value={activeModal.folderName}
								disabled={modalBusy}
								class="{inputClass} w-full font-mono"
							/>
						</div>
					</Card.Content>
					<Card.Footer class="flex justify-end gap-2 border-t border-border px-5 py-3.5 [.border-t]:pt-3.5">
						<Button type="button" variant="outline" size="sm" onclick={closeModal} disabled={modalBusy}>
							Cancel
						</Button>
						<Button type="submit" size="sm" disabled={modalBusy}>
							{modalBusy ? 'Creating…' : 'Create folder'}
						</Button>
					</Card.Footer>
				</form>
			{:else if activeModal.kind === 'rename'}
				<Card.Header class="border-b px-5 py-4">
					<Card.Title id="sftp-modal-title" class="text-base">
						{activeModal.confirmOverwrite ? 'Destination already exists' : 'Rename or move'}
					</Card.Title>
					<Card.Description>
						Source: <span class="font-mono text-xs">{activeModal.entry.path}</span>
					</Card.Description>
				</Card.Header>
				<form
					autocomplete="off"
					onsubmit={(e) => {
						e.preventDefault();
						if (activeModal?.kind === 'rename') {
							void performRename(activeModal.confirmOverwrite);
						}
					}}
				>
					<Card.Content class="space-y-3 px-5 py-4">
						{#if activeModal.error}
							<div
								role="alert"
								class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
							>
								<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
								<span>{activeModal.error}</span>
							</div>
						{/if}
						{#if activeModal.confirmOverwrite}
							<p class="text-xs text-muted-foreground">
								<span class="font-mono text-foreground">{activeModal.targetPath}</span> already exists.
								Overwrite it?
							</p>
						{:else}
							<div class="flex flex-col gap-2">
								<label for="sftp-rename-path" class="text-xs font-medium text-foreground">
									New path
								</label>
								<input
									id="sftp-rename-path"
									type="text"
									aria-label="New path"
									bind:value={activeModal.targetPath}
									disabled={modalBusy}
									class="{inputClass} w-full font-mono"
								/>
							</div>
						{/if}
					</Card.Content>
					<Card.Footer class="flex justify-end gap-2 border-t border-border px-5 py-3.5 [.border-t]:pt-3.5">
						<Button type="button" variant="outline" size="sm" onclick={closeModal} disabled={modalBusy}>
							Cancel
						</Button>
						{#if activeModal.confirmOverwrite}
							<Button type="submit" variant="destructive" size="sm" disabled={modalBusy}>
								{modalBusy ? 'Overwriting…' : 'Overwrite'}
							</Button>
						{:else}
							<Button type="submit" size="sm" disabled={modalBusy}>
								{modalBusy ? 'Saving…' : 'Rename'}
							</Button>
						{/if}
					</Card.Footer>
				</form>
			{:else if activeModal.kind === 'delete'}
				<Card.Header class="border-b px-5 py-4">
					<Card.Title id="sftp-modal-title" class="text-base">
						{activeModal.confirmRecursive ? 'Directory not empty' : 'Confirm delete'}
					</Card.Title>
					<Card.Description>
						Target: <span class="font-mono text-xs">{activeModal.entry.path}</span>
					</Card.Description>
				</Card.Header>
				<form
					autocomplete="off"
					onsubmit={(e) => {
						e.preventDefault();
						if (activeModal?.kind === 'delete') {
							void performDelete(activeModal.confirmRecursive);
						}
					}}
				>
					<Card.Content class="space-y-3 px-5 py-4">
						{#if activeModal.error}
							<div
								role="alert"
								class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
							>
								<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
								<span>{activeModal.error}</span>
							</div>
						{/if}
						{#if activeModal.confirmRecursive}
							<p class="text-xs text-destructive">
								The directory <span class="font-mono">{activeModal.entry.path}</span> is not empty.
								Delete it recursively along with all contained files and subdirectories?
							</p>
						{:else}
							<p class="text-xs text-muted-foreground">
								Are you sure you want to delete
								<span class="font-mono text-foreground">{activeModal.entry.path}</span>?
							</p>
						{/if}
					</Card.Content>
					<Card.Footer class="flex justify-end gap-2 border-t border-border px-5 py-3.5 [.border-t]:pt-3.5">
						<Button type="button" variant="outline" size="sm" onclick={closeModal} disabled={modalBusy}>
							Cancel
						</Button>
						<Button type="submit" variant="destructive" size="sm" disabled={modalBusy}>
							{#if activeModal.confirmRecursive}
								{modalBusy ? 'Deleting…' : 'Delete recursively'}
							{:else}
								{modalBusy ? 'Deleting…' : 'Delete'}
							{/if}
						</Button>
					</Card.Footer>
				</form>
			{/if}
	</ModalShell>
{/if}

<FileEditorModal
	open={editorPath !== null}
	{serverId}
	filePath={editorPath}
	{canWrite}
	onclose={() => (editorPath = null)}
	onsaved={handleEditorSaved}
	onjitrequired={(jit) => {
		jitRequiredError = jit;
		editorPath = null;
	}}
/>

{#if requestJITModalOpen && jitRequiredError}
	<RequestJITModal
		open={true}
		serverId={jitRequiredError.server_id || serverId}
		serverName={serverName || `Server #${serverId}`}
		defaultCapability={jitRequiredError.capability}
		maxDurationMinutes={jitRequiredError.max_duration_minutes}
		onClose={() => (requestJITModalOpen = false)}
	/>
{/if}
