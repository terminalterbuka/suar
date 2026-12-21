<script lang="ts">
	import {
		ArrowUp,
		Download,
		FileText,
		Folder,
		FolderOpen,
		RefreshCw,
		Upload,
		X
	} from '@lucide/svelte';
	import FileEditorModal from '$lib/components/files/FileEditorModal.svelte';
	import { downloadFileUrl, listFiles, uploadFile } from '$lib/files/client';
	import type { FileEntry } from '$lib/files/types';

	interface Props {
		serverId: number;
		serverName: string;
		open: boolean;
		canWrite?: boolean;
		onClose: () => void;
	}

	let { serverId, serverName, open, canWrite = false, onClose }: Props = $props();

	let currentPath = $state('/');
	let entries = $state<FileEntry[]>([]);
	let loading = $state(false);
	let uploading = $state(false);
	let error = $state<string | null>(null);
	let uploadNotice = $state<string | null>(null);
	let activeController: AbortController | null = null;
	let fileInputEl = $state<HTMLInputElement | null>(null);

	let editorOpen = $state(false);
	let editorPath = $state<string | null>(null);
	let editorServerId = $state<number>(0);

	function parentDir(path: string): string {
		const trimmed = path.replace(/\/+$/, '');
		if (!trimmed || trimmed === '/') return '/';
		const idx = trimmed.lastIndexOf('/');
		return idx <= 0 ? '/' : trimmed.slice(0, idx);
	}

	function joinPath(dir: string, name: string): string {
		if (!dir || dir === '/') return `/${name}`;
		return `${dir.replace(/\/+$/, '')}/${name}`;
	}

	async function loadDir(targetServerId: number, path: string) {
		if (activeController) {
			activeController.abort();
		}
		const controller = new AbortController();
		activeController = controller;
		loading = true;
		error = null;
		try {
			const res = await listFiles(targetServerId, path, fetch, { signal: controller.signal });
			if (controller.signal.aborted) return;
			currentPath = path;
			entries = res.entries ?? [];
		} catch (err) {
			if (controller.signal.aborted) return;
			const isAborted =
				typeof err === 'object' &&
				err !== null &&
				(('code' in err && (err as { code?: unknown }).code === 'aborted') ||
					('name' in err && (err as { name?: unknown }).name === 'AbortError'));
			if (isAborted) return;
			error = 'Unable to load directory.';
			entries = [];
		} finally {
			if (activeController === controller) {
				activeController = null;
			}
			if (!controller.signal.aborted) {
				loading = false;
			}
		}
	}

	$effect(() => {
		if (!open) return;
		const id = serverId;
		// Close inline editor if the active tab switches to a different server
		// so file state cannot mix across servers.
		if (editorOpen && editorServerId !== id) {
			editorOpen = false;
			editorPath = null;
		}
		currentPath = '/';
		uploadNotice = null;
		void loadDir(id, '/');
		return () => {
			if (activeController) {
				activeController.abort();
				activeController = null;
			}
		};
	});

	function handleOpenEntry(entry: FileEntry) {
		if (entry.type === 'dir') {
			void loadDir(serverId, joinPath(currentPath, entry.name));
			return;
		}
		editorServerId = serverId;
		editorPath = joinPath(currentPath, entry.name);
		editorOpen = true;
	}

	function triggerUpload() {
		if (!canWrite || uploading) return;
		fileInputEl?.click();
	}

	async function handleUploadChange(event: Event) {
		const input = event.currentTarget as HTMLInputElement;
		const file = input.files?.[0];
		if (!file || !canWrite) return;
		uploading = true;
		error = null;
		uploadNotice = null;
		try {
			await uploadFile(serverId, currentPath, file, false);
			uploadNotice = `Uploaded ${file.name}.`;
			await loadDir(serverId, currentPath);
		} catch {
			error = `Failed to upload ${file.name}.`;
		} finally {
			uploading = false;
			input.value = '';
		}
	}
</script>

{#if open}
	<aside
		class="fixed inset-y-0 right-0 z-40 flex w-72 shrink-0 flex-col border-l border-border bg-card shadow-lg lg:static lg:z-auto lg:w-72 lg:rounded-lg lg:border lg:shadow-none"
		data-testid="terminal-sftp-drawer"
		data-server-id={serverId}
		aria-label="SFTP file browser"
	>
		<div class="flex items-center justify-between gap-2 border-b border-border px-3 py-2">
			<div class="flex min-w-0 items-center gap-1.5 text-xs font-semibold text-foreground">
				<FolderOpen class="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
				<span class="truncate" data-testid="sftp-drawer-server">{serverName}</span>
			</div>
			<div class="flex items-center gap-1">
				{#if canWrite}
					<input
						bind:this={fileInputEl}
						type="file"
						class="hidden"
						data-testid="sftp-upload-input"
						onchange={handleUploadChange}
					/>
					<button
						type="button"
						class="inline-flex h-6 w-6 items-center justify-center rounded text-muted-foreground hover:bg-muted hover:text-foreground disabled:opacity-40"
						data-testid="sftp-upload"
						aria-label="Upload file"
						disabled={uploading}
						onclick={triggerUpload}
					>
						<Upload class="size-3.5" aria-hidden="true" />
					</button>
				{/if}
				<button
					type="button"
					class="inline-flex h-6 w-6 items-center justify-center rounded text-muted-foreground hover:bg-muted hover:text-foreground"
					data-testid="sftp-refresh"
					aria-label="Refresh directory"
					onclick={() => void loadDir(serverId, currentPath)}
				>
					<RefreshCw class="size-3.5 {loading ? 'animate-spin' : ''}" aria-hidden="true" />
				</button>
				<button
					type="button"
					class="inline-flex h-6 w-6 items-center justify-center rounded text-muted-foreground hover:bg-muted hover:text-foreground"
					data-testid="sftp-close"
					aria-label="Close SFTP drawer"
					onclick={onClose}
				>
					<X class="size-3.5" aria-hidden="true" />
				</button>
			</div>
		</div>

		<div class="flex items-center gap-1 border-b border-border px-2 py-1.5 text-[11px]">
			<button
				type="button"
				class="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded text-muted-foreground hover:bg-muted hover:text-foreground disabled:opacity-40"
				aria-label="Parent directory"
				disabled={currentPath === '/'}
				onclick={() => void loadDir(serverId, parentDir(currentPath))}
			>
				<ArrowUp class="size-3.5" aria-hidden="true" />
			</button>
			<span class="min-w-0 flex-1 truncate font-mono text-muted-foreground" title={currentPath}>
				{currentPath}
			</span>
		</div>

		{#if uploadNotice}
			<div class="border-b border-border bg-muted/40 px-3 py-1 text-[11px] text-foreground" data-testid="sftp-upload-notice">
				{uploadNotice}
			</div>
		{/if}

		<div class="min-h-0 flex-1 overflow-y-auto p-1.5">
			{#if error}
				<p class="p-3 text-center text-xs text-muted-foreground" data-testid="sftp-error">
					{error}
				</p>
			{:else if loading && entries.length === 0}
				<p class="p-3 text-center text-xs text-muted-foreground">Loading files…</p>
			{:else if entries.length === 0}
				<p class="p-3 text-center text-xs text-muted-foreground">Empty directory</p>
			{:else}
				<ul class="space-y-0.5" data-testid="sftp-entries">
					{#each entries as entry (entry.name)}
						<li class="flex items-center gap-1 rounded-md px-1.5 py-1 hover:bg-muted">
							{#if entry.type === 'dir'}
								<button
									type="button"
									class="flex min-w-0 flex-1 items-center gap-1.5 text-left text-xs text-foreground"
									onclick={() => handleOpenEntry(entry)}
								>
									<Folder class="size-3.5 shrink-0 text-amber-600 dark:text-amber-400" aria-hidden="true" />
									<span class="truncate">{entry.name}</span>
								</button>
							{:else}
								<button
									type="button"
									class="flex min-w-0 flex-1 items-center gap-1.5 text-left text-xs text-foreground"
									data-testid="sftp-file-entry"
									onclick={() => handleOpenEntry(entry)}
								>
									<FileText class="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
									<span class="truncate">{entry.name}</span>
								</button>
								<a
									href={downloadFileUrl(serverId, joinPath(currentPath, entry.name))}
									class="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded text-muted-foreground hover:bg-background hover:text-foreground"
									aria-label="Download {entry.name}"
									download={entry.name}
								>
									<Download class="size-3" aria-hidden="true" />
								</a>
							{/if}
						</li>
					{/each}
				</ul>
			{/if}
		</div>

		<div class="border-t border-border px-3 py-1.5 text-[11px]">
			<a
				href="/servers/{serverId}/files"
				class="font-medium text-primary hover:underline"
			>
				Open full file manager
			</a>
		</div>
	</aside>

	<FileEditorModal
		open={editorOpen}
		serverId={editorServerId || serverId}
		filePath={editorPath}
		{canWrite}
		onclose={() => {
			editorOpen = false;
			editorPath = null;
		}}
		onsaved={() => void loadDir(serverId, currentPath)}
	/>
{/if}
