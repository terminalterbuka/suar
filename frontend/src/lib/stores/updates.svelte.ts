import {
	ackReleaseNotes,
	getReleaseNotes,
	getUpdateStatus,
	isSafeGitHubReleaseUrl,
	type ReleaseNotesResponse,
	type UpdateStatusResponse
} from '$lib/api/updates';

export interface UpdatesStoreDeps {
	getReleaseNotesFn?: typeof getReleaseNotes;
	ackReleaseNotesFn?: typeof ackReleaseNotes;
	getUpdateStatusFn?: typeof getUpdateStatus;
}

export interface UpdatesStartOptions {
	userId?: number | string;
	role?: string | null;
}

export function createUpdatesStore(deps: UpdatesStoreDeps = {}) {
	const getNotesFn = deps.getReleaseNotesFn ?? getReleaseNotes;
	const ackNotesFn = deps.ackReleaseNotesFn ?? ackReleaseNotes;
	const getStatusFn = deps.getUpdateStatusFn ?? getUpdateStatus;

	let releaseNotes = $state<ReleaseNotesResponse | null>(null);
	let updateStatus = $state<UpdateStatusResponse | null>(null);
	let loadingNotes = $state(false);
	let loadingStatus = $state(false);
	let statusError = $state<string | null>(null);
	let modalOpen = $state(false);
	let acking = $state(false);
	let startedForKey = $state<string | null>(null);
	let activeRole = $state<string | null>(null);

	let abortCtrl: AbortController | null = null;

	const currentVersion = $derived(
		releaseNotes?.currentVersion || updateStatus?.currentVersion || ''
	);

	const hasUnseen = $derived(Boolean(releaseNotes?.hasUnseen));

	const hasAvailableUpdate = $derived(
		Boolean(updateStatus?.updateAvailable && updateStatus.latestVersion)
	);

	const safeReleaseUrl = $derived(
		isSafeGitHubReleaseUrl(updateStatus?.releaseUrl) ? (updateStatus?.releaseUrl ?? null) : null
	);

	async function loadReleaseNotes(signal?: AbortSignal): Promise<void> {
		loadingNotes = true;
		try {
			const res = await getNotesFn({ signal, background: true });
			if (signal?.aborted) return;
			releaseNotes = res;
		} catch {
			// Best-effort load; never throw unhandled rejections into layout or tests.
		} finally {
			if (!signal?.aborted) {
				loadingNotes = false;
			}
		}
	}

	async function loadUpdateStatus(signal?: AbortSignal): Promise<void> {
		if (activeRole !== 'admin') {
			updateStatus = null;
			statusError = null;
			return;
		}
		loadingStatus = true;
		statusError = null;
		try {
			const res = await getStatusFn({ signal, background: true });
			if (signal?.aborted) return;
			updateStatus = res;
		} catch (err) {
			if (signal?.aborted) return;
			statusError = err instanceof Error ? err.message : 'Unable to check for updates.';
		} finally {
			if (!signal?.aborted) {
				loadingStatus = false;
			}
		}
	}

	function start(options: UpdatesStartOptions): void {
		const role = options.role ?? null;
		const key = `${options.userId ?? 'anon'}:${role ?? 'none'}`;
		if (startedForKey === key) return;

		if (abortCtrl) {
			abortCtrl.abort();
		}
		const controller = new AbortController();
		abortCtrl = controller;
		startedForKey = key;
		activeRole = role;
		statusError = null;

		void loadReleaseNotes(controller.signal);

		if (role === 'admin') {
			void loadUpdateStatus(controller.signal);
		} else {
			updateStatus = null;
			loadingStatus = false;
		}
	}

	function openModal(): void {
		modalOpen = true;
	}

	async function ack(): Promise<void> {
		if (!releaseNotes?.hasUnseen || acking) return;
		acking = true;
		// Optimistically clear unseen indicator so closing modal never flickers or traps user.
		const previous = releaseNotes;
		releaseNotes = {
			...previous,
			hasUnseen: false,
			lastSeenVersion: previous.currentVersion
		};
		try {
			const res = await ackNotesFn();
			if (releaseNotes) {
				releaseNotes = {
					...releaseNotes,
					hasUnseen: res.hasUnseen,
					lastSeenVersion: res.lastSeenVersion
				};
			}
		} catch {
			// Keep modal closed and avoid trapping the user on transient network failure.
		} finally {
			acking = false;
		}
	}

	function closeModal(): void {
		modalOpen = false;
		if (releaseNotes?.hasUnseen) {
			void ack();
		}
	}

	async function refreshUpdateStatus(): Promise<void> {
		if (activeRole !== 'admin' || loadingStatus) return;
		await loadUpdateStatus(abortCtrl?.signal);
	}

	function stop(): void {
		if (abortCtrl) {
			abortCtrl.abort();
			abortCtrl = null;
		}
		startedForKey = null;
		activeRole = null;
		releaseNotes = null;
		updateStatus = null;
		loadingNotes = false;
		loadingStatus = false;
		statusError = null;
		modalOpen = false;
		acking = false;
	}

	return {
		get releaseNotes() {
			return releaseNotes;
		},
		get updateStatus() {
			return updateStatus;
		},
		get loadingNotes() {
			return loadingNotes;
		},
		get loadingStatus() {
			return loadingStatus;
		},
		get statusError() {
			return statusError;
		},
		get modalOpen() {
			return modalOpen;
		},
		get acking() {
			return acking;
		},
		get startedForKey() {
			return startedForKey;
		},
		get currentVersion() {
			return currentVersion;
		},
		get hasUnseen() {
			return hasUnseen;
		},
		get hasAvailableUpdate() {
			return hasAvailableUpdate;
		},
		get safeReleaseUrl() {
			return safeReleaseUrl;
		},
		start,
		stop,
		openModal,
		closeModal,
		ackReleaseNotes: ack,
		refreshUpdateStatus
	};
}

export type UpdatesStore = ReturnType<typeof createUpdatesStore>;

export const updatesStore = createUpdatesStore();
