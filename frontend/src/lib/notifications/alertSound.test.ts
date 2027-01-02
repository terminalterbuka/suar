// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
	ALERT_SOUND_COOLDOWN_MS,
	ALERT_SOUND_STORAGE_KEY,
	AlertSoundController
} from './alertSound';

class FakeAudioContext {
	static instances: FakeAudioContext[] = [];
	static initialState: AudioContextState = 'running';

	state: AudioContextState;
	currentTime = 0;
	destination = {} as AudioDestinationNode;
	resumeCalls = 0;
	oscStarts = 0;
	closed = false;

	constructor() {
		this.state = FakeAudioContext.initialState;
		FakeAudioContext.instances.push(this);
	}

	async resume(): Promise<void> {
		this.resumeCalls += 1;
		this.state = 'running';
	}

	async close(): Promise<void> {
		this.closed = true;
		this.state = 'closed';
	}

	createOscillator() {
		return {
			type: 'sine',
			frequency: {
				setValueAtTime: vi.fn()
			},
			connect: vi.fn(),
			start: () => {
				this.oscStarts += 1;
			},
			stop: vi.fn()
		};
	}

	createGain() {
		return {
			gain: {
				setValueAtTime: vi.fn(),
				exponentialRampToValueAtTime: vi.fn()
			},
			connect: vi.fn()
		};
	}
}

describe('AlertSoundController', () => {
	const originalAudioContext = (window as unknown as { AudioContext?: unknown }).AudioContext;

	beforeEach(() => {
		vi.useFakeTimers();
		localStorage.clear();
		FakeAudioContext.instances = [];
		FakeAudioContext.initialState = 'running';
		(window as unknown as { AudioContext: unknown }).AudioContext = FakeAudioContext;
	});

	afterEach(() => {
		vi.useRealTimers();
		(window as unknown as { AudioContext?: unknown }).AudioContext = originalAudioContext;
	});

	it('defaults to OFF and never instantiates AudioContext', () => {
		const ctrl = new AlertSoundController();
		const snap = ctrl.getSnapshot();
		expect(snap.enabled).toBe(false);
		expect(snap.supported).toBe(true);
		expect(snap.audioState).toBe('idle');
		expect(snap.needsArming).toBe(false);
		expect(FakeAudioContext.instances.length).toBe(0);
		expect(ctrl.playAlert()).toBe(false);
		ctrl.dispose();
	});

	it('persists localStorage, creates AudioContext, and plays preview chime on setEnabled(true)', async () => {
		const ctrl = new AlertSoundController();
		const snap = await ctrl.setEnabled(true);
		expect(localStorage.getItem(ALERT_SOUND_STORAGE_KEY)).toBe('true');
		expect(snap.enabled).toBe(true);
		expect(snap.audioState).toBe('running');
		expect(snap.needsArming).toBe(false);
		expect(FakeAudioContext.instances.length).toBe(1);
		expect(FakeAudioContext.instances[0].oscStarts).toBe(1);

		const offSnap = await ctrl.setEnabled(false);
		expect(offSnap.enabled).toBe(false);
		expect(offSnap.audioState).toBe('idle');
		expect(localStorage.getItem(ALERT_SOUND_STORAGE_KEY)).toBe('false');
		ctrl.dispose();
	});

	it('enforces 6-second cooldown on playAlert()', async () => {
		const ctrl = new AlertSoundController();
		await ctrl.setEnabled(true);
		const ctx = FakeAudioContext.instances[0];
		expect(ctx.oscStarts).toBe(1); // preview

		expect(ctrl.playAlert(10_000)).toBe(true);
		expect(ctx.oscStarts).toBe(2);

		// Within 6s cooldown -> suppressed.
		expect(ctrl.playAlert(13_000)).toBe(false);
		expect(ctx.oscStarts).toBe(2);

		// At >= 6s cooldown -> allowed again.
		expect(ctrl.playAlert(10_000 + ALERT_SOUND_COOLDOWN_MS)).toBe(true);
		expect(ctx.oscStarts).toBe(3);

		ctrl.dispose();
	});

	it('marks suspended after reload when enabled in localStorage and arms on first pointerdown', async () => {
		localStorage.setItem(ALERT_SOUND_STORAGE_KEY, 'true');
		FakeAudioContext.initialState = 'suspended';

		const updates: boolean[] = [];
		const ctrl = new AlertSoundController((snap) => updates.push(snap.needsArming));
		expect(ctrl.getSnapshot().needsArming).toBe(true);
		expect(ctrl.getSnapshot().audioState).toBe('suspended');
		expect(ctrl.playAlert(10_000)).toBe(false);

		window.dispatchEvent(new Event('pointerdown'));
		await Promise.resolve();
		await Promise.resolve();

		expect(FakeAudioContext.instances.length).toBe(1);
		expect(FakeAudioContext.instances[0].resumeCalls).toBe(1);
		expect(ctrl.getSnapshot().audioState).toBe('running');
		expect(ctrl.getSnapshot().needsArming).toBe(false);
		expect(updates[updates.length - 1]).toBe(false);

		ctrl.dispose();
		expect(FakeAudioContext.instances[0].closed).toBe(true);
	});

	it('re-attaches gesture listeners when first pointerdown leaves AudioContext suspended', async () => {
		localStorage.setItem(ALERT_SOUND_STORAGE_KEY, 'true');
		FakeAudioContext.initialState = 'suspended';

		let attempts = 0;
		class FlakyAudioContext extends FakeAudioContext {
			override async resume(): Promise<void> {
				this.resumeCalls += 1;
				attempts += 1;
				if (attempts === 1) {
					// First gesture fails to unlock autoplay; stays suspended.
					this.state = 'suspended';
					return;
				}
				this.state = 'running';
			}
		}
		(window as unknown as { AudioContext: unknown }).AudioContext = FlakyAudioContext;

		const ctrl = new AlertSoundController();
		expect(ctrl.getSnapshot().needsArming).toBe(true);

		// First gesture fires the { once: true } listener and stays suspended.
		window.dispatchEvent(new Event('pointerdown'));
		await Promise.resolve();
		await Promise.resolve();
		expect(ctrl.getSnapshot().audioState).toBe('suspended');
		expect(ctrl.getSnapshot().needsArming).toBe(true);

		// Second gesture MUST still be received because handleFirstGesture detached & reset armListenersAttached.
		window.dispatchEvent(new Event('pointerdown'));
		await Promise.resolve();
		await Promise.resolve();
		expect(ctrl.getSnapshot().audioState).toBe('running');
		expect(ctrl.getSnapshot().needsArming).toBe(false);
		expect(FakeAudioContext.instances[0].resumeCalls).toBe(2);

		ctrl.dispose();
	});

	it('reports unsupported cleanly when AudioContext is unavailable', async () => {
		delete (window as unknown as { AudioContext?: unknown }).AudioContext;
		const ctrl = new AlertSoundController();
		expect(ctrl.getSnapshot().supported).toBe(false);
		expect(ctrl.getSnapshot().audioState).toBe('unsupported');
		const snap = await ctrl.setEnabled(true);
		expect(snap.audioState).toBe('unsupported');
		expect(await ctrl.arm()).toBe(false);
		ctrl.dispose();
	});
});
