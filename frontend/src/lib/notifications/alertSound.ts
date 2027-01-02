// Zero-dependency Web Audio API 2-step soft alert chime (660 Hz -> 880 Hz).
// Strictly opt-in (default OFF) with lazy AudioContext creation, autoplay
// suspension arming, and 6-second anti-storm cooldown.

export const ALERT_SOUND_STORAGE_KEY = 'suar.notifications.soundEnabled';
export const ALERT_SOUND_COOLDOWN_MS = 6000;

export type AudioEngineState = 'idle' | 'running' | 'suspended' | 'unsupported';

export interface AlertSoundSnapshot {
	enabled: boolean;
	supported: boolean;
	audioState: AudioEngineState;
	needsArming: boolean;
}

type AudioContextCtor = typeof AudioContext;

function getAudioContextCtor(): AudioContextCtor | null {
	if (typeof window === 'undefined') return null;
	const win = window as unknown as {
		AudioContext?: AudioContextCtor;
		webkitAudioContext?: AudioContextCtor;
	};
	return win.AudioContext ?? win.webkitAudioContext ?? null;
}

function readStoredSoundEnabled(): boolean {
	if (typeof window === 'undefined') return false;
	try {
		return window.localStorage?.getItem(ALERT_SOUND_STORAGE_KEY) === 'true';
	} catch {
		return false;
	}
}

function writeStoredSoundEnabled(enabled: boolean): void {
	if (typeof window === 'undefined') return;
	try {
		window.localStorage?.setItem(ALERT_SOUND_STORAGE_KEY, enabled ? 'true' : 'false');
	} catch {
		// Ignore storage quota / privacy mode errors.
	}
}

export class AlertSoundController {
	private enabled = false;
	private supported = false;
	private audioState: AudioEngineState = 'idle';
	private ctx: AudioContext | null = null;
	private lastPlayedAt = 0;
	private armListenersAttached = false;
	private onChange: ((snap: AlertSoundSnapshot) => void) | null = null;

	private readonly handleFirstGesture = () => {
		this.detachArmListeners();
		void this.arm();
	};

	constructor(onChange?: (snap: AlertSoundSnapshot) => void) {
		this.onChange = onChange ?? null;
		this.init();
	}

	init(): void {
		this.detachArmListeners();
		const ctor = getAudioContextCtor();
		this.supported = ctor !== null;
		this.enabled = readStoredSoundEnabled();

		if (!this.supported) {
			this.audioState = 'unsupported';
			this.emit();
			return;
		}

		if (!this.enabled) {
			this.audioState = 'idle';
			this.emit();
			return;
		}

		// Preference is already enabled from a previous session: mark suspended and
		// attach a single global gesture listener so the first pointer/key event arms audio.
		if (this.ctx && this.ctx.state === 'running') {
			this.audioState = 'running';
		} else {
			this.audioState = 'suspended';
			this.attachArmListeners();
		}
		this.emit();
	}

	getSnapshot(): AlertSoundSnapshot {
		return {
			enabled: this.enabled,
			supported: this.supported,
			audioState: this.audioState,
			needsArming: this.enabled && this.supported && this.audioState === 'suspended'
		};
	}

	async setEnabled(next: boolean): Promise<AlertSoundSnapshot> {
		this.enabled = next;
		writeStoredSoundEnabled(next);

		if (!this.supported) {
			this.audioState = 'unsupported';
			this.emit();
			return this.getSnapshot();
		}

		if (!next) {
			this.detachArmListeners();
			this.audioState = 'idle';
			this.emit();
			return this.getSnapshot();
		}

		await this.arm();
		if (this.audioState === 'running') {
			this.playPreview();
		}
		return this.getSnapshot();
	}

	async arm(): Promise<boolean> {
		if (!this.supported) {
			this.audioState = 'unsupported';
			this.detachArmListeners();
			this.emit();
			return false;
		}
		if (!this.enabled) {
			this.detachArmListeners();
			return false;
		}

		const ctor = getAudioContextCtor();
		if (!ctor) {
			this.supported = false;
			this.audioState = 'unsupported';
			this.detachArmListeners();
			this.emit();
			return false;
		}

		try {
			if (!this.ctx) {
				this.ctx = new ctor();
			}
			if (this.ctx.state === 'suspended' && typeof this.ctx.resume === 'function') {
				await this.ctx.resume();
			}
			if (this.ctx.state === 'running') {
				this.audioState = 'running';
				this.detachArmListeners();
				this.emit();
				return true;
			}
			this.audioState = 'suspended';
			this.attachArmListeners();
			this.emit();
			return false;
		} catch {
			this.audioState = 'suspended';
			this.attachArmListeners();
			this.emit();
			return false;
		}
	}

	playPreview(): boolean {
		if (!this.supported || !this.enabled || !this.ctx || this.ctx.state !== 'running') {
			return false;
		}
		return this.synthesizeChime();
	}

	playAlert(nowMs = Date.now()): boolean {
		if (!this.supported || !this.enabled || this.audioState !== 'running') {
			return false;
		}
		if (!this.ctx || this.ctx.state !== 'running') {
			this.audioState = 'suspended';
			this.attachArmListeners();
			this.emit();
			return false;
		}
		if (this.lastPlayedAt > 0 && nowMs - this.lastPlayedAt < ALERT_SOUND_COOLDOWN_MS) {
			return false;
		}
		const ok = this.synthesizeChime();
		if (ok) {
			this.lastPlayedAt = nowMs;
		}
		return ok;
	}

	dispose(): void {
		this.detachArmListeners();
		const ctx = this.ctx;
		if (ctx && typeof ctx.close === 'function') {
			void Promise.resolve(ctx.close()).catch(() => {
				// Ignore teardown errors.
			});
		}
		this.ctx = null;
		this.lastPlayedAt = 0;
		this.audioState = this.supported ? 'idle' : 'unsupported';
	}

	private synthesizeChime(): boolean {
		if (!this.ctx) return false;
		try {
			const now = this.ctx.currentTime ?? 0;
			const osc = this.ctx.createOscillator();
			const gain = this.ctx.createGain();

			osc.type = 'sine';
			osc.frequency.setValueAtTime(660, now);
			osc.frequency.setValueAtTime(880, now + 0.11);

			gain.gain.setValueAtTime(0.001, now);
			gain.gain.exponentialRampToValueAtTime(0.08, now + 0.02);
			gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.28);

			osc.connect(gain);
			gain.connect(this.ctx.destination);

			osc.start(now);
			osc.stop(now + 0.29);
			return true;
		} catch {
			return false;
		}
	}

	private attachArmListeners(): void {
		if (this.armListenersAttached || typeof window === 'undefined') return;
		window.addEventListener('pointerdown', this.handleFirstGesture, { capture: true, once: true });
		window.addEventListener('keydown', this.handleFirstGesture, { capture: true, once: true });
		this.armListenersAttached = true;
	}

	private detachArmListeners(): void {
		if (!this.armListenersAttached || typeof window === 'undefined') return;
		window.removeEventListener('pointerdown', this.handleFirstGesture, { capture: true });
		window.removeEventListener('keydown', this.handleFirstGesture, { capture: true });
		this.armListenersAttached = false;
	}

	private emit(): void {
		this.onChange?.(this.getSnapshot());
	}
}
