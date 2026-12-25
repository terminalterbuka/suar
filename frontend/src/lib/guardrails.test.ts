import { describe, expect, it } from 'vitest';

// Eagerly load all Svelte component sources as raw text for deterministic static guardrails.
const svelteSources = import.meta.glob<string>('/src/**/*.svelte', {
	query: '?raw',
	import: 'default',
	eager: true
});

// Auth/login pages intentionally allow browser password managers for the Suar account itself.
const AUTH_PASSWORD_ALLOWLIST = [
	'/src/routes/login/',
	'/src/routes/setup/',
	'/src/routes/(app)/account/',
	'/src/routes/(app)/settings/',
	'/src/lib/components/settings/TwoFactorCard.svelte',
	'/src/lib/components/settings/BackupRestorePanel.svelte'
];

describe('anti-autofill password guardrail', () => {
	it('ensures every non-login password input sets autocomplete="new-password"', () => {
		const violations: string[] = [];

		for (const [filePath, source] of Object.entries(svelteSources)) {
			if (AUTH_PASSWORD_ALLOWLIST.some((prefix) => filePath.includes(prefix))) {
				continue;
			}
			const inputTags = source.match(/<input\b[\s\S]*?>/g) ?? [];
			for (const tag of inputTags) {
				const isPasswordInput =
					/type=["']password["']/.test(tag) ||
					/type=\{[^}]*['"]password['"][^}]*\}/.test(tag);
				if (!isPasswordInput) continue;

				const hasNewPassword =
					/autocomplete=["']new-password["']/.test(tag) ||
					/autocomplete=\{[^}]*['"]new-password['"][^}]*\}/.test(tag);
				if (!hasNewPassword) {
					violations.push(`${filePath}: ${tag.replace(/\s+/g, ' ').slice(0, 140)}`);
				}
			}
		}

		expect(violations).toEqual([]);
	});
});

describe('zero raw HTML injection guardrail', () => {
	it('forbids {@html in all Svelte source files', () => {
		const violations: string[] = [];

		for (const [filePath, source] of Object.entries(svelteSources)) {
			if (source.includes('{@html')) {
				violations.push(filePath);
			}
		}

		expect(violations).toEqual([]);
	});
});

// Explicit allowlist of non-modal full-viewport overlays (never modal dialogs).
const NON_MODAL_FIXED_OVERLAY_ALLOWLIST = [
	'/src/lib/components/ui/ModalShell.svelte',
	// Full-viewport decorative canvas backdrop on the login/setup pages (pointer-events-none).
	'/src/lib/components/auth/LoginBeaconBackdrop.svelte',
	// Fullscreen radar wallboard/kiosk mode toggle (not a modal dialog).
	'/src/routes/(app)/radar/+page.svelte'
];

describe('form autocomplete guardrail', () => {
	it('ensures every <form> declares autocomplete (and non-login forms use autocomplete="off")', () => {
		const violations: string[] = [];

		for (const [filePath, source] of Object.entries(svelteSources)) {
			const formTags = source.match(/<form\b[\s\S]*?>/g) ?? [];
			const isAuthRoute = AUTH_PASSWORD_ALLOWLIST.some((prefix) => filePath.includes(prefix));
			for (const tag of formTags) {
				const hasAutocomplete = /\bautocomplete=["'](on|off)["']/.test(tag);
				if (!hasAutocomplete) {
					violations.push(`${filePath}: missing autocomplete on ${tag.replace(/\s+/g, ' ').slice(0, 140)}`);
					continue;
				}
				if (!isAuthRoute && !/\bautocomplete=["']off["']/.test(tag)) {
					violations.push(`${filePath}: non-auth form must use autocomplete="off": ${tag.replace(/\s+/g, ' ').slice(0, 140)}`);
				}
			}
		}

		expect(violations).toEqual([]);
	});
});

describe('ModalShell standardization guardrail', () => {
	it('forbids raw role="dialog" or custom modal fixed inset-0 overlays outside ModalShell', () => {
		const violations: string[] = [];

		for (const [filePath, source] of Object.entries(svelteSources)) {
			if (filePath.includes('/src/lib/components/ui/ModalShell.svelte')) {
				continue;
			}
			if (/role=["']dialog["']/.test(source)) {
				violations.push(`${filePath}: raw role="dialog" outside ModalShell`);
			}
			if (
				!NON_MODAL_FIXED_OVERLAY_ALLOWLIST.some((allowed) => filePath.includes(allowed)) &&
				/\bfixed\s+inset-0\b/.test(source)
			) {
				violations.push(`${filePath}: custom fixed inset-0 overlay outside ModalShell`);
			}
		}

		expect(violations).toEqual([]);
	});
});
