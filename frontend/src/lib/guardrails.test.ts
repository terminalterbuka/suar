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
