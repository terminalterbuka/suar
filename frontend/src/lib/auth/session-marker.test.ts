// @vitest-environment jsdom
import { beforeEach, describe, expect, it } from 'vitest';
import {
	clearAuthenticatedSession,
	hadAuthenticatedSession,
	markAuthenticatedSession
} from './session-marker';

describe('session marker (UX-only)', () => {
	beforeEach(() => sessionStorage.clear());

	it('is absent for a fresh visitor', () => {
		expect(hadAuthenticatedSession()).toBe(false);
	});

	it('records successful authentication without storing a token', () => {
		markAuthenticatedSession();
		expect(hadAuthenticatedSession()).toBe(true);
		for (let i = 0; i < sessionStorage.length; i++) {
			const value = sessionStorage.getItem(sessionStorage.key(i)!) ?? '';
			expect(value).toBe('1');
		}
	});

	it('is cleared on explicit logout', () => {
		markAuthenticatedSession();
		clearAuthenticatedSession();
		expect(hadAuthenticatedSession()).toBe(false);
	});
});
