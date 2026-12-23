import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	formatFileSize,
	generateSecurePassphrase,
	PASSPHRASE_ALPHABET
} from './passphrase';

afterEach(() => {
	vi.restoreAllMocks();
});

describe('generateSecurePassphrase', () => {
	it('returns 4 hyphen-separated groups of 6 unambiguous characters (27 chars total)', () => {
		const value = generateSecurePassphrase();
		expect(value).toHaveLength(27);

		const groups = value.split('-');
		expect(groups).toHaveLength(4);
		for (const group of groups) {
			expect(group).toHaveLength(6);
			for (const ch of group) {
				expect(PASSPHRASE_ALPHABET).toContain(ch);
			}
		}
		expect(value).not.toMatch(/[01lI]/);
	});

	it('generates distinct values across repeated calls and uses crypto.getRandomValues', () => {
		const spy = vi.spyOn(crypto, 'getRandomValues');
		const seen = new Set<string>();
		for (let i = 0; i < 25; i++) {
			seen.add(generateSecurePassphrase());
		}
		expect(seen.size).toBe(25);
		expect(spy).toHaveBeenCalledTimes(25);
	});

	it('rejects out-of-range bytes to avoid modulo bias', () => {
		const limit = 256 - (256 % PASSPHRASE_ALPHABET.length);
		let call = 0;
		vi.spyOn(crypto, 'getRandomValues').mockImplementation((arr) => {
			const view = arr as Uint8Array;
			if (call === 0) {
				view.fill(limit); // all bytes rejected on first pass
			} else {
				view.fill(0); // maps deterministically to first alphabet char
			}
			call++;
			return arr;
		});

		const value = generateSecurePassphrase();
		const expectedGroup = PASSPHRASE_ALPHABET[0].repeat(6);
		expect(call).toBe(2);
		expect(value).toBe(`${expectedGroup}-${expectedGroup}-${expectedGroup}-${expectedGroup}`);
	});
});

describe('formatFileSize', () => {
	it('formats bytes, KiB, and MiB concisely', () => {
		expect(formatFileSize(512)).toBe('512 B');
		expect(formatFileSize(2048)).toBe('2.0 KiB');
		expect(formatFileSize(3 * 1024 * 1024)).toBe('3.00 MiB');
	});
});
