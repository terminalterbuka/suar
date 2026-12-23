// CSPRNG passphrase generator with rejection sampling (zero modulo bias).

export const PASSPHRASE_ALPHABET =
	'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
export const PASSPHRASE_GROUPS = 4;
export const PASSPHRASE_GROUP_LENGTH = 6;

const REJECTION_LIMIT = 256 - (256 % PASSPHRASE_ALPHABET.length);

/**
 * Generates a high-entropy, unambiguous passphrase formatted as 4 groups of 6
 * characters separated by hyphens (27 characters total) using crypto.getRandomValues
 * with rejection sampling to eliminate modulo bias.
 */
export function generateSecurePassphrase(): string {
	const totalChars = PASSPHRASE_GROUPS * PASSPHRASE_GROUP_LENGTH;
	const chars: string[] = [];
	const buf = new Uint8Array(totalChars * 2);

	while (chars.length < totalChars) {
		crypto.getRandomValues(buf);
		for (let i = 0; i < buf.length && chars.length < totalChars; i++) {
			const byte = buf[i];
			if (byte >= REJECTION_LIMIT) continue;
			chars.push(PASSPHRASE_ALPHABET[byte % PASSPHRASE_ALPHABET.length]);
		}
	}

	const groups: string[] = [];
	for (let g = 0; g < PASSPHRASE_GROUPS; g++) {
		const start = g * PASSPHRASE_GROUP_LENGTH;
		groups.push(chars.slice(start, start + PASSPHRASE_GROUP_LENGTH).join(''));
	}
	return groups.join('-');
}

/** Formats a byte count concisely as B, KiB, or MiB. */
export function formatFileSize(bytes: number): string {
	if (bytes < 1024) return `${bytes} B`;
	if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
	return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}
