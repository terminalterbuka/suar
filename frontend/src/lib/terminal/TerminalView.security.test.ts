import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const here = dirname(fileURLToPath(import.meta.url));
const terminalViewSource = readFileSync(resolve(here, 'TerminalView.svelte'), 'utf8');

describe('TerminalView security guardrails', () => {
	it('does not load web-links or clipboard addons or register OSC 52 handlers', () => {
		expect(terminalViewSource).not.toContain('@xterm/addon-web-links');
		expect(terminalViewSource).not.toContain('@xterm/addon-clipboard');
		expect(terminalViewSource).not.toContain('registerOscHandler(52');
	});
});
