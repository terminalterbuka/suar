import { describe, expect, it } from 'vitest';
import { joinRemotePath } from './utils';

describe('joinRemotePath', () => {
	it('normalizes repeated trailing slashes, root, and plain directory paths', () => {
		expect(joinRemotePath('/var/log///', 'syslog')).toBe('/var/log/syslog');
		expect(joinRemotePath('/', 'etc')).toBe('/etc');
		expect(joinRemotePath('/etc', '/hosts')).toBe('/etc/hosts');
		expect(joinRemotePath('', 'tmp')).toBe('/tmp');
		expect(joinRemotePath('/'.repeat(64), 'file.txt')).toBe('/file.txt');
	});
});
