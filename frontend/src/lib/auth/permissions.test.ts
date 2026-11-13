import { describe, expect, it } from 'vitest';
import { hasPermission } from './permissions';

describe('hasPermission', () => {
	it('matches a granted permission', () => {
		const user = { permissions: ['servers.read', 'servers.create'] };
		expect(hasPermission(user, 'servers.read')).toBe(true);
	});

	it('denies a permission the user does not hold', () => {
		const user = { permissions: ['servers.read'] };
		expect(hasPermission(user, 'users.manage')).toBe(false);
	});

	it('fails closed on unknown permission identifiers', () => {
		const user = { permissions: ['servers.read'] };
		expect(hasPermission(user, 'servers.pwn')).toBe(false);
	});

	it('fails closed without a permissions list', () => {
		expect(hasPermission({ permissions: [] }, 'servers.read')).toBe(false);
		expect(hasPermission({}, 'servers.read')).toBe(false);
	});

	it('fails closed without a user', () => {
		expect(hasPermission(null, 'servers.read')).toBe(false);
		expect(hasPermission(undefined, 'servers.read')).toBe(false);
	});

	it('does not treat similar identifiers as matches', () => {
		const user = { permissions: ['servers.read'] };
		expect(hasPermission(user, 'servers.read.extra')).toBe(false);
	});
});
